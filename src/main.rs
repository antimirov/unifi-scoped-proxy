use axum::{
    Router,
    body::Body,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::any,
};
use dotenvy::dotenv;
use std::env;
use subtle::ConstantTimeEq;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Clone, Debug, Default)]
struct PermissionScopes {
    info_read: bool,
    sites_read: bool,
    devices_read: bool,
    devices_control: bool,
    devices_adopt: bool,
    clients_read: bool,
    clients_control: bool,
    wlan_read: bool,
    protect_read: bool,
}

impl PermissionScopes {
    fn from_env() -> Self {
        Self {
            info_read: env_bool("SCOPE_INFO_READ", true),
            sites_read: env_bool("SCOPE_SITES_READ", true),
            devices_read: env_bool("SCOPE_DEVICES_READ", false),
            devices_control: env_bool("SCOPE_DEVICES_CONTROL", false),
            devices_adopt: env_bool("SCOPE_DEVICES_ADOPT", false),
            clients_read: env_bool("SCOPE_CLIENTS_READ", false),
            clients_control: env_bool("SCOPE_CLIENTS_CONTROL", false),
            wlan_read: env_bool("SCOPE_WLAN_READ", false),
            protect_read: env_bool("SCOPE_PROTECT_READ", false),
        }
    }
}

fn parse_bool(val: &str, default_value: bool) -> bool {
    match val.trim().to_lowercase().as_str() {
        "true" | "1" | "yes" => true,
        "false" | "0" | "no" => false,
        _ => default_value,
    }
}

fn env_bool(var_name: &str, default_value: bool) -> bool {
    env::var(var_name)
        .map(|v| parse_bool(&v, default_value))
        .unwrap_or(default_value)
}

#[derive(Clone)]
struct AppState {
    client: reqwest::Client,
    unifi_base_url: String,
    api_key: String,
    scopes: PermissionScopes,
    proxy_auth_token: Option<String>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("unifi_base_url", &self.unifi_base_url)
            .field("api_key", &"[REDACTED]")
            .field(
                "proxy_auth_token",
                &self.proxy_auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("scopes", &self.scopes)
            .finish()
    }
}

#[tokio::main]
async fn main() {
    // Load .env file if present
    let _ = dotenv();

    // Initialize tracing
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "unifi_scoped_proxy=info,tower_http=info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    // Read configuration
    let unifi_base_url = env::var("UNIFI_BASE_URL")
        .unwrap_or_else(|_| "https://192.168.1.1".to_string())
        .trim_end_matches('/')
        .to_string();
    let api_key =
        env::var("UNIFI_API_KEY").expect("UNIFI_API_KEY environment variable is required");
    let listen_addr_str = env::var("LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let accept_invalid_certs = env_bool("ACCEPT_INVALID_CERTS", false);
    let proxy_auth_token = env::var("PROXY_AUTH_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let scopes = PermissionScopes::from_env();

    tracing::info!("Starting UniFi Scoped Proxy...");
    tracing::info!("UniFi Base URL: {}", unifi_base_url);
    tracing::info!("Accept Invalid Certs: {}", accept_invalid_certs);
    if proxy_auth_token.is_some() {
        tracing::info!("Proxy Auth Token: ENFORCED");
    } else {
        tracing::info!("Proxy Auth Token: Disabled (open local access)");
    }
    tracing::info!("Active Permission Scopes: {:?}", scopes);

    // Build reqwest client
    let mut client_builder = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none());
    if accept_invalid_certs {
        client_builder = client_builder.danger_accept_invalid_certs(true);
    }
    let client = client_builder
        .build()
        .expect("Failed to build reqwest client");

    let state = AppState {
        client,
        unifi_base_url,
        api_key,
        scopes,
        proxy_auth_token,
    };

    // Configure router
    let app = Router::new()
        .fallback(any(proxy_handler))
        .with_state(state)
        .layer(DefaultBodyLimit::max(1024 * 1024)) // 1 MB max request body
        .layer(tower_http::trace::TraceLayer::new_for_http());

    let listener = tokio::net::TcpListener::bind(&listen_addr_str)
        .await
        .unwrap_or_else(|e| panic!("Failed to bind to {}: {}", listen_addr_str, e));
    tracing::info!("Listening on http://{}", listener.local_addr().unwrap());

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .unwrap();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn validate_proxy_token(headers: &HeaderMap, expected_token: &str) -> bool {
    let expected_token = expected_token.trim();
    if expected_token.is_empty() {
        return false;
    }

    let provided_token = headers
        .get("X-Proxy-Token")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| {
                    let (scheme, token) = s.split_once(' ')?;
                    scheme.eq_ignore_ascii_case("bearer").then_some(token)
                })
        });

    provided_token
        .map(|t| {
            let t_bytes = t.trim().as_bytes();
            let e_bytes = expected_token.as_bytes();
            t_bytes.len() == e_bytes.len() && bool::from(t_bytes.ct_eq(e_bytes))
        })
        .unwrap_or(false)
}

async fn proxy_handler(
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> Response {
    let path = uri.path();

    // 0. Native Healthcheck Endpoint
    if path == "/healthz" || path == "/health" {
        return (
            StatusCode::OK,
            [("content-type", "application/json")],
            r#"{"status":"ok"}"#,
        )
            .into_response();
    }

    // 1. Client Proxy Authentication check (if enabled)
    if let Some(expected_token) = &state.proxy_auth_token
        && !validate_proxy_token(&headers, expected_token)
    {
        tracing::warn!("Unauthorized proxy access attempt to path: {}", path);
        return (
            StatusCode::UNAUTHORIZED,
            [("content-type", "application/json")],
            r#"{"error":"Unauthorized","message":"Invalid or missing proxy authentication token."}"#,
        )
            .into_response();
    }

    // 2. Validate Granular Permission Scope
    if let Err((status, error_json)) = check_scope_permission(&method, path, &state.scopes) {
        tracing::warn!("Scope violation: {} {} -> {}", method, path, error_json);
        return (status, [("content-type", "application/json")], error_json).into_response();
    }

    // 3. Reconstruct target URL
    let target_url = if let Some(query) = uri.query() {
        format!("{}{}?{}", state.unifi_base_url, path, query)
    } else {
        format!("{}{}", state.unifi_base_url, path)
    };

    tracing::info!("Proxying {} request to: {}", method, target_url);

    // 4. Prepare outgoing request
    let reqwest_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                [("content-type", "application/json")],
                r#"{"error":"Bad Request","message":"Invalid HTTP method."}"#,
            )
                .into_response();
        }
    };

    let mut req_builder = state.client.request(reqwest_method, &target_url);

    // Forward original headers, stripping security-sensitive and hop-by-hop ones
    const STRIP_REQUEST_HEADERS: [&str; 17] = [
        "host",
        "authorization",
        "x-proxy-token",
        "x-api-key",
        "x-csrf-token",
        "cookie",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
        "connection",
        "keep-alive",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
    ];
    for (key, value) in headers.iter() {
        let name = key.as_str();
        if !STRIP_REQUEST_HEADERS.contains(&name) && name != "upgrade" {
            req_builder = req_builder.header(key, value);
        }
    }

    // Inject UniFi API Key
    req_builder = req_builder.header("X-API-KEY", &state.api_key);

    // Forward the request body
    req_builder = req_builder.body(body);

    // 5. Send request
    let res = match req_builder.send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("Failed to forward request to UniFi controller: {:?}", e);
            return (
                StatusCode::BAD_GATEWAY,
                [("content-type", "application/json")],
                r#"{"error":"Bad Gateway","message":"Failed to connect to the UniFi Controller."}"#,
            )
                .into_response();
        }
    };

    let status = res.status();
    let mut response_builder = Response::builder().status(status.as_u16());

    // 6. Forward response headers (strip hop-by-hop and session cookie headers)
    const STRIP_RESPONSE_HEADERS: [&str; 9] = [
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "upgrade",
        "set-cookie",
    ];
    for (key, value) in res.headers().iter() {
        if !STRIP_RESPONSE_HEADERS.contains(&key.as_str()) {
            response_builder = response_builder.header(key, value);
        }
    }

    // 7. Stream the response body directly to avoid unbounded buffering
    let body = Body::from_stream(res.bytes_stream());
    response_builder.body(body).unwrap_or_else(|e| {
        tracing::error!("Failed to build response: {:?}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            [("content-type", "application/json")],
            r#"{"error":"Internal Error","message":"Failed to build response."}"#,
        )
            .into_response()
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AppPrefix {
    Network,
    Protect,
    None,
}

fn is_unsafe_path(raw_path: &str) -> bool {
    if !raw_path.starts_with('/') || raw_path.contains("//") || raw_path.contains('\\') {
        return true;
    }

    let lower = raw_path.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return true;
    }

    raw_path.split('/').any(|seg| seg == "." || seg == "..")
}

fn check_scope_permission(
    method: &Method,
    raw_path: &str,
    scopes: &PermissionScopes,
) -> Result<(), (StatusCode, String)> {
    // Reject path traversal, encoded separators, and malformed paths before normalization
    if is_unsafe_path(raw_path) {
        return Err((
            StatusCode::BAD_REQUEST,
            r#"{"error":"Bad Request","message":"Invalid or unsafe request path."}"#.to_string(),
        ));
    }

    // Normalize path while preserving which UniFi application prefix was targeted
    let (app_prefix, stripped) = if let Some(rest) = raw_path
        .strip_prefix("/proxy/network/integration")
        .or_else(|| raw_path.strip_prefix("/proxy/network"))
    {
        (AppPrefix::Network, rest)
    } else if let Some(rest) = raw_path
        .strip_prefix("/proxy/protect/integration")
        .or_else(|| raw_path.strip_prefix("/proxy/protect"))
    {
        (AppPrefix::Protect, rest)
    } else {
        (AppPrefix::None, raw_path)
    };

    // Normalize single trailing slash (e.g. "/v1/info/" -> "/v1/info")
    let path = stripped
        .strip_suffix('/')
        .filter(|p| !p.is_empty())
        .unwrap_or(stripped);

    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();

    let forbidden = |scope_var: &str| {
        (
            StatusCode::FORBIDDEN,
            format!(
                r#"{{"error":"Forbidden","message":"Scope '{scope_var}' is disabled on this proxy gateway.","required_scope":"{scope_var}"}}"#
            ),
        )
    };

    let method_not_allowed = || {
        (
            StatusCode::METHOD_NOT_ALLOWED,
            r#"{"error":"Method Not Allowed","message":"This HTTP method is not permitted for the requested endpoint."}"#.to_string(),
        )
    };

    let require_get = |enabled: bool, scope_var: &str| {
        if method == Method::GET {
            if enabled {
                Ok(())
            } else {
                Err(forbidden(scope_var))
            }
        } else {
            Err(method_not_allowed())
        }
    };

    let require_post = |enabled: bool, scope_var: &str| {
        if method == Method::POST {
            if enabled {
                Ok(())
            } else {
                Err(forbidden(scope_var))
            }
        } else {
            Err(method_not_allowed())
        }
    };

    let is_network = matches!(app_prefix, AppPrefix::Network | AppPrefix::None);
    let is_protect = matches!(app_prefix, AppPrefix::Protect | AppPrefix::None);

    // Network Integration API routes
    if is_network {
        match segments.as_slice() {
            // System Info
            ["v1", "info"] => return require_get(scopes.info_read, "SCOPE_INFO_READ"),

            // Sites
            ["v1", "sites"] | ["v1", "sites", _] => {
                return require_get(scopes.sites_read, "SCOPE_SITES_READ");
            }

            // Devices (list + adopt)
            ["v1", "sites", _, "devices"] => {
                return if method == Method::GET {
                    if scopes.devices_read {
                        Ok(())
                    } else {
                        Err(forbidden("SCOPE_DEVICES_READ"))
                    }
                } else if method == Method::POST {
                    if scopes.devices_adopt {
                        Ok(())
                    } else {
                        Err(forbidden("SCOPE_DEVICES_ADOPT"))
                    }
                } else {
                    Err(method_not_allowed())
                };
            }

            // Devices (details & statistics)
            ["v1", "sites", _, "devices", _]
            | ["v1", "sites", _, "devices", _, "statistics", ..] => {
                return require_get(scopes.devices_read, "SCOPE_DEVICES_READ");
            }

            // Devices (actions & port actions)
            ["v1", "sites", _, "devices", _, "actions"]
            | ["v1", "sites", _, "devices", _, "ports", _, "actions"] => {
                return require_post(scopes.devices_control, "SCOPE_DEVICES_CONTROL");
            }

            // Clients (list & details)
            ["v1", "sites", _, "clients"] | ["v1", "sites", _, "clients", _] => {
                return require_get(scopes.clients_read, "SCOPE_CLIENTS_READ");
            }

            // Clients (actions)
            ["v1", "sites", _, "clients", _, "actions"] => {
                return require_post(scopes.clients_control, "SCOPE_CLIENTS_CONTROL");
            }

            // WLAN / Wi-Fi Broadcasts
            ["v1", "sites", _, "wlans"]
            | ["v1", "sites", _, "wlans", _]
            | ["v1", "sites", _, "wifi-broadcasts"]
            | ["v1", "sites", _, "wifi-broadcasts", _]
            | ["v1", "sites", _, "wifi", "broadcasts"]
            | ["v1", "sites", _, "wifi", "broadcasts", _] => {
                return require_get(scopes.wlan_read, "SCOPE_WLAN_READ");
            }

            _ => {}
        }
    }

    // Protect Integration API routes
    if is_protect {
        match segments.as_slice() {
            ["v1", "meta", "info"] | ["v1", "nvrs"] | ["v1", "cameras", ..] => {
                return require_get(scopes.protect_read, "SCOPE_PROTECT_READ");
            }
            _ => {}
        }
    }

    // Fallback: deny by default — only explicitly matched paths are allowed
    Err((
        StatusCode::FORBIDDEN,
        r#"{"error":"Forbidden","message":"No scope rule matches this endpoint. Access denied by default."}"#.to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn test_scopes(
        info: bool,
        sites: bool,
        dev_read: bool,
        dev_ctrl: bool,
        dev_adopt: bool,
        cli_read: bool,
        cli_ctrl: bool,
        wlan: bool,
        protect: bool,
    ) -> PermissionScopes {
        PermissionScopes {
            info_read: info,
            sites_read: sites,
            devices_read: dev_read,
            devices_control: dev_ctrl,
            devices_adopt: dev_adopt,
            clients_read: cli_read,
            clients_control: cli_ctrl,
            wlan_read: wlan,
            protect_read: protect,
        }
    }

    #[test]
    fn test_parse_bool_logic() {
        assert!(parse_bool("true", false));
        assert!(parse_bool("1", false));
        assert!(parse_bool("yes", false));
        assert!(parse_bool("  TrUe  ", false));
        assert!(parse_bool("YES", false));

        assert!(!parse_bool("false", true));
        assert!(!parse_bool("0", true));
        assert!(!parse_bool("no", true));
        assert!(!parse_bool("  FaLsE  ", true));
        assert!(!parse_bool("NO", true));

        // Unknown strings fall back to default value
        assert!(parse_bool("invalid", true));
        assert!(!parse_bool("invalid", false));
        assert!(parse_bool("", true));
        assert!(!parse_bool("", false));
    }

    #[test]
    fn test_validate_proxy_token() {
        let expected = "secret-token-12345";

        // 1. X-Proxy-Token header
        let mut headers = HeaderMap::new();
        headers.insert("X-Proxy-Token", expected.parse().unwrap());
        assert!(validate_proxy_token(&headers, expected));

        // 2. Authorization: Bearer <token>
        let mut headers = HeaderMap::new();
        headers.insert(
            "Authorization",
            format!("Bearer {}", expected).parse().unwrap(),
        );
        assert!(validate_proxy_token(&headers, expected));

        // 3. Authorization: bearer <token> (lowercase)
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            format!("bearer {}", expected).parse().unwrap(),
        );
        assert!(validate_proxy_token(&headers, expected));

        // 4. Whitespace tolerance
        let mut headers = HeaderMap::new();
        headers.insert(
            "X-Proxy-Token",
            format!("  {}  ", expected).parse().unwrap(),
        );
        assert!(validate_proxy_token(&headers, expected));

        // 5. Wrong token
        let mut headers = HeaderMap::new();
        headers.insert("X-Proxy-Token", "wrong-token".parse().unwrap());
        assert!(!validate_proxy_token(&headers, expected));

        // 6. Length mismatch
        let mut headers = HeaderMap::new();
        headers.insert("X-Proxy-Token", format!("{}X", expected).parse().unwrap());
        assert!(!validate_proxy_token(&headers, expected));

        // 7. Missing header
        let headers = HeaderMap::new();
        assert!(!validate_proxy_token(&headers, expected));

        // 8. Empty expected token rejects
        let mut headers = HeaderMap::new();
        headers.insert("X-Proxy-Token", "".parse().unwrap());
        assert!(!validate_proxy_token(&headers, ""));
    }

    #[test]
    fn test_info_read_scope() {
        let scopes = test_scopes(true, false, false, false, false, false, false, false, false);
        assert!(check_scope_permission(&Method::GET, "/v1/info", &scopes).is_ok());

        let scopes_disabled = test_scopes(
            false, false, false, false, false, false, false, false, false,
        );
        assert!(check_scope_permission(&Method::GET, "/v1/info", &scopes_disabled).is_err());
        assert!(check_scope_permission(&Method::POST, "/v1/info", &scopes).is_err());
    }

    #[test]
    fn test_sites_read_scope() {
        let scopes = test_scopes(false, true, false, false, false, false, false, false, false);
        assert!(check_scope_permission(&Method::GET, "/v1/sites", &scopes).is_ok());
        assert!(check_scope_permission(&Method::GET, "/proxy/network/v1/sites", &scopes).is_ok());
        assert!(check_scope_permission(&Method::GET, "/v1/sites/default", &scopes).is_ok());

        let scopes_disabled = test_scopes(
            false, false, false, false, false, false, false, false, false,
        );
        assert!(check_scope_permission(&Method::GET, "/v1/sites", &scopes_disabled).is_err());
        assert!(check_scope_permission(&Method::POST, "/v1/sites", &scopes).is_err());
    }

    #[test]
    fn test_devices_scopes() {
        // Read test
        let scopes_read = test_scopes(false, false, true, false, false, false, false, false, false);
        assert!(
            check_scope_permission(&Method::GET, "/v1/sites/default/devices", &scopes_read).is_ok()
        );
        assert!(
            check_scope_permission(
                &Method::GET,
                "/v1/sites/default/devices/dev123",
                &scopes_read
            )
            .is_ok()
        );
        assert!(
            check_scope_permission(
                &Method::POST,
                "/v1/sites/default/devices/dev123/actions",
                &scopes_read
            )
            .is_err()
        );

        // Control test
        let scopes_ctrl = test_scopes(false, false, false, true, false, false, false, false, false);
        assert!(
            check_scope_permission(
                &Method::POST,
                "/v1/sites/default/devices/dev123/actions",
                &scopes_ctrl
            )
            .is_ok()
        );
        assert!(
            check_scope_permission(&Method::GET, "/v1/sites/default/devices", &scopes_ctrl)
                .is_err()
        );

        // Adopt test
        let scopes_adopt =
            test_scopes(false, false, false, false, true, false, false, false, false);
        assert!(
            check_scope_permission(&Method::POST, "/v1/sites/default/devices", &scopes_adopt)
                .is_ok()
        );
    }

    #[test]
    fn test_devices_adopt_vs_actions() {
        // Adopt requires SCOPE_DEVICES_ADOPT
        let scopes_adopt_only =
            test_scopes(false, false, false, false, true, false, false, false, false);
        assert!(
            check_scope_permission(
                &Method::POST,
                "/v1/sites/default/devices",
                &scopes_adopt_only
            )
            .is_ok()
        );
        assert!(
            check_scope_permission(
                &Method::POST,
                "/v1/sites/default/devices/dev1/actions",
                &scopes_adopt_only
            )
            .is_err()
        );
        assert!(
            check_scope_permission(
                &Method::GET,
                "/v1/sites/default/devices",
                &scopes_adopt_only
            )
            .is_err()
        );

        // Actions requires SCOPE_DEVICES_CONTROL
        let scopes_ctrl_only =
            test_scopes(false, false, false, true, false, false, false, false, false);
        assert!(
            check_scope_permission(
                &Method::POST,
                "/v1/sites/default/devices/dev1/actions",
                &scopes_ctrl_only
            )
            .is_ok()
        );
        assert!(
            check_scope_permission(
                &Method::POST,
                "/v1/sites/default/devices",
                &scopes_ctrl_only
            )
            .is_err()
        );
    }

    #[test]
    fn test_clients_scopes() {
        // Read test
        let scopes_read = test_scopes(false, false, false, false, false, true, false, false, false);
        assert!(
            check_scope_permission(&Method::GET, "/v1/sites/default/clients", &scopes_read).is_ok()
        );
        assert!(
            check_scope_permission(
                &Method::POST,
                "/v1/sites/default/clients/cli123/actions",
                &scopes_read
            )
            .is_err()
        );

        // Control test
        let scopes_ctrl = test_scopes(false, false, false, false, false, false, true, false, false);
        assert!(
            check_scope_permission(
                &Method::POST,
                "/v1/sites/default/clients/cli123/actions",
                &scopes_ctrl
            )
            .is_ok()
        );
        assert!(
            check_scope_permission(&Method::GET, "/v1/sites/default/clients", &scopes_ctrl)
                .is_err()
        );
    }

    #[test]
    fn test_wlan_and_protect_scopes() {
        let scopes_wlan = test_scopes(false, false, false, false, false, false, false, true, false);
        assert!(
            check_scope_permission(&Method::GET, "/v1/sites/default/wlans", &scopes_wlan).is_ok()
        );

        let scopes_protect =
            test_scopes(false, false, false, false, false, false, false, false, true);
        assert!(check_scope_permission(&Method::GET, "/v1/cameras", &scopes_protect).is_ok());
        assert!(
            check_scope_permission(&Method::GET, "/proxy/network/v1/sites", &scopes_protect)
                .is_err()
        );
    }

    #[test]
    fn test_protect_api_scopes() {
        let scopes_protect =
            test_scopes(false, false, false, false, false, false, false, false, true);

        // Cameras
        assert!(check_scope_permission(&Method::GET, "/v1/cameras", &scopes_protect).is_ok());
        assert!(
            check_scope_permission(&Method::GET, "/v1/cameras/cam-123", &scopes_protect).is_ok()
        );
        assert!(
            check_scope_permission(
                &Method::GET,
                "/proxy/protect/integration/v1/cameras",
                &scopes_protect
            )
            .is_ok()
        );
        assert!(
            check_scope_permission(&Method::GET, "/proxy/protect/v1/cameras", &scopes_protect)
                .is_ok()
        );

        // Meta info
        assert!(check_scope_permission(&Method::GET, "/v1/meta/info", &scopes_protect).is_ok());
        assert!(
            check_scope_permission(
                &Method::GET,
                "/proxy/protect/integration/v1/meta/info",
                &scopes_protect
            )
            .is_ok()
        );

        // Protect write operations must be rejected (Method Not Allowed)
        assert!(
            check_scope_permission(
                &Method::POST,
                "/v1/cameras/cam-123/ptz/patrol/start",
                &scopes_protect
            )
            .is_err()
        );
        assert!(
            check_scope_permission(&Method::PATCH, "/v1/cameras/cam-123", &scopes_protect).is_err()
        );

        // Protect disabled rejects with Forbidden
        let scopes_no_protect = test_scopes(true, true, true, true, true, true, true, true, false);
        assert!(check_scope_permission(&Method::GET, "/v1/cameras", &scopes_no_protect).is_err());
        assert!(
            check_scope_permission(
                &Method::GET,
                "/proxy/protect/integration/v1/meta/info",
                &scopes_no_protect
            )
            .is_err()
        );
    }

    #[test]
    fn test_trailing_slash_normalization() {
        let scopes = test_scopes(true, true, true, true, true, true, true, true, true);

        // System info with trailing slash
        assert!(check_scope_permission(&Method::GET, "/v1/info/", &scopes).is_ok());

        // Sites with trailing slash
        assert!(check_scope_permission(&Method::GET, "/v1/sites/", &scopes).is_ok());
        assert!(check_scope_permission(&Method::GET, "/v1/sites/default/", &scopes).is_ok());

        // Devices with trailing slash
        assert!(
            check_scope_permission(&Method::GET, "/v1/sites/default/devices/", &scopes).is_ok()
        );
        assert!(
            check_scope_permission(&Method::POST, "/v1/sites/default/devices/", &scopes).is_ok()
        );
        assert!(
            check_scope_permission(
                &Method::POST,
                "/v1/sites/default/devices/dev1/actions/",
                &scopes
            )
            .is_ok()
        );

        // Clients with trailing slash
        assert!(
            check_scope_permission(&Method::GET, "/v1/sites/default/clients/", &scopes).is_ok()
        );
        assert!(
            check_scope_permission(
                &Method::POST,
                "/v1/sites/default/clients/cli1/actions/",
                &scopes
            )
            .is_ok()
        );

        // Normalized proxy prefix with trailing slash
        assert!(
            check_scope_permission(&Method::GET, "/proxy/network/integration/v1/info/", &scopes)
                .is_ok()
        );
        assert!(
            check_scope_permission(
                &Method::GET,
                "/proxy/network/integration/v1/sites/",
                &scopes
            )
            .is_ok()
        );
    }

    #[test]
    fn test_method_not_allowed_errors() {
        let scopes_all = test_scopes(true, true, true, true, true, true, true, true, true);

        // System info is GET-only
        assert_eq!(
            check_scope_permission(&Method::POST, "/v1/info", &scopes_all)
                .unwrap_err()
                .0,
            StatusCode::METHOD_NOT_ALLOWED
        );

        // Sites is GET-only
        assert_eq!(
            check_scope_permission(&Method::DELETE, "/v1/sites/default", &scopes_all)
                .unwrap_err()
                .0,
            StatusCode::METHOD_NOT_ALLOWED
        );

        // WLAN is GET-only
        assert_eq!(
            check_scope_permission(&Method::POST, "/v1/sites/default/wlans", &scopes_all)
                .unwrap_err()
                .0,
            StatusCode::METHOD_NOT_ALLOWED
        );

        // Non-action, non-adopt PUT on devices is Method Not Allowed
        assert_eq!(
            check_scope_permission(
                &Method::PUT,
                "/v1/sites/default/devices/dev123",
                &scopes_all
            )
            .unwrap_err()
            .0,
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    #[test]
    fn test_deny_by_default_on_unknown_paths() {
        // All scopes enabled — unknown paths should still be denied
        let scopes_all = test_scopes(true, true, true, true, true, true, true, true, true);
        assert!(
            check_scope_permission(&Method::GET, "/v1/some/future/endpoint", &scopes_all).is_err()
        );
        assert!(check_scope_permission(&Method::GET, "/v2/new-api", &scopes_all).is_err());
        assert!(check_scope_permission(&Method::POST, "/v1/admin/settings", &scopes_all).is_err());
    }

    #[test]
    fn test_normalized_proxy_integration_prefix() {
        let scopes = test_scopes(true, true, true, false, false, true, false, false, false);

        // /proxy/network/integration/ prefix → normalized to /v1/...
        assert!(
            check_scope_permission(&Method::GET, "/proxy/network/integration/v1/sites", &scopes)
                .is_ok()
        );
        assert!(
            check_scope_permission(&Method::GET, "/proxy/network/integration/v1/info", &scopes)
                .is_ok()
        );
        assert!(
            check_scope_permission(
                &Method::GET,
                "/proxy/network/integration/v1/sites/default/clients",
                &scopes
            )
            .is_ok()
        );
        assert!(
            check_scope_permission(
                &Method::GET,
                "/proxy/network/integration/v1/sites/default/devices",
                &scopes
            )
            .is_ok()
        );

        // /proxy/network/ prefix → also normalized
        assert!(check_scope_permission(&Method::GET, "/proxy/network/v1/sites", &scopes).is_ok());
        assert!(check_scope_permission(&Method::GET, "/proxy/network/v1/info", &scopes).is_ok());

        // Real-world UUID site ID path
        assert!(
            check_scope_permission(
                &Method::GET,
                "/proxy/network/integration/v1/sites/88f7af54-98f8-306a-a1c7-c9349722b1f6/clients",
                &scopes
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn test_proxy_handler_healthcheck() {
        let state = AppState {
            client: reqwest::Client::new(),
            unifi_base_url: "https://192.168.1.1".to_string(),
            api_key: "test_key".to_string(),
            scopes: test_scopes(true, true, true, true, true, true, true, true, true),
            proxy_auth_token: Some("secret".to_string()),
        };

        // /healthz does not require proxy auth token
        let res = proxy_handler(
            Method::GET,
            Uri::from_static("/healthz"),
            HeaderMap::new(),
            State(state.clone()),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);

        // /health does not require proxy auth token
        let res = proxy_handler(
            Method::GET,
            Uri::from_static("/health"),
            HeaderMap::new(),
            State(state),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_proxy_handler_auth_and_scope_checks() {
        let state = AppState {
            client: reqwest::Client::new(),
            unifi_base_url: "https://192.168.1.1".to_string(),
            api_key: "test_key".to_string(),
            scopes: test_scopes(
                false, false, false, false, false, false, false, false, false,
            ),
            proxy_auth_token: Some("expected_secret".to_string()),
        };

        // Missing token -> 401 Unauthorized
        let res = proxy_handler(
            Method::GET,
            Uri::from_static("/v1/info"),
            HeaderMap::new(),
            State(state.clone()),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // Invalid token -> 401 Unauthorized
        let mut bad_headers = HeaderMap::new();
        bad_headers.insert("X-Proxy-Token", "wrong_token".parse().unwrap());
        let res = proxy_handler(
            Method::GET,
            Uri::from_static("/v1/info"),
            bad_headers,
            State(state.clone()),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // Valid token, but scope disabled -> 403 Forbidden
        let mut auth_headers = HeaderMap::new();
        auth_headers.insert("X-Proxy-Token", "expected_secret".parse().unwrap());
        let res = proxy_handler(
            Method::GET,
            Uri::from_static("/v1/info"),
            auth_headers,
            State(state),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_path_traversal_and_unsafe_paths_rejected() {
        let scopes_all = test_scopes(true, true, true, true, true, true, true, true, true);

        let unsafe_paths = [
            "/proxy/network/integration/v1/sites/default/devices/../../../v1/sites/default/wlans",
            "/v1/sites/default/devices/../../clients",
            "/v1/sites/default/devices/%2e%2e/wlans",
            "/v1/sites/default/devices/%2E%2E/wlans",
            "/v1/sites/default/devices/dev1%2f..%2fwlans",
            "/v1/sites/default/devices/./dev1",
            "/v1//info",
            "/v1/sites/default\\devices",
            "/v1/info%00",
        ];

        for p in unsafe_paths {
            let err = check_scope_permission(&Method::GET, p, &scopes_all).unwrap_err();
            assert_eq!(
                err.0,
                StatusCode::BAD_REQUEST,
                "Expected 400 Bad Request for unsafe path: {p}"
            );
        }
    }

    #[test]
    fn test_substring_spoofing_and_cross_app_isolation() {
        let scopes_all = test_scopes(true, true, true, true, true, true, true, true, true);

        // Substring spoofing must not match
        let spoofed_paths = [
            "/v1/sites/devices/firewall/policies",
            "/v1/sites/default/firewall/meta/rules",
            "/v1/admin/clients/export",
            "/v1/protect/arbitrary/endpoint",
            "/v1/sites/default/devices/dev1/unknown/actions",
        ];
        for p in spoofed_paths {
            assert_eq!(
                check_scope_permission(&Method::GET, p, &scopes_all)
                    .unwrap_err()
                    .0,
                StatusCode::FORBIDDEN,
                "Expected 403 Forbidden for spoofed path: {p}"
            );
        }

        // Cross-app prefix isolation
        assert_eq!(
            check_scope_permission(
                &Method::GET,
                "/proxy/network/integration/v1/cameras",
                &scopes_all
            )
            .unwrap_err()
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            check_scope_permission(
                &Method::GET,
                "/proxy/protect/integration/v1/sites",
                &scopes_all
            )
            .unwrap_err()
            .0,
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn test_official_subroutes_and_case_insensitive_bearer() {
        let scopes_all = test_scopes(true, true, true, true, true, true, true, true, true);

        // Device port actions & statistics
        assert!(
            check_scope_permission(
                &Method::POST,
                "/proxy/network/integration/v1/sites/default/devices/dev1/ports/4/actions",
                &scopes_all
            )
            .is_ok()
        );
        assert!(
            check_scope_permission(
                &Method::GET,
                "/proxy/network/integration/v1/sites/default/devices/dev1/statistics/latest",
                &scopes_all
            )
            .is_ok()
        );
        // Newer Wi-Fi broadcasts path
        assert!(
            check_scope_permission(
                &Method::GET,
                "/proxy/network/integration/v1/sites/default/wifi/broadcasts",
                &scopes_all
            )
            .is_ok()
        );
        // Protect NVR & snapshot
        assert!(
            check_scope_permission(
                &Method::GET,
                "/proxy/protect/integration/v1/nvrs",
                &scopes_all
            )
            .is_ok()
        );
        assert!(
            check_scope_permission(
                &Method::GET,
                "/proxy/protect/integration/v1/cameras/cam1/snapshot",
                &scopes_all
            )
            .is_ok()
        );

        // Case-insensitive Authorization: BEARER
        let mut headers = HeaderMap::new();
        headers.insert("Authorization", "BEARER my-secret".parse().unwrap());
        assert!(validate_proxy_token(&headers, "my-secret"));
    }
}
