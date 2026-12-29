#![allow(clippy::disallowed_types)]

use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Json, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};

use aionui_api_types::{
    ApiResponse, BatchImportMcpServersRequest, CreateMcpServerRequest, DetectedMcpServerResponse, ErrorResponse,
    McpConnectionTestErrorCode, McpServerResponse, OAuthCheckStatusRequest, OAuthLoginRequest, OAuthLoginResponse,
    OAuthLogoutRequest, OAuthStatusResponse, TestMcpConnectionRequest, UpdateMcpServerRequest,
};
use aionui_auth::CurrentUser;
use aionui_common::ApiError;

use crate::connection_test::McpConnectionTestService;
use crate::error::McpError;
use crate::oauth_service::McpOAuthService;
use crate::service::McpConfigService;
use crate::sync_service::McpSyncService;
use crate::types::McpServerTransport;

impl From<McpError> for ApiError {
    fn from(err: McpError) -> Self {
        match err {
            McpError::NotFound(msg) => ApiError::NotFound(msg),
            McpError::Conflict(msg) => ApiError::Conflict(msg),
            McpError::InvalidEdit(msg) => ApiError::BadRequest(msg),
            McpError::InvalidTransport(msg) => ApiError::BadRequest(msg),
            McpError::AgentNotInstalled(msg) => ApiError::BadRequest(msg),
            McpError::AgentOperationFailed(msg) => ApiError::Internal(msg),
            McpError::ConnectionFailed(msg) => ApiError::BadGateway(msg),
            McpError::OAuth(msg) => ApiError::coded(StatusCode::BAD_GATEWAY, "MCP_OAUTH_FAILED", msg, None),
            McpError::Database(db_err) => ApiError::Internal(db_err.to_string()),
            McpError::Json(e) => ApiError::Internal(format!("JSON error: {e}")),
        }
    }
}

// ---------------------------------------------------------------------------
// Router state
// ---------------------------------------------------------------------------

/// Shared state for MCP route handlers.
#[derive(Clone)]
pub struct McpRouterState {
    pub config_service: McpConfigService,
    pub sync_service: McpSyncService,
    pub connection_test_service: McpConnectionTestService,
    pub oauth_service: McpOAuthService,
}

// ---------------------------------------------------------------------------
// Router builder
// ---------------------------------------------------------------------------

/// Build the MCP router with all `/api/mcp/*` routes.
///
/// Includes CRUD routes, agent config detection, connection tests, and OAuth.
/// All routes require authentication (applied by the caller).
pub fn mcp_routes(state: McpRouterState) -> Router {
    Router::new()
        .route("/api/mcp/servers", get(list_servers).post(add_server))
        .route("/api/mcp/servers/import", post(batch_import))
        .route(
            "/api/mcp/servers/{id}",
            get(get_server).put(edit_server).delete(delete_server),
        )
        .route("/api/mcp/servers/{id}/toggle", post(toggle_server))
        // Connection test route
        .route("/api/mcp/test-connection", post(test_connection))
        // Agent config discovery route
        .route("/api/mcp/agent-configs", get(get_agent_configs))
        // OAuth routes
        .route("/api/mcp/oauth/check-status", post(oauth_check_status))
        .route("/api/mcp/oauth/login", post(oauth_login))
        .route("/api/mcp/oauth/logout", post(oauth_logout))
        .route("/api/mcp/oauth/authenticated", get(oauth_authenticated))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// CRUD Handlers
// ---------------------------------------------------------------------------

/// `GET /api/mcp/servers` — list all MCP servers.
async fn list_servers(
    State(state): State<McpRouterState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<Json<ApiResponse<Vec<McpServerResponse>>>, ApiError> {
    let servers = state
        .config_service
        .list_servers(&user.id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(ApiResponse::ok(servers)))
}

/// `GET /api/mcp/servers/:id` — get a single MCP server.
async fn get_server(
    State(state): State<McpRouterState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<McpServerResponse>>, ApiError> {
    let server = state
        .config_service
        .get_server(&user.id, &id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(ApiResponse::ok(server)))
}

/// `POST /api/mcp/servers` — create (or upsert by name) an MCP server.
async fn add_server(
    State(state): State<McpRouterState>,
    Extension(user): Extension<CurrentUser>,
    body: Result<Json<CreateMcpServerRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<ApiResponse<McpServerResponse>>), ApiError> {
    let Json(req) = body.map_err(ApiError::from)?;
    let server = state
        .config_service
        .add_server(&user.id, req)
        .await
        .map_err(ApiError::from)?;
    Ok((StatusCode::CREATED, Json(ApiResponse::ok(server))))
}

/// `PUT /api/mcp/servers/:id` — partial update an MCP server.
async fn edit_server(
    State(state): State<McpRouterState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<String>,
    body: Result<Json<UpdateMcpServerRequest>, JsonRejection>,
) -> Result<Json<ApiResponse<McpServerResponse>>, ApiError> {
    let Json(req) = body.map_err(ApiError::from)?;
    let server = state
        .config_service
        .edit_server(&user.id, &id, req)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(ApiResponse::ok(server)))
}

/// `DELETE /api/mcp/servers/:id` — delete an MCP server.
async fn delete_server(
    State(state): State<McpRouterState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<()>>, ApiError> {
    state
        .config_service
        .delete_server(&user.id, &id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(ApiResponse::success()))
}

/// `POST /api/mcp/servers/:id/toggle` — toggle enabled state.
async fn toggle_server(
    State(state): State<McpRouterState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<McpServerResponse>>, ApiError> {
    let server = state
        .config_service
        .toggle_server(&user.id, &id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(ApiResponse::ok(server)))
}

/// `POST /api/mcp/servers/import` — batch import MCP servers.
async fn batch_import(
    State(state): State<McpRouterState>,
    Extension(user): Extension<CurrentUser>,
    body: Result<Json<BatchImportMcpServersRequest>, JsonRejection>,
) -> Result<Json<ApiResponse<Vec<McpServerResponse>>>, ApiError> {
    let Json(req) = body.map_err(ApiError::from)?;
    let servers = state
        .config_service
        .batch_import(&user.id, req)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(ApiResponse::ok(servers)))
}

// ---------------------------------------------------------------------------
// Connection Test Handler
// ---------------------------------------------------------------------------

/// `POST /api/mcp/test-connection` — test MCP server connectivity.
///
/// Creates a temporary MCP client, connects, lists tools, and closes.
async fn test_connection(
    State(state): State<McpRouterState>,
    Extension(user): Extension<CurrentUser>,
    body: Result<Json<TestMcpConnectionRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(req) = body.map_err(ApiError::from)?;
    let mut transport = McpServerTransport::from(req.transport);
    if let McpServerTransport::Http { url, headers } | McpServerTransport::Sse { url, headers } = &mut transport
        && !headers.keys().any(|name| name.eq_ignore_ascii_case("authorization"))
        && let Some(token) = state
            .oauth_service
            .get_token(&user.id, url)
            .await
            .map_err(ApiError::from)?
    {
        // Use the current user's token only for this request, never the saved MCP configuration.
        headers.insert("Authorization".to_string(), format!("Bearer {token}"));
    }
    let result = state
        .connection_test_service
        .test_connection_with_runtime_scope(
            &req.name,
            &transport,
            Some(&user.id),
            req.runtime_scope_id.as_deref().or(req.id.as_deref()),
        )
        .await;
    if let Some(server_id) = req.id.as_deref() {
        state
            .config_service
            .persist_test_result(&user.id, server_id, &result)
            .await
            .map_err(ApiError::from)?;
    }
    if result.success || result.needs_auth == Some(true) {
        return Ok(Json(ApiResponse::ok(result)).into_response());
    }

    let status = result
        .code
        .map(connection_test_failure_status)
        .unwrap_or(StatusCode::BAD_GATEWAY);
    let error = result
        .error
        .clone()
        .unwrap_or_else(|| "MCP connection test failed".to_string());
    let code = result
        .code
        .map(McpConnectionTestErrorCode::as_str)
        .unwrap_or("MCP_CONNECTION_FAILED");

    Ok((
        status,
        Json(ErrorResponse::new_with_details(error, code, result.details.clone())),
    )
        .into_response())
}

fn connection_test_failure_status(code: McpConnectionTestErrorCode) -> StatusCode {
    match code {
        McpConnectionTestErrorCode::CommandNotFound
        | McpConnectionTestErrorCode::CommandPermissionDenied
        | McpConnectionTestErrorCode::CommandStartFailed => StatusCode::UNPROCESSABLE_ENTITY,
        McpConnectionTestErrorCode::Timeout => StatusCode::GATEWAY_TIMEOUT,
        McpConnectionTestErrorCode::ConnectionFailed
        | McpConnectionTestErrorCode::HttpError
        | McpConnectionTestErrorCode::RpcError
        | McpConnectionTestErrorCode::ProtocolError => StatusCode::BAD_GATEWAY,
    }
}

// ---------------------------------------------------------------------------
// Agent Sync Handlers
// ---------------------------------------------------------------------------

/// `GET /api/mcp/agent-configs` — scan all installed Agent CLIs
/// and return their current MCP server configurations.
async fn get_agent_configs(
    State(state): State<McpRouterState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<Json<ApiResponse<Vec<DetectedMcpServerResponse>>>, ApiError> {
    let configs = state
        .sync_service
        .get_agent_configs(&user.id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(ApiResponse::ok(configs)))
}

// ---------------------------------------------------------------------------
// OAuth Handlers
// ---------------------------------------------------------------------------

/// `POST /api/mcp/oauth/check-status` — check OAuth authentication status.
async fn oauth_check_status(
    State(state): State<McpRouterState>,
    Extension(user): Extension<CurrentUser>,
    body: Result<Json<OAuthCheckStatusRequest>, JsonRejection>,
) -> Result<Json<ApiResponse<OAuthStatusResponse>>, ApiError> {
    let Json(req) = body.map_err(ApiError::from)?;
    let status = state
        .oauth_service
        .check_oauth_status(&user.id, &req.server_url)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(ApiResponse::ok(status)))
}

/// `POST /api/mcp/oauth/login` — start OAuth PKCE login flow.
///
/// Discovers endpoints, opens the browser for authorization, waits for
/// the callback, and exchanges the code for tokens.
async fn oauth_login(
    State(state): State<McpRouterState>,
    Extension(user): Extension<CurrentUser>,
    body: Result<Json<OAuthLoginRequest>, JsonRejection>,
) -> Result<Json<ApiResponse<OAuthLoginResponse>>, ApiError> {
    let Json(req) = body.map_err(ApiError::from)?;
    let result = state
        .oauth_service
        .login(&user.id, &req.server_url)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(ApiResponse::ok(result)))
}

/// `POST /api/mcp/oauth/logout` — delete stored OAuth token.
async fn oauth_logout(
    State(state): State<McpRouterState>,
    Extension(user): Extension<CurrentUser>,
    body: Result<Json<OAuthLogoutRequest>, JsonRejection>,
) -> Result<Json<ApiResponse<()>>, ApiError> {
    let Json(req) = body.map_err(ApiError::from)?;
    state
        .oauth_service
        .logout(&user.id, &req.server_url)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(ApiResponse::success()))
}

/// `GET /api/mcp/oauth/authenticated` — list server URLs with stored tokens.
async fn oauth_authenticated(
    State(state): State<McpRouterState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<Json<ApiResponse<Vec<String>>>, ApiError> {
    let urls = state
        .oauth_service
        .get_authenticated_servers(&user.id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(ApiResponse::ok(urls)))
}

#[cfg(test)]
mod error_mapping_tests {
    use super::*;

    #[test]
    fn not_found_maps_to_app_not_found() {
        let err = ApiError::from(McpError::NotFound("mcp_123".into()));
        assert!(matches!(err, ApiError::NotFound(msg) if msg == "mcp_123"));
    }

    #[test]
    fn conflict_maps_to_app_conflict() {
        let err = ApiError::from(McpError::Conflict("test-server".into()));
        assert!(matches!(err, ApiError::Conflict(_)));
    }

    #[test]
    fn invalid_transport_maps_to_bad_request() {
        let err = ApiError::from(McpError::InvalidTransport("missing command".into()));
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn invalid_edit_maps_to_bad_request() {
        let err = ApiError::from(McpError::InvalidEdit("rename forbidden".into()));
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn agent_not_installed_maps_to_bad_request() {
        let err = ApiError::from(McpError::AgentNotInstalled("claude".into()));
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn agent_operation_failed_maps_to_internal() {
        let err = ApiError::from(McpError::AgentOperationFailed("exit code 1".into()));
        assert!(matches!(err, ApiError::Internal(_)));
    }

    #[test]
    fn connection_failed_maps_to_bad_gateway() {
        let err = ApiError::from(McpError::ConnectionFailed("timeout".into()));
        assert!(matches!(err, ApiError::BadGateway(_)));
    }

    #[test]
    fn oauth_failure_preserves_a_safe_diagnostic_code_and_message() {
        let err = ApiError::from(McpError::OAuth("discovery failed".into()));
        assert_eq!(err.status_code(), StatusCode::BAD_GATEWAY);
        assert_eq!(err.error_code(), "MCP_OAUTH_FAILED");
        assert_eq!(err.public_message(), "discovery failed");
    }

    #[test]
    fn json_error_maps_to_internal() {
        let json_err = serde_json::from_str::<serde_json::Value>("invalid").unwrap_err();
        let err = ApiError::from(McpError::Json(json_err));
        assert!(matches!(err, ApiError::Internal(_)));
    }
}

#[cfg(test)]
mod connection_oauth_tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use aionui_api_types::{CreateMcpServerRequest, McpTransport};
    use aionui_db::{
        IOAuthTokenRepository, SqliteMcpServerRepository, SqliteOAuthTokenRepository, UpsertOAuthTokenParams,
    };
    use aionui_realtime::BroadcastEventBus;
    use axum::body::to_bytes;
    use axum::http::HeaderMap;
    use serde_json::{Value, json};
    use tokio::sync::Mutex;

    use super::*;

    async fn authenticated_mcp(
        State(received): State<Arc<Mutex<Vec<Option<String>>>>>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Response {
        let authorization = headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        received.lock().await.push(authorization.clone());
        if authorization.is_none() {
            return (StatusCode::UNAUTHORIZED, [("www-authenticate", "Bearer")]).into_response();
        }
        match body["method"].as_str() {
            Some("initialize") => Json(json!({
                "jsonrpc": "2.0", "id": body["id"],
                "result": {"protocolVersion": "2024-11-05", "capabilities": {},
                    "serverInfo": {"name": "oauth-test", "version": "1.0"}}
            }))
            .into_response(),
            Some("tools/list") => Json(json!({
                "jsonrpc": "2.0", "id": body["id"], "result": {"tools": []}
            }))
            .into_response(),
            _ => StatusCode::ACCEPTED.into_response(),
        }
    }

    #[tokio::test]
    async fn connection_test_uses_only_current_user_token_without_persisting_or_overriding_headers() {
        let received = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        let app = Router::new()
            .route("/mcp", post(authenticated_mcp))
            .with_state(received.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let db = aionui_db::init_database_memory().await.unwrap();
        let repo = Arc::new(SqliteMcpServerRepository::new(db.pool().clone()));
        let token_repo = Arc::new(SqliteOAuthTokenRepository::new(db.pool().clone()));
        token_repo
            .upsert(UpsertOAuthTokenParams {
                user_id: "system_default_user",
                server_url: &url,
                access_token: "stored-user-token",
                refresh_token: None,
                token_type: "bearer",
                client_metadata: None,
                expires_at: None,
            })
            .await
            .unwrap();
        let state = McpRouterState {
            config_service: McpConfigService::new(repo.clone()),
            sync_service: McpSyncService::new(repo, Vec::new()),
            connection_test_service: McpConnectionTestService::new(
                reqwest::Client::new(),
                Arc::new(BroadcastEventBus::new(16)),
            ),
            oauth_service: McpOAuthService::new(token_repo, reqwest::Client::new()),
        };
        let saved = state
            .config_service
            .add_server(
                "system_default_user",
                CreateMcpServerRequest {
                    name: "oauth-test".to_string(),
                    description: None,
                    transport: McpTransport::Http {
                        url: url.clone(),
                        headers: HashMap::new(),
                    },
                    original_json: Some("original MCP configuration".to_string()),
                    builtin: false,
                },
            )
            .await
            .unwrap();

        for (user_id, explicit, expected) in [
            ("system_default_user", None, Some("Bearer stored-user-token")),
            ("different-user", None, None),
            (
                "system_default_user",
                Some("Apikey explicit-key"),
                Some("Apikey explicit-key"),
            ),
        ] {
            received.lock().await.clear();
            let headers = explicit
                .map(|value| HashMap::from([("aUtHoRiZaTiOn".to_string(), value.to_string())]))
                .unwrap_or_default();
            let user = CurrentUser {
                id: user_id.to_string(),
                ..CurrentUser::local_default()
            };
            let response = test_connection(
                State(state.clone()),
                Extension(user),
                Ok(Json(TestMcpConnectionRequest {
                    id: (user_id == "system_default_user").then(|| saved.id.clone()),
                    name: "oauth-test".to_string(),
                    transport: McpTransport::Http {
                        url: url.clone(),
                        headers,
                    },
                    runtime_scope_id: None,
                })),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = to_bytes(response.into_body(), 4096).await.unwrap();
            let result: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(result["data"]["success"], expected.is_some(), "user={user_id}");
            let received = received.lock().await;
            assert_eq!(received.len(), if expected.is_some() { 3 } else { 1 });
            assert!(received.iter().all(|value| value.as_deref() == expected));
        }

        let unchanged = state
            .config_service
            .get_server("system_default_user", &saved.id)
            .await
            .unwrap();
        match unchanged.transport {
            McpTransport::Http { headers, .. } => assert!(headers.is_empty()),
            _ => panic!("expected HTTP transport"),
        }
        assert_eq!(unchanged.original_json, saved.original_json);
        server.abort();
    }
}
