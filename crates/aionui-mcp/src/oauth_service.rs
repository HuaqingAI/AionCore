use std::sync::Arc;
use std::time::Duration;

use aionui_api_types::{OAuthLoginResponse, OAuthStatusResponse};
use aionui_common::{TimestampMs, now_ms};
use aionui_db::{IOAuthTokenRepository, UpsertOAuthTokenParams};
use oauth2::basic::BasicClient;
use oauth2::{
    AuthType, AuthorizationCode, ClientId, CsrfToken, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, RefreshToken,
    Scope, TokenResponse, TokenUrl,
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{info, warn};

use crate::error::McpError;
use crate::oauth_discovery::{discover, validate_oauth_url};

const CALLBACK_TIMEOUT: Duration = Duration::from_secs(120);
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const EXPIRY_MARGIN_MS: i64 = 5 * 60 * 1000;
const MAX_CALLBACK_BYTES: usize = 8192;
type OAuthGrantLocks = dashmap::DashMap<(String, String), Arc<tokio::sync::Mutex<()>>>;

/// Public client information bound to the token grant, retained across restarts.
/// No registration access token or client secret is stored here.
#[derive(Clone, Serialize, Deserialize)]
struct OAuthClientMetadata {
    client_id: String,
    token_endpoint: String,
    resource: String,
}

struct PendingLogin {
    user_id: String,
    server_url: String,
    state: CsrfToken,
    pkce_verifier: PkceCodeVerifier,
    redirect_url: Url,
    issuer: String,
    require_issuer: bool,
    client: OAuthClientMetadata,
}

struct PreparedLogin {
    authorize_url: Url,
    listener: TcpListener,
    pending: PendingLogin,
}

#[derive(Deserialize)]
struct ClientRegistration {
    client_id: String,
    token_endpoint_auth_method: Option<String>,
    redirect_uris: Option<Vec<String>>,
}

/// MCP OAuth authorization-code flow with S256 PKCE and public client registration.
#[derive(Clone)]
pub struct McpOAuthService {
    token_repo: Arc<dyn IOAuthTokenRepository>,
    grant_locks: Arc<OAuthGrantLocks>,
    encryption_key: Option<[u8; 32]>,
}

impl McpOAuthService {
    pub fn new(token_repo: Arc<dyn IOAuthTokenRepository>, _http_client: reqwest::Client) -> Self {
        // OAuth needs a separate client: following redirects can forward credentials.
        // Keep the constructor compatible with existing host composition.
        Self {
            token_repo,
            grant_locks: Arc::default(),
            encryption_key: None,
        }
    }

    /// Use the host's existing storage key for OAuth credentials at rest.
    pub fn with_encryption_key(mut self, key: [u8; 32]) -> Self {
        self.encryption_key = Some(key);
        self
    }

    fn encode_token(&self, token: &str) -> Result<String, McpError> {
        match &self.encryption_key {
            Some(key) => aionui_common::encrypt_string(token, key)
                .map(|encrypted| format!("aionui-oauth-v1:{encrypted}"))
                .map_err(|_| McpError::OAuth("Could not encrypt MCP OAuth credentials".into())),
            None => Ok(token.into()),
        }
    }

    fn decode_token(&self, token: &str) -> Result<String, McpError> {
        let Some(encrypted) = token.strip_prefix("aionui-oauth-v1:") else {
            return Ok(token.into());
        };
        let key = self
            .encryption_key
            .as_ref()
            .ok_or_else(|| McpError::OAuth("The MCP OAuth storage key is unavailable".into()))?;
        aionui_common::decrypt_string(encrypted, key)
            .map_err(|_| McpError::OAuth("Could not decrypt MCP OAuth credentials; sign in again".into()))
    }

    pub async fn check_oauth_status(&self, user_id: &str, server_url: &str) -> Result<OAuthStatusResponse, McpError> {
        let authenticated = self.get_token(user_id, server_url).await?.is_some();
        Ok(OAuthStatusResponse { authenticated })
    }

    /// Discover, register, open the authorization page, validate the callback, and save tokens.
    pub async fn login(&self, user_id: &str, server_url: &str) -> Result<OAuthLoginResponse, McpError> {
        let prepared = match self.prepare_login_flow(user_id, server_url).await {
            Ok(prepared) => prepared,
            Err(error) => {
                if let McpError::OAuth(message) = &error {
                    warn!(stage = "prepare", reason = message, "MCP OAuth login failed");
                } else {
                    warn!(stage = "prepare", "MCP OAuth login failed");
                }
                return Err(error);
            }
        };
        info!(stage = "authorize", "MCP OAuth authorization prepared");
        if open::that(prepared.authorize_url.as_str()).is_err() {
            warn!(stage = "browser", "MCP OAuth browser launch failed");
            return Ok(OAuthLoginResponse {
                success: false,
                error: Some("Could not open the system browser for MCP OAuth authorization".into()),
            });
        }
        let result = async {
            let code = Self::wait_for_callback(prepared.listener, &prepared.pending, CALLBACK_TIMEOUT).await?;
            self.exchange_code(prepared.pending, code).await
        }
        .await;
        match result {
            Ok(()) => {
                info!(stage = "complete", "MCP OAuth login completed");
                Ok(OAuthLoginResponse {
                    success: true,
                    error: None,
                })
            }
            Err(error) => {
                warn!(stage = "callback_or_token", "MCP OAuth login failed");
                let message = match error {
                    McpError::OAuth(message) => message,
                    _ => "Could not save MCP OAuth credentials".into(),
                };
                Ok(OAuthLoginResponse {
                    success: false,
                    error: Some(message),
                })
            }
        }
    }

    pub async fn logout(&self, user_id: &str, server_url: &str) -> Result<(), McpError> {
        let lock = self
            .grant_locks
            .entry((user_id.into(), server_url.into()))
            .or_default()
            .clone();
        let _guard = lock.lock().await;
        match self.token_repo.delete(user_id, server_url).await {
            Ok(()) | Err(aionui_db::DbError::NotFound(_)) => Ok(()),
            Err(error) => Err(McpError::Database(error)),
        }
    }

    pub async fn get_authenticated_servers(&self, user_id: &str) -> Result<Vec<String>, McpError> {
        Ok(self.token_repo.list_authenticated_urls(user_id).await?)
    }

    /// Return a usable token. Expired tokens are never sent after refresh fails.
    pub async fn get_token(&self, user_id: &str, server_url: &str) -> Result<Option<String>, McpError> {
        // Read again after taking the grant lock so refresh-token rotation is never raced.
        let lock = self
            .grant_locks
            .entry((user_id.into(), server_url.into()))
            .or_default()
            .clone();
        let _guard = lock.lock().await;
        let Some(mut row) = self.token_repo.get_by_url(user_id, server_url).await? else {
            return Ok(None);
        };
        // Legacy grants must obey the same transport policy before they can be forwarded.
        validate_oauth_url(server_url)?;
        let needs_encryption = self.encryption_key.is_some()
            && (!row.access_token.starts_with("aionui-oauth-v1:")
                || row
                    .refresh_token
                    .as_deref()
                    .is_some_and(|token| !token.starts_with("aionui-oauth-v1:")));
        row.access_token = self.decode_token(&row.access_token)?;
        row.refresh_token = row
            .refresh_token
            .as_deref()
            .map(|token| self.decode_token(token))
            .transpose()?;
        if needs_encryption {
            let access = self.encode_token(&row.access_token)?;
            let refresh = row
                .refresh_token
                .as_deref()
                .map(|token| self.encode_token(token))
                .transpose()?;
            self.token_repo
                .upsert(UpsertOAuthTokenParams {
                    user_id,
                    server_url,
                    access_token: &access,
                    refresh_token: refresh.as_deref(),
                    token_type: &row.token_type,
                    expires_at: row.expires_at,
                    client_metadata: row.client_metadata.as_deref(),
                })
                .await?;
        }
        if let Some(expires_at) = row.expires_at {
            let remaining = expires_at.saturating_sub(now_ms());
            if remaining <= EXPIRY_MARGIN_MS {
                if let Some(refresh_token) = row.refresh_token.as_deref() {
                    match self
                        .refresh_token(user_id, server_url, refresh_token, row.client_metadata.as_deref())
                        .await
                    {
                        Ok(token) => return Ok(Some(token)),
                        Err(_) => warn!(stage = "refresh", "MCP OAuth token refresh failed"),
                    }
                }
                if remaining <= 0 {
                    return Ok(None);
                }
            }
        }
        Ok(Some(row.access_token))
    }

    fn http_client() -> Result<reqwest::Client, McpError> {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(HTTP_TIMEOUT)
            .build()
            .map_err(|_| McpError::OAuth("Could not initialize the OAuth HTTP client".into()))
    }

    async fn prepare_login_flow(&self, user_id: &str, server_url: &str) -> Result<PreparedLogin, McpError> {
        let http = Self::http_client()?;
        let discovered = discover(&http, server_url).await?;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| McpError::OAuth("Could not bind the OAuth callback listener".into()))?;
        let address = listener
            .local_addr()
            .map_err(|_| McpError::OAuth("Could not determine the OAuth callback port".into()))?;
        // Each issuer/transaction has a distinct registered redirect URI as a mix-up defense.
        let callback_id = CsrfToken::new_random();
        let redirect_url = Url::parse(&format!("http://{address}/callback/{}", callback_id.secret()))
            .map_err(|_| McpError::OAuth("Could not construct the OAuth callback URL".into()))?;
        let registration_endpoint = discovered.metadata.registration_endpoint.as_deref().ok_or_else(|| {
            McpError::OAuth("The authorization server does not support dynamic client registration".into())
        })?;
        let registration_url = validate_oauth_url(registration_endpoint)?;
        let mut registration_request = serde_json::json!({
            "client_name": "HQBuddy",
            "redirect_uris": [redirect_url.as_str()],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        });
        if !discovered.scopes.is_empty() {
            registration_request["scope"] = discovered.scopes.join(" ").into();
        }
        let mut response = http
            .post(registration_url)
            .json(&registration_request)
            .send()
            .await
            .map_err(|_| McpError::OAuth("OAuth client registration request failed".into()))?;
        if !response.status().is_success() {
            return Err(McpError::OAuth(format!(
                "OAuth client registration returned HTTP {}",
                response.status().as_u16()
            )));
        }
        let mut registration_body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| McpError::OAuth("Could not read OAuth client registration metadata".into()))?
        {
            if registration_body.len() + chunk.len() > 1024 * 1024 {
                return Err(McpError::OAuth(
                    "OAuth client registration metadata is too large".into(),
                ));
            }
            registration_body.extend_from_slice(&chunk);
        }
        let registration: ClientRegistration = serde_json::from_slice(&registration_body).map_err(|_| {
            McpError::OAuth("The authorization server returned invalid client registration metadata".into())
        })?;
        if registration.client_id.trim().is_empty()
            || registration
                .token_endpoint_auth_method
                .as_deref()
                .is_some_and(|method| method != "none")
            || registration
                .redirect_uris
                .as_ref()
                .is_some_and(|uris| !uris.iter().any(|uri| uri == redirect_url.as_str()))
        {
            return Err(McpError::OAuth(
                "The authorization server did not register the requested public client".into(),
            ));
        }
        let client = BasicClient::new(ClientId::new(registration.client_id.clone()))
            .set_auth_uri(
                oauth2::AuthUrl::new(discovered.metadata.authorization_endpoint.clone())
                    .map_err(|_| McpError::OAuth("Invalid OAuth authorization endpoint".into()))?,
            )
            .set_redirect_uri(
                RedirectUrl::new(redirect_url.to_string())
                    .map_err(|_| McpError::OAuth("Invalid OAuth redirect URI".into()))?,
            );
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let mut request = client
            .authorize_url(CsrfToken::new_random)
            .set_pkce_challenge(challenge)
            .add_extra_param("resource", discovered.resource.clone());
        for scope in discovered.scopes {
            request = request.add_scope(Scope::new(scope));
        }
        let (authorize_url, state) = request.url();
        Ok(PreparedLogin {
            authorize_url,
            listener,
            pending: PendingLogin {
                user_id: user_id.into(),
                server_url: server_url.into(),
                state,
                pkce_verifier: verifier,
                redirect_url,
                issuer: discovered.metadata.issuer,
                require_issuer: discovered.metadata.authorization_response_iss_parameter_supported,
                client: OAuthClientMetadata {
                    client_id: registration.client_id,
                    token_endpoint: discovered.metadata.token_endpoint,
                    resource: discovered.resource,
                },
            },
        })
    }

    async fn wait_for_callback(
        listener: TcpListener,
        pending: &PendingLogin,
        timeout: Duration,
    ) -> Result<String, McpError> {
        // The listener is owned by this future: timeout/cancellation drops it without an orphan task.
        tokio::time::timeout(timeout, async {
            loop {
                let (mut stream, _) = listener.accept().await
                    .map_err(|_| McpError::OAuth("Could not accept the OAuth callback".into()))?;
                let callback = tokio::time::timeout(Duration::from_secs(5), async {
                    let mut request = Vec::new();
                    loop {
                        let mut buffer = [0; 1024];
                        let count = stream.read(&mut buffer).await.map_err(|_| ())?;
                        if count == 0 || request.len() + count > MAX_CALLBACK_BYTES {
                            return Err(());
                        }
                        request.extend_from_slice(&buffer[..count]);
                        if request.windows(4).any(|part| part == b"\r\n\r\n") {
                            return Ok(request);
                        }
                    }
                }).await;
                let result = match callback {
                    Ok(Ok(request)) => Self::parse_callback(&request, pending),
                    _ => Err(McpError::OAuth("Invalid OAuth callback request".into())),
                };
                let (status, body) = match &result {
                    Ok(_) => ("200 OK", "Authorization response received. Return to HQBuddy to finish signing in."),
                    Err(_) => ("400 Bad Request", "Invalid OAuth callback."),
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                let _ = stream.write_all(response.as_bytes()).await;
                match result {
                    Ok(code) => return Ok(code),
                    Err(McpError::OAuth(message)) if message == "OAuth authorization was denied" => {
                        return Err(McpError::OAuth(message));
                    }
                    _ => continue,
                }
            }
        }).await.map_err(|_| McpError::OAuth("OAuth callback timed out after 120 seconds".into()))?
    }

    fn parse_callback(request: &[u8], pending: &PendingLogin) -> Result<String, McpError> {
        let invalid = || McpError::OAuth("Invalid OAuth callback".into());
        let request = std::str::from_utf8(request).map_err(|_| invalid())?;
        let first = request.lines().next().ok_or_else(invalid)?;
        let mut parts = first.split_whitespace();
        if parts.next() != Some("GET") {
            return Err(invalid());
        }
        let target = parts.next().ok_or_else(invalid)?;
        if !target.starts_with('/')
            || target.starts_with("//")
            || parts.next() != Some("HTTP/1.1")
            || parts.next().is_some()
        {
            return Err(invalid());
        }
        let url = pending.redirect_url.join(target).map_err(|_| invalid())?;
        if url.origin() != pending.redirect_url.origin()
            || url.path() != pending.redirect_url.path()
            || url.fragment().is_some()
        {
            return Err(invalid());
        }
        let mut code = None;
        let mut state = None;
        let mut issuer = None;
        let mut error = None;
        for (key, value) in url.query_pairs() {
            let slot = match key.as_ref() {
                "code" => &mut code,
                "state" => &mut state,
                "iss" => &mut issuer,
                "error" => &mut error,
                _ => continue,
            };
            if slot.replace(value.into_owned()).is_some() {
                return Err(invalid());
            }
        }
        if state.as_deref() != Some(pending.state.secret().as_str()) {
            return Err(invalid());
        }
        if issuer.as_deref().is_some_and(|issuer| issuer != pending.issuer)
            || (pending.require_issuer && issuer.is_none())
        {
            return Err(invalid());
        }
        if error.is_some() {
            if code.is_some() {
                return Err(invalid());
            }
            return Err(McpError::OAuth("OAuth authorization was denied".into()));
        }
        code.filter(|code| !code.is_empty()).ok_or_else(invalid)
    }

    async fn exchange_code(&self, pending: PendingLogin, code: String) -> Result<(), McpError> {
        let client = BasicClient::new(ClientId::new(pending.client.client_id.clone()))
            .set_auth_type(AuthType::RequestBody)
            .set_token_uri(
                TokenUrl::new(pending.client.token_endpoint.clone())
                    .map_err(|_| McpError::OAuth("Invalid OAuth token endpoint".into()))?,
            )
            .set_redirect_uri(
                RedirectUrl::new(pending.redirect_url.to_string())
                    .map_err(|_| McpError::OAuth("Invalid OAuth redirect URI".into()))?,
            );
        let http = Self::http_client()?;
        let token = client
            .exchange_code(AuthorizationCode::new(code))
            .set_pkce_verifier(pending.pkce_verifier)
            .add_extra_param("resource", pending.client.resource.clone())
            .request_async(&http)
            .await
            .map_err(|_| McpError::OAuth("OAuth token exchange failed".into()))?;
        let metadata = serde_json::to_string(&pending.client)?;
        let access = self.encode_token(token.access_token().secret())?;
        let refresh = token
            .refresh_token()
            .map(|token| self.encode_token(token.secret()))
            .transpose()?;
        let expires_at: Option<TimestampMs> = token
            .expires_in()
            .map(|duration| now_ms().saturating_add(duration.as_millis().min(i64::MAX as u128) as i64));
        self.token_repo
            .upsert(UpsertOAuthTokenParams {
                user_id: &pending.user_id,
                server_url: &pending.server_url,
                access_token: &access,
                refresh_token: refresh.as_deref(),
                token_type: "bearer",
                expires_at,
                client_metadata: Some(&metadata),
            })
            .await?;
        Ok(())
    }

    async fn refresh_token(
        &self,
        user_id: &str,
        server_url: &str,
        refresh_token: &str,
        metadata: Option<&str>,
    ) -> Result<String, McpError> {
        let metadata = metadata.ok_or_else(|| {
            McpError::OAuth("MCP OAuth login must be renewed before refreshing this legacy token".into())
        })?;
        let metadata: OAuthClientMetadata = serde_json::from_str(metadata)
            .map_err(|_| McpError::OAuth("Invalid saved OAuth client metadata".into()))?;
        validate_oauth_url(&metadata.token_endpoint)?;
        if validate_oauth_url(&metadata.resource)? != validate_oauth_url(server_url)?
            || metadata.client_id.trim().is_empty()
        {
            return Err(McpError::OAuth(
                "Saved OAuth grant does not match this MCP resource".into(),
            ));
        }
        let client = BasicClient::new(ClientId::new(metadata.client_id.clone()))
            .set_auth_type(AuthType::RequestBody)
            .set_token_uri(
                TokenUrl::new(metadata.token_endpoint.clone())
                    .map_err(|_| McpError::OAuth("Invalid OAuth token endpoint".into()))?,
            );
        let http = Self::http_client()?;
        let refresh = RefreshToken::new(refresh_token.into());
        let token = client
            .exchange_refresh_token(&refresh)
            .add_extra_param("resource", metadata.resource.clone())
            .request_async(&http)
            .await
            .map_err(|_| McpError::OAuth("OAuth token refresh failed".into()))?;
        let value = token.access_token().secret().clone();
        let stored_access = self.encode_token(&value)?;
        let stored_refresh = self.encode_token(
            token
                .refresh_token()
                .map(|token| token.secret().as_str())
                .unwrap_or(refresh_token),
        )?;
        let encoded_metadata = serde_json::to_string(&metadata)?;
        let expires_at: Option<TimestampMs> = token
            .expires_in()
            .map(|duration| now_ms().saturating_add(duration.as_millis().min(i64::MAX as u128) as i64));
        self.token_repo
            .upsert(UpsertOAuthTokenParams {
                user_id,
                server_url,
                access_token: &stored_access,
                refresh_token: Some(&stored_refresh),
                token_type: "bearer",
                expires_at,
                client_metadata: Some(&encoded_metadata),
            })
            .await?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aionui_db::{Database, SqliteOAuthTokenRepository};
    use axum::{
        Json, Router,
        extract::{Form, State},
        http::StatusCode,
        response::IntoResponse,
        routing::{get, post},
    };
    use serde_json::{Value, json};
    use std::collections::HashMap;
    use tokio::sync::Mutex;

    const USER: &str = "system_default_user";

    #[derive(Clone)]
    struct Provider {
        base: String,
        registrations: Arc<Mutex<Vec<Value>>>,
        tokens: Arc<Mutex<Vec<HashMap<String, String>>>>,
        registration_error: bool,
    }

    async fn provider(registration_error: bool) -> (Provider, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let state = Provider {
            base: format!("http://{}", listener.local_addr().unwrap()),
            registrations: Arc::default(),
            tokens: Arc::default(),
            registration_error,
        };
        let router = Router::new()
            .route("/v2/mcp", get(|| async { StatusCode::UNAUTHORIZED }))
            .route("/.well-known/oauth-protected-resource/v2/mcp", get(|State(state): State<Provider>| async move {
                Json(json!({"resource":format!("{}/v2/mcp",state.base), "authorization_servers":[state.base], "scopes_supported":["mcp.access"]}))
            }))
            .route("/.well-known/oauth-authorization-server", get(|State(state): State<Provider>| async move {
                Json(json!({"issuer":state.base,"authorization_endpoint":format!("{}/authorize",state.base),
                    "token_endpoint":format!("{}/token",state.base),"registration_endpoint":format!("{}/register",state.base),
                    "code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true}))
            }))
            .route("/register", post(|State(state): State<Provider>, Json(body): Json<Value>| async move {
                state.registrations.lock().await.push(body.clone());
                if state.registration_error {
                    return (StatusCode::BAD_REQUEST, Json(json!({"error_description":"secret-provider-body"}))).into_response();
                }
                (StatusCode::CREATED, Json(json!({"client_id":"registered-client", "token_endpoint_auth_method":"none", "redirect_uris":body["redirect_uris"]}))).into_response()
            }))
            .route("/token", post(|State(state): State<Provider>, Form(body): Form<HashMap<String,String>>| async move {
                let refresh = body.get("grant_type").is_some_and(|value| value == "refresh_token");
                state.tokens.lock().await.push(body);
                Json(json!({"access_token":if refresh {"renewed-access"} else {"initial-access"},
                    "refresh_token":if refresh {"rotated-refresh"} else {"initial-refresh"},"token_type":"Bearer","expires_in":if refresh {3600} else {1}}))
            }))
            .with_state(state.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        (state, task)
    }

    async fn service() -> (McpOAuthService, Arc<dyn IOAuthTokenRepository>, Database) {
        let db = aionui_db::init_database_memory().await.unwrap();
        let repo: Arc<dyn IOAuthTokenRepository> = Arc::new(SqliteOAuthTokenRepository::new(db.pool().clone()));
        (McpOAuthService::new(repo.clone(), reqwest::Client::new()), repo, db)
    }

    fn callback_url(pending: &PendingLogin, state: &str, issuer: &str) -> Url {
        let mut url = pending.redirect_url.clone();
        url.query_pairs_mut()
            .append_pair("code", "issued-code")
            .append_pair("state", state)
            .append_pair("iss", issuer);
        url
    }

    fn callback_request(url: &Url) -> Vec<u8> {
        format!(
            "GET {}?{} HTTP/1.1\r\nHost: {}\r\n\r\n",
            url.path(),
            url.query().unwrap_or_default(),
            url.authority()
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn registration_pkce_callback_exchange_and_refresh_after_restart() {
        let (provider, task) = provider(false).await;
        let (service, repo, _db) = service().await;
        let resource = format!("{}/v2/mcp", provider.base);
        let prepared = service.prepare_login_flow(USER, &resource).await.unwrap();
        let query: HashMap<_, _> = prepared.authorize_url.query_pairs().into_owned().collect();
        assert_eq!(query["client_id"], "registered-client");
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["resource"], resource);
        assert_eq!(query["scope"], "mcp.access");
        assert!(!query.contains_key("code_verifier"));
        let registrations = provider.registrations.lock().await;
        assert_eq!(registrations.len(), 1);
        assert_eq!(registrations[0]["token_endpoint_auth_method"], "none");
        assert_eq!(
            registrations[0]["redirect_uris"][0],
            prepared.pending.redirect_url.as_str()
        );
        drop(registrations);
        let verifier = prepared.pending.pkce_verifier.secret().clone();
        let redirect = prepared.pending.redirect_url.to_string();
        let callback = callback_url(&prepared.pending, prepared.pending.state.secret(), &provider.base);
        let listener_address = prepared.listener.local_addr().unwrap();
        let receive = McpOAuthService::wait_for_callback(prepared.listener, &prepared.pending, Duration::from_secs(5));
        let send = async {
            let response = reqwest::get(callback).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        };
        let (code, ()) = tokio::join!(receive, send);
        service.exchange_code(prepared.pending, code.unwrap()).await.unwrap();
        // The callback is single use: the listener closes after consuming its transaction.
        assert!(tokio::net::TcpStream::connect(listener_address).await.is_err());
        assert!(repo.get_by_url("different-user", &resource).await.unwrap().is_none());
        let stored = repo.get_by_url(USER, &resource).await.unwrap().unwrap();
        assert_eq!(stored.access_token, "initial-access");
        let client: OAuthClientMetadata = serde_json::from_str(stored.client_metadata.as_deref().unwrap()).unwrap();
        assert_eq!(client.client_id, "registered-client");
        assert_eq!(client.resource, resource);
        let restarted = McpOAuthService::new(repo.clone(), reqwest::Client::new());
        let other = restarted.clone();
        let (first, second) = tokio::join!(restarted.get_token(USER, &resource), other.get_token(USER, &resource));
        assert_eq!(first.unwrap().as_deref(), Some("renewed-access"));
        assert_eq!(second.unwrap().as_deref(), Some("renewed-access"));
        let requests = provider.tokens.lock().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0]["grant_type"], "authorization_code");
        assert_eq!(requests[0]["code_verifier"], verifier);
        assert_eq!(requests[0]["redirect_uri"], redirect);
        assert_eq!(requests[0]["code"], "issued-code");
        assert_eq!(requests[1]["grant_type"], "refresh_token");
        assert_eq!(requests[1]["refresh_token"], "initial-refresh");
        for request in requests.iter() {
            assert_eq!(request["client_id"], "registered-client");
            assert_eq!(request["resource"], resource);
            assert!(!request.contains_key("client_secret"));
        }
        drop(requests);
        assert_eq!(provider.registrations.lock().await.len(), 1);
        assert_eq!(
            repo.get_by_url(USER, &resource)
                .await
                .unwrap()
                .unwrap()
                .refresh_token
                .as_deref(),
            Some("rotated-refresh")
        );
        task.abort();
    }

    #[tokio::test]
    async fn callbacks_are_bound_to_their_transaction_and_issuer() {
        let (provider, task) = provider(false).await;
        let (service, _, _db) = service().await;
        let resource = format!("{}/v2/mcp", provider.base);
        let first = service.prepare_login_flow(USER, &resource).await.unwrap();
        let second = service.prepare_login_flow(USER, &resource).await.unwrap();
        let valid = callback_url(&first.pending, first.pending.state.secret(), &provider.base);
        assert_eq!(
            McpOAuthService::parse_callback(&callback_request(&valid), &first.pending).unwrap(),
            "issued-code"
        );
        let wrong_state = callback_url(&first.pending, second.pending.state.secret(), &provider.base);
        let wrong_issuer = callback_url(
            &first.pending,
            first.pending.state.secret(),
            "https://wrong-issuer.example",
        );
        let wrong_path = callback_url(&second.pending, first.pending.state.secret(), &provider.base);
        let cross_origin = format!(
            "GET /\\evil.example{}?{} HTTP/1.1\r\n\r\n",
            valid.path(),
            valid.query().unwrap()
        );
        assert!(McpOAuthService::parse_callback(cross_origin.as_bytes(), &first.pending).is_err());
        let mut duplicate = valid.clone();
        duplicate
            .query_pairs_mut()
            .append_pair("state", first.pending.state.secret());
        let mut no_issuer = first.pending.redirect_url.clone();
        no_issuer
            .query_pairs_mut()
            .append_pair("code", "code")
            .append_pair("state", first.pending.state.secret());
        for callback in [wrong_state, wrong_issuer, wrong_path, duplicate, no_issuer] {
            assert!(McpOAuthService::parse_callback(&callback_request(&callback), &first.pending).is_err());
        }
        let mut denied = first.pending.redirect_url.clone();
        denied
            .query_pairs_mut()
            .append_pair("error", "access_denied")
            .append_pair("error_description", "secret-body")
            .append_pair("state", first.pending.state.secret())
            .append_pair("iss", &provider.base);
        assert_eq!(
            McpOAuthService::parse_callback(&callback_request(&denied), &first.pending)
                .unwrap_err()
                .to_string(),
            "OAuth error: OAuth authorization was denied"
        );
        assert!(provider.tokens.lock().await.is_empty());
        task.abort();
    }

    #[tokio::test]
    async fn invalid_callback_does_not_cancel_valid_login_and_timeout_releases_listener() {
        let (provider, task) = provider(false).await;
        let (service, _, _db) = service().await;
        let resource = format!("{}/v2/mcp", provider.base);
        let prepared = service.prepare_login_flow(USER, &resource).await.unwrap();
        let bad = callback_url(&prepared.pending, "wrong-state", &provider.base);
        let good = callback_url(&prepared.pending, prepared.pending.state.secret(), &provider.base);
        let receive = McpOAuthService::wait_for_callback(prepared.listener, &prepared.pending, Duration::from_secs(5));
        let send = async {
            assert_eq!(reqwest::get(bad).await.unwrap().status(), StatusCode::BAD_REQUEST);
            assert_eq!(reqwest::get(good).await.unwrap().status(), StatusCode::OK);
        };
        let (code, ()) = tokio::join!(receive, send);
        assert_eq!(code.unwrap(), "issued-code");
        let prepared = service.prepare_login_flow(USER, &resource).await.unwrap();
        let address = prepared.listener.local_addr().unwrap();
        let error = McpOAuthService::wait_for_callback(prepared.listener, &prepared.pending, Duration::ZERO)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timed out"));
        let rebound = TcpListener::bind(address).await.unwrap();
        drop(rebound);
        assert!(provider.tokens.lock().await.is_empty());
        task.abort();
    }

    #[tokio::test]
    async fn registration_failure_is_safe_and_does_not_exchange_tokens() {
        let (provider, task) = provider(true).await;
        let (service, repo, _db) = service().await;
        let resource = format!("{}/v2/mcp", provider.base);
        let error = service.login(USER, &resource).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "OAuth error: OAuth client registration returned HTTP 400"
        );
        assert!(!error.to_string().contains("secret-provider-body"));
        assert!(repo.get_by_url(USER, &resource).await.unwrap().is_none());
        assert!(provider.tokens.lock().await.is_empty());
        task.abort();
    }

    #[tokio::test]
    async fn credentials_are_encrypted_and_legacy_tokens_are_upgraded_without_cross_user_access() {
        let (service, repo, _db) = service().await;
        let service = service.with_encryption_key([7; 32]);
        let resource = "https://example.com/";
        repo.upsert(UpsertOAuthTokenParams {
            user_id: USER,
            server_url: resource,
            access_token: "legacy-access",
            refresh_token: Some("legacy-refresh"),
            token_type: "bearer",
            expires_at: None,
            client_metadata: None,
        })
        .await
        .unwrap();
        assert_eq!(
            service.get_token(USER, resource).await.unwrap().as_deref(),
            Some("legacy-access")
        );
        assert!(service.get_token("other-user", resource).await.unwrap().is_none());
        let stored = repo.get_by_url(USER, resource).await.unwrap().unwrap();
        assert_ne!(stored.access_token, "legacy-access");
        assert_ne!(stored.refresh_token.as_deref(), Some("legacy-refresh"));
        assert_eq!(service.decode_token(&stored.access_token).unwrap(), "legacy-access");
        assert_eq!(
            service.decode_token(stored.refresh_token.as_deref().unwrap()).unwrap(),
            "legacy-refresh"
        );
        let wrong_key = McpOAuthService::new(repo.clone(), reqwest::Client::new()).with_encryption_key([8; 32]);
        let error = wrong_key.get_token(USER, resource).await.unwrap_err().to_string();
        assert!(!error.contains("legacy-access"));
        let (provider, task) = provider(false).await;
        let resource = format!("{}/v2/mcp", provider.base);
        let prepared = service.prepare_login_flow(USER, &resource).await.unwrap();
        service
            .exchange_code(prepared.pending, "issued-code".into())
            .await
            .unwrap();
        let stored = repo.get_by_url(USER, &resource).await.unwrap().unwrap();
        assert_ne!(stored.access_token, "initial-access");
        assert_eq!(service.decode_token(&stored.access_token).unwrap(), "initial-access");
        let restarted = McpOAuthService::new(repo.clone(), reqwest::Client::new()).with_encryption_key([7; 32]);
        assert_eq!(
            restarted.get_token(USER, &resource).await.unwrap().as_deref(),
            Some("renewed-access")
        );
        let stored = repo.get_by_url(USER, &resource).await.unwrap().unwrap();
        assert_eq!(
            restarted
                .decode_token(stored.refresh_token.as_deref().unwrap())
                .unwrap(),
            "rotated-refresh"
        );
        // Root resource normalization must not invalidate a grant saved without a trailing slash.
        let root_resource = format!("{}/", provider.base);
        let metadata = serde_json::to_string(&OAuthClientMetadata {
            client_id: "registered-client".into(),
            token_endpoint: format!("{}/token", provider.base),
            resource: provider.base.clone(),
        })
        .unwrap();
        repo.upsert(UpsertOAuthTokenParams {
            user_id: USER,
            server_url: &root_resource,
            access_token: "expired",
            refresh_token: Some("root-refresh"),
            token_type: "bearer",
            expires_at: Some(1),
            client_metadata: Some(&metadata),
        })
        .await
        .unwrap();
        assert_eq!(
            restarted.get_token(USER, &root_resource).await.unwrap().as_deref(),
            Some("renewed-access")
        );
        let insecure_resource = "http://insecure.example.com/mcp";
        repo.upsert(UpsertOAuthTokenParams {
            user_id: USER,
            server_url: insecure_resource,
            access_token: "legacy-access",
            refresh_token: None,
            token_type: "bearer",
            expires_at: None,
            client_metadata: None,
        })
        .await
        .unwrap();
        assert!(restarted.get_token(USER, insecure_resource).await.is_err());
        task.abort();
    }

    #[tokio::test]
    async fn expired_legacy_grants_and_failed_refresh_are_not_returned() {
        let (service, repo, _db) = service().await;
        for metadata in [
            None,
            Some(
                r#"{"client_id":"registered-client","token_endpoint":"http://127.0.0.1:1/token","resource":"https://example.com/mcp"}"#,
            ),
        ] {
            repo.upsert(UpsertOAuthTokenParams {
                user_id: USER,
                server_url: "https://example.com/mcp",
                access_token: "expired-access",
                refresh_token: Some("refresh"),
                token_type: "bearer",
                expires_at: Some(1),
                client_metadata: metadata,
            })
            .await
            .unwrap();
            assert!(
                service
                    .get_token(USER, "https://example.com/mcp")
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                !service
                    .check_oauth_status(USER, "https://example.com/mcp")
                    .await
                    .unwrap()
                    .authenticated
            );
        }
    }
}
