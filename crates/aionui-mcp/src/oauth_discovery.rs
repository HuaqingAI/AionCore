//! MCP protected-resource and authorization-server metadata discovery.

use reqwest::{Client, StatusCode, Url};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::error::McpError;

const MAX_METADATA_BYTES: usize = 1024 * 1024;

#[derive(Debug, Deserialize)]
pub(crate) struct OAuthServerMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,
}

pub(crate) struct DiscoveredOAuth {
    pub metadata: OAuthServerMetadata,
    pub resource: String,
    pub scopes: Vec<String>,
}

#[derive(Deserialize)]
struct ProtectedResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
    scopes_supported: Option<Vec<String>>,
}

#[derive(Default)]
struct BearerChallenge {
    resource_metadata: Option<String>,
    scope: Option<Vec<String>>,
}

/// OAuth endpoints require TLS, except native clients' local loopback servers.
pub(crate) fn validate_oauth_url(value: &str) -> Result<Url, McpError> {
    let url = Url::parse(value).map_err(|_| McpError::OAuth("Invalid OAuth URL".into()))?;
    let loopback = url.host_str().is_some_and(|host| {
        host.eq_ignore_ascii_case("localhost")
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_loopback())
    });
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || (url.scheme() != "https" && !(url.scheme() == "http" && loopback))
    {
        return Err(McpError::OAuth(
            "OAuth URLs require HTTPS or loopback HTTP without credentials or fragments".into(),
        ));
    }
    Ok(url)
}

fn validate_oauth_target(value: &str, require_https: bool) -> Result<Url, McpError> {
    let url = validate_oauth_url(value)?;
    if require_https && url.scheme() != "https" {
        return Err(McpError::OAuth(
            "HTTPS OAuth discovery cannot use HTTP endpoints".into(),
        ));
    }
    Ok(url)
}

pub(crate) async fn discover(client: &Client, server_url: &str) -> Result<DiscoveredOAuth, McpError> {
    let server = validate_oauth_url(server_url)?;
    let require_https = server.scheme() == "https";
    let resource = canonical_resource(&server);
    // No credentials are sent when probing a resource or fetching its metadata.
    // Drop the response without reading an MCP event stream.
    let response = client
        .get(server.clone())
        .header(reqwest::header::ACCEPT, "application/json, text/event-stream")
        .send()
        .await
        .map_err(|_| McpError::OAuth("Failed to request MCP authentication metadata".into()))?;
    let challenge = if response.status() == StatusCode::UNAUTHORIZED {
        parse_bearer_challenge(response.headers())?
    } else {
        BearerChallenge::default()
    };
    drop(response);

    let metadata_urls = if let Some(url) = &challenge.resource_metadata {
        vec![validate_oauth_target(url, require_https)?]
    } else {
        well_known_urls(&server, "oauth-protected-resource", false)
    };
    for url in metadata_urls {
        let Some(protected) =
            fetch_metadata::<ProtectedResourceMetadata>(client, url, challenge.resource_metadata.is_some()).await?
        else {
            continue;
        };
        if canonical_resource(&validate_oauth_url(&protected.resource)?) != resource {
            return Err(McpError::OAuth(
                "OAuth protected-resource metadata does not match the MCP server".into(),
            ));
        }
        let issuer = protected
            .authorization_servers
            .first()
            .ok_or_else(|| McpError::OAuth("OAuth resource metadata has no authorization server".into()))?;
        validate_oauth_target(issuer, require_https)?;
        let metadata = discover_authorization_server(client, issuer, true).await?;
        return Ok(DiscoveredOAuth {
            metadata,
            resource,
            scopes: challenge
                .scope
                .unwrap_or_else(|| protected.scopes_supported.unwrap_or_default()),
        });
    }
    if challenge.resource_metadata.is_some() {
        return Err(McpError::OAuth(
            "Advertised OAuth protected-resource metadata is unavailable".into(),
        ));
    }

    // Older MCP servers publish AS metadata directly at the resource origin.
    // Do not append .well-known to the MCP endpoint's full path.
    let mut origin = server;
    origin.set_path("/");
    origin.set_query(None);
    let metadata = discover_authorization_server(client, origin.as_str(), false).await?;
    Ok(DiscoveredOAuth {
        metadata,
        resource,
        scopes: challenge.scope.unwrap_or_default(),
    })
}

async fn discover_authorization_server(
    client: &Client,
    expected_issuer: &str,
    check_issuer: bool,
) -> Result<OAuthServerMetadata, McpError> {
    let issuer = validate_oauth_url(expected_issuer)?;
    let require_https = issuer.scheme() == "https";
    if issuer.query().is_some() {
        return Err(McpError::OAuth("OAuth issuer must not contain a query".into()));
    }
    let mut urls = well_known_urls(&issuer, "oauth-authorization-server", true);
    urls.extend(well_known_urls(&issuer, "openid-configuration", true));
    if issuer.path() != "/" {
        let mut appended = issuer.clone();
        appended.set_path(&format!(
            "{}/.well-known/openid-configuration",
            issuer.path().trim_end_matches('/')
        ));
        urls.push(appended);
    }
    for url in urls {
        let Some(metadata) = fetch_metadata::<OAuthServerMetadata>(client, url, false).await? else {
            continue;
        };
        let reported_issuer = validate_oauth_target(&metadata.issuer, require_https)?;
        if reported_issuer.query().is_some() || (check_issuer && metadata.issuer != expected_issuer) {
            return Err(McpError::OAuth("OAuth authorization-server issuer mismatch".into()));
        }
        let endpoints_require_https = require_https || reported_issuer.scheme() == "https";
        validate_oauth_target(&metadata.authorization_endpoint, endpoints_require_https)?;
        validate_oauth_target(&metadata.token_endpoint, endpoints_require_https)?;
        if let Some(endpoint) = &metadata.registration_endpoint {
            validate_oauth_target(endpoint, endpoints_require_https)?;
        }
        if !metadata
            .code_challenge_methods_supported
            .iter()
            .any(|method| method == "S256")
        {
            return Err(McpError::OAuth(
                "OAuth authorization server does not advertise PKCE S256 support".into(),
            ));
        }
        return Ok(metadata);
    }
    Err(McpError::OAuth(
        "OAuth authorization-server metadata was not found".into(),
    ))
}

fn canonical_resource(url: &Url) -> String {
    if url.path() == "/" && url.query().is_none() {
        return url.as_str().trim_end_matches('/').to_string();
    }
    url.to_string()
}

fn well_known_urls(base: &Url, suffix: &str, issuer: bool) -> Vec<Url> {
    let mut url = base.clone();
    url.set_query(None);
    let path = if base.path() == "/" { "" } else { base.path() };
    url.set_path(&format!("/.well-known/{suffix}{path}"));
    let mut urls = vec![url.clone()];
    if !issuer && !path.is_empty() {
        url.set_path(&format!("/.well-known/{suffix}"));
        urls.push(url);
    }
    urls
}

async fn fetch_metadata<T: DeserializeOwned>(client: &Client, url: Url, required: bool) -> Result<Option<T>, McpError> {
    let mut response = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| McpError::OAuth("OAuth metadata request failed".into()))?;
    if !response.status().is_success() {
        tracing::debug!(
            status = response.status().as_u16(),
            "OAuth metadata endpoint unavailable"
        );
        return Ok(None);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| McpError::OAuth("Failed to read OAuth metadata".into()))?
    {
        if body.len() + chunk.len() > MAX_METADATA_BYTES {
            return Err(McpError::OAuth("OAuth metadata response is too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    match serde_json::from_slice(&body) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(_) if !required => {
            // A constructed well-known path can hit an SPA's HTML fallback.
            // Continue to the next candidate; semantic binding checks run only
            // after a document has been parsed and never trigger fallback.
            tracing::debug!("OAuth discovery candidate did not contain valid metadata");
            Ok(None)
        }
        Err(_) => Err(McpError::OAuth("OAuth metadata response is invalid".into())),
    }
}

fn parse_bearer_challenge(headers: &reqwest::header::HeaderMap) -> Result<BearerChallenge, McpError> {
    let mut result = BearerChallenge::default();
    let mut bearer = false;
    let mut seen_bearer = false;
    for header in headers.get_all(reqwest::header::WWW_AUTHENTICATE) {
        let header = header
            .to_str()
            .map_err(|_| McpError::OAuth("Invalid MCP authentication challenge".into()))?;
        let mut start = 0;
        let mut quoted = false;
        let mut escaped = false;
        let mut parts = Vec::new();
        for (index, character) in header.char_indices() {
            if escaped {
                escaped = false;
            } else if quoted && character == '\\' {
                escaped = true;
            } else if character == '"' {
                quoted = !quoted;
            } else if character == ',' && !quoted {
                parts.push(&header[start..index]);
                start = index + 1;
            }
        }
        if quoted || escaped {
            return Err(McpError::OAuth("Invalid MCP authentication challenge".into()));
        }
        parts.push(&header[start..]);
        for part in parts {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let token_end = part.find(|c: char| !is_token(c)).unwrap_or(part.len());
            let token = &part[..token_end];
            let rest = part[token_end..].trim_start();
            let parameter = if rest.starts_with('=') {
                part
            } else {
                bearer = token.eq_ignore_ascii_case("bearer") && !seen_bearer;
                seen_bearer |= bearer;
                rest
            };
            if !bearer || parameter.is_empty() {
                continue;
            }
            let Some((key, raw)) = parameter.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let value = decode_auth_parameter(raw.trim())?;
            if key.eq_ignore_ascii_case("resource_metadata") {
                if result.resource_metadata.replace(value).is_some() {
                    return Err(McpError::OAuth("Duplicate MCP resource metadata challenge".into()));
                }
            } else if key.eq_ignore_ascii_case("scope") {
                let scopes = value.split_ascii_whitespace().map(str::to_string).collect();
                if result.scope.replace(scopes).is_some() {
                    return Err(McpError::OAuth("Duplicate MCP scope challenge".into()));
                }
            }
        }
        bearer = false;
    }
    Ok(result)
}

fn is_token(character: char) -> bool {
    character.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(character)
}

fn decode_auth_parameter(raw: &str) -> Result<String, McpError> {
    let invalid = || McpError::OAuth("Invalid MCP authentication challenge parameter".into());
    if !raw.starts_with('"') {
        return if !raw.is_empty() && raw.chars().all(is_token) {
            Ok(raw.to_string())
        } else {
            Err(invalid())
        };
    }
    let mut value = String::new();
    let mut escaped = false;
    for (index, character) in raw[1..].char_indices() {
        if escaped {
            value.push(character);
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            return if index + 2 == raw.len() {
                Ok(value)
            } else {
                Err(invalid())
            };
        } else if character.is_control() {
            return Err(invalid());
        } else {
            value.push(character);
        }
    }
    Err(invalid())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use axum::extract::{Request, State};
    use axum::response::{IntoResponse, Response};
    use serde_json::{Value, json};

    use super::*;

    type Documents = HashMap<String, Value>;

    struct MetadataServer {
        origin: String,
        requests: Arc<Mutex<Vec<String>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MetadataServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    #[derive(Clone)]
    struct MetadataState {
        documents: Arc<Documents>,
        challenge: Option<String>,
        requests: Arc<Mutex<Vec<String>>>,
    }

    async fn metadata_response(State(state): State<MetadataState>, request: Request) -> Response {
        let path = request.uri().path();
        state.requests.lock().unwrap().push(path.to_string());
        if let Some(document) = state.documents.get(path) {
            if let Some(html) = document.as_str() {
                return ([(reqwest::header::CONTENT_TYPE, "text/html")], html.to_string()).into_response();
            }
            return axum::Json(document.clone()).into_response();
        }
        if path == "/v2/mcp" {
            let mut response = StatusCode::UNAUTHORIZED.into_response();
            if let Some(challenge) = state.challenge {
                response
                    .headers_mut()
                    .insert(reqwest::header::WWW_AUTHENTICATE, challenge.parse().unwrap());
            }
            return response;
        }
        StatusCode::NOT_FOUND.into_response()
    }

    async fn metadata_server(make_documents: impl FnOnce(&str) -> (Documents, Option<String>)) -> MetadataServer {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let (documents, challenge) = make_documents(&origin);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let app = axum::Router::new()
            .fallback(metadata_response)
            .with_state(MetadataState {
                documents: Arc::new(documents),
                challenge,
                requests: requests.clone(),
            });
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        MetadataServer { origin, requests, task }
    }

    fn server_metadata(issuer: &str) -> Value {
        json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "registration_endpoint": format!("{issuer}/register"),
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": ["admin", "unrelated"]
        })
    }

    fn client() -> Client {
        Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn discovers_semrush_resource_path_and_separate_authorization_server() {
        let server = metadata_server(|origin| {
            (
                HashMap::from([
                    (
                        "/.well-known/oauth-protected-resource/v2/mcp".into(),
                        json!({
                            "resource": format!("{origin}/v2/mcp"),
                            "authorization_servers": [format!("{origin}/oauth")],
                            "scopes_supported": ["mcp.access"]
                        }),
                    ),
                    (
                        "/.well-known/oauth-authorization-server/oauth".into(),
                        server_metadata(&format!("{origin}/oauth")),
                    ),
                ]),
                None,
            )
        })
        .await;
        let discovered = discover(&client(), &format!("{}/v2/mcp", server.origin)).await.unwrap();
        assert_eq!(discovered.resource, format!("{}/v2/mcp", server.origin));
        assert_eq!(discovered.metadata.issuer, format!("{}/oauth", server.origin));
        assert_eq!(discovered.scopes, ["mcp.access"]);
        assert_eq!(
            *server.requests.lock().unwrap(),
            [
                "/v2/mcp",
                "/.well-known/oauth-protected-resource/v2/mcp",
                "/.well-known/oauth-authorization-server/oauth"
            ]
        );
    }

    #[tokio::test]
    async fn honors_challenge_metadata_and_scope_instead_of_broader_metadata_scopes() {
        let server = metadata_server(|origin| {
            (HashMap::from([
                ("/custom-metadata".into(), json!({
                    "resource": format!("{origin}/v2/mcp"),
                    "authorization_servers": [origin],
                    "scopes_supported": ["admin"]
                })),
                ("/.well-known/oauth-authorization-server".into(), server_metadata(origin)),
            ]), Some(format!(r#"Basic realm="ignored", Bearer realm="one,two\"three", resource_metadata="{origin}/custom-metadata", scope="files:read mcp.access""#)))
        }).await;
        let discovered = discover(&client(), &format!("{}/v2/mcp", server.origin)).await.unwrap();
        assert_eq!(discovered.scopes, ["files:read", "mcp.access"]);
        assert_eq!(server.requests.lock().unwrap()[1], "/custom-metadata");
    }

    #[tokio::test]
    async fn supports_oidc_path_insertion_and_appending_in_order() {
        for endpoint in [
            "/.well-known/openid-configuration/tenant",
            "/tenant/.well-known/openid-configuration",
        ] {
            let server = metadata_server(|origin| {
                (
                    HashMap::from([
                        (
                            "/.well-known/oauth-protected-resource/v2/mcp".into(),
                            json!({
                                "resource": format!("{origin}/v2/mcp"),
                                "authorization_servers": [format!("{origin}/tenant")]
                            }),
                        ),
                        (endpoint.into(), server_metadata(&format!("{origin}/tenant"))),
                    ]),
                    None,
                )
            })
            .await;
            let discovered = discover(&client(), &format!("{}/v2/mcp", server.origin)).await.unwrap();
            assert!(discovered.scopes.is_empty());
            let requests = server.requests.lock().unwrap();
            assert_eq!(requests[2], "/.well-known/oauth-authorization-server/tenant");
            assert_eq!(requests[3], "/.well-known/openid-configuration/tenant");
            assert_eq!(requests.last().unwrap(), endpoint);
        }
    }

    #[tokio::test]
    async fn falls_back_to_legacy_origin_metadata_without_appending_to_mcp_endpoint() {
        let server = metadata_server(|origin| {
            (
                HashMap::from([(
                    "/.well-known/oauth-authorization-server".into(),
                    server_metadata(origin),
                )]),
                None,
            )
        })
        .await;
        let discovered = discover(&client(), &format!("{}/v2/mcp", server.origin)).await.unwrap();
        assert_eq!(discovered.metadata.issuer, server.origin);
        assert!(discovered.scopes.is_empty());
        assert_eq!(
            *server.requests.lock().unwrap(),
            [
                "/v2/mcp",
                "/.well-known/oauth-protected-resource/v2/mcp",
                "/.well-known/oauth-protected-resource",
                "/.well-known/oauth-authorization-server"
            ]
        );
    }

    #[tokio::test]
    async fn falls_back_to_root_resource_metadata_before_legacy_discovery() {
        let server = metadata_server(|origin| {
            (
                HashMap::from([
                    (
                        "/.well-known/oauth-protected-resource".into(),
                        json!({
                            "resource": format!("{origin}/v2/mcp"),
                            "authorization_servers": [origin],
                            "scopes_supported": ["mcp.access"]
                        }),
                    ),
                    (
                        "/.well-known/oauth-authorization-server".into(),
                        server_metadata(origin),
                    ),
                ]),
                None,
            )
        })
        .await;
        let discovered = discover(&client(), &format!("{}/v2/mcp", server.origin)).await.unwrap();
        assert_eq!(discovered.scopes, ["mcp.access"]);
        assert_eq!(
            server.requests.lock().unwrap()[2],
            "/.well-known/oauth-protected-resource"
        );
    }

    #[tokio::test]
    async fn skips_html_candidates_but_rejects_invalid_advertised_metadata() {
        for advertised in [false, true] {
            let server = metadata_server(|origin| {
                (
                    HashMap::from([
                        (
                            "/.well-known/oauth-protected-resource/v2/mcp".into(),
                            json!("<html>SPA fallback</html>"),
                        ),
                        (
                            "/.well-known/oauth-protected-resource".into(),
                            json!({
                                "resource": format!("{origin}/v2/mcp"),
                                "authorization_servers": [origin]
                            }),
                        ),
                        (
                            "/.well-known/oauth-authorization-server".into(),
                            json!("<html>SPA fallback</html>"),
                        ),
                        ("/.well-known/openid-configuration".into(), server_metadata(origin)),
                    ]),
                    advertised.then(|| {
                        format!(r#"Bearer resource_metadata="{origin}/.well-known/oauth-protected-resource/v2/mcp""#)
                    }),
                )
            })
            .await;
            let result = discover(&client(), &format!("{}/v2/mcp", server.origin)).await;
            if advertised {
                assert_eq!(
                    result.err().unwrap().to_string(),
                    "OAuth error: OAuth metadata response is invalid"
                );
                assert_eq!(server.requests.lock().unwrap().len(), 2);
            } else {
                assert_eq!(result.unwrap().metadata.issuer, server.origin);
                assert_eq!(
                    server.requests.lock().unwrap().last().unwrap(),
                    "/.well-known/openid-configuration"
                );
            }
        }
    }

    #[tokio::test]
    async fn rejects_resource_issuer_and_pkce_mismatches_without_unsafe_fallback() {
        for (failure, expected) in [
            (
                "resource",
                "OAuth protected-resource metadata does not match the MCP server",
            ),
            ("issuer", "OAuth authorization-server issuer mismatch"),
            ("issuer_trailing_slash", "OAuth authorization-server issuer mismatch"),
            (
                "pkce",
                "OAuth authorization server does not advertise PKCE S256 support",
            ),
            (
                "missing_pkce",
                "OAuth authorization server does not advertise PKCE S256 support",
            ),
        ] {
            let server = metadata_server(|origin| {
                let mut metadata = server_metadata(origin);
                if failure == "issuer" { metadata["issuer"] = json!(format!("{origin}/other")); }
                if failure == "issuer_trailing_slash" { metadata["issuer"] = json!(format!("{origin}/")); }
                if failure == "pkce" { metadata["code_challenge_methods_supported"] = json!(["plain"]); }
                if failure == "missing_pkce" { metadata.as_object_mut().unwrap().remove("code_challenge_methods_supported"); }
                (HashMap::from([
                    ("/.well-known/oauth-protected-resource/v2/mcp".into(), json!({
                        "resource": format!("{origin}/{}", if failure == "resource" { "other" } else { "v2/mcp" }),
                        "authorization_servers": [origin]
                    })),
                    ("/.well-known/oauth-authorization-server".into(), metadata),
                ]), None)
            }).await;
            let error = discover(&client(), &format!("{}/v2/mcp", server.origin))
                .await
                .err()
                .unwrap();
            assert_eq!(error.to_string(), format!("OAuth error: {expected}"));
        }
    }

    #[test]
    fn rejects_unsafe_urls_and_ambiguous_authentication_challenges() {
        for url in [
            "http://example.com/mcp",
            "https://user:secret@example.com/mcp",
            "https://example.com/mcp#fragment",
            "file:///etc/passwd",
        ] {
            assert!(validate_oauth_url(url).is_err(), "{url}");
        }
        for url in [
            "https://example.com/mcp",
            "http://127.0.0.1:1234/mcp",
            "http://[::1]/mcp",
        ] {
            assert!(validate_oauth_url(url).is_ok(), "{url}");
        }
        for challenge in [
            r#"Bearer scope="read", scope="admin""#,
            r#"Bearer scope="unterminated"#,
            r#"Bearer resource_metadata="https://one.example", resource_metadata="https://two.example""#,
        ] {
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(reqwest::header::WWW_AUTHENTICATE, challenge.parse().unwrap());
            assert!(parse_bearer_challenge(&headers).is_err());
        }
    }

    #[test]
    fn remote_discovery_cannot_downgrade_to_loopback_http() {
        for target in [
            "http://127.0.0.1:8080/metadata",
            "http://localhost:8080/authorize",
            "http://[::1]/token",
        ] {
            assert_eq!(
                validate_oauth_target(target, true).unwrap_err().to_string(),
                "OAuth error: HTTPS OAuth discovery cannot use HTTP endpoints"
            );
            assert!(validate_oauth_target(target, false).is_ok());
        }
        assert!(validate_oauth_target("https://oauth.example.com/metadata", true).is_ok());
    }

    #[tokio::test]
    #[ignore = "Requires public network access"]
    async fn discovers_live_semrush_metadata_without_starting_authorization() {
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .unwrap();
        // discover() performs GET requests only. It does not register a client,
        // open a browser, or exchange any authorization codes or tokens.
        let discovered = discover(&client, "https://mcp.semrush.com/v2/mcp").await.unwrap();
        assert_eq!(discovered.resource, "https://mcp.semrush.com/v2/mcp");
        assert_eq!(discovered.metadata.issuer, "https://oauth.semrush.com");
        assert!(
            discovered
                .metadata
                .code_challenge_methods_supported
                .iter()
                .any(|method| method == "S256")
        );
        assert_eq!(
            discovered.metadata.registration_endpoint.as_deref(),
            Some("https://api.semrush.com/apis/v4-raw/auth/v1/oauth2/register")
        );
        assert!(discovered.scopes.iter().any(|scope| scope == "mcp.access"));
    }
}
