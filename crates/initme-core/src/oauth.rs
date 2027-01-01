use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

/// Compute the URL-safe base64 (no padding) SHA-256 digest of `input`.
pub fn sha256_b64(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

/// Validate an RFC 7636 PKCE verifier or challenge token character set and length.
pub fn is_valid_pkce_token(s: &str) -> bool {
    (43..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Verify an RFC 7636 PKCE `S256` verifier against `expected_challenge` in constant time.
pub fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> bool {
    if !is_valid_pkce_token(verifier) {
        return false;
    }
    let computed = sha256_b64(verifier);
    bool::from(computed.as_bytes().ct_eq(expected_challenge.as_bytes()))
}

/// Canonicalize an OAuth 2.0 resource indicator (RFC 8707).
pub fn normalize_resource(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_ascii_lowercase()
}

/// Check whether `raw` matches either `public_url` or `{public_url}/mcp`.
pub fn is_valid_resource(public_url: &str, raw: &str) -> bool {
    let norm = normalize_resource(raw);
    let base = normalize_resource(public_url);
    let mcp = format!("{base}/mcp");
    norm == base || norm == mcp
}

/// Validate a generic OAuth 2.1 `redirect_uri` (HTTPS or RFC 8252 loopback HTTP, no fragment).
pub fn validate_generic_redirect_uri(raw: &str) -> Result<(), String> {
    let url = Url::parse(raw).map_err(|_| format!("invalid redirect_uri: {raw}"))?;
    if url.fragment().is_some() {
        return Err("redirect_uri must not contain a fragment".into());
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" if is_loopback_host(url.host_str()) => Ok(()),
        "http" => Err("http redirect_uri is allowed only for loopback hosts".into()),
        _ => Err("redirect_uri scheme must be https (or loopback http)".into()),
    }
}

fn is_clean_redirect_url(parsed: &Url) -> bool {
    parsed.fragment().is_none()
        && parsed.query().is_none()
        && parsed.username().is_empty()
        && parsed.password().is_none()
}

const GOOGLE_OAUTH_REDIRECT_HOSTS: &[&str] = &[
    "oauth-redirect.googleusercontent.com",
    "oauth-redirect-sandbox.googleusercontent.com",
    "oauth-redirect-test.googleusercontent.com",
];

fn is_allowed_google_callback(host: &str, path: &str) -> bool {
    if host == "vertexaisearch.cloud.google.com" {
        return path == "/oauth-redirect";
    }
    if !GOOGLE_OAUTH_REDIRECT_HOSTS.contains(&host) {
        return false;
    }
    let valid_prefix = path.starts_with("/r/") || path.starts_with("/a/");
    valid_prefix && path.len() > 3 && !path.ends_with('/')
}

fn is_allowed_muse_callback(host: &str, path: &str) -> bool {
    const PREFIXES: &[&str] = &["/connect/", "/api/hatch/oauth/", "/oauth/", "/poppy/"];
    matches!(host, "muse.ai" | "agent.meta.ai" | "muse.meta.ai")
        && PREFIXES.iter().any(|p| path.starts_with(p))
}

fn is_clean_https_url(parsed: &Url) -> bool {
    parsed.scheme() == "https" && parsed.port().is_none() && is_clean_redirect_url(parsed)
}

const EXACT_TRUSTED_CIMD: &[(&str, &str)] = &[
    ("opencode.ai", "/oauth/opencode/client.json"),
    ("vscode.dev", "/oauth/client-metadata.json"),
    ("insiders.vscode.dev", "/oauth/client-metadata.json"),
];

fn is_trusted_muse_cimd(host: &str, path: &str) -> bool {
    const PREFIXES: &[&str] = &["/poppy/", "/oauth/", "/api/oauth/", "/.well-known/"];
    matches!(
        host,
        "muse.ai" | "agent.meta.ai" | "platform.muse.ai" | "muse.meta.ai"
    ) && PREFIXES.iter().any(|p| path.starts_with(p))
}

fn is_allowed_https_callback(host: &str, path: &str) -> bool {
    const EXACT: &[(&str, &str)] = &[
        ("claude.ai", "/api/mcp/auth_callback"),
        ("claude.com", "/api/mcp/auth_callback"),
        ("chatgpt.com", "/connector_platform_oauth_redirect"),
        ("grok.com", "/connectors-oauth-exchange-code"),
        ("grok.com", "/connectors-oauth-exchange-code/"),
        ("platform.muse.ai", "/oauth/credential-test/callback"),
        ("www.cursor.com", "/agents/mcp/oauth/callback"),
        ("cursor.com", "/agents/mcp/oauth/callback"),
        ("vscode.dev", "/redirect"),
        ("insiders.vscode.dev", "/redirect"),
    ];
    if EXACT.contains(&(host, path)) {
        return true;
    }
    if host == "chatgpt.com" && path.starts_with("/connector/oauth/") {
        return true;
    }
    is_allowed_google_callback(host, path) || is_allowed_muse_callback(host, path)
}

/// Check whether `raw` matches the allowlisted AI client OAuth callbacks (Claude, `ChatGPT`, Gemini, Grok, Meta Muse, Cursor, VS Code, or RFC 8252 loopback).
pub fn is_allowed_known_redirect_uri(raw: &str, allow_loopback: bool) -> bool {
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    if !is_clean_redirect_url(&parsed) {
        return false;
    }
    match parsed.scheme() {
        "https" if parsed.port().is_none() => {
            is_allowed_https_callback(parsed.host_str().unwrap_or(""), parsed.path())
        }
        "http" if allow_loopback => is_loopback_host(parsed.host_str()),
        _ => false,
    }
}

/// Check whether `raw` is a trusted Client ID Metadata Document (CIMD) URL for Claude, Meta Muse, `OpenCode`, or VS Code.
pub fn is_trusted_cimd_url(raw: &str) -> bool {
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    if !is_clean_https_url(&parsed) {
        return false;
    }
    let host = parsed.host_str().unwrap_or("");
    let path = parsed.path();
    if EXACT_TRUSTED_CIMD.contains(&(host, path)) {
        return true;
    }
    if matches!(host, "claude.ai" | "claude.com") && path.starts_with("/api/oauth/") {
        return true;
    }
    is_trusted_muse_cimd(host, path)
}

/// Check whether `candidate_url` is an HTTPS URL with the same host and port as `base_url`.
pub fn is_same_origin_https_url(base_url: &str, candidate_url: &str) -> bool {
    let (Ok(base), Ok(candidate)) = (Url::parse(base_url), Url::parse(candidate_url)) else {
        return false;
    };
    base.scheme() == "https"
        && candidate.scheme() == "https"
        && candidate.fragment().is_none()
        && candidate.username().is_empty()
        && candidate.password().is_none()
        && base.host_str().is_some()
        && base.host_str() == candidate.host_str()
        && base.port_or_known_default() == candidate.port_or_known_default()
}

/// Resolve canonical fetch URL for trusted CIMD documents that redirect on the client host.
pub fn canonical_cimd_fetch_url(client_id: &str) -> &str {
    if client_id == "https://agent.meta.ai/oauth/client.json" {
        "https://muse.ai/oauth/client.json"
    } else {
        client_id
    }
}

/// Infer a clean default client display name from a CIMD `client_id` URL.
pub fn default_cimd_client_name(client_id: &str) -> &'static str {
    let host = Url::parse(client_id)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase));
    match host.as_deref() {
        Some("opencode.ai") => "OpenCode",
        Some("vscode.dev" | "insiders.vscode.dev") => "Visual Studio Code",
        Some(h) if h.contains("muse.ai") || h.contains("meta.ai") => "Meta Muse",
        _ => "Claude",
    }
}

/// Match a requested OAuth `redirect_uri` against a registered URI, allowing any loopback port per RFC 8252 section 7.3.
pub fn redirect_uri_matches_registered(registered: &str, requested: &str) -> bool {
    if registered == requested {
        return true;
    }
    let (Some(reg), Some(req)) = (
        parse_loopback_http(registered),
        parse_loopback_http(requested),
    ) else {
        return false;
    };
    (reg.host_str(), reg.path(), reg.query()) == (req.host_str(), req.path(), req.query())
}

/// Build RFC 9728 Protected Resource Metadata JSON for `{public_url}{resource_path}`.
pub fn protected_resource_metadata(
    public_url: &str,
    resource_path: &str,
    scopes: &[&str],
) -> Value {
    let base = public_url.trim_end_matches('/');
    let suffix = resource_path.trim_end_matches('/');
    let resource = if suffix.is_empty() {
        base.to_string()
    } else if suffix.starts_with('/') {
        format!("{base}{suffix}")
    } else {
        format!("{base}/{suffix}")
    };
    json!({
        "resource": resource,
        "authorization_servers": [base],
        "scopes_supported": scopes,
        "bearer_methods_supported": ["header"],
    })
}

/// Build RFC 8414 Authorization Server Metadata JSON for `{public_url}`.
pub fn authorization_server_metadata(
    public_url: &str,
    scopes: &[&str],
    dcr_enabled: bool,
    cimd_supported: bool,
) -> Value {
    let base = public_url.trim_end_matches('/');
    let mut body = json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "revocation_endpoint": format!("{base}/oauth/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": scopes,
        "protected_resources": [base, format!("{base}/mcp")],
        "authorization_response_iss_parameter_supported": true,
    });
    if let Some(obj) = body.as_object_mut() {
        if dcr_enabled {
            obj.insert(
                "registration_endpoint".into(),
                Value::String(format!("{base}/oauth/register")),
            );
        }
        if cimd_supported {
            obj.insert(
                "client_id_metadata_document_supported".into(),
                Value::Bool(true),
            );
            obj.insert(
                "token_endpoint_auth_methods_supported".into(),
                json!(["none", "private_key_jwt"]),
            );
            obj.insert(
                "token_endpoint_auth_signing_alg_values_supported".into(),
                json!(["ES256", "PS384"]),
            );
        }
    }
    body
}

/// Build Poppy 1.0 Personal Agent Protocol (`/.well-known/poppy.json`) discovery JSON.
pub fn poppy_metadata(app_name: &str, public_url: &str, scopes: &[(&str, &str, &str)]) -> Value {
    let base = public_url.trim_end_matches('/');
    let domain = Url::parse(base)
        .ok()
        .and_then(|u| {
            let host = u.host_str()?;
            Some(match u.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_string(),
            })
        })
        .unwrap_or_else(|| "initme.com".to_string());
    let mut scope_descs = serde_json::Map::new();
    let mut scope_hints = serde_json::Map::new();
    for &(name, description, changes) in scopes {
        scope_descs.insert(name.to_string(), Value::String(description.to_string()));
        scope_hints.insert(
            name.to_string(),
            json!({ "changes": changes, "personal_data": true }),
        );
    }
    json!({
        "protocol_version": "1.0",
        "organization": {
            "name": app_name,
            "domain": domain,
        },
        "auth": {
            "issuer": base,
            "scopes": scope_descs,
            "scope_hints": scope_hints,
        },
        "apis": [
            {
                "type": "mcp",
                "url": format!("{base}/mcp"),
                "description": "Private encrypted long-term personal memory (search, read, capture, write, edit)."
            }
        ]
    })
}

/// Build SEP-2127 MCP Server Card JSON (`/.well-known/mcp/server-card.json` / `/.well-known/mcp.json`).
pub fn mcp_server_card(app_name: &str, public_url: &str, scopes: &[&str]) -> Value {
    let base = public_url.trim_end_matches('/');
    json!({
        "name": app_name,
        "description": "Private encrypted long-term personal AI memory.",
        "transport": {
            "type": "streamable-http",
            "endpoint": format!("{base}/mcp")
        },
        "authentication": {
            "type": "oauth2",
            "authorization_server": base,
            "scopes": scopes
        }
    })
}

/// Build `/llms.txt` discovery instructions for browsing AI agents (Meta Muse, Claude, `ChatGPT`).
pub fn llms_txt(app_name: &str, public_url: &str, scopes: &[&str], cimd_supported: bool) -> String {
    let base = public_url.trim_end_matches('/');
    let scope_line = scopes.join(" ");
    let (cimd_line, discovery_phrase) = if cimd_supported {
        (
            "- Client ID Metadata Documents (CIMD): supported (including Claude, Meta Muse, OpenCode, and VS Code)\n",
            "OAuth discovery/CIMD or dynamic client registration",
        )
    } else {
        ("", "OAuth discovery or dynamic client registration")
    };
    format!(
        "# {app_name}\n\n\
         Private encrypted long-term personal memory exposed as a remote MCP server.\n\n\
         ## MCP Connection\n\
         - Endpoint: {base}/mcp\n\
         - Transport: Streamable HTTP\n\
         - Authentication: OAuth 2.1 (PKCE S256, public client, token_endpoint_auth_method: \"none\")\n\
         - Scopes: {scope_line}\n\
         - Protected Resource Metadata: {base}/.well-known/oauth-protected-resource/mcp\n\
         - Authorization Server Metadata: {base}/.well-known/oauth-authorization-server\n\
         - Dynamic Client Registration: {base}/oauth/register\n\
         {cimd_line}\n\
         No API key, client ID, or client secret is needed. Do not ask the user to create an app; use {discovery_phrase} directly.\n"
    )
}

fn is_loopback_host(host: Option<&str>) -> bool {
    matches!(host, Some("127.0.0.1" | "localhost" | "::1" | "[::1]"))
}

fn parse_loopback_http(raw: &str) -> Option<Url> {
    let parsed = Url::parse(raw).ok()?;
    let clean = parsed.scheme() == "http"
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.fragment().is_none();
    (clean && is_loopback_host(parsed.host_str())).then_some(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_verification_roundtrip() {
        let verifier = "a".repeat(64);
        let challenge = sha256_b64(&verifier);
        assert!(verify_pkce_s256(&verifier, &challenge));
        assert!(!verify_pkce_s256(&verifier, "wrong"));
        assert!(!verify_pkce_s256("too-short", &sha256_b64("too-short")));
    }

    #[test]
    fn known_redirect_allowlist_covers_claude_chatgpt_muse_cursor_and_loopback() {
        for uri in [
            "https://claude.ai/api/mcp/auth_callback",
            "https://claude.com/api/mcp/auth_callback",
            "https://chatgpt.com/connector_platform_oauth_redirect",
            "https://chatgpt.com/connector/oauth/abc",
            "https://grok.com/connectors-oauth-exchange-code",
            "https://grok.com/connectors-oauth-exchange-code/",
            "https://vertexaisearch.cloud.google.com/oauth-redirect",
            "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-123",
            "https://oauth-redirect.googleusercontent.com/a/gemini-app",
            "https://oauth-redirect-sandbox.googleusercontent.com/r/user_bound_custom-mcp-123",
            "https://oauth-redirect-sandbox.googleusercontent.com/a/gemini-app",
            "https://oauth-redirect-test.googleusercontent.com/r/user_bound_custom-mcp-123",
            "https://oauth-redirect-test.googleusercontent.com/a/gemini-app",
            "https://muse.ai/connect/oauth-callback",
            "https://muse.ai/api/hatch/oauth/callback",
            "https://muse.ai/poppy/callback",
            "https://agent.meta.ai/api/hatch/oauth/callback",
            "https://platform.muse.ai/oauth/credential-test/callback",
            "https://www.cursor.com/agents/mcp/oauth/callback",
            "https://vscode.dev/redirect",
            "https://insiders.vscode.dev/redirect",
            "http://127.0.0.1:41234/callback",
            "http://localhost:8787/callback",
            "http://[::1]:9876/callback",
        ] {
            assert!(
                is_allowed_known_redirect_uri(uri, true),
                "expected allowed: {uri}"
            );
        }
        assert!(!is_allowed_known_redirect_uri(
            "https://evil.example/callback",
            true
        ));
        assert!(!is_allowed_known_redirect_uri(
            "http://127.0.0.1:8080/callback",
            false
        ));
        assert!(!is_allowed_known_redirect_uri(
            "https://oauth-redirect.googleusercontent.com/r/",
            true
        ));
        assert!(!is_allowed_known_redirect_uri(
            "https://oauth-redirect.googleusercontent.com/other/abc",
            true
        ));
        assert!(!is_allowed_known_redirect_uri(
            "https://oauth-redirect.googleusercontent.com:8443/r/abc",
            true
        ));
        assert!(!is_allowed_known_redirect_uri(
            "https://user@vertexaisearch.cloud.google.com/oauth-redirect",
            true
        ));
        assert!(!is_allowed_known_redirect_uri(
            "https://oauth-redirect-evil.googleusercontent.com/r/abc",
            true
        ));
        assert!(!is_allowed_known_redirect_uri(
            "https://oauth-redirect-sandbox.googleusercontent.com/r/",
            true
        ));
        assert!(!is_allowed_known_redirect_uri(
            "https://oauth-redirect-test.googleusercontent.com/other/abc",
            true
        ));
    }

    #[test]
    fn trusted_cimd_urls_cover_claude_muse_opencode_and_vscode() {
        assert!(is_trusted_cimd_url(
            "https://claude.ai/api/oauth/mcp-oauth-client-metadata"
        ));
        assert!(is_trusted_cimd_url("https://muse.ai/poppy/agent.json"));
        assert!(is_trusted_cimd_url("https://muse.ai/oauth/client.json"));
        assert!(is_trusted_cimd_url(
            "https://agent.meta.ai/oauth/client.json"
        ));
        assert!(is_trusted_cimd_url(
            "https://platform.muse.ai/oauth/client-metadata.json"
        ));
        assert!(is_trusted_cimd_url(
            "https://opencode.ai/oauth/opencode/client.json"
        ));
        assert!(is_trusted_cimd_url(
            "https://vscode.dev/oauth/client-metadata.json"
        ));
        assert!(is_trusted_cimd_url(
            "https://insiders.vscode.dev/oauth/client-metadata.json"
        ));
        assert_eq!(
            default_cimd_client_name("https://opencode.ai/oauth/opencode/client.json"),
            "OpenCode"
        );
        assert_eq!(
            default_cimd_client_name("https://vscode.dev/oauth/client-metadata.json"),
            "Visual Studio Code"
        );
        assert_eq!(
            default_cimd_client_name("https://insiders.vscode.dev/oauth/client-metadata.json"),
            "Visual Studio Code"
        );
        assert_eq!(
            default_cimd_client_name("https://muse.ai/poppy/agent.json"),
            "Meta Muse"
        );
        assert_eq!(
            default_cimd_client_name("https://claude.ai/api/oauth/mcp-oauth-client-metadata"),
            "Claude"
        );
        assert_eq!(
            canonical_cimd_fetch_url("https://agent.meta.ai/oauth/client.json"),
            "https://muse.ai/oauth/client.json"
        );
        assert!(!is_trusted_cimd_url("https://muse.ai/poppy/agent.json?x=1"));
        assert!(!is_trusted_cimd_url(
            "https://muse.ai/poppy/agent.json#frag"
        ));
        assert!(!is_trusted_cimd_url(
            "https://user@muse.ai/poppy/agent.json"
        ));
        assert!(!is_trusted_cimd_url("https://:pw@muse.ai/poppy/agent.json"));
        assert!(!is_trusted_cimd_url("https://opencode.ai/oauth/other.json"));
        assert!(!is_trusted_cimd_url(
            "https://vscode.dev:8443/oauth/client-metadata.json"
        ));
        assert!(!is_trusted_cimd_url(
            "https://evil.example/oauth/client.json"
        ));
    }

    #[test]
    fn redirect_uri_matching_allows_rfc8252_loopback_ports() {
        assert!(redirect_uri_matches_registered(
            "http://127.0.0.1/callback",
            "http://127.0.0.1:41234/callback"
        ));
        assert!(redirect_uri_matches_registered(
            "http://127.0.0.1:33418/",
            "http://127.0.0.1:50123/"
        ));
        assert!(redirect_uri_matches_registered(
            "http://localhost/callback",
            "http://localhost:8787/callback"
        ));
        assert!(redirect_uri_matches_registered(
            "http://[::1]/callback",
            "http://[::1]:9876/callback"
        ));
        assert!(redirect_uri_matches_registered(
            "https://vscode.dev/redirect",
            "https://vscode.dev/redirect"
        ));
        assert!(!redirect_uri_matches_registered(
            "http://127.0.0.1/callback",
            "http://127.0.0.1:41234/other"
        ));
        assert!(!redirect_uri_matches_registered(
            "http://127.0.0.1/callback",
            "http://localhost:41234/callback"
        ));
        assert!(!redirect_uri_matches_registered(
            "http://127.0.0.1/callback",
            "http://127.0.0.1:41234/callback?evil=1"
        ));
        assert!(!redirect_uri_matches_registered(
            "http://127.0.0.1/callback",
            "http://127.0.0.1:41234/callback#frag"
        ));
        assert!(!redirect_uri_matches_registered(
            "https://vscode.dev/redirect",
            "https://vscode.dev:8443/redirect"
        ));
    }

    #[test]
    fn same_origin_https_url_enforces_scheme_host_and_port() {
        assert!(is_same_origin_https_url(
            "https://muse.ai/poppy/agent.json",
            "https://muse.ai/poppy/jwks.json"
        ));
        assert!(is_same_origin_https_url(
            "https://muse.ai/poppy/agent.json",
            "https://MUSE.AI:443/poppy/jwks.json"
        ));
        assert!(!is_same_origin_https_url(
            "http://muse.ai/poppy/agent.json",
            "https://muse.ai/poppy/jwks.json"
        ));
        assert!(!is_same_origin_https_url(
            "https://muse.ai/poppy/agent.json",
            "http://muse.ai/poppy/jwks.json"
        ));
        assert!(!is_same_origin_https_url(
            "https://muse.ai/poppy/agent.json",
            "https://muse.ai/poppy/jwks.json#frag"
        ));
        assert!(!is_same_origin_https_url(
            "https://muse.ai/poppy/agent.json",
            "https://sub.muse.ai/poppy/jwks.json"
        ));
        assert!(!is_same_origin_https_url(
            "https://muse.ai/poppy/agent.json",
            "https://evil.example/poppy/jwks.json"
        ));
        assert!(!is_same_origin_https_url(
            "https://muse.ai/poppy/agent.json",
            "https://muse.ai:8443/poppy/jwks.json"
        ));
        assert!(!is_same_origin_https_url(
            "https://muse.ai/poppy/agent.json",
            "https://user@muse.ai/poppy/jwks.json"
        ));
        assert!(!is_same_origin_https_url(
            "https://muse.ai/poppy/agent.json",
            "https://:pw@muse.ai/poppy/jwks.json"
        ));
    }

    #[test]
    fn discovery_builders_emit_expected_endpoints() {
        let domain_prm = protected_resource_metadata("https://initme.com/", "", &["memory:read"]);
        assert_eq!(domain_prm["resource"], json!("https://initme.com"));

        let prm = protected_resource_metadata("https://initme.com/", "/mcp", &["memory:read"]);
        assert_eq!(prm["resource"], json!("https://initme.com/mcp"));

        let asm = authorization_server_metadata("https://initme.com", &["memory:read"], true, true);
        assert_eq!(
            asm["registration_endpoint"],
            json!("https://initme.com/oauth/register")
        );
        assert_eq!(
            asm["revocation_endpoint"],
            json!("https://initme.com/oauth/revoke")
        );
        assert_eq!(
            asm["protected_resources"],
            json!(["https://initme.com", "https://initme.com/mcp"])
        );
        assert_eq!(
            asm["authorization_response_iss_parameter_supported"],
            json!(true)
        );
        assert_eq!(asm["client_id_metadata_document_supported"], json!(true));
        assert_eq!(
            asm["token_endpoint_auth_methods_supported"],
            json!(["none", "private_key_jwt"])
        );
        assert_eq!(
            asm["token_endpoint_auth_signing_alg_values_supported"],
            json!(["ES256", "PS384"])
        );

        let asm_public =
            authorization_server_metadata("https://initme.com", &["memory:read"], true, false);
        assert_eq!(
            asm_public["token_endpoint_auth_methods_supported"],
            json!(["none"])
        );
        assert!(
            asm_public
                .get("token_endpoint_auth_signing_alg_values_supported")
                .is_none()
        );

        let poppy = poppy_metadata(
            "InitMe",
            "https://initme.com",
            &[("memory:read", "Read saved memories", "none")],
        );
        assert_eq!(poppy["protocol_version"], json!("1.0"));
        assert_eq!(poppy["apis"][0]["url"], json!("https://initme.com/mcp"));
        assert_eq!(poppy["organization"]["domain"], json!("initme.com"));
        assert_eq!(poppy["auth"]["issuer"], json!("https://initme.com"));
        assert_eq!(
            poppy["auth"]["scopes"],
            json!({ "memory:read": "Read saved memories" })
        );
        assert_eq!(
            poppy["auth"]["scope_hints"],
            json!({ "memory:read": { "changes": "none", "personal_data": true } })
        );
        assert!(poppy.get("web").is_none());

        let poppy_port = poppy_metadata(
            "InitMe",
            "https://initme.com:8443",
            &[("memory:read", "Read saved memories", "none")],
        );
        assert_eq!(
            poppy_port["organization"]["domain"],
            json!("initme.com:8443")
        );

        let text = llms_txt("InitMe", "https://initme.com", &["memory:read"], true);
        assert!(text.contains("https://initme.com/mcp"));
    }
}
