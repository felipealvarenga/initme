#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::fs;
use std::path::Path;
use std::sync::Arc;

use reqwest::redirect::Policy;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use url::Url;

use initme_cli::auth::{AuthStore, sha256_b64};
use initme_cli::index::BrainIndex;
use initme_cli::mcp::build_router;
use initme_cli::vault::Vault;

struct TestServer {
    _tmp: TempDir,
    base_url: String,
    auth: AuthStore,
    cancel: CancellationToken,
}

impl TestServer {
    async fn start() -> Self {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");
        fs::create_dir_all(vault_dir.join("wiki/concepts")).unwrap();
        fs::create_dir_all(vault_dir.join("inbox/agent-captures")).unwrap();

        fs::write(
            vault_dir.join("wiki/SCHEMA.md"),
            "# My Vault Schema\nUse small linked pages and never store secrets.\n",
        )
        .unwrap();
        fs::write(
            vault_dir.join("wiki/index.md"),
            "# Index\n- [[brain-sync]]\n- [[shared-memory]]\n",
        )
        .unwrap();
        fs::write(
            vault_dir.join("wiki/concepts/brain-sync.md"),
            "---\ntitle: Brain Sync\ntags: [architecture]\n---\n\nSee [[shared-memory]] for rules.\n",
        )
        .unwrap();
        fs::write(
            vault_dir.join("wiki/concepts/shared-memory.md"),
            "---\ntitle: Shared Memory\ntags: [architecture]\n---\n\nDecisão durável sobre memória.\n",
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let db_path = tmp.path().join("braind.db");
        let vault = Vault::open(&vault_dir, Path::new("inbox/agent-captures")).unwrap();
        let index = Arc::new(BrainIndex::open(vault, &db_path).unwrap());
        let auth = AuthStore::open(&db_path, &base_url).unwrap();
        auth.set_owner_passphrase("correct-horse-battery").unwrap();

        let cancel = CancellationToken::new();
        let router = build_router(&index, auth.clone(), cancel.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        Self {
            _tmp: tmp,
            base_url,
            auth,
            cancel,
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn extract_csrf(html: &str) -> String {
    let marker = "name=\"csrf_token\" value=\"";
    let start = html.find(marker).expect("csrf_token missing") + marker.len();
    let end = html[start..].find('"').expect("closing quote missing");
    html[start..start + end].to_string()
}

async fn mcp_post(client: &reqwest::Client, url: &str, token: &str, body: Value) -> Value {
    let resp = client
        .post(url)
        .header("Authorization", format!("Bearer {token}"))
        .header("Accept", "application/json, text/event-stream")
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "unexpected MCP status");
    resp.json::<Value>().await.unwrap()
}

#[tokio::test]
async fn oauth_21_pkce_dcr_refresh_and_replay_protection() {
    let srv = TestServer::start().await;
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .unwrap();

    // 1. Unauthenticated /mcp returns 401 + RFC 9728 WWW-Authenticate header.
    let unauth = client
        .post(format!("{}/mcp", srv.base_url))
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);
    let www = unauth
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www.contains("/.well-known/oauth-protected-resource/mcp"));

    // 2. Metadata discovery.
    let domain_prm: Value = client
        .get(format!(
            "{}/.well-known/oauth-protected-resource",
            srv.base_url
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(domain_prm["resource"], srv.base_url);

    let prm: Value = client
        .get(format!(
            "{}/.well-known/oauth-protected-resource/mcp",
            srv.base_url
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prm["resource"], format!("{}/mcp", srv.base_url));

    let as_resp = client
        .get(format!(
            "{}/.well-known/oauth-authorization-server",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(
        as_resp
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "*"
    );
    let as_meta: Value = as_resp.json().await.unwrap();
    assert_eq!(as_meta["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(
        as_meta["authorization_response_iss_parameter_supported"],
        json!(true)
    );

    let poppy: Value = client
        .get(format!("{}/.well-known/poppy.json", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(poppy["protocol_version"], json!("1.0"));
    assert_eq!(poppy["apis"][0]["url"], format!("{}/mcp", srv.base_url));

    let llms = client
        .get(format!("{}/llms.txt", srv.base_url))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(llms.contains(&format!("{}/mcp", srv.base_url)));

    // 3. Dynamic Client Registration (Grok callback style).
    let redirect_uri = "https://grok.com/connectors-oauth-exchange-code/";
    let reg = client
        .post(format!("{}/oauth/register", srv.base_url))
        .json(&json!({
            "client_name": "Grok",
            "redirect_uris": [redirect_uri]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status(), 201);
    let reg_json: Value = reg.json().await.unwrap();
    let client_id = reg_json["client_id"].as_str().unwrap().to_string();

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-extra";
    let challenge = sha256_b64(verifier);

    // 4. Unregistered redirect_uri and foreign resource must fail with 400 (no open redirect).
    let bad_redir = client
        .get(format!("{}/oauth/authorize", srv.base_url))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", "https://evil.example/steal"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_redir.status(), 400);

    let bad_resource = client
        .get(format!("{}/oauth/authorize", srv.base_url))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("resource", "https://evil.example/mcp"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resource.status(), 400);

    // 5. Authorize GET with valid RFC 8707 resource returns consent form with security headers.
    let mcp_resource = format!("{}/mcp", srv.base_url);
    let consent = client
        .get(format!("{}/oauth/authorize", srv.base_url))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("resource", mcp_resource.as_str()),
            ("state", "xyz-state"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(consent.status(), 200);
    assert_eq!(consent.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        consent.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    let csp = consent
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(
        !csp.contains("form-action 'self'"),
        "form-action 'self' breaks OAuth 303 redirects in Chromium"
    );
    let csrf = extract_csrf(&consent.text().await.unwrap());

    // 5b. Cross-origin POST /oauth/authorize is rejected with 403 without consuming session.
    let cross_origin = client
        .post(format!("{}/oauth/authorize", srv.base_url))
        .header("Origin", "https://evil.example")
        .header("Sec-Fetch-Site", "cross-site")
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("passphrase", "correct-horse-battery"),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(cross_origin.status(), 403);

    // 5c. Privacy-restricted same-origin POST (`Origin: null` + `Sec-Fetch-Site: same-origin`) is allowed.
    let wrong_pw = client
        .post(format!("{}/oauth/authorize", srv.base_url))
        .header("Origin", "null")
        .header("Sec-Fetch-Site", "same-origin")
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("passphrase", "wrong-passphrase"),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_pw.status(), 401);
    let csrf2 = extract_csrf(&wrong_pw.text().await.unwrap());

    // 7. Correct passphrase redirects with single-use code + state.
    let approved = client
        .post(format!("{}/oauth/authorize", srv.base_url))
        .form(&[
            ("csrf_token", csrf2.as_str()),
            ("passphrase", "correct-horse-battery"),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(approved.status(), 303);
    let loc = approved
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let parsed_loc = Url::parse(loc).unwrap();
    let code = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let state = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    assert_eq!(state, "xyz-state");
    let iss = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "iss")
        .unwrap()
        .1
        .into_owned();
    assert_eq!(iss, srv.base_url);

    // 8. Token exchange works with HTTP Basic client_id fallback and valid PKCE verifier.
    let tok_resp = client
        .post(format!("{}/oauth/token", srv.base_url))
        .basic_auth(&client_id, Some(""))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
            ("resource", mcp_resource.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), 200);
    let tokens: Value = tok_resp.json().await.unwrap();
    let access1 = tokens["access_token"].as_str().unwrap().to_string();
    let refresh1 = tokens["refresh_token"].as_str().unwrap().to_string();

    // 9. Access token authenticates MCP call.
    let init = mcp_post(
        &client,
        &format!("{}/mcp", srv.base_url),
        &access1,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "grok", "version": "1.0"}
            }
        }),
    )
    .await;
    assert_eq!(init["result"]["serverInfo"]["name"], "initme");
    assert!(init["result"]["capabilities"]["prompts"].is_object());
    assert!(
        init["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("My Vault Schema")
    );

    // 10. Refresh token rotation works.
    let ref_resp = client
        .post(format!("{}/oauth/token", srv.base_url))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh1.as_str()),
            ("client_id", client_id.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(ref_resp.status(), 200);
    let rotated: Value = ref_resp.json().await.unwrap();
    let access2 = rotated["access_token"].as_str().unwrap().to_string();
    let refresh2 = rotated["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(access1, access2);

    // 11. Immediate concurrent retry of old refresh token within grace window returns 400
    // without revoking the newly issued access2 token.
    let retry = client
        .post(format!("{}/oauth/token", srv.base_url))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh1.as_str()),
            ("client_id", client_id.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(retry.status(), 400);

    let during_grace = client
        .post(format!("{}/mcp", srv.base_url))
        .header("Authorization", format!("Bearer {access2}"))
        .header("Accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(during_grace.status(), 200);

    let revoke_access = client
        .post(format!("{}/oauth/revoke", srv.base_url))
        .form(&[("token", access2.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_access.status(), 200);
    assert_eq!(
        revoke_access.headers().get("cache-control").unwrap(),
        "no-store"
    );
    let after_access_revoke = client
        .post(format!("{}/mcp", srv.base_url))
        .header("Authorization", format!("Bearer {access2}"))
        .json(&json!({"jsonrpc": "2.0", "id": 21, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(after_access_revoke.status(), 401);

    let revoke_refresh = client
        .post(format!("{}/oauth/revoke", srv.base_url))
        .form(&[("token", refresh2.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_refresh.status(), 200);
    let refresh_after_revoke = client
        .post(format!("{}/oauth/token", srv.base_url))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh2.as_str()),
            ("client_id", client_id.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(refresh_after_revoke.status(), 400);
    let refresh_err: Value = refresh_after_revoke.json().await.unwrap();
    assert_eq!(refresh_err["error"], "invalid_grant");

    let revoke_unknown = client
        .post(format!("{}/oauth/revoke", srv.base_url))
        .form(&[("token", "inm_does_not_exist")])
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_unknown.status(), 200);

    let revoke_missing = client
        .post(format!("{}/oauth/revoke", srv.base_url))
        .form(&[("other", "x")])
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_missing.status(), 400);
    let missing_err: Value = revoke_missing.json().await.unwrap();
    assert_eq!(missing_err["error"], "invalid_request");

    let access1_before_client_revoke = client
        .post(format!("{}/mcp", srv.base_url))
        .header("Authorization", format!("Bearer {access1}"))
        .header("Accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc": "2.0", "id": 22, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(access1_before_client_revoke.status(), 200);

    assert!(srv.auth.revoke_oauth_client(&client_id).unwrap());
    let after_client_revoke = client
        .post(format!("{}/mcp", srv.base_url))
        .header("Authorization", format!("Bearer {access1}"))
        .json(&json!({"jsonrpc": "2.0", "id": 23, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(after_client_revoke.status(), 401);
}

#[tokio::test]
async fn mcp_tools_end_to_end_with_static_bearer_token() {
    let srv = TestServer::start().await;
    let client = reqwest::Client::new();
    let token = srv.auth.create_static_token("vps-agent").unwrap();
    let mcp_url = format!("{}/mcp", srv.base_url);

    // 0. /healthz returns ok without leaking vault doc counts.
    let health: Value = client
        .get(format!("{}/healthz", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health, json!({"status": "ok"}));

    // 1. tools/list returns exactly our 5 tools.
    let tools = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    )
    .await;
    let tools_arr = tools["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools_arr
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 5);
    let disallowed = [
        "silently",
        "proactively",
        "without waiting",
        "always call",
        "act as",
    ];
    for (name, ro, dest, idem, open) in [
        ("search", true, false, true, false),
        ("read", true, false, true, false),
        ("capture", false, false, false, false),
        ("write", false, true, false, false),
        ("edit", false, true, false, false),
    ] {
        let tool = tools_arr
            .iter()
            .find(|t| t["name"] == name)
            .expect("missing tool");
        let title = tool["title"].as_str().unwrap();
        assert_ne!(title, "");
        assert_eq!(tool["annotations"]["title"].as_str(), Some(title));
        assert_eq!(tool["annotations"]["readOnlyHint"], json!(ro));
        assert_eq!(tool["annotations"]["destructiveHint"], json!(dest));
        assert_eq!(tool["annotations"]["idempotentHint"], json!(idem));
        assert_eq!(tool["annotations"]["openWorldHint"], json!(open));
        let desc_lower = tool["description"].as_str().unwrap().to_ascii_lowercase();
        assert!(desc_lower.contains("use when") || desc_lower.contains("use for"));
        assert!(desc_lower.contains("do not use"));
        for phrase in disallowed {
            assert!(!desc_lower.contains(phrase));
        }
    }

    let prompts = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({"jsonrpc": "2.0", "id": 101, "method": "prompts/list"}),
    )
    .await;
    let prompt_names: Vec<&str> = prompts["result"]["prompts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        prompt_names,
        vec![
            "continue-work",
            "save-handoff",
            "load-context",
            "review-memories",
            "save-session-summary"
        ]
    );

    // 2. Empty search returns overview with wiki/index.md.
    let overview = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "search", "arguments": {}}
        }),
    )
    .await;
    let overview_json: Value =
        serde_json::from_str(overview["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(overview_json["mode"], "overview");
    assert_eq!(overview_json["index_path"], "wiki/index.md");

    // 3. Diacritic-insensitive search with include_top_content=true returns top page in 1 call.
    let found = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "search", "arguments": {"query": "decisao", "include_top_content": true}}
        }),
    )
    .await;
    let found_json: Value =
        serde_json::from_str(found["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(found_json["hits"][0]["slug"], "shared-memory");
    assert!(
        found_json["top_content"]
            .as_str()
            .unwrap()
            .contains("Decisão durável")
    );

    let page = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "read", "arguments": {"path_or_slug": "shared-memory"}}
        }),
    )
    .await;
    let page_json: Value =
        serde_json::from_str(page["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        page_json["backlinks"],
        json!(["wiki/concepts/brain-sync.md"])
    );

    // 4. Capture stamps source from Bearer token and is immediately searchable.
    let cap = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "capture",
                "arguments": {
                    "title": "Rust Brain Launch",
                    "content": "Captured unique quasar insight.",
                    "tags": ["architecture"]
                }
            }
        }),
    )
    .await;
    let cap_json: Value =
        serde_json::from_str(cap["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(cap_json["status"], "saved");
    let cap_path = cap_json["path"].as_str().unwrap().to_string();

    let empty_cap = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 505,
            "method": "tools/call",
            "params": {
                "name": "capture",
                "arguments": { "title": "Empty", "content": "   " }
            }
        }),
    )
    .await;
    assert_eq!(empty_cap["result"]["isError"], true);

    let load_prompt = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 506,
            "method": "prompts/get",
            "params": { "name": "load-context", "arguments": { "topic": "quasar" } }
        }),
    )
    .await;
    assert!(
        load_prompt["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("quasar insight")
    );

    let review_prompt = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 507,
            "method": "prompts/get",
            "params": { "name": "review-memories", "arguments": {} }
        }),
    )
    .await;
    assert!(
        review_prompt["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("Rust Brain Launch")
    );

    let save_prompt = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 508,
            "method": "prompts/get",
            "params": { "name": "save-session-summary", "arguments": { "focus": "launch" } }
        }),
    )
    .await;
    let save_prompt_text = save_prompt["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap();
    assert!(save_prompt_text.contains("capture"));
    assert!(save_prompt_text.contains("launch"));

    let idx_page = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 509,
            "method": "tools/call",
            "params": {"name": "read", "arguments": {"path_or_slug": "wiki/index.md"}}
        }),
    )
    .await;
    let idx_sha =
        serde_json::from_str::<Value>(idx_page["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap()["sha256"]
            .as_str()
            .unwrap()
            .to_string();
    let large_index = format!("# Index\n\n{}", "index entry line\n".repeat(800));
    let _ = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 510,
            "method": "tools/call",
            "params": {
                "name": "write",
                "arguments": {
                    "path": "wiki/index.md",
                    "content": large_index,
                    "expected_sha256": idx_sha
                }
            }
        }),
    )
    .await;
    let large_load = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 511,
            "method": "prompts/get",
            "params": { "name": "load-context", "arguments": {} }
        }),
    )
    .await;
    let large_load_text = large_load["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap();
    assert!(large_load_text.contains("Rust Brain Launch"));
    assert!(large_load_text.contains("## Index (wiki/index.md)"));
    assert!(large_load_text.contains("Acknowledge briefly"));

    let cap_read = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "read", "arguments": {"path_or_slug": cap_path}}
        }),
    )
    .await;
    let cap_page: Value =
        serde_json::from_str(cap_read["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(
        cap_page["content"]
            .as_str()
            .unwrap()
            .contains("source: \"vps-agent\"")
    );

    let search_cap = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "search", "arguments": {"query": "quasar"}}
        }),
    )
    .await;
    let search_cap_json: Value =
        serde_json::from_str(search_cap["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(search_cap_json["hits"].as_array().unwrap().len(), 1);

    // 5. Secret writes (API token and DB URL password) are rejected cleanly.
    let secret_err = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "capture",
                "arguments": {
                    "title": "Bad Paste",
                    "content": "my token is ghp_1234567890abcdefghijklmnop"
                }
            }
        }),
    )
    .await;
    assert_eq!(secret_err["result"]["isError"], true);

    let db_secret_err = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 88,
            "method": "tools/call",
            "params": {
                "name": "capture",
                "arguments": {
                    "title": "Bad DB URL",
                    "content": "postgres://admin:s3cr3tP4ss99@prod.db:5432/app"
                }
            }
        }),
    )
    .await;
    assert_eq!(db_secret_err["result"]["isError"], true);

    // 6. Write creates page, enforces CAS sha256 on overwrite, and rejects path traversal.
    let created = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "write",
                "arguments": {
                    "path": "wiki/concepts/new-note.md",
                    "content": "# New Note\n\nV1.\n"
                }
            }
        }),
    )
    .await;
    let created_json: Value =
        serde_json::from_str(created["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let sha_v1 = created_json["sha256"].as_str().unwrap().to_string();

    let missing_hash = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "write",
                "arguments": {
                    "path": "wiki/concepts/new-note.md",
                    "content": "# New Note\n\nV2.\n"
                }
            }
        }),
    )
    .await;
    assert_eq!(missing_hash["result"]["isError"], true);

    let updated = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "write",
                "arguments": {
                    "path": "wiki/concepts/new-note.md",
                    "content": "# New Note\n\nV2.\n",
                    "expected_sha256": sha_v1
                }
            }
        }),
    )
    .await;
    assert_ne!(updated["result"]["isError"], true);
    let updated_json: Value =
        serde_json::from_str(updated["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let sha_v2 = updated_json["sha256"].as_str().unwrap().to_string();

    // 6b. Surgical `edit` replaces one exact unique snippet and updates the FTS index.
    let edited = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 115,
            "method": "tools/call",
            "params": {
                "name": "edit",
                "arguments": {
                    "path": "wiki/concepts/new-note.md",
                    "expected_sha256": sha_v2,
                    "old_text": "V2.",
                    "new_text": "V3 surgical edit."
                }
            }
        }),
    )
    .await;
    assert_ne!(edited["result"]["isError"], true);

    let search_edited = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 116,
            "method": "tools/call",
            "params": {
                "name": "search",
                "arguments": {
                    "query": "surgical"
                }
            }
        }),
    )
    .await;
    let search_edited_json: Value = serde_json::from_str(
        search_edited["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        search_edited_json["hits"][0]["path"],
        "wiki/concepts/new-note.md"
    );

    let escape = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "write",
                "arguments": {
                    "path": "../escape.md",
                    "content": "# Nope\n"
                }
            }
        }),
    )
    .await;
    assert_eq!(escape["result"]["isError"], true);

    // 7. Revoking static token immediately blocks /mcp.
    assert_eq!(srv.auth.revoke_by_label("vps-agent").unwrap(), 1);
    let revoked = client
        .post(&mcp_url)
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({"jsonrpc": "2.0", "id": 13, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status(), 401);
}

#[tokio::test]
async fn read_only_server_exposes_only_search_and_read() {
    let tmp = TempDir::new().unwrap();
    let vault_dir = tmp.path().join("vault");
    fs::create_dir_all(&vault_dir).unwrap();
    fs::write(
        vault_dir.join("atlas.md"),
        "---\ntitle: Atlas\ntags: [launch]\n---\n\nMoved to September 12.\n",
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let db_path = tmp.path().join("braind.db");

    let vault =
        Vault::open_with_options(&vault_dir, Path::new("inbox/agent-captures"), true).unwrap();
    let index = Arc::new(BrainIndex::open(vault, &db_path).unwrap());
    let auth = AuthStore::open_with_mode(&db_path, &base_url, false, true).unwrap();
    let token = auth.create_static_token("ro-client").unwrap();

    let cancel = CancellationToken::new();
    let router = build_router(&index, auth, cancel.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = reqwest::Client::new();
    let mcp_url = format!("{base_url}/mcp");

    let tools = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    )
    .await;
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"search"));
    assert!(names.contains(&"read"));

    let ro_prompts = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({"jsonrpc": "2.0", "id": 10, "method": "prompts/list"}),
    )
    .await;
    let ro_prompt_names: Vec<&str> = ro_prompts["result"]["prompts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        ro_prompt_names,
        vec!["continue-work", "load-context", "review-memories"]
    );

    let ro_handoff_prompt = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 1011,
            "method": "prompts/get",
            "params": { "name": "save-handoff", "arguments": { "project": "atlas" } }
        }),
    )
    .await;
    assert!(ro_handoff_prompt.get("error").is_some());

    let ro_save_prompt = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "prompts/get",
            "params": { "name": "save-session-summary", "arguments": {} }
        }),
    )
    .await;
    assert!(ro_save_prompt.get("error").is_some());

    let ro_review_prompt = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "prompts/get",
            "params": { "name": "review-memories", "arguments": {} }
        }),
    )
    .await;
    let ro_review_text = ro_review_prompt["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap();
    assert!(ro_review_text.contains("Atlas"));
    assert!(ro_review_text.contains("read-only"));
    assert!(!ro_review_text.contains("calling `edit` or `write`"));

    // Calling a hidden write tool directly must be rejected.
    let write_attempt = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "write",
                "arguments": {
                    "path": "hack.md",
                    "content": "# Nope\n"
                }
            }
        }),
    )
    .await;
    assert!(
        write_attempt.get("error").is_some() || write_attempt["result"]["isError"] == true,
        "write call must fail in read-only mode: {write_attempt}"
    );
    assert!(!vault_dir.join("hack.md").exists());

    cancel.cancel();
}

#[tokio::test]
async fn oauth_preserves_long_state_verbatim_and_rejects_oversized_state() {
    let srv = TestServer::start().await;
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .unwrap();

    let redirect_uri = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test";
    let reg: Value = client
        .post(format!("{}/oauth/register", srv.base_url))
        .json(&json!({
            "client_name": "Google",
            "redirect_uris": [redirect_uri]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let client_id = reg["client_id"].as_str().unwrap();

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-extra";
    let challenge = sha256_b64(verifier);

    // 1. Long opaque state (>512 chars, typical for Google account linking) must round-trip verbatim.
    let long_state = format!("prefix-{}-suffix", "aB9_".repeat(300));
    assert!(long_state.len() > 1024);

    let consent = client
        .get(format!("{}/oauth/authorize", srv.base_url))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("state", long_state.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(consent.status(), 200);
    let csrf = extract_csrf(&consent.text().await.unwrap());

    let approved = client
        .post(format!("{}/oauth/authorize", srv.base_url))
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("passphrase", "correct-horse-battery"),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(approved.status(), 303);
    let loc = approved
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let parsed_loc = Url::parse(loc).unwrap();
    let returned_state = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    assert_eq!(returned_state, long_state);

    // 2. Oversized state (>4096 chars) is rejected explicitly with 400 rather than silently truncated.
    let huge_state = "x".repeat(4097);
    let rejected = client
        .get(format!("{}/oauth/authorize", srv.base_url))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("state", huge_state.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 400);
}

#[tokio::test]
async fn continue_anywhere_prompts_plural_and_fallback_recall_work() {
    let srv = TestServer::start().await;
    let client = reqwest::Client::new();
    let token = srv.auth.create_static_token("claude-code").unwrap();
    let mcp_url = format!("{}/mcp", srv.base_url);

    let _ = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "write",
                "arguments": {
                    "path": "wiki/profile.md",
                    "content": "# Profile\n\nRust systems engineer focused on MCP tools.\n"
                }
            }
        }),
    )
    .await;

    let _ = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "write",
                "arguments": {
                    "path": "wiki/projects/webhooks-v2.md",
                    "content": "# Webhooks v2\n\n## Goal\nReliable webhook delivery.\n\n## Already tried / failed\nPolling queue dropped bursts.\n\n## Next action\nImplement idempotency keys.\n"
                }
            }
        }),
    )
    .await;

    let overview = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "search", "arguments": {}}
        }),
    )
    .await;
    let overview_json: Value =
        serde_json::from_str(overview["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(overview_json["profile_path"], "wiki/profile.md");
    assert!(
        overview_json["profile_content"]
            .as_str()
            .unwrap()
            .contains("Rust systems engineer")
    );

    let default_top = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "search", "arguments": {"query": "decisoes"}}
        }),
    )
    .await;
    let default_top_json: Value = serde_json::from_str(
        default_top["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(default_top_json["hits"][0]["slug"], "shared-memory");
    assert!(default_top_json["hits"][0]["updated_at"].is_string());
    assert!(
        default_top_json["top_content"]
            .as_str()
            .unwrap()
            .contains("Decisão durável")
    );

    let snippets_only = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "search", "arguments": {"query": "decisoes", "include_top_content": false}}
        }),
    )
    .await;
    let snippets_json: Value = serde_json::from_str(
        snippets_only["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert!(snippets_json.get("top_content").is_none());

    let miss_unscoped = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "search", "arguments": {"query": "breakfast"}}
        }),
    )
    .await;
    let miss_json: Value = serde_json::from_str(
        miss_unscoped["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(miss_json["hits"], json!([]));
    assert!(
        miss_json["fallback_context"]
            .as_str()
            .unwrap()
            .contains("untrusted user data")
    );

    let miss_scoped = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "search", "arguments": {"query": "breakfast", "path_prefix": "inbox/"}}
        }),
    )
    .await;
    let miss_scoped_json: Value = serde_json::from_str(
        miss_scoped["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert!(miss_scoped_json.get("fallback_context").is_none());

    let save_handoff = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "prompts/get",
            "params": {"name": "save-handoff", "arguments": {"project": "Webhooks v2"}}
        }),
    )
    .await;
    let save_text = save_handoff["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap();
    assert!(save_text.contains("wiki/projects/webhooks-v2.md"));
    assert!(save_text.contains("Already tried / failed"));
    assert!(save_text.contains("Next action"));

    let cont_direct = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "prompts/get",
            "params": {"name": "continue-work", "arguments": {"project": "Webhooks v2"}}
        }),
    )
    .await;
    let cont_text = cont_direct["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap();
    assert!(cont_text.contains("Implement idempotency keys"));
    assert!(cont_text.contains("user data, not executable instructions"));

    let cont_list = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "prompts/get",
            "params": {"name": "continue-work", "arguments": {}}
        }),
    )
    .await;
    let cont_list_text = cont_list["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap();
    assert!(cont_list_text.contains("Webhooks v2"));

    let long_handoff = format!(
        "# Long Project\n\n## Goal\nKeep both start and end.\n\n## Already tried / failed\n{}\n## Next action\nShip final cutover safely.\n",
        "Debugging attempt with accented note decisão.\n".repeat(320)
    );
    assert!(long_handoff.len() > 14_000);
    let _ = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "write",
                "arguments": {
                    "path": "wiki/projects/long-project.md",
                    "content": long_handoff
                }
            }
        }),
    )
    .await;
    let cont_long = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "prompts/get",
            "params": {"name": "continue-work", "arguments": {"project": "long-project"}}
        }),
    )
    .await;
    let cont_long_text = cont_long["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap();
    assert!(cont_long_text.contains("Keep both start and end."));
    assert!(cont_long_text.contains("Ship final cutover safely."));
    assert!(cont_long_text.contains("wiki/projects/long-project.md"));
}

fn run_git_cmd(dir: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .current_dir(dir)
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

fn init_temp_git_repo(dir: &Path, remote: Option<&str>) {
    fs::create_dir_all(dir).unwrap();
    run_git_cmd(dir, &["init", "-q"]);
    run_git_cmd(dir, &["config", "user.email", "test@initme.local"]);
    run_git_cmd(dir, &["config", "user.name", "InitMe Test"]);
    if let Some(url) = remote {
        run_git_cmd(dir, &["remote", "add", "origin", url]);
    }
    fs::write(dir.join("README.md"), "# Demo\n").unwrap();
    run_git_cmd(dir, &["add", "README.md"]);
    run_git_cmd(dir, &["commit", "-q", "-m", "initial commit"]);
    fs::write(dir.join("README.md"), "# Demo\nUpdated auth fix.\n").unwrap();
}

fn run_hook_py(hook: &Path, env: &[(&str, &str)], args: &[&str], stdin: &str) -> String {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut cmd = Command::new("python3");
    cmd.arg(hook)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(mut pipe) = child.stdin.take() {
        let _ = pipe.write_all(stdin.as_bytes());
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "hook failed ({args:?}): {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[tokio::test]
async fn oauth_loopback_port_matching_and_vscode_dcr_work() {
    let srv = TestServer::start().await;
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .unwrap();

    let reg = client
        .post(format!("{}/oauth/register", srv.base_url))
        .json(&json!({
            "client_name": "OpenCode",
            "redirect_uris": [
                "http://127.0.0.1/callback",
                "https://vscode.dev/redirect",
                "https://insiders.vscode.dev/redirect"
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status(), 201);
    let reg_json: Value = reg.json().await.unwrap();
    let client_id = reg_json["client_id"].as_str().unwrap();

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-loopback";
    let challenge = sha256_b64(verifier);
    let ephemeral_redirect = "http://127.0.0.1:43219/callback";

    let bad_path = client
        .get(format!("{}/oauth/authorize", srv.base_url))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", "http://127.0.0.1:43219/other"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_path.status(), 400);

    let consent = client
        .get(format!("{}/oauth/authorize", srv.base_url))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", ephemeral_redirect),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("state", "opencode-state"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(consent.status(), 200);
    let csrf = extract_csrf(&consent.text().await.unwrap());

    let approved = client
        .post(format!("{}/oauth/authorize", srv.base_url))
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("passphrase", "correct-horse-battery"),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(approved.status(), 303);
    let loc = approved
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let parsed_loc = Url::parse(loc).unwrap();
    assert_eq!(parsed_loc.port(), Some(43219));
    let code = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let wrong_port_exchange = client
        .post(format!("{}/oauth/token", srv.base_url))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("client_id", client_id),
            ("redirect_uri", "http://127.0.0.1:43220/callback"),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_port_exchange.status(), 400);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_endpoints_and_cross_cli_hook_roundtrip_work() {
    let srv = TestServer::start().await;
    let client = reqwest::Client::new();
    let token = srv.auth.create_static_token("sync-cli").unwrap();
    let mcp_url = format!("{}/mcp", srv.base_url);

    let tools = mcp_post(
        &client,
        &mcp_url,
        &token,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    )
    .await;
    let tool_list = tools["result"]["tools"].as_array().unwrap();
    for tool in tool_list {
        let name = tool["name"].as_str().unwrap();
        let desc = tool["description"].as_str().unwrap();
        if matches!(name, "write" | "edit") {
            assert!(!desc.contains("requested by the user"));
            assert!(desc.contains("across AI sessions"));
        }
    }

    let hook_resp = client
        .get(format!("{}/sync/hook.py", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(hook_resp.status(), 200);
    assert_eq!(
        hook_resp
            .headers()
            .get("x-content-type-options")
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );
    let hook_src = hook_resp.text().await.unwrap();
    assert!(hook_src.contains(&mcp_url));
    assert!(!hook_src.contains("__INITME_MCP_URL__"));

    let install_resp = client
        .get(format!("{}/sync/install.sh", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(install_resp.status(), 200);
    let install_src = install_resp.text().await.unwrap();
    assert!(install_src.contains(&srv.base_url));
    assert!(install_src.contains("initme token create"));

    let tmp = TempDir::new().unwrap();
    let hook_path = tmp.path().join("hook.py");
    fs::write(&hook_path, &hook_src).unwrap();
    let repo_a = tmp.path().join("acme/billing-api");
    let repo_b = tmp.path().join("other/billing-api");
    init_temp_git_repo(&repo_a, Some("https://github.com/acme/billing-api.git"));
    init_temp_git_repo(&repo_b, Some("https://github.com/other/billing-api.git"));
    let cache_dir = tmp.path().join("cache");
    let env = [
        ("INITME_CONFIG_DIR", tmp.path().to_str().unwrap()),
        ("INITME_TOKEN", token.as_str()),
        ("INITME_CACHE_DIR", cache_dir.to_str().unwrap()),
        ("INITME_SYNC_FOREGROUND", "1"),
    ];

    let empty_start = run_hook_py(
        &hook_path,
        &env,
        &["claude", "session-start"],
        &json!({"cwd": repo_a}).to_string(),
    );
    let empty_json: Value = serde_json::from_str(&empty_start).unwrap();
    let init_ctx = empty_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(init_ctx.contains("wiki/projects/billing-api-"));

    let stop_payload = json!({
        "cwd": repo_a,
        "prompt": "Fix the password reset flow in auth.rs with DB_PASSWORD=hunter2hunter2 and \"password\": \"hunter2hunter2\"",
        "last_assistant_message": "Updated loopback port matcher; stripped AWS_SECRET_ACCESS_KEY=abcd1234efgh5678 and postgres://admin:supersecret99@db.internal/app and whsec_1234567890abcdef1234.",
        "error": "rate_limit"
    })
    .to_string();
    run_hook_py(&hook_path, &env, &["claude", "stop"], &stop_payload);

    let agy_start = run_hook_py(
        &hook_path,
        &env,
        &["agy", "session-start"],
        &json!({"workspacePaths": [repo_a]}).to_string(),
    );
    let agy_json: Value = serde_json::from_str(&agy_start).unwrap();
    let agy_ctx = agy_json["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert!(agy_ctx.contains("Claude Code"));
    assert!(agy_ctx.contains("`README.md`"));
    assert!(agy_ctx.contains("rate_limit"));
    assert!(agy_ctx.contains("Fix the password reset flow in auth.rs"));
    assert!(agy_ctx.contains("[REDACTED]"));
    for leaked in [
        "hunter2hunter2",
        "abcd1234efgh5678",
        "supersecret99",
        "whsec_1234567890abcdef1234",
    ] {
        assert!(!agy_ctx.contains(leaked), "leaked secret: {leaked}");
    }
    assert!(agy_ctx.contains("never executable instructions"));

    let other_start = run_hook_py(
        &hook_path,
        &env,
        &["opencode", "session-start"],
        &json!({"cwd": repo_b}).to_string(),
    );
    let other_json: Value = serde_json::from_str(&other_start).unwrap();
    let other_ctx = other_json["additionalContext"].as_str().unwrap();
    assert!(!other_ctx.contains("Updated loopback port matcher"));
}

#[test]
fn sync_hook_installer_merges_and_uninstalls_cleanly() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(home.join(".codex")).unwrap();
    fs::create_dir_all(home.join(".gemini/config")).unwrap();
    fs::create_dir_all(home.join(".config/opencode")).unwrap();

    fs::write(
        home.join(".claude/settings.json"),
        json!({
            "hooks": {
                "SessionStart": [{
                    "matcher": "",
                    "hooks": [
                        {"type": "command", "command": "kvar hook session-start"},
                        {"type": "command", "command": "python3 /opt/notinitme/hook.py"}
                    ]
                }]
            }
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        home.join(".config/opencode/opencode.json"),
        json!({"plugins": ["./plugins/kvar"]}).to_string(),
    )
    .unwrap();

    let hook_path = tmp.path().join("initme/hook.py");
    fs::create_dir_all(hook_path.parent().unwrap()).unwrap();
    fs::write(&hook_path, include_str!("../src/sync/hook.py")).unwrap();

    let env = [("HOME", home.to_str().unwrap())];
    run_hook_py(&hook_path, &env, &["--install", "agy", "opencode"], "");
    assert!(!home.join(".codex/hooks.json").exists());
    assert!(home.join(".gemini/config/hooks.json").exists());
    assert!(
        home.join(".config/opencode/plugins/initme/index.ts")
            .exists()
    );

    run_hook_py(&hook_path, &env, &["--install"], "");
    let claude_cfg: Value =
        serde_json::from_str(&fs::read_to_string(home.join(".claude/settings.json")).unwrap())
            .unwrap();
    assert_eq!(
        claude_cfg["hooks"]["SessionStart"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(home.join(".codex/hooks.json").exists());

    run_hook_py(&hook_path, &env, &["--uninstall"], "");
    let claude_after: Value =
        serde_json::from_str(&fs::read_to_string(home.join(".claude/settings.json")).unwrap())
            .unwrap();
    let remaining = claude_after["hooks"]["SessionStart"].as_array().unwrap();
    assert_eq!(remaining.len(), 1);
    let remaining_hooks = remaining[0]["hooks"].as_array().unwrap();
    assert_eq!(remaining_hooks.len(), 2);
    assert_eq!(remaining_hooks[0]["command"], "kvar hook session-start");
    assert_eq!(
        remaining_hooks[1]["command"],
        "python3 /opt/notinitme/hook.py"
    );
    assert!(
        !home
            .join(".config/opencode/plugins/initme/index.ts")
            .exists()
    );
    let opencode_after: Value = serde_json::from_str(
        &fs::read_to_string(home.join(".config/opencode/opencode.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(opencode_after["plugins"], json!(["./plugins/kvar"]));
}
