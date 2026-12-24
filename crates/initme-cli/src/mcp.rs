use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{any_service, get, post};
use axum::{Json, Router};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig};
use rmcp::service::{RequestContext, RoleServer, ServiceExt};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::auth::{
    AuthStore, CallerIdentity, authorization_server_metadata, domain_protected_resource_metadata,
    llms_txt, mcp_server_card, oauth_authorize_get, oauth_authorize_post, oauth_register,
    oauth_revoke, oauth_token, poppy_metadata, protected_resource_metadata, require_bearer,
};
use crate::index::BrainIndex;

const OAUTH_MAX_BODY_BYTES: usize = 64 * 1024;
const MCP_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone)]
pub struct BrainServer {
    index: Arc<BrainIndex>,
    tool_router: ToolRouter<Self>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchArgs {
    /// Keywords to search. Omit or leave empty to view index.md and recent files.
    pub query: Option<String>,
    /// Optional relative path prefix filter, e.g. "wiki/concepts/" or "inbox/".
    pub path_prefix: Option<String>,
    /// Optional tag filter (with or without leading `#`), e.g. "architecture" or "#project/braind".
    pub tag: Option<String>,
    /// Maximum number of results (1-25, default 10).
    pub limit: Option<usize>,
    /// When true, includes the top hit's Markdown content (up to 8 KiB) for 1-round-trip recall.
    pub include_top_content: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadArgs {
    /// Vault-relative path (e.g. "wiki/concepts/brain-sync.md"), slug (e.g. "brain-sync"), or wikilink ("[[brain-sync]]").
    pub path_or_slug: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CaptureArgs {
    /// Short descriptive title for the capture.
    pub title: String,
    /// Markdown body to save into the inbox. Never include secrets or credentials.
    pub content: String,
    /// Optional tags to attach in YAML frontmatter.
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WriteArgs {
    /// Vault-relative .md path (e.g. "wiki/concepts/my-topic.md").
    pub path: String,
    /// Complete Markdown content to write atomically. Never include secrets or credentials.
    pub content: String,
    /// Required when overwriting an existing file (pass the sha256 returned by `read`). Omit when creating a new file.
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EditArgs {
    /// Vault-relative .md path of the existing page to edit.
    pub path: String,
    /// Current sha256 returned by `read` (prevents clobbering concurrent edits).
    pub expected_sha256: String,
    /// Exact text snippet to replace (must match uniquely in the page).
    pub old_text: String,
    /// Replacement text. Never include secrets or credentials.
    pub new_text: String,
}

#[tool_router]
impl BrainServer {
    pub fn new(index: Arc<BrainIndex>) -> Self {
        let mut tool_router = Self::tool_router();
        if index.vault().is_read_only() {
            tool_router.remove_route("capture");
            tool_router.remove_route("write");
            tool_router.remove_route("edit");
        }
        Self { index, tool_router }
    }

    #[tool(
        description = "Search the Markdown memory using BM25 full-text search plus 1-hop [[wikilink]] graph neighbors. Call with no query to get index.md and recent pages; pass include_top_content=true to get the top hit's content in one call.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn search(
        &self,
        Parameters(args): Parameters<SearchArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let index = Arc::clone(&self.index);
        let limit = args.limit.unwrap_or(10);
        let include_top = args.include_top_content.unwrap_or(false);
        let res = tokio::task::spawn_blocking(move || {
            index.search(
                args.query.as_deref(),
                args.path_prefix.as_deref(),
                args.tag.as_deref(),
                limit,
                include_top,
            )
        })
        .await
        .map_err(|e| rmcp::ErrorData::internal_error(format!("task failed: {e}"), None))?;

        match res {
            Ok(output) => json_tool_result(&output),
            Err(err) => Ok(CallToolResult::error(vec![ContentBlock::text(
                err.to_string(),
            )])),
        }
    }

    #[tool(
        description = "Read a Markdown page by relative path, slug, or [[wikilink]]. Returns full content, sha256 (needed to safely overwrite via `write`), outbound [[wikilinks]], and backlinks.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn read(
        &self,
        Parameters(args): Parameters<ReadArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let index = Arc::clone(&self.index);
        let res = tokio::task::spawn_blocking(move || index.read_page(&args.path_or_slug))
            .await
            .map_err(|e| rmcp::ErrorData::internal_error(format!("task failed: {e}"), None))?;

        match res {
            Ok(page) => json_tool_result(&page),
            Err(err) => Ok(CallToolResult::error(vec![ContentBlock::text(
                err.to_string(),
            )])),
        }
    }

    #[tool(
        description = "Save a new note into the inbox as a dated Markdown file with frontmatter. Append-only and conflict-free; blocks secrets automatically.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn capture(
        &self,
        Parameters(args): Parameters<CaptureArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let source = caller_label(&ctx);
        let source_log = source.clone();
        let tags = args.tags.unwrap_or_default();
        let index = Arc::clone(&self.index);

        let res = tokio::task::spawn_blocking(move || {
            let written = index
                .vault()
                .capture(&args.title, &args.content, &tags, &source)?;
            if let Err(err) = index.upsert_single(&written.path, &written.content) {
                tracing::warn!(error = %err, "incremental index update failed after capture");
            }
            Ok::<_, crate::vault::VaultError>(written)
        })
        .await
        .map_err(|e| rmcp::ErrorData::internal_error(format!("task failed: {e}"), None))?;

        match res {
            Ok(written) => {
                tracing::info!(
                    caller = %source_log,
                    bytes = written.bytes,
                    "memory capture saved"
                );
                json_tool_result(&serde_json::json!({
                    "path": written.path,
                    "sha256": written.sha256,
                    "created": written.created,
                    "bytes": written.bytes,
                }))
            }
            Err(err) => {
                tracing::warn!(caller = %source_log, reason = %err, "memory capture rejected");
                Ok(CallToolResult::error(vec![ContentBlock::text(
                    err.to_string(),
                )]))
            }
        }
    }

    #[tool(
        description = "Create or atomically update a Markdown page in the vault. Overwriting an existing page requires expected_sha256 from `read` to prevent clobbering concurrent edits. Never deletes files; blocks secrets.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn write(
        &self,
        Parameters(args): Parameters<WriteArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let source_log = caller_label(&ctx);
        let index = Arc::clone(&self.index);
        let res = tokio::task::spawn_blocking(move || {
            let written = index.vault().write_markdown(
                &args.path,
                &args.content,
                args.expected_sha256.as_deref(),
            )?;
            if let Err(err) = index.upsert_single(&written.path, &written.content) {
                tracing::warn!(error = %err, "incremental index update failed after write");
            }
            Ok::<_, crate::vault::VaultError>(written)
        })
        .await
        .map_err(|e| rmcp::ErrorData::internal_error(format!("task failed: {e}"), None))?;

        match res {
            Ok(written) => {
                tracing::info!(
                    caller = %source_log,
                    created = written.created,
                    bytes = written.bytes,
                    "memory page written"
                );
                json_tool_result(&serde_json::json!({
                    "path": written.path,
                    "sha256": written.sha256,
                    "created": written.created,
                    "bytes": written.bytes,
                }))
            }
            Err(err) => {
                tracing::warn!(
                    caller = %source_log,
                    reason = %err,
                    "memory write rejected"
                );
                Ok(CallToolResult::error(vec![ContentBlock::text(
                    err.to_string(),
                )]))
            }
        }
    }

    #[tool(
        description = "Surgically edit an existing Markdown page by replacing one exact unique `old_text` snippet with `new_text`. Requires `expected_sha256` from `read`. Preferred over `write` for partial updates; blocks secrets.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn edit(
        &self,
        Parameters(args): Parameters<EditArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let source_log = caller_label(&ctx);
        let index = Arc::clone(&self.index);
        let res = tokio::task::spawn_blocking(move || {
            let written = index.vault().edit_markdown(
                &args.path,
                &args.expected_sha256,
                &args.old_text,
                &args.new_text,
            )?;
            if let Err(err) = index.upsert_single(&written.path, &written.content) {
                tracing::warn!(error = %err, "incremental index update failed after edit");
            }
            Ok::<_, crate::vault::VaultError>(written)
        })
        .await
        .map_err(|e| rmcp::ErrorData::internal_error(format!("task failed: {e}"), None))?;

        match res {
            Ok(written) => {
                tracing::info!(
                    caller = %source_log,
                    bytes = written.bytes,
                    "memory page edited"
                );
                json_tool_result(&serde_json::json!({
                    "path": written.path,
                    "sha256": written.sha256,
                    "bytes": written.bytes,
                }))
            }
            Err(err) => {
                tracing::warn!(
                    caller = %source_log,
                    reason = %err,
                    "memory edit rejected"
                );
                Ok(CallToolResult::error(vec![ContentBlock::text(
                    err.to_string(),
                )]))
            }
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for BrainServer {
    fn get_info(&self) -> ServerConfig {
        let instructions = self.index.vault().load_instructions();
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("initme", env!("CARGO_PKG_VERSION")))
            .with_instructions(instructions)
    }

    fn list_tools(
        &self,
        request: Option<rmcp::model::PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<rmcp::model::ListToolsResult, rmcp::ErrorData>>
    + Send
    + '_ {
        let result = rmcp::handler::server::common::reject_cursor(request.as_ref()).map(|()| {
            let supports_cache_hints = context
                .protocol_version()
                .is_some_and(|version| version >= rmcp::model::ProtocolVersion::V_2026_07_28);
            rmcp::model::ListToolsResult {
                result_type: Some(rmcp::model::ResultType::COMPLETE),
                tools: self.tool_router.list_all(),
                meta: None,
                next_cursor: None,
                ttl_ms: supports_cache_hints.then_some(0),
                cache_scope: supports_cache_hints.then_some(rmcp::model::CacheScope::Public),
            }
        });
        std::future::ready(result)
    }
}

fn caller_label(ctx: &RequestContext<RoleServer>) -> String {
    ctx.extensions
        .get::<http::request::Parts>()
        .and_then(|parts| parts.extensions.get::<CallerIdentity>())
        .map_or_else(|| "stdio".to_string(), |id| id.label.clone())
}

fn json_tool_result<T: serde::Serialize>(val: &T) -> Result<CallToolResult, rmcp::ErrorData> {
    let text = serde_json::to_string_pretty(val)
        .map_err(|e| rmcp::ErrorData::internal_error(format!("json encode failed: {e}"), None))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

pub fn build_router(
    index: &Arc<BrainIndex>,
    auth: AuthStore,
    cancel_token: CancellationToken,
) -> Router {
    let mut allowed_hosts = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    if let Ok(url) = Url::parse(auth.public_url())
        && let Some(host) = url.host_str()
    {
        if !allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
            allowed_hosts.push(host.to_string());
        }
        if let Some(port) = url.port() {
            allowed_hosts.push(format!("{host}:{port}"));
        }
    }

    let mut mcp_cfg = StreamableHttpServerConfig::default().with_allowed_hosts(allowed_hosts);
    mcp_cfg.legacy_session_mode = false;
    mcp_cfg.json_response = true;
    mcp_cfg.max_request_body_bytes = MCP_MAX_BODY_BYTES;
    mcp_cfg.cancellation_token = cancel_token;

    let factory_index = Arc::clone(index);
    let mcp_service = StreamableHttpService::new(
        move || Ok(BrainServer::new(Arc::clone(&factory_index))),
        Arc::new(NeverSessionManager::default()),
        mcp_cfg,
    );

    let protected_mcp = Router::new()
        .route("/mcp", any_service(mcp_service))
        .route_layer(middleware::from_fn_with_state(auth.clone(), require_bearer));

    let oauth_routes = Router::new()
        .route("/oauth/register", post(oauth_register))
        .route(
            "/oauth/authorize",
            get(oauth_authorize_get).post(oauth_authorize_post),
        )
        .route("/oauth/token", post(oauth_token))
        .route("/oauth/revoke", post(oauth_revoke))
        .layer(DefaultBodyLimit::max(OAUTH_MAX_BODY_BYTES))
        .with_state(auth.clone());

    let root_auth = auth.clone();

    Router::new()
        .route(
            "/",
            get(move || {
                let base = root_auth.public_url().to_string();
                async move {
                    Json(serde_json::json!({
                        "name": "initme",
                        "mcp_endpoint": format!("{base}/mcp"),
                        "oauth_resource_metadata": format!("{base}/.well-known/oauth-protected-resource/mcp"),
                    }))
                }
            }),
        )
        .route("/healthz", get(|| async { Json(serde_json::json!({"status": "ok"})) }))
        .route(
            "/.well-known/oauth-protected-resource",
            get(domain_protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route(
            "/.well-known/openid-configuration",
            get(authorization_server_metadata),
        )
        .route("/.well-known/poppy.json", get(poppy_metadata))
        .route("/.well-known/mcp.json", get(mcp_server_card))
        .route("/.well-known/mcp/server-card.json", get(mcp_server_card))
        .route("/llms.txt", get(llms_txt))
        .with_state(auth)
        .merge(oauth_routes)
        .merge(protected_mcp)
}

pub async fn serve_stdio(index: Arc<BrainIndex>) -> Result<(), Box<dyn std::error::Error>> {
    let server = BrainServer::new(index);
    let running = server.serve(rmcp::transport::stdio()).await?;
    running.waiting().await?;
    Ok(())
}
