use std::fmt::Write as _;
use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{any_service, get, post};
use axum::{Json, Router};
use rmcp::handler::server::router::prompt::PromptRouter;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResult, ContentBlock, GetPromptRequestParams, GetPromptResponse, GetPromptResult,
    Implementation, ListPromptsResult, PromptMessage, Role, ServerCapabilities, ServerConfig,
};
use rmcp::service::{RequestContext, RoleServer, ServiceExt};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ServerHandler, prompt, prompt_router, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::auth::{
    AuthStore, CallerIdentity, authorization_server_metadata, domain_protected_resource_metadata,
    llms_txt, mcp_server_card, oauth_authorize_get, oauth_authorize_post, oauth_register,
    oauth_revoke, oauth_token, poppy_metadata, protected_resource_metadata, require_bearer,
};
use crate::index::{BrainIndex, RecentDoc, SearchOutput};
use crate::vault::{path_to_slash, truncate_utf8};

const OAUTH_MAX_BODY_BYTES: usize = 64 * 1024;
const MCP_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_PROMPT_CONTEXT_BYTES: usize = 12_000;

#[derive(Clone)]
pub struct BrainServer {
    index: Arc<BrainIndex>,
    tool_router: ToolRouter<Self>,
    prompt_router: PromptRouter<Self>,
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
    /// Current sha256 hash of the existing page (prevents clobbering concurrent edits).
    pub expected_sha256: String,
    /// Exact text snippet to replace (must match uniquely in the page).
    pub old_text: String,
    /// Replacement text. Never include secrets or credentials.
    pub new_text: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct LoadContextArgs {
    /// Optional topic or question to focus the recalled memory context.
    pub topic: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SaveSessionSummaryArgs {
    /// Optional topic or area to focus on when summarizing this conversation.
    pub focus: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReviewMemoriesArgs {
    /// Optional folder prefix to review (defaults to the vault's configured inbox folder).
    pub folder: Option<String>,
}

#[tool_router]
impl BrainServer {
    pub fn new(index: Arc<BrainIndex>) -> Self {
        let mut tool_router = Self::tool_router();
        let mut prompt_router = Self::prompt_router();
        if index.vault().is_read_only() {
            tool_router.remove_route("capture");
            tool_router.remove_route("write");
            tool_router.remove_route("edit");
            prompt_router.remove_route("save-session-summary");
        }
        Self {
            index,
            tool_router,
            prompt_router,
        }
    }

    #[tool(
        title = "Search Personal Memory",
        description = "Search the user's InitMe personal Markdown memory vault for saved facts, preferences, projects, people, plans, and past decisions using BM25 full-text search and wikilink graph neighbors. Use when a question depends on the user's personal context or prior history across AI assistants. Set include_top_content=true to include the top match in one round trip, or omit query to browse index and recent entries. Read-only; do not use for general knowledge questions unrelated to the user.",
        annotations(
            title = "Search Personal Memory",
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
        title = "Read Memory Entry",
        description = "Read the full Markdown content, outbound wikilinks, backlinks, and current sha256 hash of a specific entry in the user's InitMe vault by relative path, slug, alias, or [[wikilink]]. Use when full details or the current hash of a known memory entry are needed. Read-only; do not use to modify stored entries.",
        annotations(
            title = "Read Memory Entry",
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
        title = "Save Memory Note",
        description = "Append a new note or durable personal fact (such as a preference, project detail, plan, or decision) into the user's InitMe inbox as a dated Markdown file without overwriting existing entries. Use when the user asks to remember something or shares lasting personal context to preserve across AI assistants. Additive only; do not use to overwrite or delete existing entries, for transient small talk, or to store secrets, passwords, CPFs, or payment details.",
        annotations(
            title = "Save Memory Note",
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
                    "status": "saved",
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
        title = "Write Memory Entry",
        description = "Create a new structured Markdown entry (such as wiki/profile.md) or overwrite an existing entry in the user's InitMe vault. Use for targeted full-page creations or replacements requested by the user; replacing an existing entry requires its current expected_sha256 hash. Do not use for simple append-only notes or to store secrets, passwords, CPFs, or payment details.",
        annotations(
            title = "Write Memory Entry",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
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
        title = "Edit Memory Entry",
        description = "Modify part of an existing entry in the user's InitMe vault by replacing one exact unique text snippet. Use for targeted updates or corrections to an existing entry requested by the user; requires the entry's current expected_sha256 hash. Do not use to create new entries or to store secrets, passwords, CPFs, or payment details.",
        annotations(
            title = "Edit Memory Entry",
            read_only_hint = false,
            destructive_hint = true,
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

#[prompt_router]
impl BrainServer {
    #[prompt(
        name = "load-context",
        title = "Load Personal Context",
        description = "Load relevant personal background, preferences, and recent entries from your InitMe memory vault into this chat."
    )]
    async fn load_context(
        &self,
        Parameters(args): Parameters<LoadContextArgs>,
    ) -> Result<GetPromptResult, rmcp::ErrorData> {
        let index = Arc::clone(&self.index);
        let topic = args
            .topic
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let query_topic = topic.clone();
        let output = tokio::task::spawn_blocking(move || {
            index.search(query_topic.as_deref(), None, None, 10, true)
        })
        .await
        .map_err(|e| rmcp::ErrorData::internal_error(format!("task failed: {e}"), None))?
        .map_err(|e| rmcp::ErrorData::internal_error(e.to_string(), None))?;

        let message = format_load_context_prompt(topic.as_deref(), &output);
        Ok(
            GetPromptResult::new(vec![PromptMessage::new_text(Role::User, message)])
                .with_description("Loaded personal context from InitMe"),
        )
    }

    #[prompt(
        name = "save-session-summary",
        title = "Save Session Summary",
        description = "Extract durable personal facts, preferences, decisions, and plans from this conversation and save one concise summary note to InitMe."
    )]
    async fn save_session_summary(
        &self,
        Parameters(args): Parameters<SaveSessionSummaryArgs>,
    ) -> Result<GetPromptResult, rmcp::ErrorData> {
        let focus = args
            .focus
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let message = format_save_session_summary_prompt(focus);
        Ok(
            GetPromptResult::new(vec![PromptMessage::new_text(Role::User, message)])
                .with_description("Save durable takeaways from this chat to InitMe"),
        )
    }

    #[prompt(
        name = "review-memories",
        title = "Review Recent Memories",
        description = "Inspect recent InitMe memory entries to spot duplicates, outdated facts, or notes worth organizing."
    )]
    async fn review_memories(
        &self,
        Parameters(args): Parameters<ReviewMemoriesArgs>,
    ) -> Result<GetPromptResult, rmcp::ErrorData> {
        let index = Arc::clone(&self.index);
        let explicit_folder = args
            .folder
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let default_inbox = format!("{}/", path_to_slash(self.index.vault().inbox_rel()));
        let (selected_folder, recent) = tokio::task::spawn_blocking(move || {
            let initial_folder = explicit_folder.as_deref().unwrap_or(&default_inbox);
            let mut recent = match index.search(None, Some(initial_folder), None, 15, false)? {
                SearchOutput::Overview { recent, .. } => recent,
                SearchOutput::Matches { .. } => Vec::new(),
            };
            if recent.is_empty() && explicit_folder.is_none() {
                recent = match index.search(None, None, None, 15, false)? {
                    SearchOutput::Overview { recent, .. } => recent,
                    SearchOutput::Matches { .. } => Vec::new(),
                };
                return Ok::<_, crate::index::IndexError>(("vault".to_string(), recent));
            }
            Ok((initial_folder.to_string(), recent))
        })
        .await
        .map_err(|e| rmcp::ErrorData::internal_error(format!("task failed: {e}"), None))?
        .map_err(|e| rmcp::ErrorData::internal_error(e.to_string(), None))?;

        let message = format_review_memories_prompt(&selected_folder, &recent);
        Ok(
            GetPromptResult::new(vec![PromptMessage::new_text(Role::User, message)])
                .with_description("Review recent InitMe memories"),
        )
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for BrainServer {
    fn get_info(&self) -> ServerConfig {
        let instructions = self.index.vault().load_instructions();
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_prompts()
                .build(),
        )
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

    fn list_prompts(
        &self,
        request: Option<rmcp::model::PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListPromptsResult, rmcp::ErrorData>> + Send + '_
    {
        let result = rmcp::handler::server::common::reject_cursor(request.as_ref()).map(|()| {
            let supports_cache_hints = context
                .protocol_version()
                .is_some_and(|version| version >= rmcp::model::ProtocolVersion::V_2026_07_28);
            ListPromptsResult {
                result_type: Some(rmcp::model::ResultType::COMPLETE),
                prompts: self.prompt_router.list_all(),
                meta: None,
                next_cursor: None,
                ttl_ms: supports_cache_hints.then_some(0),
                cache_scope: supports_cache_hints.then_some(rmcp::model::CacheScope::Public),
            }
        });
        std::future::ready(result)
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, rmcp::ErrorData> {
        let prompt_context = rmcp::handler::server::prompt::PromptContext::new(
            self,
            request.name,
            request.arguments,
            context,
        );
        self.prompt_router.get_prompt(prompt_context).await
    }
}

fn format_tags(tags: &[String]) -> String {
    if tags.is_empty() {
        return String::new();
    }
    let joined = tags
        .iter()
        .take(5)
        .map(|t| format!("#{t}"))
        .collect::<Vec<_>>()
        .join(" ");
    format!(" ({joined})")
}

fn format_load_context_prompt(topic: Option<&str>, output: &SearchOutput) -> String {
    let mut out = String::new();
    match output {
        SearchOutput::Matches {
            query,
            hits,
            related_links,
            top_content,
            ..
        } => {
            if hits.is_empty() {
                let _ = write!(
                    out,
                    "No InitMe memory entries matched \"{query}\". Answer normally, or call `search` without a query if you want to browse recent memories."
                );
                return out;
            }
            let _ = writeln!(
                out,
                "Use the following personal context retrieved from my InitMe vault for \"{query}\" when answering in this chat. Respond naturally in my language without mentioning internal filenames or hashes unless I ask.\n"
            );
            let _ = writeln!(out, "## Matching memories");
            for hit in hits {
                let _ = writeln!(
                    out,
                    "- **{}** (`{}`){}: {}",
                    hit.title,
                    hit.path,
                    format_tags(&hit.tags),
                    hit.snippet.replace('\n', " ")
                );
            }
            if let Some(content) = top_content {
                let _ = writeln!(out, "\n## Top entry\n\n{content}");
            }
            if !related_links.is_empty() {
                let _ = writeln!(out, "\n## Related links\n{}", related_links.join(", "));
            }
            let _ = write!(
                out,
                "\nAcknowledge briefly that my context is loaded and ask how you can help."
            );
        }
        SearchOutput::Overview {
            total_indexed,
            index_path,
            index_content,
            recent,
        } => {
            if *total_indexed == 0 {
                return "My InitMe memory vault is currently empty. Ask what I would like to work on, and remember any lasting preferences, projects, or decisions I share when appropriate.".to_string();
            }
            let scope_note = match topic {
                Some(t) => format!(" for \"{t}\""),
                None => String::new(),
            };
            let _ = writeln!(
                out,
                "Use the following personal background retrieved from my InitMe vault{scope_note} ({total_indexed} entries total). Respond naturally in my language without exposing internal filenames or hashes unless I ask. Call `read` if you need full details of a listed entry.\n"
            );
            if let (Some(path), Some(content)) = (index_path, index_content) {
                let _ = writeln!(out, "## Index ({path})\n\n{content}\n");
            }
            if !recent.is_empty() {
                let _ = writeln!(out, "## Recent memories");
                for note in recent {
                    let _ = writeln!(
                        out,
                        "- **{}** (`{}`){}",
                        note.title,
                        note.path,
                        format_tags(&note.tags)
                    );
                }
            }
            let _ = write!(
                out,
                "\nAcknowledge briefly that my InitMe context is loaded and ask how you can help."
            );
        }
    }
    truncate_utf8(&out, MAX_PROMPT_CONTEXT_BYTES)
}

fn format_save_session_summary_prompt(focus: Option<&str>) -> String {
    let focus_line = match focus {
        Some(f) => format!(" Focus especially on: {f}."),
        None => String::new(),
    };
    format!(
        "Review this conversation and extract only durable personal facts, preferences, projects, people, plans, or decisions worth keeping across future chats.{focus_line}\n\
         - Skip transient small talk, temporary debugging noise, and one-off trivia.\n\
         - Never save secrets, passwords, API keys, CPFs, government IDs, or payment card numbers.\n\
         - Save the takeaways to InitMe using a single `capture` call with a concise descriptive title, clean Markdown bullets, and relevant tags.\n\
         - After saving, confirm briefly in my language what was stored."
    )
}

fn format_review_memories_prompt(folder: &str, notes: &[RecentDoc]) -> String {
    if notes.is_empty() {
        return format!(
            "No InitMe memory entries were found in `{folder}`. Let me know the vault has nothing waiting for review right now."
        );
    }
    let mut out = format!(
        "Review these recent InitMe memory entries from `{folder}` and help me clean them up:\n\n"
    );
    for note in notes {
        let _ = writeln!(
            out,
            "- **{}** (`{}`){}",
            note.title,
            note.path,
            format_tags(&note.tags)
        );
    }
    out.push_str(
        "\nCall `read` on entries that look overlapping or stale, then present:\n\
         1. Potential duplicates or notes that can be merged.\n\
         2. Outdated facts or inbox items ready to organize into cleaner entries.\n\
         Ask for my confirmation before calling `edit` or `write`.",
    );
    truncate_utf8(&out, MAX_PROMPT_CONTEXT_BYTES)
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
