use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use initme_cli::auth::AuthStore;
use initme_cli::index::{BrainIndex, SearchOutput};
use initme_cli::mcp::{build_router, serve_stdio};
use initme_cli::update::{UpdateOutcome, run_update};
use initme_cli::vault::Vault;

#[derive(Debug, Parser)]
#[command(
    name = "initme",
    version,
    about = "Self-hosted InitMe Markdown memory MCP daemon with built-in OAuth 2.1 and FTS5 + wikilink search"
)]
struct Cli {
    /// Directory storing initme.db (SQLite index + auth state).
    #[arg(long, env = "INITME_STATE", global = true)]
    state: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Set or rotate the owner passphrase used to approve OAuth 2.1 connections (Claude, `ChatGPT`, Meta Muse, Grok).
    Init {
        /// Read passphrase from stdin instead of interactive TTY prompt.
        #[arg(long)]
        passphrase_stdin: bool,
    },

    /// Run the Streamable HTTP MCP + OAuth 2.1 server.
    Serve {
        /// Path to the Markdown vault root directory.
        #[arg(long, env = "INITME_VAULT")]
        vault: PathBuf,

        /// Public HTTPS base URL where clients reach `InitMe` (e.g. `<https://memory.example.com>`).
        #[arg(long, env = "INITME_URL")]
        url: String,

        /// Local socket address to bind.
        #[arg(long, env = "INITME_BIND", default_value = "127.0.0.1:8080")]
        bind: SocketAddr,

        /// Vault-relative folder where `capture` writes new inbox notes.
        #[arg(long, env = "INITME_INBOX", default_value = "inbox/agent-captures")]
        inbox: PathBuf,

        /// Disable public OAuth Dynamic Client Registration after pairing your apps.
        #[arg(long, env = "INITME_DISABLE_DCR", default_value_t = false)]
        disable_dcr: bool,

        /// Expose only `search` and `read` tools and block all vault writes.
        #[arg(long, env = "INITME_READ_ONLY", default_value_t = false)]
        read_only: bool,
    },

    /// Run locally over stdio MCP (drop-in local tool mode, no HTTP/OAuth needed).
    Stdio {
        /// Path to the Markdown vault root directory.
        #[arg(long, env = "INITME_VAULT")]
        vault: PathBuf,

        /// Vault-relative folder where `capture` writes new inbox notes.
        #[arg(long, env = "INITME_INBOX", default_value = "inbox/agent-captures")]
        inbox: PathBuf,

        /// Expose only `search` and `read` tools and block all vault writes.
        #[arg(long, env = "INITME_READ_ONLY", default_value_t = false)]
        read_only: bool,
    },

    /// Search a vault directly from the command line (great for quick verification).
    Search {
        /// Path to the Markdown vault root directory.
        #[arg(long, env = "INITME_VAULT")]
        vault: PathBuf,

        /// Keywords to search (omit to view index.md and recent notes).
        query: Option<String>,

        /// Optional vault-relative path prefix filter.
        #[arg(long)]
        path_prefix: Option<String>,

        /// Optional tag filter (with or without leading `#`).
        #[arg(long)]
        tag: Option<String>,

        /// Maximum number of results (1-25).
        #[arg(long, default_value_t = 10)]
        limit: usize,

        /// Print raw JSON output instead of human-readable text.
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Manage static Bearer tokens for CLI and remote terminal agents.
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },

    /// Manage OAuth 2.1 clients (add, list, revoke).
    Oauth {
        #[command(subcommand)]
        action: OauthAction,
    },

    /// Rebuild the derived FTS5 + wikilink index without touching auth state.
    Reindex {
        /// Path to the Markdown vault root directory.
        #[arg(long, env = "INITME_VAULT")]
        vault: PathBuf,

        /// Vault-relative folder where `capture` writes new inbox notes.
        #[arg(long, env = "INITME_INBOX", default_value = "inbox/agent-captures")]
        inbox: PathBuf,
    },

    /// Show indexed document count and auth summary.
    Status {
        /// Path to the Markdown vault root directory.
        #[arg(long, env = "INITME_VAULT")]
        vault: PathBuf,

        /// Vault-relative folder where `capture` writes new inbox notes.
        #[arg(long, env = "INITME_INBOX", default_value = "inbox/agent-captures")]
        inbox: PathBuf,
    },

    /// Self-update initme from GitHub Releases (SHA-256 verified).
    Update {
        /// Only check if a newer release is available without modifying the binary.
        #[arg(long, default_value_t = false)]
        check: bool,

        /// Install a specific release tag (e.g. "v0.2.0") instead of latest.
        #[arg(long)]
        version: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum TokenAction {
    /// Create a static Bearer token (printed once).
    Create {
        /// Human label recorded as `source` on captures (e.g. "vps-1", "laptop").
        label: String,
    },
    /// List tokens (hides expired OAuth access tokens unless `--all` is passed).
    List {
        /// Include expired OAuth access tokens.
        #[arg(long, default_value_t = false)]
        all: bool,
    },
    /// Revoke all tokens (static and OAuth) matching a label.
    Revoke { label: String },
}

#[derive(Debug, Subcommand)]
enum OauthAction {
    /// Register an OAuth 2.1 public PKCE client manually.
    AddClient {
        /// Display name shown on the approval screen (e.g. "Grok").
        name: String,
        /// Allowed HTTPS (or loopback HTTP) redirect URI (repeatable).
        #[arg(long = "redirect-uri", required = true)]
        redirect_uris: Vec<String>,
    },
    /// List registered OAuth 2.1 clients.
    List,
    /// Revoke all tokens for an OAuth client and remove its registration.
    Revoke { client_id: String },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        eprintln!("initme: {err}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let state_dir = cli.state.unwrap_or_else(default_state_dir);
    let db_path = state_dir.join("initme.db");

    match cli.command {
        Command::Init { passphrase_stdin } => {
            let passphrase = read_passphrase(passphrase_stdin)?;
            let auth = AuthStore::open(&db_path, "http://127.0.0.1:8080")?;
            auth.set_owner_passphrase(&passphrase)?;
            println!("Owner passphrase saved in {}", db_path.display());
        }

        Command::Serve {
            vault: vault_path,
            url,
            bind,
            inbox,
            disable_dcr,
            read_only,
        } => {
            init_tracing(false);
            let vault = Vault::open_with_options(&vault_path, &inbox, read_only)?;
            let index = Arc::new(BrainIndex::open(vault, &db_path)?);
            let auth = AuthStore::open_with_mode(&db_path, &url, !disable_dcr, read_only)?;
            let docs = index.doc_count()?;
            let initialized = auth.is_owner_initialized()?;

            print_startup_summary(&auth, docs, initialized, bind);
            if !initialized {
                tracing::warn!(
                    "owner passphrase not set; OAuth login disabled until `initme init` is run"
                );
            }

            let cancel = CancellationToken::new();
            let router = build_router(&index, auth, cancel.clone());
            let listener = TcpListener::bind(bind).await?;

            axum::serve(listener, router)
                .with_graceful_shutdown(shutdown_signal(cancel))
                .await?;
        }

        Command::Stdio {
            vault: vault_path,
            inbox,
            read_only,
        } => {
            init_tracing(true);
            let vault = Vault::open_with_options(&vault_path, &inbox, read_only)?;
            let index = Arc::new(BrainIndex::open(vault, &db_path)?);
            serve_stdio(index).await?;
        }

        Command::Search {
            vault: vault_path,
            query,
            path_prefix,
            tag,
            limit,
            json,
        } => {
            handle_search(
                &vault_path,
                &db_path,
                query.as_deref(),
                path_prefix.as_deref(),
                tag.as_deref(),
                limit,
                json,
            )?;
        }

        Command::Token { action } => handle_token(&db_path, action)?,

        Command::Oauth { action } => handle_oauth(&db_path, action)?,

        Command::Reindex {
            vault: vault_path,
            inbox,
        } => {
            let vault = Vault::open(&vault_path, &inbox)?;
            let index = BrainIndex::open(vault, &db_path)?;
            let count = index.reindex()?;
            println!("Reindexed {count} document(s) in {}", db_path.display());
        }

        Command::Status {
            vault: vault_path,
            inbox,
        } => handle_status(&vault_path, &inbox, &db_path)?,

        Command::Update { check, version } => handle_update(check, version.as_deref()).await?,
    }

    Ok(())
}

fn handle_token(db_path: &Path, action: TokenAction) -> Result<(), Box<dyn std::error::Error>> {
    let auth = AuthStore::open(db_path, "http://127.0.0.1:8080")?;
    match action {
        TokenAction::Create { label } => {
            let token = auth.create_static_token(&label)?;
            println!("{token}");
        }
        TokenAction::List { all } => {
            let tokens: Vec<_> = auth
                .list_tokens()?
                .into_iter()
                .filter(|t| all || !(t.kind == "oauth" && t.is_expired()))
                .collect();
            if tokens.is_empty() {
                println!("No tokens.");
            } else {
                for t in tokens {
                    println!("{}\t{}\t{}", t.label, t.kind, t.status());
                }
            }
        }
        TokenAction::Revoke { label } => {
            let count = auth.revoke_by_label(&label)?;
            println!("Revoked {count} token(s) for '{label}'.");
        }
    }
    Ok(())
}

fn handle_oauth(db_path: &Path, action: OauthAction) -> Result<(), Box<dyn std::error::Error>> {
    let auth = AuthStore::open(db_path, "http://127.0.0.1:8080")?;
    match action {
        OauthAction::AddClient {
            name,
            redirect_uris,
        } => {
            let client = auth.register_client_manual(Some(&name), &redirect_uris)?;
            println!("{}", serde_json::to_string_pretty(&client)?);
        }
        OauthAction::List => {
            let clients = auth.list_oauth_clients()?;
            if clients.is_empty() {
                println!("No OAuth clients.");
            } else {
                for c in clients {
                    let state = if c.approved { "approved" } else { "pending" };
                    println!(
                        "{}\t{}\t{}\t{}",
                        c.client_id,
                        c.client_name,
                        state,
                        c.redirect_uris.join(",")
                    );
                }
            }
        }
        OauthAction::Revoke { client_id } => {
            if auth.revoke_oauth_client(&client_id)? {
                println!("Revoked and removed OAuth client '{client_id}'.");
            } else {
                println!("No OAuth client found for '{client_id}'.");
            }
        }
    }
    Ok(())
}

async fn handle_update(
    check: bool,
    version: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    match run_update(check, version).await? {
        UpdateOutcome::UpToDate { current } => {
            println!("initme {current} is already up to date.");
        }
        UpdateOutcome::Available {
            current,
            latest,
            tag,
        } => {
            println!(
                "Update available: {current} -> {latest} ({tag}). Run `initme update` to install."
            );
        }
        UpdateOutcome::Updated { from, to, exe_path } => {
            println!(
                "Updated initme {from} -> {to} ({}). Restart your initme service if running.",
                exe_path.display()
            );
        }
    }
    Ok(())
}

fn print_startup_summary(auth: &AuthStore, docs: usize, initialized: bool, bind: SocketAddr) {
    let mode = if auth.is_read_only() {
        "read-only (search, read)"
    } else {
        "read-write (search, read, capture, edit, write)"
    };
    let owner = if initialized {
        "configured"
    } else {
        "not set (run `initme init` for OAuth login)"
    };
    let dcr = if auth.dcr_enabled() {
        "enabled"
    } else {
        "disabled"
    };
    eprintln!(
        "\ninitme v{}\n  Vault indexed:  {docs} notes\n  Access mode:    {mode}\n  Owner login:    {owner}\n  OAuth DCR:      {dcr}\n  Listening on:   http://{bind}\n  MCP endpoint:   {}/mcp\n",
        env!("CARGO_PKG_VERSION"),
        auth.public_url(),
    );
}

fn handle_search(
    vault_path: &Path,
    db_path: &Path,
    query: Option<&str>,
    path_prefix: Option<&str>,
    tag: Option<&str>,
    limit: usize,
    as_json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_options(vault_path, Path::new("inbox/agent-captures"), true)?;
    let index = BrainIndex::open(vault, db_path)?;
    let result = index.search(query, path_prefix, tag, limit, false)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&result)?);
        return Ok(());
    }
    match result {
        SearchOutput::Matches {
            hits,
            related_links,
            total_indexed,
            ..
        } => {
            if hits.is_empty() {
                println!("No matches ({total_indexed} notes indexed).");
            } else {
                for (i, hit) in hits.iter().enumerate() {
                    println!("{}. {}  ({})", i + 1, hit.title, hit.path);
                    if !hit.snippet.trim().is_empty() {
                        println!("   {}", hit.snippet.replace('\n', " "));
                    }
                }
                if !related_links.is_empty() {
                    println!("\nRelated links: {}", related_links.join(", "));
                }
            }
        }
        SearchOutput::Overview {
            total_indexed,
            index_path,
            recent,
            ..
        } => {
            println!("Indexed notes: {total_indexed}");
            if let Some(path) = index_path {
                println!("Overview index: {path}");
            }
            for doc in recent {
                println!("- {}  ({})", doc.title, doc.path);
            }
        }
    }
    Ok(())
}

fn handle_status(
    vault_path: &Path,
    inbox: &Path,
    db_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open_with_options(vault_path, inbox, true)?;
    let schema = vault.detected_schema_path().unwrap_or("none");
    let overview_index = vault.detected_index_path().unwrap_or("none");
    let index = BrainIndex::open(vault, db_path)?;
    let auth = AuthStore::open(db_path, "http://127.0.0.1:8080")?;
    let docs = index.doc_count()?;
    let initialized = auth.is_owner_initialized()?;
    let active_tokens = auth
        .list_tokens()?
        .into_iter()
        .filter(initme_cli::auth::TokenInfo::is_active)
        .count();
    let oauth_clients = auth.approved_client_count()?;
    println!(
        "vault: {}\ndb: {}\ndocs_indexed: {}\nschema: {}\nindex: {}\nowner_passphrase_set: {}\nactive_tokens: {}\napproved_oauth_clients: {}",
        vault_path.display(),
        db_path.display(),
        docs,
        schema,
        overview_index,
        initialized,
        active_tokens,
        oauth_clients
    );
    Ok(())
}

fn default_state_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME")
        && !xdg.trim().is_empty()
    {
        return Path::new(&xdg).join("initme");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return Path::new(&home).join(".local/state/initme");
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA")
        && !local_app_data.trim().is_empty()
    {
        return Path::new(&local_app_data).join("initme");
    }
    PathBuf::from(".initme")
}

fn read_passphrase(from_stdin: bool) -> Result<String, Box<dyn std::error::Error>> {
    if from_stdin {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        return Ok(buf.trim_end_matches(['\r', '\n']).to_string());
    }
    if let Ok(val) = std::env::var("INITME_PASSPHRASE")
        && !val.is_empty()
    {
        return Ok(val);
    }
    let first = rpassword::prompt_password("Owner passphrase (min 8 chars): ").map_err(|err| {
        format!("cannot read from controlling TTY ({err}); pipe passphrase with `--passphrase-stdin` instead")
    })?;
    let second = rpassword::prompt_password("Confirm passphrase: ").map_err(|err| {
        format!("cannot read from controlling TTY ({err}); pipe passphrase with `--passphrase-stdin` instead")
    })?;
    if first != second {
        return Err("passphrases do not match".into());
    }
    Ok(first)
}

fn init_tracing(stderr_only: bool) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if stderr_only {
        builder.with_writer(io::stderr).init();
    } else {
        builder.init();
    }
}

async fn shutdown_signal(cancel: CancellationToken) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    cancel.cancel();
}
