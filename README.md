# InitMe (Self-Hosted & Shared Core)

**Every AI starts with you.** / **Toda IA já começa te conhecendo.**

InitMe connects **Claude**, **ChatGPT**, **Gemini**, **Meta Muse (WhatsApp)**, **Grok**, and coding CLIs & IDEs (**Claude Code**, **Codex**, **OpenCode**, **Antigravity**, **Gemini CLI**, **Cursor**, **VS Code**) to your personal Markdown memory via MCP + OAuth 2.1.

- **Don't want to manage a server?** Use hosted **[InitMe Cloud](https://initme.com)** — zero plaintext on disk, GCP Cloud HSM key wrapping, Cloudflare R2, Post-Quantum TLS 1.3.
- **Want full local/self-hosted control over an Obsidian vault or Markdown folder?** Run the open-source **`initme`** binary in this repository (formerly `braind`).

## Workspace Crates

- `crates/initme-core` — Pure Rust Markdown parser, EN + PT-BR FTS5 query/stopword engine, secret/CPF/payment-card blocker, and OAuth 2.1 + RFC 8252 loopback / CIMD rules shared by both self-hosted `initme` and `InitMe Cloud`.
- `crates/initme-cli` — Single static Rust binary (`initme`) exposing `search`, `read`, `capture`, `edit`, and `write` over Streamable HTTP MCP (with built-in OAuth 2.1 + PKCE S256 + `/sync/install.sh` auto-sync hooks) or local stdio MCP.

## Quick Install

```bash
curl -fsSL https://raw.githubusercontent.com/felipealvarenga/initme/main/install.sh | sh
```

Or build from source:

```bash
cargo install --path crates/initme-cli
```

## Self-Hosted Quick Start

```bash
# 1. Set owner passphrase for OAuth 2.1 approvals
initme init

# 2. Run Streamable HTTP MCP server behind HTTPS (Caddy/Cloudflare)
initme serve --vault ~/vault --url https://memory.example.com

# Or run locally over stdio MCP (no HTTP/OAuth)
initme stdio --vault ~/vault
```

## Connect Coding CLIs & IDEs

Self-hosted `initme serve` supports **OAuth 2.1 + PKCE** (including RFC 8252 ephemeral loopback ports for OpenCode, VS Code, Claude Code, and Codex) as well as **static Bearer tokens** (`initme token create laptop`) for headless or terminal workflows:

- **Claude Code:** `claude mcp add --transport http initme https://memory.example.com/mcp` (or add `--header "Authorization: Bearer <TOKEN>"`)
- **Codex:** `codex mcp add initme --url https://memory.example.com/mcp` (or set `http_headers = { Authorization = "Bearer <TOKEN>" }` under `[mcp_servers.initme]` in `~/.codex/config.toml`)
- **OpenCode:** add `initme` under `mcp.servers` in `~/.config/opencode/opencode.json` (`type: "remote"`, `url: "https://memory.example.com/mcp"`, `codemode: false`, plus `headers` + `"oauth": false` when using a static token)
- **Antigravity:** `agy mcp add --header "Authorization: Bearer <TOKEN>" initme https://memory.example.com/mcp` (in `~/.gemini/config/mcp_config.json`, use `serverUrl` and set `tools.{search,read,capture,write,edit}.eager = true` to load tools eagerly)
- **Gemini CLI:** `gemini mcp add --transport http initme https://memory.example.com/mcp`
- **Cursor / VS Code:** add `initme` under `mcpServers` in `~/.cursor/mcp.json` or `~/.copilot/mcp-config.json`

## Auto-Sync Hooks (Cross-CLI Continuity)

To checkpoint active repo state automatically on session stop/failure and inject the latest `wiki/projects/<repo>-<hash>.md` handoff on session start across **Claude Code**, **Codex**, **Antigravity**, and **OpenCode**:

```bash
# On your InitMe server:
initme token create laptop

# On your workstation:
curl -fsSL https://memory.example.com/sync/install.sh | INITME_TOKEN="<TOKEN>" sh
```

Remove the hooks anytime with:

```bash
curl -fsSL https://memory.example.com/sync/install.sh | sh -s -- --uninstall
```

See [deploy/](file:///home/felipealvarenga/dev/initme/deploy) for `docker-compose.yml`, `Caddyfile`, and `initme.service`.

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

MIT — see [LICENSE](file:///home/felipealvarenga/dev/initme/LICENSE).
