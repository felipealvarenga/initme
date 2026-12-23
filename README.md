# InitMe (Self-Hosted & Shared Core)

**Every AI starts with you.** / **Toda IA já começa te conhecendo.**

InitMe connects **Claude**, **ChatGPT**, **Meta Muse (WhatsApp)**, **Grok**, and coding agents to your personal Markdown memory via MCP + OAuth 2.1.

- **Don't want to manage a server?** Use hosted **[InitMe Cloud](https://initme.com)** — zero plaintext on disk, GCP Cloud HSM key wrapping, Cloudflare R2, Post-Quantum TLS 1.3.
- **Want full local/self-hosted control over an Obsidian vault or Markdown folder?** Run the open-source **`initme`** binary in this repository (formerly `braind`).

## Workspace Crates

- `crates/initme-core` — Pure Rust Markdown parser, EN + PT-BR FTS5 query/stopword engine, and secret/CPF/payment-card blocker shared by both self-hosted `initme` and `InitMe Cloud`.
- `crates/initme-cli` — Single static Rust binary (`initme`) exposing `search`, `read`, `capture`, `edit`, and `write` over Streamable HTTP MCP (with built-in OAuth 2.1 + PKCE S256) or local stdio MCP.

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

See [deploy/](file:///home/felipealvarenga/dev/initme/deploy) for `docker-compose.yml`, `Caddyfile`, and `initme.service`.

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

MIT — see [LICENSE](file:///home/felipealvarenga/dev/initme/LICENSE).
