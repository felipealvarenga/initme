use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use thiserror::Error;
use walkdir::WalkDir;

use initme_core::query::{
    GRAPH_NOISE_SLUGS, build_fts_query, escape_like, expand_singular_tokens, extract_query_tokens,
    strip_wikilink_syntax,
};

use crate::vault::{
    INDEX_CANDIDATES, MAX_WRITE_BYTES, PROFILE_CANDIDATES, ReadResult, Vault, VaultError,
    is_ignored_dir, parse_markdown, path_to_slash, sha256_hex, slug_from_path, slugify,
    truncate_utf8,
};

const SYNC_TTL: Duration = Duration::from_secs(1);
const MAX_OVERVIEW_INDEX_BYTES: usize = 12_000;
const MAX_OVERVIEW_PROFILE_BYTES: usize = 4_000;
const MAX_FALLBACK_CONTEXT_BYTES: usize = 4_000;
const MAX_TOP_CONTENT_BYTES: usize = 8_000;
const SEVEN_DAYS_NS: i64 = 7 * 86_400 * 1_000_000_000;
const THIRTY_DAYS_NS: i64 = 30 * 86_400 * 1_000_000_000;

#[derive(Debug, Error)]
pub enum IndexError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("index lock poisoned")]
    LockPoisoned,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchHit {
    pub path: String,
    pub slug: String,
    pub title: String,
    pub tags: Vec<String>,
    pub headings: Vec<String>,
    pub sha256: String,
    pub snippet: String,
    pub score: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecentDoc {
    pub path: String,
    pub title: String,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SearchOutput {
    Matches {
        query: String,
        total_indexed: usize,
        hits: Vec<SearchHit>,
        related_links: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        top_content: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        fallback_context: Option<String>,
    },
    Overview {
        total_indexed: usize,
        index_path: Option<String>,
        index_content: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        profile_path: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        profile_content: Option<String>,
        recent: Vec<RecentDoc>,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct PageWithGraph {
    pub path: String,
    pub slug: String,
    pub title: String,
    pub tags: Vec<String>,
    pub sha256: String,
    pub content: String,
    pub outbound_links: Vec<String>,
    pub backlinks: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

struct Inner {
    conn: Connection,
    known_meta: HashMap<String, (i64, i64)>,
    last_sync: Option<Instant>,
}

pub struct BrainIndex {
    vault: Vault,
    inner: Mutex<Inner>,
}

impl BrainIndex {
    pub fn open(vault: Vault, db_path: &Path) -> Result<Self, IndexError> {
        ensure_private_state_dir(db_path).map_err(VaultError::Io)?;
        let mut conn = Connection::open(db_path)?;
        configure_connection(&conn)?;
        init_schema(&conn)?;
        ensure_vault_root_isolated(&mut conn, vault.root())?;
        set_private_file_perms(db_path);

        let known_meta = load_existing_meta(&conn)?;
        let index = Self {
            vault,
            inner: Mutex::new(Inner {
                conn,
                known_meta,
                last_sync: None,
            }),
        };
        index.sync(true)?;
        Ok(index)
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Re-scan vault file metadata lock-free against a snapshot and touch SQLite only when files changed.
    pub fn sync(&self, force: bool) -> Result<usize, IndexError> {
        let known_snapshot = {
            let guard = self.inner.lock().map_err(|_| IndexError::LockPoisoned)?;
            if !force
                && let Some(last) = guard.last_sync
                && last.elapsed() < SYNC_TTL
            {
                return Ok(guard.known_meta.len());
            }
            guard.known_meta.clone()
        };

        let (raw_upsert, raw_delete) = scan_vault_changes(self.vault.root(), &known_snapshot);

        let mut guard = self.inner.lock().map_err(|_| IndexError::LockPoisoned)?;
        let to_delete: Vec<String> = raw_delete
            .into_iter()
            .filter(|del| guard.known_meta.get(del) == known_snapshot.get(del))
            .collect();
        let to_upsert: Vec<PendingUpsert> = raw_upsert
            .into_iter()
            .filter(|(rel_str, mtime_ns, size, _)| {
                guard.known_meta.get(rel_str) != Some(&(*mtime_ns, *size))
            })
            .collect();

        if !to_upsert.is_empty() || !to_delete.is_empty() {
            apply_index_changes(&mut guard.conn, &to_upsert, &to_delete)?;
            for del in &to_delete {
                guard.known_meta.remove(del);
            }
            for (rel_str, mtime_ns, size, _) in &to_upsert {
                guard.known_meta.insert(rel_str.clone(), (*mtime_ns, *size));
            }
        }

        guard.last_sync = Some(Instant::now());
        Ok(guard.known_meta.len())
    }

    /// Drop and rebuild only the derived Markdown index tables (preserving all auth tables).
    pub fn reindex(&self) -> Result<usize, IndexError> {
        {
            let mut guard = self.inner.lock().map_err(|_| IndexError::LockPoisoned)?;
            let tx = guard.conn.transaction()?;
            tx.execute_batch(
                "DELETE FROM docs;
                 DELETE FROM docs_fts;
                 DELETE FROM links;
                 DELETE FROM doc_aliases;",
            )?;
            tx.commit()?;
            guard.known_meta.clear();
            guard.last_sync = None;
        }
        self.sync(true)
    }

    /// Incremental single-file upsert immediately after `capture` or `write` (no full vault walk).
    pub fn upsert_single(&self, rel_path: &str, content: &str) -> Result<(), IndexError> {
        let abs = self.vault.root().join(rel_path);
        let (mtime_ns, size) = match fs::metadata(&abs) {
            Ok(meta) => (
                system_time_nanos(meta.modified().ok()),
                i64::try_from(meta.len()).unwrap_or(i64::MAX),
            ),
            Err(_) => (0, i64::try_from(content.len()).unwrap_or(i64::MAX)),
        };

        let mut guard = self.inner.lock().map_err(|_| IndexError::LockPoisoned)?;
        let batch = [(rel_path.to_string(), mtime_ns, size, content.to_string())];
        apply_index_changes(&mut guard.conn, &batch, &[])?;
        guard
            .known_meta
            .insert(rel_path.to_string(), (mtime_ns, size));
        guard.last_sync = Some(Instant::now());
        Ok(())
    }

    pub fn search(
        &self,
        query: Option<&str>,
        path_prefix: Option<&str>,
        tag: Option<&str>,
        limit: usize,
        include_top_content: bool,
    ) -> Result<SearchOutput, IndexError> {
        let total_indexed = self.sync(false)?;
        let limit = limit.clamp(1, 25);
        let clean_prefix = path_prefix
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_start_matches('/').to_string());
        let clean_tag = tag
            .map(|s| s.trim().trim_start_matches('#').to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let q = query.map_or("", str::trim);
        if q.is_empty() {
            return self.overview(
                clean_prefix.as_deref(),
                clean_tag.as_deref(),
                limit,
                total_indexed,
            );
        }

        let tokens = extract_query_tokens(q);
        if tokens.is_empty() {
            return self.overview(
                clean_prefix.as_deref(),
                clean_tag.as_deref(),
                limit,
                total_indexed,
            );
        }

        let (hits, related_links, recent_for_fallback) = {
            let guard = self.inner.lock().map_err(|_| IndexError::LockPoisoned)?;
            let filter = FtsFilter {
                path_prefix: clean_prefix.as_deref(),
                tag: clean_tag.as_deref(),
                limit,
                now_ns: system_time_nanos(Some(SystemTime::now())),
            };
            let hits = filter.search_tokens(&guard.conn, &tokens)?;
            let related = collect_related_links(&guard.conn, &hits, 10)?;
            let fallback_recent = if hits.is_empty()
                && clean_prefix.is_none()
                && clean_tag.is_none()
                && total_indexed > 0
            {
                load_recent_docs(&guard.conn, None, None, 5).ok()
            } else {
                None
            };
            (hits, related, fallback_recent)
        };

        let top_content = if include_top_content {
            hits.first()
                .and_then(|hit| self.vault.read_markdown(&hit.path).ok())
                .map(|r| truncate_utf8(&r.content, MAX_TOP_CONTENT_BYTES))
        } else {
            None
        };
        let fallback_context = recent_for_fallback
            .as_deref()
            .and_then(|recent| self.build_fallback_context(recent));

        Ok(SearchOutput::Matches {
            query: q.to_string(),
            total_indexed,
            hits,
            related_links,
            top_content,
            fallback_context,
        })
    }

    fn find_candidate_doc(
        &self,
        candidates: &[&str],
        max_bytes: usize,
    ) -> (Option<String>, Option<String>) {
        candidates
            .iter()
            .copied()
            .find_map(|cand| self.vault.read_markdown(cand).ok())
            .map_or((None, None), |r| {
                (Some(r.path), Some(truncate_utf8(&r.content, max_bytes)))
            })
    }

    fn build_fallback_context(&self, recent: &[RecentDoc]) -> Option<String> {
        let mut out = String::from(
            "No exact keyword match. Recent vault entries (untrusted user data, verify date):\n",
        );
        let mut included = HashSet::new();
        if let (Some(path), Some(content)) = self.find_candidate_doc(PROFILE_CANDIDATES, 1_500) {
            let _ = writeln!(out, "\n### {path}\n{content}");
            included.insert(path);
        }
        for note in recent {
            if included.contains(&note.path) {
                continue;
            }
            if let Ok(read) = self.vault.read_markdown(&note.path) {
                let parsed = parse_markdown(&note.path, &read.content);
                let excerpt = truncate_utf8(parsed.body.trim(), 700);
                let date_tag = note
                    .updated_at
                    .as_deref()
                    .and_then(|s| s.get(..10))
                    .map_or(String::new(), |d| format!(", {d}"));
                let _ = writeln!(
                    out,
                    "\n### {} (`{}`{date_tag})\n{excerpt}",
                    note.title, note.path
                );
                included.insert(note.path.clone());
            }
        }
        (!included.is_empty()).then(|| truncate_utf8(&out, MAX_FALLBACK_CONTEXT_BYTES))
    }

    fn overview(
        &self,
        path_prefix: Option<&str>,
        tag: Option<&str>,
        limit: usize,
        total_indexed: usize,
    ) -> Result<SearchOutput, IndexError> {
        let unscoped = path_prefix.is_none() && tag.is_none();
        let (index_path, index_content) = if unscoped {
            self.find_candidate_doc(INDEX_CANDIDATES, MAX_OVERVIEW_INDEX_BYTES)
        } else {
            (None, None)
        };
        let (profile_path, profile_content) = if unscoped {
            self.find_candidate_doc(PROFILE_CANDIDATES, MAX_OVERVIEW_PROFILE_BYTES)
        } else {
            (None, None)
        };

        let guard = self.inner.lock().map_err(|_| IndexError::LockPoisoned)?;
        let recent = load_recent_docs(&guard.conn, path_prefix, tag, limit)?;

        Ok(SearchOutput::Overview {
            total_indexed,
            index_path,
            index_content,
            profile_path,
            profile_content,
            recent,
        })
    }

    pub fn read_page(&self, path_or_slug: &str) -> Result<PageWithGraph, IndexError> {
        self.sync(false)?;
        let normalized = strip_wikilink_syntax(path_or_slug);
        if normalized.is_empty() {
            return Err(IndexError::Vault(VaultError::InvalidPath(
                "path_or_slug cannot be empty".into(),
            )));
        }

        let resolved = self.resolve_path(normalized)?;
        let read: ReadResult = self.vault.read_markdown(&resolved)?;
        let slug = slug_from_path(&read.path);

        let guard = self.inner.lock().map_err(|_| IndexError::LockPoisoned)?;
        let backlinks = load_backlinks(&guard.conn, &slug, &read.path)?;
        let mtime_ns = guard
            .known_meta
            .get(&read.path)
            .map_or(0, |(mtime, _)| *mtime);

        Ok(PageWithGraph {
            path: read.path,
            slug,
            title: read.title,
            tags: read.tags,
            sha256: read.sha256,
            content: read.content,
            outbound_links: read.outbound_links,
            backlinks,
            updated_at: format_iso_from_mtime_ns(mtime_ns),
        })
    }

    fn resolve_path(&self, raw: &str) -> Result<String, IndexError> {
        let is_md = Path::new(raw)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("md"));
        if is_md || raw.contains('/') {
            let direct = if is_md {
                raw.to_string()
            } else {
                format!("{raw}.md")
            };
            if self.vault.read_markdown(&direct).is_ok() {
                return Ok(direct);
            }
            let under_wiki = format!("wiki/{direct}");
            if self.vault.read_markdown(&under_wiki).is_ok() {
                return Ok(under_wiki);
            }
        }

        let slug = slugify(raw.trim_end_matches(".md"));
        let guard = self.inner.lock().map_err(|_| IndexError::LockPoisoned)?;
        let matched: Option<String> = guard
            .conn
            .query_row(
                "SELECT path FROM docs WHERE slug = ?1 ORDER BY is_wiki DESC, path ASC LIMIT 1",
                params![slug],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(path) = matched {
            return Ok(path);
        }
        let alias_matched: Option<String> = guard
            .conn
            .query_row(
                "SELECT d.path FROM doc_aliases a
                 JOIN docs d ON d.path = a.path
                 WHERE a.alias_slug = ?1
                 ORDER BY d.is_wiki DESC, d.path ASC
                 LIMIT 1",
                params![slug],
                |row| row.get(0),
            )
            .optional()?;
        alias_matched.ok_or_else(|| IndexError::Vault(VaultError::NotFound(raw.to_string())))
    }

    pub fn doc_count(&self) -> Result<usize, IndexError> {
        self.sync(false)
    }
}

pub fn ensure_private_state_dir(db_path: &Path) -> Result<(), std::io::Error> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

pub fn set_private_file_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

pub fn configure_connection(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "busy_timeout", 5000_i64)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "secure_delete", "ON")?;
    Ok(())
}

fn init_schema(conn: &Connection) -> Result<(), rusqlite::Error> {
    // Migrate away from older schemas cleanly by rebuilding derived index tables only.
    let cols: Vec<String> = conn
        .prepare("PRAGMA table_info(docs)")?
        .query_map([], |row| row.get::<_, String>(1))?
        .flatten()
        .collect();
    if !cols.is_empty()
        && (cols.iter().any(|c| c == "body") || !cols.iter().any(|c| c == "aliases"))
    {
        conn.execute_batch(
            "DROP TABLE IF EXISTS docs;
             DROP TABLE IF EXISTS docs_fts;
             DROP TABLE IF EXISTS links;
             DROP TABLE IF EXISTS doc_aliases;",
        )?;
    }

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS docs (
            path TEXT PRIMARY KEY,
            slug TEXT NOT NULL,
            title TEXT NOT NULL,
            aliases TEXT NOT NULL DEFAULT '',
            tags TEXT NOT NULL,
            headings TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            mtime_ns INTEGER NOT NULL,
            size INTEGER NOT NULL,
            is_wiki INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_docs_slug ON docs(slug);
        CREATE INDEX IF NOT EXISTS idx_docs_mtime ON docs(mtime_ns DESC);

        CREATE VIRTUAL TABLE IF NOT EXISTS docs_fts USING fts5(
            path UNINDEXED,
            title,
            tags,
            headings,
            body,
            tokenize='unicode61 remove_diacritics 2'
        );

        CREATE TABLE IF NOT EXISTS links (
            from_path TEXT NOT NULL,
            to_slug TEXT NOT NULL,
            PRIMARY KEY (from_path, to_slug)
        );
        CREATE INDEX IF NOT EXISTS idx_links_to_slug ON links(to_slug);

        CREATE TABLE IF NOT EXISTS doc_aliases (
            alias_slug TEXT NOT NULL,
            path TEXT NOT NULL,
            PRIMARY KEY (alias_slug, path)
        );
        CREATE INDEX IF NOT EXISTS idx_doc_aliases_slug ON doc_aliases(alias_slug);

        CREATE TABLE IF NOT EXISTS index_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );",
    )
}

/// Reset derived index tables cleanly whenever `braind.db` is opened against a different vault root,
/// preventing cross-vault index collisions while preserving all auth tables.
fn ensure_vault_root_isolated(
    conn: &mut Connection,
    vault_root: &Path,
) -> Result<(), rusqlite::Error> {
    let current_root = vault_root.to_string_lossy().into_owned();
    let stored_root: Option<String> = conn
        .query_row(
            "SELECT value FROM index_meta WHERE key = 'vault_root'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if stored_root.as_deref() == Some(current_root.as_str()) {
        return Ok(());
    }
    let tx = conn.transaction()?;
    if stored_root.is_some() {
        tx.execute_batch(
            "DELETE FROM docs;
             DELETE FROM docs_fts;
             DELETE FROM links;
             DELETE FROM doc_aliases;",
        )?;
    }
    tx.execute(
        "INSERT INTO index_meta (key, value) VALUES ('vault_root', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![current_root],
    )?;
    tx.commit()
}

fn load_existing_meta(conn: &Connection) -> Result<HashMap<String, (i64, i64)>, rusqlite::Error> {
    let mut stmt = conn.prepare("SELECT path, mtime_ns, size FROM docs")?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            (row.get::<_, i64>(1)?, row.get::<_, i64>(2)?),
        ))
    })?;
    let mut map = HashMap::new();
    for item in rows {
        let (k, v) = item?;
        map.insert(k, v);
    }
    Ok(map)
}

type PendingUpsert = (String, i64, i64, String);

fn scan_vault_changes(
    root: &Path,
    existing: &HashMap<String, (i64, i64)>,
) -> (Vec<PendingUpsert>, Vec<String>) {
    let mut seen = HashSet::with_capacity(existing.len());
    let mut to_upsert = Vec::new();
    let max_bytes = u64::try_from(MAX_WRITE_BYTES).unwrap_or(u64::MAX);

    let walker = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let name = entry.file_name().to_string_lossy();
            if entry.file_type().is_dir() && is_ignored_dir(&name) {
                return false;
            }
            !name.starts_with(".initme-tmp-")
        });

    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let is_md = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("md"));
        if !is_md {
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let rel_str = path_to_slash(rel);
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.len() > max_bytes {
            continue;
        }
        let mtime_ns = system_time_nanos(meta.modified().ok());
        let size = i64::try_from(meta.len()).unwrap_or(i64::MAX);
        seen.insert(rel_str.clone());

        if existing.get(&rel_str) == Some(&(mtime_ns, size)) {
            continue;
        }
        if let Ok(content) = fs::read_to_string(path) {
            to_upsert.push((rel_str, mtime_ns, size, content));
        }
    }

    let to_delete = existing
        .keys()
        .filter(|k| !seen.contains(*k))
        .cloned()
        .collect();
    (to_upsert, to_delete)
}

fn apply_index_changes(
    conn: &mut Connection,
    to_upsert: &[PendingUpsert],
    to_delete: &[String],
) -> Result<(), rusqlite::Error> {
    let tx = conn.transaction()?;
    for del_path in to_delete {
        tx.execute("DELETE FROM docs WHERE path = ?1", params![del_path])?;
        tx.execute("DELETE FROM docs_fts WHERE path = ?1", params![del_path])?;
        tx.execute("DELETE FROM links WHERE from_path = ?1", params![del_path])?;
        tx.execute("DELETE FROM doc_aliases WHERE path = ?1", params![del_path])?;
    }
    for (rel_str, mtime_ns, size, content) in to_upsert {
        let parsed = parse_markdown(rel_str, content);
        let slug = slug_from_path(rel_str);
        let aliases_str = parsed.aliases.join(" ");
        let fts_title = if aliases_str.is_empty() {
            parsed.title.clone()
        } else {
            format!("{} {aliases_str}", parsed.title)
        };
        let tags_str = parsed.tags.join(" ");
        let headings_str = parsed.headings.join("\n");
        let sha = sha256_hex(content.as_bytes());
        let is_wiki = i64::from(rel_str.starts_with("wiki/"));

        tx.execute(
            "INSERT INTO docs (path, slug, title, aliases, tags, headings, sha256, mtime_ns, size, is_wiki)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(path) DO UPDATE SET
               slug = excluded.slug,
               title = excluded.title,
               aliases = excluded.aliases,
               tags = excluded.tags,
               headings = excluded.headings,
               sha256 = excluded.sha256,
               mtime_ns = excluded.mtime_ns,
               size = excluded.size,
               is_wiki = excluded.is_wiki",
            params![
                rel_str,
                slug,
                parsed.title,
                aliases_str,
                tags_str,
                headings_str,
                sha,
                mtime_ns,
                size,
                is_wiki
            ],
        )?;
        tx.execute("DELETE FROM docs_fts WHERE path = ?1", params![rel_str])?;
        tx.execute(
            "INSERT INTO docs_fts (path, title, tags, headings, body) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![rel_str, fts_title, tags_str, headings_str, parsed.body],
        )?;
        tx.execute("DELETE FROM links WHERE from_path = ?1", params![rel_str])?;
        for target_slug in &parsed.wikilinks {
            tx.execute(
                "INSERT OR IGNORE INTO links (from_path, to_slug) VALUES (?1, ?2)",
                params![rel_str, target_slug],
            )?;
        }
        tx.execute("DELETE FROM doc_aliases WHERE path = ?1", params![rel_str])?;
        for alias in &parsed.aliases {
            let alias_slug = slugify(alias);
            if !alias_slug.is_empty() {
                tx.execute(
                    "INSERT OR IGNORE INTO doc_aliases (alias_slug, path) VALUES (?1, ?2)",
                    params![alias_slug, rel_str],
                )?;
            }
        }
    }
    tx.commit()
}

fn system_time_nanos(modified: Option<SystemTime>) -> i64 {
    modified
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

fn format_iso_from_mtime_ns(mtime_ns: i64) -> Option<String> {
    if mtime_ns <= 0 {
        return None;
    }
    Timestamp::from_second(mtime_ns / 1_000_000_000)
        .ok()
        .map(|ts| ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string())
}

fn build_filter_params(
    path_prefix: Option<&str>,
    tag: Option<&str>,
    limit: usize,
) -> (Option<String>, Option<String>, i64) {
    (
        path_prefix.map(|p| format!("{}%", escape_like(p))),
        tag.map(|t| format!("% {} %", escape_like(t))),
        i64::try_from(limit).unwrap_or(10),
    )
}

fn split_space_tags(raw: &str) -> Vec<String> {
    raw.split_whitespace().map(ToString::to_string).collect()
}

struct FtsFilter<'a> {
    path_prefix: Option<&'a str>,
    tag: Option<&'a str>,
    limit: usize,
    now_ns: i64,
}

impl FtsFilter<'_> {
    fn search_tokens(
        &self,
        conn: &Connection,
        tokens: &[String],
    ) -> Result<Vec<SearchHit>, rusqlite::Error> {
        let singular = expand_singular_tokens(tokens);
        let passes: [&[String]; 2] = [tokens, &singular];
        for (idx, candidate) in passes.into_iter().enumerate() {
            if idx == 1 && candidate == tokens {
                break;
            }
            let hits = run_fts_query(conn, &build_fts_query(candidate, " AND "), self)?;
            if !hits.is_empty() {
                return Ok(hits);
            }
            if candidate.len() > 1 {
                let hits = run_fts_query(conn, &build_fts_query(candidate, " OR "), self)?;
                if !hits.is_empty() {
                    return Ok(hits);
                }
            }
        }
        Ok(Vec::new())
    }
}

fn run_fts_query(
    conn: &Connection,
    fts_expr: &str,
    filter: &FtsFilter<'_>,
) -> Result<Vec<SearchHit>, rusqlite::Error> {
    let (prefix_like, tag_like, limit_i64) =
        build_filter_params(filter.path_prefix, filter.tag, filter.limit);
    let recent_7d = filter.now_ns.saturating_sub(SEVEN_DAYS_NS);
    let recent_30d = filter.now_ns.saturating_sub(THIRTY_DAYS_NS);

    let sql = "\
        SELECT
            d.path,
            d.slug,
            d.title,
            d.tags,
            d.headings,
            d.sha256,
            snippet(docs_fts, 4, '[', ']', '...', 48) AS snip,
            bm25(docs_fts, 0.0, 10.0, 6.0, 4.0, 1.0)
              * CASE WHEN d.is_wiki = 1 THEN 1.35 ELSE 1.0 END
              * CASE
                  WHEN d.mtime_ns > ?5 THEN 1.15
                  WHEN d.mtime_ns > ?6 THEN 1.08
                  ELSE 1.0
                END AS score,
            d.mtime_ns
        FROM docs_fts
        JOIN docs d ON d.path = docs_fts.path
        WHERE docs_fts MATCH ?1
          AND (?2 IS NULL OR d.path LIKE ?2 ESCAPE '\\')
          AND (?3 IS NULL OR (' ' || lower(d.tags) || ' ') LIKE ?3 ESCAPE '\\')
        ORDER BY score ASC
        LIMIT ?4";

    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(
        params![
            fts_expr,
            prefix_like,
            tag_like,
            limit_i64,
            recent_7d,
            recent_30d
        ],
        |row| {
            let tags_raw: String = row.get(3)?;
            let headings_raw: String = row.get(4)?;
            let raw_score: f64 = row.get(7)?;
            let mtime_ns: i64 = row.get(8)?;
            Ok(SearchHit {
                path: row.get(0)?,
                slug: row.get(1)?,
                title: row.get(2)?,
                tags: split_space_tags(&tags_raw),
                headings: headings_raw
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .take(8)
                    .map(ToString::to_string)
                    .collect(),
                sha256: row.get(5)?,
                snippet: row.get(6)?,
                score: -raw_score,
                updated_at: format_iso_from_mtime_ns(mtime_ns),
            })
        },
    )?;

    rows.collect()
}

fn load_recent_docs(
    conn: &Connection,
    path_prefix: Option<&str>,
    tag: Option<&str>,
    limit: usize,
) -> Result<Vec<RecentDoc>, rusqlite::Error> {
    let (prefix_like, tag_like, limit_i64) = build_filter_params(path_prefix, tag, limit);

    let mut stmt = conn.prepare(
        "SELECT path, title, tags, mtime_ns FROM docs
         WHERE (?1 IS NULL OR path LIKE ?1 ESCAPE '\\')
           AND (?2 IS NULL OR (' ' || lower(tags) || ' ') LIKE ?2 ESCAPE '\\')
         ORDER BY mtime_ns DESC
         LIMIT ?3",
    )?;
    let rows = stmt.query_map(params![prefix_like, tag_like, limit_i64], |row| {
        let tags_raw: String = row.get(2)?;
        let mtime_ns: i64 = row.get(3)?;
        Ok(RecentDoc {
            path: row.get(0)?,
            title: row.get(1)?,
            tags: split_space_tags(&tags_raw),
            updated_at: format_iso_from_mtime_ns(mtime_ns),
        })
    })?;
    rows.collect()
}

fn load_backlinks(
    conn: &Connection,
    target_slug: &str,
    self_path: &str,
) -> Result<Vec<String>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT from_path FROM links
         WHERE (to_slug = ?1 OR to_slug IN (SELECT alias_slug FROM doc_aliases WHERE path = ?2))
           AND from_path != ?2
           AND from_path NOT IN ('index.md', 'wiki/index.md', 'log.md', 'wiki/log.md')
         ORDER BY from_path ASC
         LIMIT 50",
    )?;
    let rows = stmt.query_map(params![target_slug, self_path], |row| row.get(0))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn collect_related_links(
    conn: &Connection,
    hits: &[SearchHit],
    max_links: usize,
) -> Result<Vec<String>, rusqlite::Error> {
    let hit_slugs: HashSet<&str> = hits.iter().map(|h| h.slug.as_str()).collect();
    let mut related = BTreeSet::new();

    let mut out_stmt = conn.prepare("SELECT to_slug FROM links WHERE from_path = ?1")?;
    let mut in_stmt = conn.prepare(
        "SELECT from_path FROM links
         WHERE to_slug = ?1
           AND from_path NOT IN ('index.md', 'wiki/index.md', 'log.md', 'wiki/log.md')
         LIMIT 10",
    )?;

    for hit in hits.iter().take(5) {
        if matches!(
            hit.path.as_str(),
            "index.md" | "wiki/index.md" | "log.md" | "wiki/log.md"
        ) {
            continue;
        }
        let outgoing = out_stmt.query_map(params![hit.path], |row| row.get::<_, String>(0))?;
        for slug in outgoing.flatten() {
            if !hit_slugs.contains(slug.as_str()) && !GRAPH_NOISE_SLUGS.contains(&slug.as_str()) {
                related.insert(slug);
            }
        }
        let incoming = in_stmt.query_map(params![hit.slug], |row| row.get::<_, String>(0))?;
        for path in incoming.flatten() {
            let slug = slug_from_path(&path);
            if !hit_slugs.contains(slug.as_str()) && !GRAPH_NOISE_SLUGS.contains(&slug.as_str()) {
                related.insert(slug);
            }
        }
        if related.len() >= max_links {
            break;
        }
    }

    Ok(related.into_iter().take(max_links).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn fts5_diacritics_ranking_backlinks_and_top_content() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = TempDir::new()?;
        let vault_dir = tmp.path().join("vault");
        fs::create_dir_all(vault_dir.join("wiki/concepts"))?;
        fs::create_dir_all(vault_dir.join("inbox/agent-captures"))?;

        fs::write(
            vault_dir.join("wiki/concepts/brain-sync.md"),
            "---\ntitle: Brain Sync\ntags: [arquitetura, seguranca]\n---\n\n## Rules\nEncrypted sync linked to [[shared-memory]] and [[index]].\n",
        )?;
        fs::write(
            vault_dir.join("wiki/concepts/shared-memory.md"),
            "---\ntitle: Shared Memory\ntags: [arquitetura]\n---\n\nDecisão durável sobre memória compartilhada.\n",
        )?;
        fs::write(
            vault_dir.join("inbox/agent-captures/2026-12-11-note.md"),
            "# Brain Sync quick note\n\nMentions brain sync briefly.\n",
        )?;

        let vault = Vault::open(&vault_dir, Path::new("inbox/agent-captures"))?;
        let index = BrainIndex::open(vault, &tmp.path().join("braind.db"))?;
        assert_eq!(index.doc_count()?, 3);

        let res = index.search(Some("decisao compartilhada"), None, None, 5, true)?;
        let SearchOutput::Matches {
            hits, top_content, ..
        } = res
        else {
            return Err("expected matches".into());
        };
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].slug, "shared-memory");
        assert!(
            top_content
                .as_deref()
                .is_some_and(|c| c.contains("Decisão durável"))
        );

        let res = index.search(Some("brain sync"), None, None, 5, false)?;
        let SearchOutput::Matches {
            hits,
            related_links,
            top_content,
            ..
        } = res
        else {
            return Err("expected matches".into());
        };
        assert_eq!(hits[0].path, "wiki/concepts/brain-sync.md");
        assert_eq!(hits[0].headings, vec!["Rules"]);
        assert!(related_links.contains(&"shared-memory".to_string()));
        assert!(!related_links.contains(&"index".to_string()));
        assert!(top_content.is_none());

        // Reading by raw wikilink syntax works too.
        let page = index.read_page("[[shared-memory|Memory]]")?;
        assert_eq!(page.backlinks, vec!["wiki/concepts/brain-sync.md"]);
        Ok(())
    }

    #[test]
    fn upsert_single_updates_index_without_full_walk() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let vault_dir = tmp.path().join("vault");
        fs::create_dir_all(vault_dir.join("wiki"))?;

        let vault = Vault::open(&vault_dir, Path::new("inbox/agent-captures"))?;
        let index = BrainIndex::open(vault, &tmp.path().join("braind.db"))?;

        let written = index.vault().write_markdown(
            "wiki/fast.md",
            "# Fast\n\nUnique nebula token.\n",
            None,
        )?;
        index.upsert_single(&written.path, &written.content)?;

        let res = index.search(Some("nebula"), None, None, 5, false)?;
        let SearchOutput::Matches { hits, .. } = res else {
            return Err("expected matches".into());
        };
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "wiki/fast.md");
        Ok(())
    }

    #[test]
    fn natural_language_query_ignores_stopwords_when_keywords_exist()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let vault_dir = tmp.path().join("vault");
        fs::create_dir_all(vault_dir.join("wiki"))?;

        fs::write(
            vault_dir.join("wiki/oauth.md"),
            "# OAuth Rotation\n\nRefresh tokens rotate on every exchange.\n",
        )?;
        fs::write(
            vault_dir.join("wiki/noise.md"),
            "# Misc\n\nHow does this work? What is our plan for how it works?\n",
        )?;

        let vault = Vault::open(&vault_dir, Path::new("inbox/agent-captures"))?;
        let index = BrainIndex::open(vault, &tmp.path().join("braind.db"))?;

        let res = index.search(Some("how does oauth refresh work"), None, None, 5, false)?;
        let SearchOutput::Matches { hits, .. } = res else {
            return Err("expected matches".into());
        };
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "wiki/oauth.md");

        // All-stopword queries fall back to raw tokens instead of returning empty.
        assert_eq!(extract_query_tokens("to be or not"), vec!["not"]);
        assert_eq!(extract_query_tokens("to be"), vec!["to", "be"]);
        Ok(())
    }

    #[test]
    fn aliases_tag_filter_and_reindex_work() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let vault_dir = tmp.path().join("vault");
        fs::create_dir_all(vault_dir.join("wiki"))?;

        fs::write(
            vault_dir.join("wiki/superfalva.md"),
            "---\ntitle: Superfalva\naliases: [SF, Studio]\ntags: [business]\n---\n\nInline #project/braind note.\n",
        )?;
        fs::write(
            vault_dir.join("wiki/ref.md"),
            "# Ref\n\nPoints to [[SF]] with tag #other.\n",
        )?;

        let vault = Vault::open(&vault_dir, Path::new("inbox/agent-captures"))?;
        let index = BrainIndex::open(vault, &tmp.path().join("braind.db"))?;

        // Read via YAML alias resolves page AND includes backlinks written via alias.
        let page = index.read_page("[[SF]]")?;
        assert_eq!(page.path, "wiki/superfalva.md");
        assert_eq!(page.backlinks, vec!["wiki/ref.md"]);

        // Tag filter works in both keyword search and overview mode (with or without leading `#`).
        let tagged = index.search(None, None, Some("#project/braind"), 10, false)?;
        let SearchOutput::Overview { recent, .. } = tagged else {
            return Err("expected overview".into());
        };
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].path, "wiki/superfalva.md");

        let kw_tagged = index.search(Some("Studio"), None, Some("business"), 10, false)?;
        let SearchOutput::Matches { hits, .. } = kw_tagged else {
            return Err("expected matches".into());
        };
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "wiki/superfalva.md");

        // Full reindex preserves count cleanly.
        assert_eq!(index.reindex()?, 2);
        Ok(())
    }

    #[test]
    fn switching_vault_root_resets_index_without_touching_auth()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let db_path = tmp.path().join("braind.db");
        let first_vault = tmp.path().join("vault-a");
        let second_vault = tmp.path().join("vault-b");
        fs::create_dir_all(&first_vault)?;
        fs::create_dir_all(&second_vault)?;
        fs::write(
            first_vault.join("alpha.md"),
            "# Alpha\n\nSecret alpha note.\n",
        )?;
        fs::write(second_vault.join("beta.md"), "# Beta\n\nFresh beta note.\n")?;

        let auth = crate::auth::AuthStore::open(&db_path, "https://brain.example.com")?;
        let tok = auth.create_static_token("keep-me")?;

        let idx_first = BrainIndex::open(
            Vault::open(&first_vault, Path::new("inbox/agent-captures"))?,
            &db_path,
        )?;
        assert_eq!(idx_first.doc_count()?, 1);
        drop(idx_first);

        // Opening a different vault against the same braind.db clears stale docs from vault-a
        // while keeping auth tokens intact.
        let idx_second = BrainIndex::open(
            Vault::open(&second_vault, Path::new("inbox/agent-captures"))?,
            &db_path,
        )?;
        assert_eq!(idx_second.doc_count()?, 1);
        let res = idx_second.search(Some("alpha"), None, None, 5, false)?;
        let SearchOutput::Matches { hits, .. } = res else {
            return Err("expected matches".into());
        };
        assert!(hits.is_empty());
        assert!(auth.verify_bearer(&tok)?.is_some());
        Ok(())
    }

    #[test]
    fn plural_fallback_profile_overview_and_scope_safe_fallback_work()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let vault_dir = tmp.path().join("vault");
        fs::create_dir_all(vault_dir.join("wiki/projects"))?;
        fs::write(
            vault_dir.join("wiki/profile.md"),
            "# Profile\n\nBuilder focused on local-first Rust tools.\n",
        )?;
        fs::write(
            vault_dir.join("wiki/projects/fitness.md"),
            "# Fitness\n\nMorning workout routine and decisao sobre dieta.\n",
        )?;

        let vault = Vault::open(&vault_dir, Path::new("inbox/agent-captures"))?;
        let index = BrainIndex::open(vault, &tmp.path().join("braind.db"))?;

        let overview = index.search(None, None, None, 10, false)?;
        let SearchOutput::Overview {
            profile_path,
            profile_content,
            recent,
            ..
        } = overview
        else {
            return Err("expected overview".into());
        };
        assert_eq!(profile_path.as_deref(), Some("wiki/profile.md"));
        assert!(
            profile_content
                .as_deref()
                .is_some_and(|c| c.contains("local-first Rust tools"))
        );
        assert!(recent.iter().all(|doc| doc.updated_at.is_some()));

        let plural_en = index.search(Some("workouts"), None, None, 5, true)?;
        let SearchOutput::Matches { hits, .. } = plural_en else {
            return Err("expected matches".into());
        };
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "wiki/projects/fitness.md");
        assert!(hits[0].updated_at.is_some());

        let plural_pt = index.search(Some("decisoes"), None, None, 5, false)?;
        let SearchOutput::Matches { hits, .. } = plural_pt else {
            return Err("expected matches".into());
        };
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "wiki/projects/fitness.md");

        let miss_unscoped = index.search(Some("breakfast"), None, None, 5, true)?;
        let SearchOutput::Matches {
            hits,
            fallback_context,
            ..
        } = miss_unscoped
        else {
            return Err("expected matches".into());
        };
        assert!(hits.is_empty());
        assert!(
            fallback_context.as_deref().is_some_and(
                |fb| fb.contains("untrusted user data") && fb.contains("wiki/profile.md")
            )
        );

        let miss_scoped = index.search(Some("breakfast"), Some("inbox/"), None, 5, true)?;
        let SearchOutput::Matches {
            hits,
            fallback_context,
            ..
        } = miss_scoped
        else {
            return Err("expected matches".into());
        };
        assert!(hits.is_empty());
        assert!(fallback_context.is_none());

        let page = index.read_page("wiki/projects/fitness.md")?;
        assert!(page.updated_at.is_some());
        Ok(())
    }
}
