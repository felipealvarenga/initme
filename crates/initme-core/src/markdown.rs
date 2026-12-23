use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

const FORBIDDEN_TOP_DIRS: &[&str] = &[".git", ".obsidian", ".initme", ".brain", ".memory"];

#[derive(Debug, Clone)]
pub struct ParsedMarkdown {
    pub title: String,
    pub aliases: Vec<String>,
    pub tags: Vec<String>,
    pub headings: Vec<String>,
    pub wikilinks: Vec<String>,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathError {
    Invalid(String),
    Escape,
    NotMarkdown,
}

/// Normalize and confine a relative Markdown note path without touching the filesystem.
pub fn normalize_md_path(raw: &str) -> Result<String, PathError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\\') {
        return Err(PathError::Invalid(raw.to_string()));
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(part) => {
                let s = part
                    .to_str()
                    .ok_or_else(|| PathError::Invalid(raw.to_string()))?;
                if clean.as_os_str().is_empty() && FORBIDDEN_TOP_DIRS.contains(&s) {
                    return Err(PathError::Invalid(format!("access to '{s}' is forbidden")));
                }
                clean.push(part);
            }
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) | Component::ParentDir => {
                return Err(PathError::Escape);
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(PathError::Invalid(raw.to_string()));
    }
    let is_md = clean
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("md"));
    if !is_md {
        return Err(PathError::NotMarkdown);
    }
    Ok(clean
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => p.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/"))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn slug_from_path(rel_path: &str) -> String {
    let stem = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(rel_path);
    slugify(stem)
}

pub fn slugify(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(80));
    let mut last_dash = true;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 80 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "note".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n\n[...truncated]", &text[..end])
}

pub fn yaml_scalar(raw: &str) -> String {
    let cleaned = raw.replace(['\r', '\n'], " ");
    let escaped = cleaned.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Extract YAML frontmatter metadata, headings, wikilinks, and inline tags from a Markdown document.
pub fn parse_markdown(rel_path: &str, content: &str) -> ParsedMarkdown {
    let (fm_title, aliases, mut tags, body_slice) = split_frontmatter(content);

    let mut headings = Vec::new();
    let mut h1_title: Option<String> = None;
    let mut links = BTreeSet::new();
    let mut inline_tags = BTreeSet::new();
    let mut in_fence = false;

    for line in body_slice.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('#') {
            let hashes = 1 + rest.bytes().take_while(|&b| b == b'#').count();
            let after = &trimmed[hashes..];
            if after.starts_with(' ') {
                let heading = after.trim().to_string();
                if !heading.is_empty() {
                    if hashes == 1 && h1_title.is_none() {
                        h1_title = Some(heading.clone());
                    }
                    headings.push(heading);
                }
            }
        }
        extract_wikilinks(line, &mut links);
        extract_inline_tags(line, &mut inline_tags);
    }

    for tag in inline_tags {
        if !tags.iter().any(|t| t.eq_ignore_ascii_case(&tag)) {
            tags.push(tag);
        }
    }

    let fallback_title = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(rel_path)
        .to_string();

    ParsedMarkdown {
        title: fm_title.or(h1_title).unwrap_or(fallback_title),
        aliases,
        tags,
        headings,
        wikilinks: links.into_iter().collect(),
        body: body_slice.to_string(),
    }
}

#[derive(Clone, Copy)]
enum YamlListField {
    None,
    Tags,
    Aliases,
}

fn split_frontmatter(content: &str) -> (Option<String>, Vec<String>, Vec<String>, &str) {
    let Some(rest) = content
        .strip_prefix("---\n")
        .or_else(|| content.strip_prefix("---\r\n"))
    else {
        return (None, Vec::new(), Vec::new(), content);
    };

    let mut fm_end = None;
    let mut offset = 0;
    for line in rest.split_inclusive('\n') {
        if line.trim_end_matches(['\r', '\n']) == "---" {
            fm_end = Some((offset, offset + line.len()));
            break;
        }
        offset += line.len();
    }

    let Some((yaml_end, body_start)) = fm_end else {
        return (None, Vec::new(), Vec::new(), content);
    };
    let yaml = &rest[..yaml_end];
    let body = &rest[body_start..];

    let mut title = None;
    let mut aliases = Vec::new();
    let mut tags = Vec::new();
    let mut active_list = YamlListField::None;

    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !matches!(active_list, YamlListField::None) {
            if let Some(item) = trimmed.strip_prefix("- ") {
                let value = unquote_yaml(item.trim());
                if !value.is_empty() {
                    match active_list {
                        YamlListField::Tags => push_tag(&mut tags, &value),
                        YamlListField::Aliases => aliases.push(value),
                        YamlListField::None => {}
                    }
                }
                continue;
            }
            if !line.starts_with(' ') && !line.starts_with('\t') {
                active_list = YamlListField::None;
            }
        }
        let Some((key, raw_val)) = trimmed.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let val = raw_val.trim();
        match key {
            "title" => {
                let t = unquote_yaml(val);
                if !t.is_empty() {
                    title = Some(t);
                }
            }
            "tags" | "tag" => {
                if val.is_empty() {
                    active_list = YamlListField::Tags;
                } else {
                    for item in parse_yaml_inline_list(val) {
                        push_tag(&mut tags, &item);
                    }
                }
            }
            "aliases" | "alias" => {
                if val.is_empty() {
                    active_list = YamlListField::Aliases;
                } else {
                    aliases.extend(parse_yaml_inline_list(val));
                }
            }
            _ => {}
        }
    }

    (title, aliases, tags, body)
}

fn parse_yaml_inline_list(val: &str) -> Vec<String> {
    if let Some(inner) = val.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        inner
            .split(',')
            .map(|part| unquote_yaml(part.trim()))
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        let single = unquote_yaml(val);
        if single.is_empty() {
            Vec::new()
        } else {
            vec![single]
        }
    }
}

fn unquote_yaml(val: &str) -> String {
    let trimmed = val.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].trim().to_string()
    } else {
        trimmed.to_string()
    }
}

fn push_tag(tags: &mut Vec<String>, raw: &str) {
    let clean = raw.trim().trim_start_matches('#');
    if !clean.is_empty() && !tags.iter().any(|t| t.eq_ignore_ascii_case(clean)) {
        tags.push(clean.to_string());
    }
}

fn extract_wikilinks(line: &str, out: &mut BTreeSet<String>) {
    let mut rest = line;
    while let Some(open) = rest.find("[[") {
        let after = &rest[open + 2..];
        let Some(close) = after.find("]]") else {
            break;
        };
        let target = after[..close]
            .split('|')
            .next()
            .unwrap_or("")
            .split('#')
            .next()
            .unwrap_or("")
            .trim();
        if !target.is_empty() && !target.contains('\n') {
            let slug = slug_from_path(target);
            if !slug.is_empty() {
                out.insert(slug);
            }
        }
        rest = &after[close + 2..];
    }
}

fn extract_inline_tags(line: &str, out: &mut BTreeSet<String>) {
    let mut in_code = false;
    let chars: Vec<(usize, char)> = line.char_indices().collect();
    let mut i = 0;
    while i < chars.len() {
        let (byte_idx, ch) = chars[i];
        if ch == '`' {
            in_code = !in_code;
            i += 1;
            continue;
        }
        if in_code || ch != '#' {
            i += 1;
            continue;
        }
        let valid_before = i == 0
            || matches!(
                chars[i - 1].1,
                ' ' | '\t' | '(' | '[' | ',' | ';' | ':' | '"' | '\''
            );
        if !valid_before || i + 1 >= chars.len() {
            i += 1;
            continue;
        }
        let next = chars[i + 1].1;
        if !(next.is_alphabetic() || next == '_') {
            i += 1;
            continue;
        }
        let start = byte_idx + 1;
        let mut j = i + 1;
        while j < chars.len() {
            let c = chars[j].1;
            if c.is_alphanumeric() || matches!(c, '_' | '-' | '/') {
                j += 1;
            } else {
                break;
            }
        }
        let end = if j < chars.len() {
            chars[j].0
        } else {
            line.len()
        };
        let tag = line[start..end].trim_end_matches('/');
        if !tag.is_empty() {
            out.insert(tag.to_string());
        }
        i = j;
    }
}
