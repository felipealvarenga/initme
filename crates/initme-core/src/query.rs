pub const INDEX_CANDIDATES: &[&str] = &["wiki/index.md", "index.md"];
pub const PROFILE_CANDIDATES: &[&str] = &["wiki/profile.md", "profile.md"];
pub const GRAPH_NOISE_SLUGS: &[&str] = &["index", "schema", "log"];

pub const STOPWORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does", "for", "from", "how",
    "in", "into", "is", "it", "my", "of", "on", "or", "our", "that", "the", "this", "to", "what",
    "when", "where", "which", "who", "why", "with", "work", "works", "ao", "aos", "com", "como",
    "da", "das", "de", "do", "dos", "e", "em", "essa", "esse", "esta", "este", "eu", "foi", "ja",
    "mais", "mas", "me", "meu", "meus", "minha", "minhas", "na", "nas", "no", "nos", "o", "os",
    "ou", "para", "pela", "pelo", "por", "pra", "qual", "quais", "quando", "que", "quem", "se",
    "sem", "ser", "sobre", "seu", "seus", "sua", "suas", "tem", "um", "uma", "uns", "umas",
];

/// Strip `[[target|alias#heading]]` syntax down to the bare target page name.
pub fn strip_wikilink_syntax(raw: &str) -> &str {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix("[[")
        .and_then(|s| s.strip_suffix("]]"))
        .unwrap_or(trimmed);
    inner
        .split('|')
        .next()
        .unwrap_or("")
        .split('#')
        .next()
        .unwrap_or("")
        .trim()
}

/// Extract normalized search tokens, filtering EN and PT-BR stopwords unless all tokens are stopwords.
pub fn extract_query_tokens(query: &str) -> Vec<String> {
    let mut raw = Vec::new();
    let mut current = String::new();
    for ch in query.chars() {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                current.push(lower);
            }
        } else if !current.is_empty() {
            raw.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        raw.push(current);
    }
    let filtered: Vec<String> = raw
        .iter()
        .filter(|tok| !STOPWORDS.contains(&tok.as_str()))
        .cloned()
        .collect();
    let mut tokens = if filtered.is_empty() { raw } else { filtered };
    tokens.truncate(16);
    tokens
}

/// Format query tokens into a safe SQLite FTS5 `MATCH` expression joined by `op` (`" AND "` / `" OR "`).
pub fn build_fts_query(tokens: &[String], op: &str) -> String {
    tokens
        .iter()
        .map(|tok| {
            let escaped = tok.replace('"', "");
            if escaped.len() >= 3 {
                format!("\"{escaped}\"*")
            } else {
                format!("\"{escaped}\"")
            }
        })
        .collect::<Vec<_>>()
        .join(op)
}

/// Escape wildcard characters for SQLite `LIKE ... ESCAPE '\'` clauses.
pub fn escape_like(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// Normalize English and Portuguese plural/inflected query tokens to singular stems for FTS fallback.
pub fn expand_singular_tokens(tokens: &[String]) -> Vec<String> {
    tokens
        .iter()
        .map(|tok| singular_stem(tok).unwrap_or_else(|| tok.clone()))
        .collect()
}

fn singular_stem(token: &str) -> Option<String> {
    const RULES: &[(&str, &str)] = &[
        ("ões", "ao"),
        ("oes", "ao"),
        ("ães", "ao"),
        ("aes", "ao"),
        ("éis", "el"),
        ("eis", "el"),
        ("ais", "al"),
        ("óis", "ol"),
        ("ois", "ol"),
        ("gens", "gem"),
        ("vens", "vem"),
        ("ies", "y"),
        ("ches", "ch"),
        ("shes", "sh"),
        ("xes", "x"),
        ("zes", "z"),
        ("s", ""),
    ];
    if token.chars().count() < 4 {
        return None;
    }
    for &(suffix, replacement) in RULES {
        if let Some(stem) = token.strip_suffix(suffix)
            && stem.chars().count() + replacement.chars().count() >= 3
        {
            return Some(format!("{stem}{replacement}"));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_en_and_pt_stopwords_with_fallback() {
        assert_eq!(
            extract_query_tokens("o que eu decidi sobre a minha viagem para o japao"),
            vec!["decidi", "viagem", "japao"]
        );
        assert_eq!(extract_query_tokens("to be or not"), vec!["not"]);
        assert_eq!(extract_query_tokens("to be"), vec!["to", "be"]);
        assert_eq!(strip_wikilink_syntax("[[page#sec|Label]]"), "page");
    }

    #[test]
    fn expands_en_and_pt_plural_tokens() {
        let tokens: Vec<String> = [
            "decisoes",
            "viagens",
            "mensagens",
            "projetos",
            "stories",
            "boxes",
            "workouts",
            "tokens",
            "screens",
            "rust",
            "bus",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(
            expand_singular_tokens(&tokens),
            vec![
                "decisao", "viagem", "mensagem", "projeto", "story", "box", "workout", "token",
                "screen", "rust", "bus"
            ]
        );
    }
}
