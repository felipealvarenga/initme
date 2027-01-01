use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::auth::AuthStore;

const SYNC_HOOK_PY: &str = include_str!("sync/hook.py");
const SYNC_INSTALL_SH: &str = include_str!("sync/install.sh");

fn sync_asset_response(body: String, content_type: &'static str) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    resp.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    resp
}

/// Serve the self-hosted CLI auto-sync hook script configured for this server's MCP URL.
pub async fn sync_hook_py(State(auth): State<AuthStore>) -> Response {
    let mcp_url = format!("{}/mcp", auth.public_url().trim_end_matches('/'));
    sync_asset_response(
        SYNC_HOOK_PY.replace("__INITME_MCP_URL__", &mcp_url),
        "text/x-python; charset=utf-8",
    )
}

/// Serve the CLI auto-sync shell installer pointed at this server's public URL.
pub async fn sync_install_sh(State(auth): State<AuthStore>) -> Response {
    let base = auth.public_url().trim_end_matches('/');
    sync_asset_response(
        SYNC_INSTALL_SH.replace("__INITME_BASE_URL__", base),
        "text/x-shellscript; charset=utf-8",
    )
}
