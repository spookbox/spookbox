//! Embedded `apps/web/dist` static asset handler (`rust-embed`) with confined
//! `--web-dir` dev override (`cap_std::fs::Dir` + `O_NOFOLLOW`) and strict MIME types.

use std::io::Read;
use std::path::Path;

use axum::body::Body;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use cap_std::fs::{Dir, OpenOptions};
use rust_embed::Embed;

use crate::GatewayState;
use crate::error::GatewayError;

#[derive(Embed)]
#[folder = "$OUT_DIR/web-dist"]
struct EmbeddedWebAssets;

/// Serves static frontend assets (including `/wasm/ghostty-vt.wasm` and `/wasm/spookbox-protocol.wasm`)
/// from `--web-dir` when configured, or from the embedded `apps/web/dist` bundle otherwise.
pub async fn serve_static_asset(State(state): State<GatewayState>, uri: Uri) -> Response {
    let raw_path = uri.path();
    // Never fall back /api/* misses to index.html.
    if raw_path.starts_with("/api/") || raw_path == "/api" {
        return GatewayError::NotFound("API route not found".to_owned()).into_response();
    }

    let trimmed = raw_path.trim_start_matches('/');
    let rel_path = if trimmed.is_empty() {
        "index.html"
    } else {
        trimmed
    };

    if !is_safe_asset_path(rel_path) {
        return GatewayError::Forbidden {
            code: "forbidden_path",
            message: "invalid static asset path".to_owned(),
        }
        .into_response();
    }

    if let Some((bytes, resolved_path)) = load_asset(&state, rel_path) {
        return build_asset_response(bytes, &resolved_path);
    }

    // SPA navigation fallback ONLY for extension-less routes outside asset directories.
    let is_spa_route = !rel_path.contains('.')
        && !rel_path.starts_with("assets/")
        && !rel_path.starts_with("wasm/")
        && !rel_path.starts_with("fonts/");
    if is_spa_route && let Some((bytes, resolved_path)) = load_asset(&state, "index.html") {
        return build_asset_response(bytes, &resolved_path);
    }

    GatewayError::NotFound(format!("asset not found: /{rel_path}")).into_response()
}

fn load_asset(state: &GatewayState, rel_path: &str) -> Option<(Vec<u8>, String)> {
    if let Some(web_dir) = &state.config.web_dir {
        read_confined_web_file(web_dir, rel_path).map(|bytes| (bytes, rel_path.to_owned()))
    } else {
        EmbeddedWebAssets::get(rel_path).map(|f| (f.data.into_owned(), rel_path.to_owned()))
    }
}

fn build_asset_response(bytes: Vec<u8>, rel_path: &str) -> Response {
    let mime = content_type_for_path(rel_path);
    let cache = if rel_path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };

    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(mime));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static(cache));
    response
}

fn is_safe_asset_path(rel_path: &str) -> bool {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.contains('\\')
        || rel_path.contains('\0')
    {
        return false;
    }
    for segment in rel_path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
    }
    true
}

fn read_confined_web_file(web_dir: &Path, rel_path: &str) -> Option<Vec<u8>> {
    let root = Dir::open_ambient_dir(web_dir, cap_std::ambient_authority()).ok()?;
    let (parent_dir, file_name) = match rel_path.rsplit_once('/') {
        Some((parent, leaf)) => {
            let mut cur = root;
            for segment in parent.split('/') {
                cur = open_dir_component_nofollow(&cur, segment)?;
            }
            (cur, leaf)
        }
        None => (root, rel_path),
    };

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    let mut file = parent_dir.open_with(file_name, &opts).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn open_dir_component_nofollow(parent: &Dir, segment: &str) -> Option<Dir> {
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        let mut opts = OpenOptions::new();
        opts.read(true);
        opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
        let file = parent.open_with(segment, &opts).ok()?;
        Some(Dir::from_std_file(file.into_std()))
    }
    #[cfg(not(unix))]
    {
        let meta = parent.symlink_metadata(segment).ok()?;
        if meta.is_symlink() || !meta.is_dir() {
            return None;
        }
        parent.open_dir(segment).ok()
    }
}

/// Returns the explicit MIME type for supported static assets (always `application/wasm` for `.wasm`).
#[must_use]
pub fn content_type_for_path(rel_path: &str) -> &'static str {
    let ext = rel_path
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("wasm") => "application/wasm",
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("woff2") => "font/woff2",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("json") => "application/json",
        Some("ico") => "image/x-icon",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}
