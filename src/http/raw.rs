//! Raw file serving (`ETag`/`304`), pure-Rust SVG badges, and Atom XML feeds.

use std::net::IpAddr;
use std::path::Path;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::acl::{AclEngine, AuditLog, AuthzRequest, Policy};
use crate::auth::Principal;
use crate::error::Result;
use crate::git::read::{list_commits, read_blob};
use crate::git::write::list_releases;
use crate::http::{AppState, extract_principal_with_peer};
use crate::path::RepoPath;
use crate::radicle::{CobStore, IssueState};
use crate::store::RepoRecord;

/// Serves a raw repository file blob with MIME detection, `ETag`, and `If-None-Match` (`304`).
pub fn serve_raw_blob(
    bare_dir: &Path,
    rev: Option<&str>,
    file_path: &str,
    req_headers: &HeaderMap,
    is_private: bool,
) -> Result<Response> {
    let blob = read_blob(bare_dir, rev, file_path)?;
    let etag = format!("\"{}\"", blob.oid);
    if let Some(inm) = req_headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        && inm
            .split(',')
            .any(|tag| tag.trim().trim_start_matches("W/") == etag)
    {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        if let Ok(val) = HeaderValue::from_str(&etag) {
            resp.headers_mut().insert(header::ETAG, val);
        }
        return Ok(resp);
    }

    let content_type = safe_mime_for_path(file_path, blob.is_binary);
    let cache_ctrl = if is_private {
        "private, no-cache"
    } else {
        "public, max-age=60"
    };

    let mut resp = Response::new(Body::from(blob.bytes));
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(val) = HeaderValue::from_str(&etag) {
        resp.headers_mut().insert(header::ETAG, val);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static(cache_ctrl));
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    if content_type == "application/pdf" {
        resp.headers_mut().insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment"),
        );
    }
    Ok(resp)
}

/// Handles shortcut `GET /<owner/.../repo>/raw/<rev>/<*path>` requests routed from the fallback handler.
pub fn handle_raw_shortcut(
    state: &AppState,
    raw_path: &str,
    headers: &HeaderMap,
    via_unix: bool,
    peer_ip: Option<IpAddr>,
) -> Option<Response> {
    let trimmed = raw_path.trim_start_matches('/');
    let mut matched: Option<(RepoPath, &str)> = None;
    let mut search_from = 0usize;
    while let Some(rel) = trimmed[search_from..].find("/raw/") {
        let idx = search_from + rel;
        let repo_part = &trimmed[..idx];
        let rest = &trimmed[idx + "/raw/".len()..];
        if let Ok(cand) = RepoPath::parse_transport(repo_part)
            && !(cand.is_root_repo() && crate::path::is_reserved_root_name(cand.name().as_str()))
            && state.store.get_repo_by_path(&cand).ok().flatten().is_some()
        {
            matched = Some((cand, rest));
        }
        search_from = idx + 1;
    }

    let (rp, rest) = match matched {
        Some(pair) => pair,
        None => {
            let (repo_part, rest) = trimmed.split_once("/raw/")?;
            let rp = match RepoPath::parse_transport(repo_part) {
                Ok(p) => p,
                Err(e) => return Some((StatusCode::BAD_REQUEST, e.to_string()).into_response()),
            };
            if rp.is_root_repo() && crate::path::is_reserved_root_name(rp.name().as_str()) {
                return None;
            }
            (rp, rest)
        }
    };
    let (rev, file_path) = rest.split_once('/')?;
    if rev.is_empty() || file_path.is_empty() {
        return None;
    }
    let principal = match extract_principal_with_peer(headers, via_unix, peer_ip, state) {
        Ok(p) => p,
        Err(e) => return Some((StatusCode::UNAUTHORIZED, e.to_string()).into_response()),
    };
    let policy = match Policy::load_or_default(&state.config.policy_path()) {
        Ok(p) => p,
        Err(e) => return Some((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()),
    };
    let acl = AclEngine::new(policy, state.store.clone());
    let dec = match acl.evaluate(&AuthzRequest {
        principal: principal.clone(),
        action: "repo:read".to_string(),
        path: rp.clone(),
        ref_name: None,
        repo: None,
    }) {
        Ok(d) => d,
        Err(e) => return Some((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()),
    };
    let _ =
        AuditLog::new(&state.config.state_dir).record(&principal.label(), "repo:read", None, &dec);
    if !dec.allowed {
        let code = if matches!(principal, Principal::Anonymous) {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::FORBIDDEN
        };
        return Some((code, format!("access denied: {:?}", dec.reason)).into_response());
    }

    let bare = rp.bare_disk_path(&state.config.repos_dir);
    if !bare.exists() {
        return Some((StatusCode::NOT_FOUND, "repository not found").into_response());
    }
    let is_private = state
        .store
        .get_repo_by_path(&rp)
        .ok()
        .flatten()
        .is_some_and(|r| r.private);

    match serve_raw_blob(&bare, Some(rev), file_path, headers, is_private) {
        Ok(resp) => Some(resp),
        Err(e) => Some(crate::http::ApiError(e).into_response()),
    }
}

fn safe_mime_for_path(path: &str, is_binary: bool) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "pdf" => "application/pdf",
        "json" => "application/json; charset=utf-8",
        "toml" | "yaml" | "yml" | "md" | "markdown" | "txt" | "rs" | "fol" | "nix" | "go"
        | "ts" | "js" | "py" | "c" | "h" | "cpp" | "zig" | "lua" | "sh" | "css" | "sql"
        | "html" | "htm" | "svg" | "xml" => "text/plain; charset=utf-8",
        _ if is_binary => "application/octet-stream",
        _ => "text/plain; charset=utf-8",
    }
}

// -----------------------------------------------------------------------------
// Pure-Rust SVG Badges
// -----------------------------------------------------------------------------

/// Renders a static shields.io-style SVG badge (zero executable content).
pub fn render_svg_badge(label: &str, value: &str, color_hex: &str) -> Response {
    let safe_color = if is_valid_hex_color(color_hex) {
        color_hex
    } else {
        "#555"
    };
    let left_w = (label.chars().count() as u32 * 7 + 16).max(36);
    let right_w = (value.chars().count() as u32 * 7 + 16).max(36);
    let total_w = left_w + right_w;
    let left_x = left_w / 2;
    let right_x = left_w + right_w / 2;
    let safe_label = escape_xml(label);
    let safe_value = escape_xml(value);

    let svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{total_w}\" height=\"20\" role=\"img\" aria-label=\"{safe_label}: {safe_value}\">\
<linearGradient id=\"s\" x2=\"0\" y2=\"100%\"><stop offset=\"0\" stop-color=\"#bbb\" stop-opacity=\".1\"/><stop offset=\"1\" stop-opacity=\".1\"/></linearGradient>\
<clipPath id=\"r\"><rect width=\"{total_w}\" height=\"20\" rx=\"3\" fill=\"#fff\"/></clipPath>\
<g clip-path=\"url(#r)\"><rect width=\"{left_w}\" height=\"20\" fill=\"#555\"/><rect x=\"{left_w}\" width=\"{right_w}\" height=\"20\" fill=\"{safe_color}\"/><rect width=\"{total_w}\" height=\"20\" fill=\"url(#s)\"/></g>\
<g fill=\"#fff\" text-anchor=\"middle\" font-family=\"Verdana,Geneva,DejaVu Sans,sans-serif\" font-size=\"11\">\
<text x=\"{left_x}\" y=\"14\">{safe_label}</text>\
<text x=\"{right_x}\" y=\"14\">{safe_value}</text>\
</g></svg>"
    );

    let mut resp = Response::new(Body::from(svg));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

fn is_valid_hex_color(raw: &str) -> bool {
    let Some(hex) = raw.strip_prefix('#') else {
        return false;
    };
    matches!(hex.len(), 3 | 6) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Builds a repository status SVG badge (`ci`, `release`, or `issues`).
pub fn build_repo_badge(bare_dir: &Path, rec: &RepoRecord, kind: &str) -> Result<Response> {
    match kind {
        "ci" => {
            let head_oid = list_commits(bare_dir, Some(&rec.default_branch), 1, 0, None)
                .ok()
                .and_then(|v| v.into_iter().next())
                .map(|c| c.oid);
            let statuses: Vec<_> = match head_oid {
                Some(ref sha) => rec
                    .ci_statuses
                    .iter()
                    .filter(|s| &s.commit == sha)
                    .collect(),
                None => Vec::new(),
            };
            let (val, color) = if statuses.is_empty() {
                ("unknown", "#9f9f9f")
            } else if statuses
                .iter()
                .any(|s| s.state == "failure" || s.state == "error")
            {
                ("failing", "#e05d44")
            } else if statuses.iter().any(|s| s.state == "pending") {
                ("pending", "#dfb317")
            } else {
                ("passing", "#4c1")
            };
            Ok(render_svg_badge("ci", val, color))
        }
        "release" => {
            let latest = list_releases(bare_dir)
                .ok()
                .and_then(|v| v.into_iter().next());
            match latest {
                Some(rel) => Ok(render_svg_badge("release", &rel.tag, "#007ec6")),
                None => Ok(render_svg_badge("release", "none", "#9f9f9f")),
            }
        }
        "issues" => {
            let open = CobStore::list_issues(bare_dir, Some(IssueState::Open))
                .map(|v| v.len())
                .unwrap_or(0);
            let color = if open == 0 { "#4c1" } else { "#007ec6" };
            Ok(render_svg_badge("issues", &format!("{open} open"), color))
        }
        other => Err(crate::error::VecoError::NotFound(format!(
            "unknown badge kind: {other}"
        ))),
    }
}

// -----------------------------------------------------------------------------
// Atom XML Feeds (RFC 4287)
// -----------------------------------------------------------------------------

/// Builds an Atom 1.0 XML feed for repository `commits`, `releases`, or `issues`.
pub fn build_repo_feed(
    bare_dir: &Path,
    rec: &RepoRecord,
    domain: &str,
    kind: &str,
) -> Result<Response> {
    let base_url = format!("https://{domain}/{}", rec.path);
    let mut entries = String::new();
    let updated = rec.updated_at.to_rfc3339();
    let feed_title = match kind {
        "commits" => {
            for c in list_commits(bare_dir, Some(&rec.default_branch), 30, 0, None)? {
                entries.push_str(&format!(
                    "<entry><id>urn:veco:commit:{}</id><title>{}</title><updated>{}</updated><author><name>{}</name></author><link href=\"{}/commit/{}\"/><summary>{}</summary></entry>\n",
                    escape_xml(&c.oid),
                    escape_xml(&c.subject),
                    c.committed_at.to_rfc3339(),
                    escape_xml(&c.author_name),
                    escape_xml(&base_url),
                    escape_xml(&c.oid),
                    escape_xml(&c.message),
                ));
            }
            format!("{} — Commits", rec.path)
        }
        "releases" => {
            for r in list_releases(bare_dir)? {
                entries.push_str(&format!(
                    "<entry><id>urn:veco:release:{}:{}</id><title>{}</title><updated>{}</updated><author><name>{}</name></author><link href=\"{}/releases/tag/{}\"/><summary>{}</summary></entry>\n",
                    rec.uuid,
                    escape_xml(&r.tag),
                    escape_xml(&format!("{} — {}", r.tag, r.title)),
                    r.created_at.to_rfc3339(),
                    escape_xml(&r.author),
                    escape_xml(&base_url),
                    escape_xml(&r.tag),
                    escape_xml(&r.body),
                ));
            }
            format!("{} — Releases", rec.path)
        }
        "issues" => {
            for i in CobStore::list_issues(bare_dir, None)? {
                entries.push_str(&format!(
                    "<entry><id>urn:veco:issue:{}</id><title>{}</title><updated>{}</updated><author><name>{}</name></author><link href=\"{}/issues/{}\"/><summary>{}</summary></entry>\n",
                    escape_xml(&i.id),
                    escape_xml(&format!("#{} {}", i.number, i.title)),
                    i.updated_at.to_rfc3339(),
                    escape_xml(&i.author),
                    escape_xml(&base_url),
                    i.number,
                    escape_xml(&i.description),
                ));
            }
            format!("{} — Issues", rec.path)
        }
        other => {
            return Err(crate::error::VecoError::NotFound(format!(
                "unknown feed kind: {other}"
            )));
        }
    };

    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <feed xmlns=\"http://www.w3.org/2005/Atom\">\n\
         <id>urn:veco:feed:{}:{kind}</id>\n\
         <title>{}</title>\n\
         <updated>{updated}</updated>\n\
         <link href=\"{}\"/>\n\
         {entries}</feed>\n",
        rec.uuid,
        escape_xml(&feed_title),
        escape_xml(&base_url),
    );

    let mut resp = Response::new(Body::from(xml));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/atom+xml; charset=utf-8"),
    );
    Ok(resp)
}

fn escape_xml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}
