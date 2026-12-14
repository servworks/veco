//! OpenAPI 3.1 JSON schema generator for `/api/v1/veco/*` (`GET /api/v1/veco/schema` & `veco api schema`).

use serde_json::{Map, Value, json};

/// Builds the OpenAPI 3.1.0 JSON schema describing veco's native HTTP API.
pub fn build_openapi_schema(domain: &str) -> Value {
    let mut paths = Map::new();
    let entries: &[(&str, Value)] = &[
        (
            "/metrics",
            json!({ "get": { "summary": "Prometheus text exposition metrics" } }),
        ),
        (
            "/api/v1/veco/health",
            json!({ "get": { "summary": "Server health and Radicle node status" } }),
        ),
        (
            "/api/v1/veco/schema",
            json!({ "get": { "summary": "OpenAPI 3.1 schema document" } }),
        ),
        (
            "/api/v1/veco/languages",
            json!({ "get": { "summary": "List registered languages and loaded Tree-sitter grammars" } }),
        ),
        (
            "/{repo_path}/raw/{rev}/{path}",
            json!({ "get": { "summary": "Raw file download with ETag/304 support" } }),
        ),
        (
            "/api/v1/veco/events",
            json!({
                "get": {
                    "summary": "Real-time ACL-filtered Server-Sent Events stream",
                    "parameters": [
                        { "name": "repo", "in": "query", "schema": { "type": "string" } },
                        { "name": "type", "in": "query", "schema": { "type": "string" } }
                    ]
                }
            }),
        ),
        (
            "/api/v1/veco/whoami",
            json!({ "get": { "summary": "Return authenticated caller principal" } }),
        ),
        (
            "/api/v1/veco/users",
            json!({
                "get": { "summary": "List users" },
                "post": { "summary": "Create user (admin)" }
            }),
        ),
        (
            "/api/v1/veco/users/{username}",
            json!({
                "get": { "summary": "Get user details" },
                "delete": { "summary": "Delete user (admin)" }
            }),
        ),
        (
            "/api/v1/veco/users/{username}/keys",
            json!({
                "get": { "summary": "List user SSH public keys" },
                "post": { "summary": "Add SSH public key for user" }
            }),
        ),
        (
            "/api/v1/veco/users/{username}/keys/{id}",
            json!({ "delete": { "summary": "Delete user SSH key" } }),
        ),
        (
            "/api/v1/veco/ssh-keys/{id}",
            json!({ "delete": { "summary": "Delete SSH key by UUID or fingerprint" } }),
        ),
        (
            "/api/v1/veco/deploy-keys/{id}",
            json!({ "delete": { "summary": "Delete deploy key by UUID or fingerprint" } }),
        ),
        (
            "/api/v1/veco/tokens",
            json!({
                "get": { "summary": "List personal access tokens" },
                "post": { "summary": "Create scoped personal access token" }
            }),
        ),
        (
            "/api/v1/veco/tokens/{id}",
            json!({ "delete": { "summary": "Revoke personal access token" } }),
        ),
        (
            "/api/v1/veco/orgs",
            json!({
                "get": { "summary": "List visible organizations" },
                "post": { "summary": "Create organization" }
            }),
        ),
        (
            "/api/v1/veco/orgs/{name}",
            json!({
                "get": { "summary": "Get organization details" },
                "delete": { "summary": "Delete organization (admin)" }
            }),
        ),
        (
            "/api/v1/veco/orgs/{name}/members",
            json!({ "post": { "summary": "Add organization member" } }),
        ),
        (
            "/api/v1/veco/orgs/{name}/members/{username}",
            json!({ "delete": { "summary": "Remove organization member" } }),
        ),
        (
            "/api/v1/veco/orgs/{name}/teams",
            json!({ "post": { "summary": "Create organization team" } }),
        ),
        (
            "/api/v1/veco/orgs/{name}/teams/{team}",
            json!({ "delete": { "summary": "Delete organization team" } }),
        ),
        (
            "/api/v1/veco/orgs/{name}/teams/{team}/members",
            json!({ "post": { "summary": "Add user to organization team" } }),
        ),
        (
            "/api/v1/veco/orgs/{name}/teams/{team}/members/{username}",
            json!({ "delete": { "summary": "Remove user from organization team" } }),
        ),
        (
            "/api/v1/veco/repos",
            json!({
                "get": { "summary": "List ACL-visible repositories" },
                "post": { "summary": "Create repository" }
            }),
        ),
        (
            "/api/v1/veco/trash",
            json!({ "get": { "summary": "List trashed repositories" } }),
        ),
        (
            "/api/v1/veco/trash/{id}/restore",
            json!({ "post": { "summary": "Restore repository from trash" } }),
        ),
        (
            "/api/v1/veco/trash/{id}/purge",
            json!({ "delete": { "summary": "Permanently purge trashed repository" } }),
        ),
        (
            "/api/v1/veco/folders",
            json!({
                "get": { "summary": "List folder entries" },
                "post": { "summary": "Create nested namespace folder" },
                "delete": { "summary": "Remove empty nested folder" }
            }),
        ),
        (
            "/api/v1/veco/folders/mv",
            json!({ "post": { "summary": "Move nested namespace folder and update child repos" } }),
        ),
        (
            "/api/v1/veco/acl/check",
            json!({ "post": { "summary": "Evaluate ACL authorization decision" } }),
        ),
        (
            "/api/v1/veco/acl/policy",
            json!({
                "get": { "summary": "Get active policy.toml (admin)" },
                "put": { "summary": "Validate and install policy.toml (admin)" }
            }),
        ),
        (
            "/api/v1/veco/acl/audit",
            json!({ "get": { "summary": "Query authorization audit log (admin)" } }),
        ),
        (
            "/api/v1/veco/search",
            json!({ "get": { "summary": "Parallel code and commit search across visible repos" } }),
        ),
        (
            "/api/v1/veco/activity/heatmap",
            json!({ "get": { "summary": "Aggregated daily contribution heatmap across readable repos" } }),
        ),
        (
            "/api/v1/veco/rad/status",
            json!({ "get": { "summary": "Get Radicle node status" } }),
        ),
        (
            "/api/v1/veco/rad/seeds",
            json!({ "get": { "summary": "List configured Radicle seed nodes" } }),
        ),
        (
            "/api/v1/veco/rad/nid",
            json!({ "get": { "summary": "Get local Radicle node ID" } }),
        ),
        (
            "/api/v1/veco/mirrors",
            json!({ "get": { "summary": "List mirrors across authorized repositories" } }),
        ),
        (
            "/api/v1/veco/doctor",
            json!({ "get": { "summary": "Run system diagnostics (admin)" } }),
        ),
        (
            "/api/v1/veco/stats",
            json!({ "get": { "summary": "Compute storage and usage statistics (admin)" } }),
        ),
        (
            "/api/v1/veco/repo/{repo_path}/-/{op}",
            json!({
                "get": {
                    "summary": "Repository GET operations",
                    "description": "info, summary, deploy-keys, branches, tags, commits, graph (?rev=...&limit=...&revset=...), commit, verify, tree, blob (?highlight=tokens|html), symbols (?rev=...&path=...), treemap (?rev=...), pulse (?rev=...&days=...), raw, blame, diff, compare, archive, releases, releases/links, wiki, issues, patches, patches/diff, patches/mergeable, rad, mirrors, webhooks, webhooks/deliveries, ci, badge/ci.svg, badge/release.svg, badge/issues.svg, feed/commits.atom, feed/releases.atom, feed/issues.atom"
                },
                "post": {
                    "summary": "Repository POST operations",
                    "description": "file, branch, tag, release, releases/links, wiki, deploy-keys, settings, mv, fork, sync-fork, star, watch, archive-toggle, trash, issues, issues/comment, issues/edit, issues/label, issues/assign, issues/state, patches, patches/comment, patches/update, patches/review, patches/merge, patches/state, rad/publish, rad/unpublish, rad/sync, rad/delegates, webhooks, webhooks/test, webhooks/replay, mirrors, mirrors/probe, mirrors/sync, ci/trigger, ci/status"
                },
                "delete": {
                    "summary": "Repository DELETE operations",
                    "description": "file, branch, tag, release, releases/links, wiki, deploy-keys, webhooks, mirrors"
                }
            }),
        ),
    ];
    for (k, v) in entries {
        paths.insert((*k).to_string(), v.clone());
    }

    let components = json!({
        "securitySchemes": {
            "BearerAuth": {
                "type": "http",
                "scheme": "bearer",
                "description": "Personal Access Token (PAT) issued by veco"
            }
        },
        "schemas": {
            "RepoSummary": {
                "type": "object",
                "properties": {
                    "repo": { "type": "object" },
                    "branch_count": { "type": "integer" },
                    "tag_count": { "type": "integer" },
                    "commit_count": { "type": "integer" },
                    "latest_commit": { "type": ["object", "null"] },
                    "readme_path": { "type": ["string", "null"] },
                    "readme_content": { "type": ["string", "null"] },
                    "languages": { "type": "array", "items": { "type": "object" } },
                    "open_issues": { "type": "integer" },
                    "open_patches": { "type": "integer" },
                    "latest_release": { "type": ["object", "null"] },
                    "ci_statuses": { "type": "array", "items": { "type": "object" } }
                }
            },
            "CommitSignature": {
                "type": "object",
                "properties": {
                    "verified": { "type": "boolean" },
                    "format": { "type": "string", "enum": ["ssh", "pgp", "unsigned", "unknown"] },
                    "signer": { "type": ["string", "null"] },
                    "fingerprint": { "type": ["string", "null"] },
                    "reason": { "type": "string" }
                }
            }
        }
    });

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "veco API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Unified Git, Radicle COB & Forge Engine REST + SSE API"
        },
        "servers": [
            { "url": format!("https://{domain}") }
        ],
        "components": components,
        "security": [{ "BearerAuth": [] }],
        "paths": Value::Object(paths)
    })
}
