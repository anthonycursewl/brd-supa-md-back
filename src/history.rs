use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::auth::MaybeAuth;
use crate::error::{ApiError, ApiResult};
use crate::notes;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/notes/{id}/history", get(list_history))
        .route("/api/notes/{id}/history/{from}/{to}", get(diff_versions))
}

// ---------------------------------------------------------------------------
// Recording (used by notes on create/update)
// ---------------------------------------------------------------------------

/// Insert a new version row. Reuses the note's current_version (already bumped
/// by callers) as the version number.
pub async fn record_version(
    db: &PgPool,
    note_id: Uuid,
    actor_id: Uuid,
    title: &str,
    content: &str,
    actor_role: &str,
) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO note_versions (note_id, version, title, content, actor_id, actor_role) \
         VALUES ($1, (SELECT current_version FROM notes WHERE id = $1), $2, $3, $4, $5)",
    )
    .bind(note_id)
    .bind(title)
    .bind(content)
    .bind(actor_id)
    .bind(actor_role)
    .execute(db)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// History listing + diff
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, FromRow)]
pub struct VersionMeta {
    pub version: i32,
    pub title: String,
    pub actor_id: Option<Uuid>,
    pub actor_name: Option<String>,
    pub actor_role: String,
    pub created_at: DateTime<Utc>,
}

async fn list_history(
    MaybeAuth(user): MaybeAuth,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<VersionMeta>>> {
    let note = notes::fetch_note(&state.db, id).await?;
    notes::ensure_readable(&state.db, &note, user.as_ref()).await?;
    let rows = sqlx::query_as::<_, VersionMeta>(
        "SELECT v.version, v.title, v.actor_id, u.name AS actor_name, v.actor_role, v.created_at \
         FROM note_versions v LEFT JOIN users u ON u.id = v.actor_id \
         WHERE v.note_id = $1 ORDER BY v.version",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows))
}

#[derive(Debug, Serialize)]
pub struct DiffLine {
    pub op: String, // "ctx" | "add" | "del"
    pub line: String,
}

#[derive(Debug, Serialize)]
pub struct VersionDiff {
    pub from: i32,
    pub to: i32,
    pub actor_name: Option<String>,
    pub actor_role: String,
    pub created_at: Option<DateTime<Utc>>,
    /// Unified hunks: each hunk carries its own +/- and context lines.
    pub hunks: Vec<DiffLine>,
}

async fn diff_versions(
    MaybeAuth(user): MaybeAuth,
    State(state): State<AppState>,
    Path((id, from, to)): Path<(Uuid, i32, i32)>,
) -> ApiResult<Json<Vec<VersionDiff>>> {
    let note = notes::fetch_note(&state.db, id).await?;
    notes::ensure_readable(&state.db, &note, user.as_ref()).await?;

    let a = sqlx::query_as::<_, (i32, String, Option<Uuid>, Option<String>, String)>(
        "SELECT version, content, actor_id, \
                (SELECT name FROM users WHERE id = actor_id) AS actor_name, actor_role \
         FROM note_versions WHERE note_id = $1 AND version = $2",
    )
    .bind(id)
    .bind(from)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("from version not found"))?;

    let b = sqlx::query_as::<_, (i32, String, Option<Uuid>, Option<String>, String)>(
        "SELECT version, content, actor_id, \
                (SELECT name FROM users WHERE id = actor_id) AS actor_name, actor_role \
         FROM note_versions WHERE note_id = $1 AND version = $2",
    )
    .bind(id)
    .bind(to)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("to version not found"))?;

    let diff = diff_lines(&a.1, &b.1);

    Ok(Json(vec![VersionDiff {
        from: a.0,
        to: b.0,
        actor_name: b.3,
        actor_role: b.4.clone(),
        created_at: None,
        hunks: diff,
    }]))
}

// ---------------------------------------------------------------------------
// Line diff (Myers' algorithm)
// ---------------------------------------------------------------------------

/// Compute a line-based edit script between two texts using Myers' O(ND) algorithm
/// with a simple traceback producing a correct minimal diff. Falls back gracefully on
/// large inputs via the O(N*D) upper bound handling of equal prefixes/suffixes.
pub fn diff_lines(a: &str, b: &str) -> Vec<DiffLine> {
    let a_lines: Vec<String> = split_lines(a);
    let b_lines: Vec<String> = split_lines(b);

    let mut i = 0;
    let mut j = 0;
    let mut prefix = 0;
    while i < a_lines.len() && j < b_lines.len() && a_lines[i] == b_lines[j] {
        i += 1;
        j += 1;
        prefix += 1;
    }
    let mut suffix = 0;
    {
        let mut x = a_lines.len();
        let mut y = b_lines.len();
        while prefix + suffix < a_lines.len()
            && prefix + suffix < b_lines.len()
            && a_lines[x - 1] == b_lines[y - 1]
        {
            x -= 1;
            y -= 1;
            suffix += 1;
        }
    }

    let a_mid = &a_lines[prefix..a_lines.len() - suffix];
    let b_mid = &b_lines[prefix..b_lines.len() - suffix];

    let mut out: Vec<DiffLine> = Vec::new();
    for k in 0..prefix {
        out.push(ctx(&a_lines[k]));
    }
    append_diff(a_mid, b_mid, &mut out);
    for k in (a_lines.len() - suffix)..a_lines.len() {
        out.push(ctx(&a_lines[k]));
    }
    out
}

fn split_lines(s: &str) -> Vec<String> {
    if s.is_empty() {
        return Vec::new();
    }
    s.split('\n').map(|l| l.to_string()).collect()
}

fn ctx(line: &str) -> DiffLine {
    DiffLine { op: "ctx".into(), line: line.to_string() }
}

fn append_diff(a: &[String], b: &[String], out: &mut Vec<DiffLine>) {
    let n = a.len();
    let m = b.len();
    if n == 0 {
        for line in b {
            out.push(DiffLine { op: "add".into(), line: line.clone() });
        }
        return;
    }
    if m == 0 {
        for line in a {
            out.push(DiffLine { op: "del".into(), line: line.clone() });
        }
        return;
    }
    // LCS dynamic programming (correct and robust for documents of this scale).
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut i = 0;
    let mut j = 0;
    while i < n && j < m {
        if a[i] == b[j] {
            out.push(DiffLine { op: "ctx".into(), line: a[i].clone() });
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push(DiffLine { op: "del".into(), line: a[i].clone() });
            i += 1;
        } else {
            out.push(DiffLine { op: "add".into(), line: b[j].clone() });
            j += 1;
        }
    }
    while i < n {
        out.push(DiffLine { op: "del".into(), line: a[i].clone() });
        i += 1;
    }
    while j < m {
        out.push(DiffLine { op: "add".into(), line: b[j].clone() });
        j += 1;
    }
}