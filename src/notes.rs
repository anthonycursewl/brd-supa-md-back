use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, patch};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::auth::{AuthUser, MaybeAuth};
use crate::error::{ApiError, ApiResult};
use crate::history;
use crate::projects::ensure_project_write;
use crate::state::AppState;

const ACTOR_OWNER: &str = "owner";
const ACTOR_CONTRIBUTOR: &str = "contributor";

pub(crate) const SELECT_NOTE_COLS: &str = "id, owner_id, project_id, title, content, visibility, views, current_version, created_at, updated_at";

#[derive(Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct Note {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub project_id: Option<Uuid>,
    pub title: String,
    pub content: String,
    pub visibility: String,
    pub views: i64,
    pub current_version: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn default_visibility() -> String {
    "private".into()
}

#[derive(Debug, Deserialize)]
pub struct NoteCreate {
    pub title: String,
    #[serde(default)]
    pub content: String,
    pub project_id: Option<Uuid>,
    #[serde(default = "default_visibility")]
    pub visibility: String,
}

#[derive(Debug, Deserialize)]
pub struct NotePatch {
    pub title: Option<String>,
    pub content: Option<String>,
    pub visibility: Option<String>,
    pub project_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct NoteListQuery {
    pub project_id: Option<Uuid>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/notes", get(list_notes).post(create_note))
        .route("/api/notes/{id}", get(get_note).patch(update_note).delete(delete_note))
        .route("/api/notes/{id}/comments", get(list_comments).post(add_comment))
        .route("/api/notes/{id}/permission-requests", get(list_requests).post(request_permission))
        .route("/api/notes/{id}/permission-requests/{rid}", patch(decide_request))
}

// ---------------------------------------------------------------------------
// CRUD
// ---------------------------------------------------------------------------

async fn list_notes(
    MaybeAuth(user): MaybeAuth,
    State(state): State<AppState>,
    Query(q): Query<NoteListQuery>,
) -> ApiResult<Json<Vec<Note>>> {
    let uid: Option<Uuid> = user.as_ref().map(|u| u.id);
    let note_id_filter: Option<Uuid> = q.project_id;
    let notes = sqlx::query_as::<_, Note>(&format!(
        "SELECT {SELECT_NOTE_COLS} FROM notes \
         WHERE ($1::uuid IS NULL OR project_id = $1) \
           AND (visibility = 'public' OR $2::uuid IS NULL OR owner_id = $2 \
                OR EXISTS (SELECT 1 FROM write_requests w \
                           WHERE w.note_id = notes.id AND w.requester_id = $2 AND w.status = 'approved') \
                OR EXISTS (SELECT 1 FROM project_members m \
                           WHERE m.project_id = notes.project_id AND m.user_id = $2)) \
         ORDER BY updated_at DESC"
    ))
    .bind(note_id_filter)
    .bind(uid)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(notes))
}

async fn create_note(
    user: AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<NoteCreate>,
) -> ApiResult<(StatusCode, Json<Note>)> {
    if payload.title.trim().is_empty() {
        return Err(ApiError::BadRequest("note title cannot be empty"));
    }
    if let Some(pid) = payload.project_id {
        ensure_project_write(&state.db, pid, user.id).await?;
    }
    let note = sqlx::query_as::<_, Note>(&format!(
        "INSERT INTO notes (owner_id, project_id, title, content, visibility) \
         VALUES ($1, $2, $3, $4, $5) RETURNING {SELECT_NOTE_COLS}"
    ))
    .bind(user.id)
    .bind(payload.project_id)
    .bind(payload.title.trim())
    .bind(payload.content)
    .bind(payload.visibility)
    .fetch_one(&state.db)
    .await?;

    history::record_version(&state.db, note.id, user.id, &note.title, &note.content, ACTOR_OWNER)
        .await?;
    Ok((StatusCode::CREATED, Json(note)))
}

async fn get_note(
    MaybeAuth(user): MaybeAuth,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Note>> {
    let note = fetch_note(&state.db, id).await?;
    ensure_readable(&state.db, &note, user.as_ref()).await?;

    sqlx::query("UPDATE notes SET views = views + 1 WHERE id = $1")
        .bind(note.id)
        .execute(&state.db)
        .await?;

    let mut note = note;
    note.views += 1;
    Ok(Json(note))
}

async fn update_note(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(patch): Json<NotePatch>,
) -> ApiResult<Json<Note>> {
    let note = fetch_note(&state.db, id).await?;
    let actor_role = if note.owner_id == user.id {
        ACTOR_OWNER
    } else if let Some(pid) = note.project_id {
        // Team member of the note's project: can edit, stamped as contributor.
        ensure_project_write(&state.db, pid, user.id).await?;
        ACTOR_CONTRIBUTOR
    } else {
        ensure_approved_writer(&state.db, note.id, user.id).await?;
        ACTOR_CONTRIBUTOR
    };

    let new_title = patch.title.clone().unwrap_or_else(|| note.title.clone());
    let new_content = patch.content.clone().unwrap_or_else(|| note.content.clone());

    let updated = sqlx::query_as::<_, Note>(&format!(
        "UPDATE notes SET \
           title = COALESCE($2, title), \
           content = COALESCE($3, content), \
           visibility = COALESCE($4, visibility), \
           project_id = COALESCE($5, project_id), \
           current_version = current_version + 1, \
           updated_at = now() \
         WHERE id = $1 RETURNING {SELECT_NOTE_COLS}"
    ))
    .bind(note.id)
    .bind(patch.title.as_deref())
    .bind(patch.content.as_deref())
    .bind(patch.visibility.as_deref())
    .bind(patch.project_id)
    .fetch_one(&state.db)
    .await?;

    history::record_version(
        &state.db,
        note.id,
        user.id,
        &new_title,
        &new_content,
        actor_role,
    )
    .await?;
    Ok(Json(updated))
}

async fn delete_note(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let note = fetch_note(&state.db, id).await?;
    if note.owner_id != user.id {
        // Team members can delete notes in their project; approved note-level
        // contributors cannot.
        let project_owner = match note.project_id {
            Some(pid) => {
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1 AND owner_id = $2)",
                )
                .bind(pid)
                .bind(user.id)
                .fetch_one(&state.db)
                .await?
            }
            None => false,
        };
        if !project_owner {
            return Err(ApiError::Forbidden("only the owner can delete a note"));
        }
    }
    sqlx::query("DELETE FROM notes WHERE id = $1")
        .bind(note.id)
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Comments
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Comment {
    pub id: Uuid,
    pub note_id: Uuid,
    pub author_id: Uuid,
    pub author_name: String,
    pub body: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CommentPayload {
    pub body: String,
}

async fn list_comments(
    MaybeAuth(user): MaybeAuth,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<Comment>>> {
    let note = fetch_note(&state.db, id).await?;
    ensure_readable(&state.db, &note, user.as_ref()).await?;
    let comments = sqlx::query_as::<_, Comment>(
        "SELECT c.id, c.note_id, c.author_id, \
                COALESCE(NULLIF(u.display_name, ''), u.name) AS author_name, c.body, c.created_at \
         FROM comments c JOIN users u ON u.id = c.author_id \
         WHERE c.note_id = $1 ORDER BY c.created_at ASC",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(comments))
}

async fn add_comment(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<CommentPayload>,
) -> ApiResult<(StatusCode, Json<Comment>)> {
    if payload.body.trim().is_empty() {
        return Err(ApiError::BadRequest("comment body cannot be empty"));
    }
    let note = fetch_note(&state.db, id).await?;
    ensure_commentable(&state.db, &note, &user).await?;

    let comment = sqlx::query_as::<_, Comment>(
        "INSERT INTO comments (note_id, author_id, body) VALUES ($1, $2, $3) \
         RETURNING id, note_id, author_id, \
                   (SELECT COALESCE(NULLIF(display_name, ''), name) FROM users WHERE id = $2) AS author_name, \
                   body, created_at",
    )
    .bind(note.id)
    .bind(user.id)
    .bind(payload.body.trim())
    .fetch_one(&state.db)
    .await?;
    Ok((StatusCode::CREATED, Json(comment)))
}

// ---------------------------------------------------------------------------
// Write permission requests
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct WriteRequest {
    pub id: Uuid,
    pub note_id: Uuid,
    pub requester_id: Uuid,
    pub requester_name: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct DeciderPayload {
    pub status: String,
}

async fn request_permission(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<WriteRequest>)> {
    let note = fetch_note(&state.db, id).await?;
    if note.owner_id == user.id {
        return Err(ApiError::BadRequest("you already own this note"));
    }
    let wr = sqlx::query_as::<_, WriteRequest>(
        "INSERT INTO write_requests (note_id, requester_id) VALUES ($1, $2) \
         ON CONFLICT (note_id, requester_id) DO UPDATE SET status = 'pending', decided_at = NULL \
         RETURNING id, note_id, requester_id, \
                   (SELECT COALESCE(NULLIF(display_name, ''), name) FROM users WHERE id = $2) AS requester_name, \
                   status, created_at",
    )
    .bind(note.id)
    .bind(user.id)
    .fetch_one(&state.db)
    .await?;
    Ok((StatusCode::CREATED, Json(wr)))
}

async fn list_requests(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<WriteRequest>>> {
    let note = fetch_note(&state.db, id).await?;
    if note.owner_id != user.id {
        return Err(ApiError::Forbidden("only the owner can view permission requests"));
    }
    let rows = sqlx::query_as::<_, WriteRequest>(
        "SELECT r.id, r.note_id, r.requester_id, \
                COALESCE(NULLIF(u.display_name, ''), u.name) AS requester_name, r.status, r.created_at \
         FROM write_requests r JOIN users u ON u.id = r.requester_id \
         WHERE r.note_id = $1 ORDER BY r.created_at DESC",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows))
}

async fn decide_request(
    user: AuthUser,
    State(state): State<AppState>,
    Path((note_id, rid)): Path<(Uuid, Uuid)>,
    Json(payload): Json<DeciderPayload>,
) -> ApiResult<Json<WriteRequest>> {
    let note = fetch_note(&state.db, note_id).await?;
    if note.owner_id != user.id {
        return Err(ApiError::Forbidden("only the owner can decide requests"));
    }
    if payload.status != "approved" && payload.status != "rejected" {
        return Err(ApiError::BadRequest("status must be approved or rejected"));
    }
    let updated = sqlx::query_as::<_, WriteRequest>(
        "UPDATE write_requests SET status = $3, decided_by = $4, decided_at = now() \
         WHERE note_id = $1 AND id = $2 \
         RETURNING id, note_id, requester_id, \
                   (SELECT COALESCE(NULLIF(display_name, ''), name) FROM users WHERE id = requester_id) AS requester_name, \
                   status, created_at",
    )
    .bind(note.id)
    .bind(rid)
    .bind(&payload.status)
    .bind(user.id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("permission request not found"))?;
    Ok(Json(updated))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

pub async fn fetch_note(db: &PgPool, id: Uuid) -> ApiResult<Note> {
    sqlx::query_as::<_, Note>(&format!("SELECT {SELECT_NOTE_COLS} FROM notes WHERE id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(ApiError::NotFound("note not found"))
}

/// Can this user read this note? Public notes are readable by anyone; otherwise the
/// owner, an approved note-level contributor, or a member of the note's project.
pub async fn ensure_readable(db: &PgPool, note: &Note, user: Option<&AuthUser>) -> ApiResult<()> {
    if note.visibility == "public" {
        return Ok(());
    }
    match user {
        Some(u) if u.id == note.owner_id => Ok(()),
        Some(u) if has_approved_access(db, note.id, u.id).await? => Ok(()),
        Some(u) if is_project_member(db, note, u.id).await? => Ok(()),
        _ => Err(ApiError::Forbidden("note is private")),
    }
}

async fn ensure_commentable(db: &PgPool, note: &Note, user: &AuthUser) -> ApiResult<()> {
    if note.owner_id == user.id {
        return Ok(());
    }
    if has_approved_access(db, note.id, user.id).await? {
        return Ok(());
    }
    // Any project member (owner/member/viewer) may comment on a project note.
    if is_project_member(db, note, user.id).await? {
        return Ok(());
    }
    Err(ApiError::Forbidden(
        "you need write permission to comment on this note",
    ))
}

async fn ensure_approved_writer(db: &PgPool, note_id: Uuid, user_id: Uuid) -> ApiResult<()> {
    if !has_approved_access(db, note_id, user_id).await? {
        return Err(ApiError::Forbidden("you need write permission on this note"));
    }
    Ok(())
}

async fn has_approved_access(db: &PgPool, note_id: Uuid, user_id: Uuid) -> ApiResult<bool> {
    let row = sqlx::query(
        "SELECT 1 FROM write_requests WHERE note_id = $1 AND requester_id = $2 AND status = 'approved'",
    )
    .bind(note_id)
    .bind(user_id)
    .fetch_optional(db)
    .await?;
    Ok(row.is_some())
}

/// Whether the user belongs to the note's project (owner, member or viewer).
async fn is_project_member(db: &PgPool, note: &Note, user_id: Uuid) -> ApiResult<bool> {
    let Some(project_id) = note.project_id else {
        return Ok(false);
    };
    let row = sqlx::query(
        "SELECT 1 FROM projects p \
         LEFT JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = $2 \
         WHERE p.id = $1 AND (p.owner_id = $2 OR pm.user_id = $2)",
    )
    .bind(project_id)
    .bind(user_id)
    .fetch_optional(db)
    .await?;
    Ok(row.is_some())
}