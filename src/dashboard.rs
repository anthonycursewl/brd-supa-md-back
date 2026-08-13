use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::ApiResult;
use crate::state::AppState;

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct RecentComment {
    pub id: Uuid,
    pub note_id: Uuid,
    pub note_title: String,
    pub author_name: String,
    pub body: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct DashboardData {
    pub projects: i64,
    pub notes: i64,
    pub views: i64,
    pub objectives: i64,
    pub total_tasks: i64,
    pub done_tasks: i64,
    pub recent_notes: Vec<crate::notes::Note>,
    pub recent_comments: Vec<RecentComment>,
}

pub fn router() -> Router<AppState> {
    Router::new().route("/api/dashboard", get(dashboard))
}

async fn dashboard(user: AuthUser, State(state): State<AppState>) -> ApiResult<Json<DashboardData>> {
    let db = &state.db;

    let projects: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM projects p \
         LEFT JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = $1 \
         WHERE p.owner_id = $1 OR pm.user_id = $1",
    )
    .bind(user.id)
    .fetch_one(db)
    .await?;

    let notes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM notes \
         WHERE visibility = 'public' OR owner_id = $1 \
            OR EXISTS (SELECT 1 FROM write_requests w \
                       WHERE w.note_id = notes.id AND w.requester_id = $1 AND w.status = 'approved') \
            OR EXISTS (SELECT 1 FROM project_members m \
                       WHERE m.project_id = notes.project_id AND m.user_id = $1)",
    )
    .bind(user.id)
    .fetch_one(db)
    .await?;

    let views: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(views), 0) FROM notes WHERE owner_id = $1",
    )
    .bind(user.id)
    .fetch_one(db)
    .await?;

    // Objectives/tasks in projects where the user is owner or member.
    let objectives: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM objectives o \
         JOIN projects p ON p.id = o.project_id \
         LEFT JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = $1 \
         WHERE p.owner_id = $1 OR pm.user_id = $1",
    )
    .bind(user.id)
    .fetch_one(db)
    .await?;

    let (total_tasks, done_tasks): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(t.id), COUNT(t.id) FILTER (WHERE t.done) \
         FROM tasks t \
         JOIN objectives o ON o.id = t.objective_id \
         JOIN projects p ON p.id = o.project_id \
         LEFT JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = $1 \
         WHERE p.owner_id = $1 OR pm.user_id = $1",
    )
    .bind(user.id)
    .fetch_one(db)
    .await?;

    let recent_notes = sqlx::query_as::<_, crate::notes::Note>(&format!(
        "SELECT {} FROM notes \
         WHERE visibility = 'public' OR owner_id = $1 \
            OR EXISTS (SELECT 1 FROM write_requests w \
                       WHERE w.note_id = notes.id AND w.requester_id = $1 AND w.status = 'approved') \
            OR EXISTS (SELECT 1 FROM project_members m \
                       WHERE m.project_id = notes.project_id AND m.user_id = $1) \
         ORDER BY updated_at DESC LIMIT 5",
        crate::notes::SELECT_NOTE_COLS
    ))
    .bind(user.id)
    .fetch_all(db)
    .await?;

    let recent_comments = sqlx::query_as::<_, RecentComment>(
        "SELECT c.id, c.note_id, n.title AS note_title, \
                COALESCE(NULLIF(u.display_name, ''), u.name) AS author_name, c.body, c.created_at \
         FROM comments c \
         JOIN notes n ON n.id = c.note_id \
         JOIN users u ON u.id = c.author_id \
         WHERE n.visibility = 'public' OR n.owner_id = $1 \
            OR EXISTS (SELECT 1 FROM write_requests w \
                       WHERE w.note_id = n.id AND w.requester_id = $1 AND w.status = 'approved') \
            OR EXISTS (SELECT 1 FROM project_members m \
                       WHERE m.project_id = n.project_id AND m.user_id = $1) \
         ORDER BY c.created_at DESC LIMIT 5",
    )
    .bind(user.id)
    .fetch_all(db)
    .await?;

    Ok(Json(DashboardData {
        projects,
        notes,
        views,
        objectives,
        total_tasks,
        done_tasks,
        recent_notes,
        recent_comments,
    }))
}
