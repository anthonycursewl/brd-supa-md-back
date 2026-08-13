use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, patch};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool, Row};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::projects::{ensure_project_read, ensure_project_write, get_project_role};
use crate::state::AppState;

#[derive(Debug, Serialize, FromRow)]
pub struct Objective {
    pub id: Uuid,
    pub project_id: Uuid,
    pub project_name: String,
    pub title: String,
    pub description: String,
    pub total_tasks: i64,
    pub done_tasks: i64,
    /// Completion percentage (0-100), derived from its tasks.
    pub progress: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, FromRow)]
pub struct Task {
    pub id: Uuid,
    pub objective_id: Uuid,
    pub project_id: Uuid,
    pub title: String,
    pub description: String,
    pub done: bool,
    pub position: i32,
    pub created_at: DateTime<Utc>,
}

const OBJECTIVE_SELECT: &str = "
    SELECT o.id, o.project_id, p.name AS project_name, o.title, o.description,
           COUNT(t.id) FILTER (WHERE t.id IS NOT NULL)::bigint AS total_tasks,
           COUNT(t.id) FILTER (WHERE t.done)::bigint AS done_tasks,
           CASE WHEN COUNT(t.id) FILTER (WHERE t.id IS NOT NULL) = 0 THEN 0
                ELSE round(100.0 * COUNT(t.id) FILTER (WHERE t.done)
                        / COUNT(t.id) FILTER (WHERE t.id IS NOT NULL))::int
           END AS progress,
           o.created_at, o.updated_at
    FROM objectives o
    JOIN projects p ON p.id = o.project_id
    LEFT JOIN tasks t ON t.objective_id = o.id";

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/projects/{pid}/objectives",
            get(list_objectives).post(create_objective),
        )
        .route(
            "/api/objectives/{id}",
            get(get_objective).delete(delete_objective),
        )
        .route("/api/objectives/{id}/tasks", get(list_tasks).post(create_task))
        .route("/api/tasks/{id}", patch(update_task).delete(delete_task))
        .route("/api/projects/{pid}/progress", get(project_progress))
}

#[derive(Debug, Deserialize)]
pub struct ObjectiveCreate {
    pub title: String,
    #[serde(default)]
    pub description: String,
}

async fn list_objectives(
    user: AuthUser,
    State(state): State<AppState>,
    Path(pid): Path<Uuid>,
) -> ApiResult<Json<Vec<Objective>>> {
    ensure_project_read(&state.db, pid, user.id).await?;
    let objectives = sqlx::query_as::<_, Objective>(&format!(
        "{OBJECTIVE_SELECT} WHERE o.project_id = $1 GROUP BY o.id, p.name ORDER BY o.created_at DESC"
    ))
    .bind(pid)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(objectives))
}

async fn create_objective(
    user: AuthUser,
    State(state): State<AppState>,
    Path(pid): Path<Uuid>,
    Json(payload): Json<ObjectiveCreate>,
) -> ApiResult<(StatusCode, Json<Objective>)> {
    if payload.title.trim().is_empty() {
        return Err(ApiError::BadRequest("objective title cannot be empty"));
    }
    ensure_project_write(&state.db, pid, user.id).await?;
    let id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO objectives (project_id, owner_id, title, description) VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(pid)
    .bind(user.id)
    .bind(payload.title.trim())
    .bind(payload.description)
    .fetch_one(&state.db)
    .await?;
    let objective = fetch_objective(&state.db, id, user.id).await?;
    Ok((StatusCode::CREATED, Json(objective)))
}

async fn get_objective(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Objective>> {
    let obj = fetch_objective(&state.db, id, user.id).await?;
    Ok(Json(obj))
}

async fn delete_objective(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let obj = fetch_objective(&state.db, id, user.id).await?;
    let role = get_project_role(&state.db, obj.project_id, user.id).await?;
    if role == "viewer" {
        return Err(ApiError::Forbidden("viewers cannot modify this project"));
    }
    sqlx::query("DELETE FROM objectives WHERE id = $1")
        .bind(obj.id)
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Tasks
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct TaskCreate {
    pub title: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Deserialize)]
pub struct TaskPatch {
    pub title: Option<String>,
    pub description: Option<String>,
    pub done: Option<bool>,
}

async fn list_tasks(
    user: AuthUser,
    State(state): State<AppState>,
    Path(obj_id): Path<Uuid>,
) -> ApiResult<Json<Vec<Task>>> {
    fetch_objective(&state.db, obj_id, user.id).await?;
    let tasks = sqlx::query_as::<_, Task>(
        "SELECT t.id, t.objective_id, o.project_id, t.title, t.description, t.done, t.position, t.created_at \
         FROM tasks t JOIN objectives o ON o.id = t.objective_id \
         WHERE t.objective_id = $1 ORDER BY t.position, t.created_at",
    )
    .bind(obj_id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(tasks))
}

async fn create_task(
    user: AuthUser,
    State(state): State<AppState>,
    Path(obj_id): Path<Uuid>,
    Json(payload): Json<TaskCreate>,
) -> ApiResult<(StatusCode, Json<Task>)> {
    if payload.title.trim().is_empty() {
        return Err(ApiError::BadRequest("task title cannot be empty"));
    }
    let objective = fetch_objective(&state.db, obj_id, user.id).await?;
    let role = get_project_role(&state.db, objective.project_id, user.id).await?;
    if role == "viewer" {
        return Err(ApiError::Forbidden("viewers cannot modify this project"));
    }
    let position = get_next_position(&state.db, objective.id).await?;
    let task = sqlx::query_as::<_, Task>(
        "INSERT INTO tasks (objective_id, title, description, position) VALUES ($1, $2, $3, $4) \
         RETURNING id, objective_id, (SELECT project_id FROM objectives WHERE id = $1) AS project_id, \
                   title, description, done, position, created_at",
    )
    .bind(objective.id)
    .bind(payload.title.trim())
    .bind(payload.description)
    .bind(position)
    .fetch_one(&state.db)
    .await?;
    Ok((StatusCode::CREATED, Json(task)))
}

async fn update_task(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(patch): Json<TaskPatch>,
) -> ApiResult<Json<Task>> {
    let task = fetch_task(&state.db, id, user.id).await?;
    let role = get_project_role(&state.db, task.project_id, user.id).await?;
    if role == "viewer" {
        return Err(ApiError::Forbidden("viewers cannot modify this project"));
    }
    let updated = sqlx::query_as::<_, Task>(
        "UPDATE tasks SET \
            title = COALESCE($2, title), \
            description = COALESCE($3, description), \
            done = COALESCE($4, done), \
            updated_at = now() \
         WHERE id = $1 \
         RETURNING id, objective_id, (SELECT project_id FROM objectives WHERE id = objective_id) AS project_id, \
                   title, description, done, position, created_at",
    )
    .bind(task.id)
    .bind(patch.title.as_deref())
    .bind(patch.description.as_deref())
    .bind(patch.done)
    .fetch_one(&state.db)
    .await?;
    Ok(Json(updated))
}

async fn delete_task(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let task = fetch_task(&state.db, id, user.id).await?;
    let role = get_project_role(&state.db, task.project_id, user.id).await?;
    if role == "viewer" {
        return Err(ApiError::Forbidden("viewers cannot modify this project"));
    }
    sqlx::query("DELETE FROM tasks WHERE id = $1")
        .bind(task.id)
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Project aggregate progress
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, FromRow)]
pub struct ProjectProgress {
    pub objective_id: Uuid,
    pub total_tasks: i32,
    pub done_tasks: i32,
    pub progress: i32,
}

async fn project_progress(
    user: AuthUser,
    State(state): State<AppState>,
    Path(pid): Path<Uuid>,
) -> ApiResult<Json<Vec<ProjectProgress>>> {
    ensure_project_read(&state.db, pid, user.id).await?;
    let rows = sqlx::query_as::<_, ProjectProgress>(
        "SELECT o.id AS objective_id, \
                COUNT(t.id)::int AS total_tasks, \
                COUNT(t.id) FILTER (WHERE t.done)::int AS done_tasks, \
                CASE WHEN COUNT(t.id) = 0 THEN 0 \
                     ELSE round(100.0 * COUNT(t.id) FILTER (WHERE t.done) / COUNT(t.id))::int END AS progress \
         FROM objectives o LEFT JOIN tasks t ON t.objective_id = o.id \
         WHERE o.project_id = $1 GROUP BY o.id ORDER BY o.created_at",
    )
    .bind(pid)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Fetch an objective the requesting user can see (project owner, member or viewer).
async fn fetch_objective(db: &PgPool, id: Uuid, user_id: Uuid) -> ApiResult<Objective> {
    sqlx::query_as::<_, Objective>(&format!(
        "{OBJECTIVE_SELECT} WHERE o.id = $1 AND (p.owner_id = $2 OR EXISTS (
             SELECT 1 FROM project_members m WHERE m.project_id = o.project_id AND m.user_id = $2
         )) GROUP BY o.id, p.name"
    ))
    .bind(id)
    .bind(user_id)
    .fetch_optional(db)
    .await?
    .ok_or(ApiError::NotFound("objective not found"))
}

/// Fetch a task the requesting user can see (via its objective -> project).
async fn fetch_task(db: &PgPool, id: Uuid, user_id: Uuid) -> ApiResult<Task> {
    sqlx::query_as::<_, Task>(
        "SELECT t.id, t.objective_id, o.project_id, t.title, t.description, t.done, t.position, t.created_at \
         FROM tasks t \
         JOIN objectives o ON o.id = t.objective_id \
         JOIN projects p ON p.id = o.project_id \
         WHERE t.id = $1 AND (p.owner_id = $2 OR EXISTS (
             SELECT 1 FROM project_members m WHERE m.project_id = p.id AND m.user_id = $2
         ))",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(db)
    .await?
    .ok_or(ApiError::NotFound("task not found"))
}

async fn get_next_position(db: &PgPool, objective_id: Uuid) -> ApiResult<i32> {
    let row = sqlx::query("SELECT COALESCE(MAX(position), -1) + 1 FROM tasks WHERE objective_id = $1")
        .bind(objective_id)
        .fetch_one(db)
        .await?;
    let pos: i32 = row.try_get(0)?;
    Ok(pos)
}