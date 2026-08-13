use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, patch};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct Project {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub name: String,
    pub description: String,
    pub avatar_url: Option<String>,
    pub banner_url: Option<String>,
    pub metadata: Value,
    /// Role of the requesting user: 'owner' | 'member' | 'viewer'.
    pub my_role: String,
    pub member_count: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct ProjectPayload {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub avatar_url: Option<String>,
    pub banner_url: Option<String>,
    #[serde(default = "default_metadata")]
    pub metadata: Value,
}

fn default_metadata() -> Value {
    Value::Object(serde_json::Map::new())
}

#[derive(Debug, Deserialize)]
pub struct ProjectPatch {
    pub name: Option<String>,
    pub description: Option<String>,
    pub avatar_url: Option<String>,
    pub banner_url: Option<String>,
    pub metadata: Option<Value>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ProjectMember {
    pub id: Uuid,
    pub name: String,
    pub email: Option<String>,
    pub avatar_url: Option<String>,
    pub role: String,
}

#[derive(Debug, Deserialize)]
pub struct MemberAddPayload {
    pub email: String,
    pub role: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct MemberRolePatch {
    pub role: String,
}

const PROJECT_SELECT: &str = "
    SELECT p.id, p.owner_id, p.name, p.description, p.avatar_url, p.banner_url, p.metadata,
           CASE WHEN p.owner_id = $2 THEN 'owner' ELSE pm.role END AS my_role,
           (SELECT COUNT(*) FROM project_members m WHERE m.project_id = p.id) AS member_count,
           p.created_at, p.updated_at
    FROM projects p
    LEFT JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = $2";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/projects", get(list_projects).post(create_project))
        .route(
            "/api/projects/{id}",
            get(get_project)
                .patch(update_project)
                .delete(delete_project),
        )
        .route(
            "/api/projects/{id}/members",
            get(list_members).post(add_member),
        )
        .route(
            "/api/projects/{id}/members/{uid}",
            patch(update_member_role).delete(remove_member),
        )
}

async fn list_projects(
    user: AuthUser,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<Project>>> {
    let projects = sqlx::query_as::<_, Project>(&format!(
        "{PROJECT_SELECT} WHERE p.owner_id = $2 OR pm.user_id = $2 ORDER BY p.updated_at DESC"
    ))
    .bind(user.id)
    .bind(user.id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(projects))
}

async fn create_project(
    user: AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<ProjectPayload>,
) -> ApiResult<(StatusCode, Json<Project>)> {
    if payload.name.trim().is_empty() {
        return Err(ApiError::BadRequest("project name cannot be empty"));
    }
    let project = sqlx::query_as::<_, Project>(&format!(
        "{PROJECT_SELECT} WHERE p.id = (INSERT INTO projects (owner_id, name, description, avatar_url, banner_url, metadata)
           VALUES ($1, $2, $3, $4, $5, $6)
           RETURNING id)"
    ))
    .bind(user.id)
    .bind(user.id)
    .bind(payload.name.trim())
    .bind(payload.description)
    .bind(payload.avatar_url)
    .bind(payload.banner_url)
    .bind(payload.metadata)
    .fetch_one(&state.db)
    .await?;
    Ok((StatusCode::CREATED, Json(project)))
}

async fn get_project(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Project>> {
    let project = get_project_by_id(&state.db, id, &user).await?;
    Ok(Json(project))
}

async fn update_project(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(patch): Json<ProjectPatch>,
) -> ApiResult<Json<Project>> {
    let project = get_project_by_id(&state.db, id, &user).await?;
    if project.my_role != "owner" {
        return Err(ApiError::Forbidden("only the project owner can edit the project"));
    }
    let project = sqlx::query_as::<_, Project>(&format!(
        "{PROJECT_SELECT} WHERE p.id = (UPDATE projects SET
               name = COALESCE($3, name),
               description = COALESCE($4, description),
               avatar_url = COALESCE($5, avatar_url),
               banner_url = COALESCE($6, banner_url),
               metadata = COALESCE($7, metadata),
               updated_at = now()
           WHERE id = $1
           RETURNING id)"
    ))
    .bind(project.id)
    .bind(user.id)
    .bind(patch.name.as_deref())
    .bind(patch.description.as_deref())
    .bind(patch.avatar_url.as_deref())
    .bind(patch.banner_url.as_deref())
    .bind(patch.metadata)
    .fetch_one(&state.db)
    .await?;
    Ok(Json(project))
}

async fn delete_project(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let project = get_project_by_id(&state.db, id, &user).await?;
    if project.my_role != "owner" {
        return Err(ApiError::Forbidden("only the project owner can delete the project"));
    }
    sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(project.id)
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Project members
// ---------------------------------------------------------------------------

async fn list_members(
    user: AuthUser,
    State(state): State<AppState>,
    Path(pid): Path<Uuid>,
) -> ApiResult<Json<Vec<ProjectMember>>> {
    ensure_project_read(&state.db, pid, user.id).await?;
    // Owner first, then members by join date.
    let members = sqlx::query_as::<_, ProjectMember>(
        r#"SELECT u.id, COALESCE(NULLIF(u.display_name, ''), u.name) AS name,
                  u.email, u.avatar_url,
                  CASE WHEN p.owner_id = u.id THEN 'owner' ELSE pm.role END AS role
           FROM project_members pm
           JOIN users u ON u.id = pm.user_id
           JOIN projects p ON p.id = pm.project_id
           WHERE pm.project_id = $1
           ORDER BY (p.owner_id = u.id) DESC, pm.created_at"#,
    )
    .bind(pid)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(members))
}

async fn add_member(
    user: AuthUser,
    State(state): State<AppState>,
    Path(pid): Path<Uuid>,
    Json(payload): Json<MemberAddPayload>,
) -> ApiResult<(StatusCode, Json<ProjectMember>)> {
    let project = get_project_by_id(&state.db, pid, &user).await?;
    if project.my_role != "owner" {
        return Err(ApiError::Forbidden("only the project owner can add members"));
    }
    if payload.email.trim().is_empty() {
        return Err(ApiError::BadRequest("email cannot be empty"));
    }
    let role = match payload.role.as_deref() {
        None | Some("member") => "member",
        Some("viewer") => "viewer",
        Some(_) => return Err(ApiError::BadRequest("role must be 'member' or 'viewer'")),
    };

    let target = sqlx::query_as::<_, (Uuid, String, Option<String>, Option<String>)>(
        "SELECT id, COALESCE(NULLIF(display_name, ''), name), email, avatar_url \
         FROM users WHERE lower(email) = lower($1)",
    )
    .bind(payload.email.trim())
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("no user with that email is registered"))?;

    if target.0 == user.id {
        return Err(ApiError::BadRequest("the project owner is already a member"));
    }

    sqlx::query(
        "INSERT INTO project_members (project_id, user_id, role) VALUES ($1, $2, $3) \
         ON CONFLICT (project_id, user_id) DO UPDATE SET role = EXCLUDED.role",
    )
    .bind(pid)
    .bind(target.0)
    .bind(role)
    .execute(&state.db)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(ProjectMember {
            id: target.0,
            name: target.1,
            email: target.2,
            avatar_url: target.3,
            role: role.to_string(),
        }),
    ))
}

async fn update_member_role(
    user: AuthUser,
    State(state): State<AppState>,
    Path((pid, uid)): Path<(Uuid, Uuid)>,
    Json(patch): Json<MemberRolePatch>,
) -> ApiResult<Json<ProjectMember>> {
    let project = get_project_by_id(&state.db, pid, &user).await?;
    if project.my_role != "owner" {
        return Err(ApiError::Forbidden("only the project owner can change member roles"));
    }
    if uid == user.id {
        return Err(ApiError::BadRequest("cannot change the project owner's role"));
    }
    let role = match patch.role.as_str() {
        "member" => "member",
        "viewer" => "viewer",
        _ => return Err(ApiError::BadRequest("role must be 'member' or 'viewer'")),
    };

    let member = sqlx::query_as::<_, (Uuid, String, Option<String>, Option<String>)>(
        "SELECT u.id, COALESCE(NULLIF(u.display_name, ''), u.name), u.email, u.avatar_url \
         FROM project_members pm JOIN users u ON u.id = pm.user_id \
         WHERE pm.project_id = $1 AND pm.user_id = $2",
    )
    .bind(pid)
    .bind(uid)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("member not found"))?;

    sqlx::query("UPDATE project_members SET role = $1 WHERE project_id = $2 AND user_id = $3")
        .bind(role)
        .bind(pid)
        .bind(uid)
        .execute(&state.db)
        .await?;

    Ok(Json(ProjectMember {
        id: member.0,
        name: member.1,
        email: member.2,
        avatar_url: member.3,
        role: role.to_string(),
    }))
}

async fn remove_member(
    user: AuthUser,
    State(state): State<AppState>,
    Path((pid, uid)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let project = get_project_by_id(&state.db, pid, &user).await?;
    if project.my_role != "owner" {
        return Err(ApiError::Forbidden("only the project owner can remove members"));
    }
    if uid == user.id {
        return Err(ApiError::BadRequest("cannot remove the project owner"));
    }
    let removed = sqlx::query("DELETE FROM project_members WHERE project_id = $1 AND user_id = $2")
        .bind(pid)
        .bind(uid)
        .execute(&state.db)
        .await?;
    if removed.rows_affected() == 0 {
        return Err(ApiError::NotFound("member not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Access helpers
// ---------------------------------------------------------------------------

/// Load a project the requesting user can see (owner, member or viewer),
/// with the user's role. Returns 404 when the project doesn't exist or the
/// user has no access (deliberate information hiding, as before).
pub async fn get_project_by_id(db: &PgPool, id: Uuid, user: &AuthUser) -> ApiResult<Project> {
    sqlx::query_as::<_, Project>(&format!(
        "{PROJECT_SELECT} WHERE p.id = $1 AND (p.owner_id = $2 OR pm.user_id = $2)"
    ))
    .bind(id)
    .bind(user.id)
    .fetch_optional(db)
    .await?
    .ok_or(ApiError::NotFound("project not found"))
}

/// Role of the user in the project: 'owner' | 'member' | 'viewer'.
/// 404 when the user has no access.
pub async fn get_project_role(db: &PgPool, project_id: Uuid, user_id: Uuid) -> ApiResult<String> {
    let row = sqlx::query(
        "SELECT CASE WHEN owner_id = $2 THEN 'owner' ELSE pm.role END AS role \
         FROM projects p LEFT JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = $2 \
         WHERE p.id = $1 AND (p.owner_id = $2 OR pm.user_id = $2)",
    )
    .bind(project_id)
    .bind(user_id)
    .fetch_optional(db)
    .await?
    .ok_or(ApiError::NotFound("project not found"))?;
    let role: String = row.try_get(0)?;
    Ok(role)
}

/// Allow owners and members to mutate project-scoped data.
pub async fn ensure_project_write(db: &PgPool, project_id: Uuid, user_id: Uuid) -> ApiResult<()> {
    let role = get_project_role(db, project_id, user_id).await?;
    if role == "viewer" {
        return Err(ApiError::Forbidden("viewers cannot modify this project"));
    }
    Ok(())
}

/// Allow owners, members and viewers to read project-scoped data.
pub async fn ensure_project_read(db: &PgPool, project_id: Uuid, user_id: Uuid) -> ApiResult<()> {
    get_project_role(db, project_id, user_id).await.map(|_| ())
}
