use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::ApiResult;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct UserSearchQuery {
    pub q: String,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct UserSummary {
    pub id: Uuid,
    pub name: String,
    pub email: Option<String>,
    pub avatar_url: Option<String>,
}

pub fn router() -> Router<AppState> {
    Router::new().route("/api/users/search", get(search_users))
}

/// Search registered users by name or email, to invite them to a project.
async fn search_users(
    user: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<UserSearchQuery>,
) -> ApiResult<Json<Vec<UserSummary>>> {
    let term = q.q.trim();
    if term.is_empty() {
        return Ok(Json(Vec::new()));
    }
    let pattern = format!("%{}%", term);
    let users = sqlx::query_as::<_, UserSummary>(
        "SELECT id, COALESCE(NULLIF(display_name, ''), name) AS name, email, avatar_url \
         FROM users \
         WHERE lower(email) LIKE lower($1) OR lower(name) LIKE lower($1) \
         ORDER BY name LIMIT 10",
    )
    .bind(&pattern)
    .bind(&pattern)
    .fetch_all(&state.db)
    .await?;
    // The authenticated user can always be found but is already the owner;
    // exclude them from the results to avoid inviting yourself.
    let users = users.into_iter().filter(|u| u.id != user.id).collect();
    Ok(Json(users))
}
