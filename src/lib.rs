pub mod auth;
pub mod config;
pub mod dashboard;
pub mod db;
pub mod error;
pub mod history;
pub mod notes;
pub mod objectives;
pub mod projects;
pub mod state;
pub mod users;

use axum::Router;
use sqlx::PgPool;
use state::AppState;

/// Build the full API router. Kept separate from main so it can be tested independently.
pub fn build_router(pool: PgPool) -> Router {
    let state = AppState::new(pool);

    Router::new()
        .merge(auth::router())
        .merge(projects::router())
        .merge(notes::router())
        .merge(objectives::router())
        .merge(history::router())
        .merge(dashboard::router())
        .merge(users::router())
        .with_state(state)
}