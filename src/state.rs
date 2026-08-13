use crate::config::Config;
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub cfg: Arc<Config>,
    pub http: reqwest::Client,
    /// OAuth authorization codes in flight: csrf_token -> pkce_verifier.
    pub pending_oauth: Arc<Mutex<HashMap<String, String>>>,
}

impl AppState {
    /// Build state from an already-created pool (config is read from env).
    pub fn new(db: PgPool) -> Self {
        let cfg = Config::from_env();
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("failed to build reqwest client");
        AppState {
            db,
            cfg: Arc::new(cfg),
            http,
            pending_oauth: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}