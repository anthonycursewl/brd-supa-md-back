use std::env;
use std::path::PathBuf;

/// Look for a .env in the current directory or, when the binary is run from the
/// repo root, in backend/.env.
fn load_dotenv() {
    for candidate in [PathBuf::from(".env"), PathBuf::from("backend/.env")] {
        if candidate.exists() {
            let _ = dotenvy::from_path(&candidate);
            return;
        }
    }
    let _ = dotenvy::dotenv();
}

/// SameSite policy for the session cookies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieSameSite {
    Lax,
    Strict,
    None,
}

impl CookieSameSite {
    pub fn as_str(self) -> &'static str {
        match self {
            CookieSameSite::Lax => "Lax",
            CookieSameSite::Strict => "Strict",
            CookieSameSite::None => "None",
        }
    }

    fn from_env_value(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "STRICT" => CookieSameSite::Strict,
            "NONE" => CookieSameSite::None,
            _ => CookieSameSite::Lax,
        }
    }
}

/// Runtime configuration loaded from environment / dotenv.
#[derive(Debug, Clone)]
pub struct Config {
    pub database_url: String,
    pub bind_addr: String,
    /// OAuth provider endpoints.
    pub oauth_authorize_url: String,
    pub oauth_token_url: String,
    pub oauth_userinfo_url: String,
    pub oauth_client_id: String,
    pub oauth_client_secret: String,
    /// Public URL of this app used for OAuth redirect_uri (e.g. http://localhost:3000).
    pub app_public_url: String,
    /// Frontend URL allowed by CORS and used to redirect the browser after login.
    pub frontend_url: String,
    /// Secret used to sign our session JWTs.
    pub jwt_secret: String,
    /// Mark session cookies as `Secure` (only sent over HTTPS). Keep false for local dev.
    pub cookie_secure: bool,
    /// SameSite policy for the session cookies (defaults to Lax).
    pub cookie_same_site: CookieSameSite,
    /// Optional `Domain` attribute for the session cookies. Empty for localhost
    /// (host-only cookies); set it when frontend and API live on different hosts.
    pub frontend_domain: String,
}

impl Config {
    pub fn from_env() -> Self {
        load_dotenv();
        Config {
            database_url: env::var("DATABASE_URL")
                .expect("DATABASE_URL must be set (e.g. postgres://user:pass@localhost/brd)"),
            bind_addr: env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:3000".into()),
            oauth_authorize_url: env::var("OAUTH_AUTHORIZE_URL")
                .expect("OAUTH_AUTHORIZE_URL must be set"),
            oauth_token_url: env::var("OAUTH_TOKEN_URL").expect("OAUTH_TOKEN_URL must be set"),
            oauth_userinfo_url: env::var("OAUTH_USERINFO_URL")
                .expect("OAUTH_USERINFO_URL must be set"),
            oauth_client_id: env::var("OAUTH_CLIENT_ID").expect("OAUTH_CLIENT_ID must be set"),
            oauth_client_secret: env::var("OAUTH_CLIENT_SECRET")
                .expect("OAUTH_CLIENT_SECRET must be set"),
            app_public_url: env::var("APP_PUBLIC_URL")
                .unwrap_or_else(|_| "http://localhost:3000".into()),
            frontend_url: env::var("FRONTEND_URL")
                .unwrap_or_else(|_| "http://localhost:5173".into()),
            jwt_secret: env::var("JWT_SECRET").expect("JWT_SECRET must be set"),
            cookie_secure: env::var("COOKIE_SECURE")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
            cookie_same_site: CookieSameSite::from_env_value(
                &env::var("COOKIE_SAME_SITE").unwrap_or_else(|_| "Lax".into()),
            ),
            frontend_domain: env::var("FRONTEND_DOMAIN").unwrap_or_default(),
        }
    }
}