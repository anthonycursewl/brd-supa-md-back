use axum::extract::{FromRequestParts, Query, State};
use axum::http::header::{AUTHORIZATION, COOKIE, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use chrono::Utc;
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rand::{distributions::Alphanumeric, Rng};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

const CALLBACK_PATH: &str = "/api/auth/callback";

/// Cookie names. The access token is the short-lived JWT, the refresh token is
/// the opaque 30-day token. Both are HttpOnly so JavaScript never sees them.
pub const ACCESS_COOKIE: &str = "brd_access";
pub const REFRESH_COOKIE: &str = "brd_refresh";

/// Lifetime of the refresh cookie in seconds (30 days, matches the DB session).
const REFRESH_COOKIE_MAX_AGE: i64 = 60 * 60 * 24 * 30;

/// Parse a raw `Cookie` header value into a name -> value map.
fn parse_cookies(header: Option<&axum::http::HeaderValue>) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let Some(value) = header.and_then(|v| v.to_str().ok()) else {
        return map;
    };
    for pair in value.split(';') {
        let Some((k, v)) = pair.trim().split_once('=') else {
            continue;
        };
        map.insert(k.trim().to_string(), v.trim().to_string());
    }
    map
}

/// Build the `Set-Cookie` value for one of our session cookies.
fn cookie_value(
    cfg: &crate::config::Config,
    name: &str,
    value: &str,
    max_age: Option<i64>,
) -> String {
    let mut cookie = format!(
        "{name}={value}; Path=/; HttpOnly; SameSite={}",
        cfg.cookie_same_site.as_str()
    );
    if cfg.cookie_secure {
        cookie.push_str("; Secure");
    }
    if !cfg.frontend_domain.is_empty() {
        cookie.push_str(&format!("; Domain={}", cfg.frontend_domain));
    }
    if let Some(max_age) = max_age {
        cookie.push_str(&format!("; Max-Age={max_age}"));
    }
    cookie
}

/// `Set-Cookie` headers that establish a fresh session (access + refresh).
fn session_cookies(
    cfg: &crate::config::Config,
    access_token: &str,
    refresh_token: &str,
) -> Vec<String> {
    vec![
        cookie_value(cfg, ACCESS_COOKIE, access_token, None),
        cookie_value(cfg, REFRESH_COOKIE, refresh_token, Some(REFRESH_COOKIE_MAX_AGE)),
    ]
}

/// `Set-Cookie` headers that clear the session cookies (logout).
fn clear_session_cookies(cfg: &crate::config::Config) -> Vec<String> {
    vec![
        cookie_value(cfg, ACCESS_COOKIE, "", Some(0)),
        cookie_value(cfg, REFRESH_COOKIE, "", Some(0)),
    ]
}

/// Attach a list of `Set-Cookie` headers to a response.
fn with_cookies(response: Response, cookies: Vec<String>) -> Response {
    let mut response = response;
    let headers = response.headers_mut();
    for cookie in cookies {
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            headers.append(SET_COOKIE, value);
        }
    }
    response
}

// ---------------------------------------------------------------------------
// Access token (JWTs) & refresh sessions
// ---------------------------------------------------------------------------
// Two-token model mirroring the provider:
//  - access token: short-lived JWT (1 hour) used on every API call (`Bearer`).
//  - refresh token: opaque 30-day token (hashed in DB, rotated on use) used to
//    get a fresh access token without re-entering OAuth.

const ACCESS_TOKEN_TTL_SECS: usize = 60 * 60;              // 1 hour
const REFRESH_SESSION_TTL_SECS: i64 = 60 * 60 * 24 * 30;   // 30 days

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub email: Option<String>,
    pub iat: usize,
    pub exp: usize,
}

/// Sign a short-lived access token (1 hour) that the API middleware verifies.
fn issue_access_token(cfg: &crate::config::Config, user_id: Uuid, email: Option<String>) -> ApiResult<String> {
    let now = Utc::now().timestamp() as usize;
    let claims = Claims {
        sub: user_id.to_string(),
        email,
        iat: now,
        exp: now + ACCESS_TOKEN_TTL_SECS,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(cfg.jwt_secret.as_bytes()),
    )
    .map_err(|e| ApiError::Internal(e.to_string()))
}

fn verify_access_token(cfg: &crate::config::Config, token: &str) -> ApiResult<Claims> {
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(cfg.jwt_secret.as_bytes()),
        &Validation::new(Algorithm::HS256),
    )
    .map(|d| d.claims)
    .map_err(|_| ApiError::Unauthorized("invalid or expired access token"))
}

/// Generate a fresh opaque refresh token and persist its hash with a 30-day expiry.
async fn create_refresh_session(db: &PgPool, user_id: Uuid) -> ApiResult<(String, Uuid)> {
    let token = opaque_token();
    let hash = sha256_b64(&token);
    let family_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO refresh_sessions (user_id, token_hash, family_id, expires_at) \
         VALUES ($1, $2, $3, now() + $4 * interval '1 second')",
    )
    .bind(user_id)
    .bind(&hash)
    .bind(family_id)
    .bind(REFRESH_SESSION_TTL_SECS)
    .execute(db)
    .await?;
    Ok((token, family_id))
}

fn opaque_token() -> String {
    let mut bytes = [0u8; 32];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut bytes);
    b64url(&bytes)
}

fn sha256_b64(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    b64url(&digest)
}

// ---------------------------------------------------------------------------
// Authenticated user extractor (Bearer JWT -> loaded user row)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: Uuid,
    pub sub: String,
    pub email: Option<String>,
    /// Visible name: display_name when set, otherwise the OAuth name.
    pub name: String,
    pub avatar_url: Option<String>,
    pub display_name: Option<String>,
    pub bio: String,
}

/// Extract the access token from either the `Authorization: Bearer` header or the
/// `brd_access` cookie. Header wins (allows API clients / tests to keep using Bearer).
fn extract_access_token(parts: &Parts) -> Option<String> {
    if let Some(header) = parts
        .headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        return Some(header.to_string());
    }
    parse_cookies(parts.headers.get(COOKIE))
        .get(ACCESS_COOKIE)
        .cloned()
}

/// Resolve an access token into a loaded user row (shared by `AuthUser` and
/// `MaybeAuth`). Returns `None` for any invalid/expired token or missing user.
async fn load_user_from_token(state: &AppState, token: &str) -> Option<AuthUser> {
    let claims = verify_access_token(&state.cfg, token).ok()?;
    let user_id = Uuid::parse_str(&claims.sub).ok()?;
    let row = sqlx::query_as::<_, (Uuid, String, Option<String>, String, Option<String>, Option<String>, String)>(
        "SELECT id, sub, email, COALESCE(NULLIF(display_name, ''), name) AS name, \
                avatar_url, display_name, bio \
         FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(&state.db)
    .await
    .ok()?;

    row.map(|r| AuthUser {
        id: r.0,
        sub: r.1,
        email: r.2,
        name: r.3,
        avatar_url: r.4,
        display_name: r.5,
        bio: r.6,
    })
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_access_token(parts)
            .ok_or(ApiError::Unauthorized("missing Authorization header or session cookie"))?;

        load_user_from_token(state, &token)
            .await
            .ok_or(ApiError::Unauthorized("invalid or expired access token"))
    }
}

/// Optional auth: returns None when the request has no (or an invalid) Bearer
/// token / cookie. Used by public endpoints (e.g. reading a public note). Uses
/// std::convert::Infallible as its rejection so it can never fail the request.
pub struct MaybeAuth(pub Option<AuthUser>);

impl FromRequestParts<AppState> for MaybeAuth {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Some(token) = extract_access_token(parts) else {
            return Ok(MaybeAuth(None));
        };
        let user = load_user_from_token(state, &token).await;
        Ok(MaybeAuth(user))
    }
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/auth/login", get(login))
        .route(CALLBACK_PATH, get(callback))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/refresh", post(refresh))
        .route("/api/me", get(me).patch(update_me))
}

// ---------------------------------------------------------------------------
// OAuth 2.0 helpers (Authorization Code + PKCE S256, client-secret confidential)
// ---------------------------------------------------------------------------

fn b64url(data: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    URL_SAFE_NO_PAD.encode(data)
}

fn random_token(len: usize) -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

fn pkce_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    b64url(&digest)
}

fn build_authorize_url(cfg: &crate::config::Config, state: &str, challenge: &str) -> String {
    let mut url = std::collections::BTreeMap::new();
    let mut q = Vec::new();
    for (k, v) in [
        ("response_type", "code".to_string()),
        ("client_id", cfg.oauth_client_id.clone()),
        ("redirect_uri", format!("{}{}", cfg.app_public_url, CALLBACK_PATH)),
        ("scope", "openid profile email".to_string()),
        ("state", state.to_string()),
        ("code_challenge", challenge.to_string()),
        ("code_challenge_method", "S256".to_string()),
    ] {
        url.insert(k.to_string(), v);
    }
    for (k, v) in url {
        q.push(format!("{}={}", k, urlencode(&v)));
    }
    format!("{}?{}", cfg.oauth_authorize_url, q.join("&"))
}

fn urlencode(v: &str) -> String {
    // percent-encode RFC 3986 safe set
    let mut out = String::new();
    for b in v.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

async fn login(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let csrf_state = random_token(32);
    let verifier = random_token(64);
    state
        .pending_oauth
        .lock()
        .map_err(|_| ApiError::Internal("lock poisoned".into()))?
        .insert(csrf_state.clone(), verifier.clone());

    let challenge = pkce_challenge(&verifier);
    let auth_url = build_authorize_url(&state.cfg, &csrf_state, &challenge);
    Ok(Redirect::to(&auth_url))
}

#[derive(Deserialize)]
struct CallbackParams {
    code: String,
    state: String,
}

async fn callback(
    State(state): State<AppState>,
    Query(params): Query<CallbackParams>,
) -> ApiResult<impl IntoResponse> {
    // 1. Recover the PKCE verifier for this CSRF state => proves the request matches
    //    the one we initiated.
    let verifier = state
        .pending_oauth
        .lock()
        .map_err(|_| ApiError::Internal("lock poisoned".into()))?
        .remove(&params.state)
        .ok_or(ApiError::Unauthorized("invalid OAuth state"))?;

    // 2. Exchange the authorization code for tokens.
    // The provider expects a JSON body (RFC 6749 style) and responds with
    // OAuth error responses that we surface as helpful messages.
    let token_body = serde_json::json!({
        "grant_type": "authorization_code",
        "code": params.code,
        "redirect_uri": format!("{}{}", state.cfg.app_public_url, CALLBACK_PATH),
        "client_id": state.cfg.oauth_client_id,
        "client_secret": state.cfg.oauth_client_secret,
        "code_verifier": verifier,
    });
    let token_resp = state
        .http
        .post(&state.cfg.oauth_token_url)
        .json(&token_body)
        .send()
        .await
        .map_err(|e| ApiError::Oauth(format!("token exchange request failed: {e}")))?;
    let token_resp: Value = parse_oauth_response(token_resp, "token exchange").await?;

    let access_token = token_resp
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::Oauth("token response missing access_token".into()))?;

    // 3. Fetch the user profile from the OAuth provider.
    let info = state
        .http
        .get(&state.cfg.oauth_userinfo_url)
        .bearer_auth(access_token)
        .send()
        .await
        .map_err(|e| ApiError::Oauth(format!("userinfo request failed: {e}")))?;
    let info: Value = oauth_response_ok(info, "userinfo").await?;

    let sub = info
        .get("sub")
        .or_else(|| info.get("id"))
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::Oauth("userinfo missing sub/id".into()))?;
    let name = info
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::Oauth("userinfo missing name".into()))?;
    let email = info.get("email").and_then(Value::as_str).map(String::from);
    let avatar = info
        .get("picture")
        .or_else(|| info.get("small_picture"))
        .or_else(|| info.get("avatar_url"))
        .and_then(Value::as_str)
        .map(String::from);

    // 4. Upsert the user and mint our own token pair: a 1-hour access token and a
    //    30-day refresh token. OAuth is only needed on first ever sign-in.
    let user_id = upsert_user(&state.db, sub, name, email.as_deref(), avatar.as_deref()).await?;
    let access = issue_access_token(&state.cfg, user_id, email.clone())?;
    let (refresh, _family) = create_refresh_session(&state.db, user_id).await?;

    // Relay both tokens as HttpOnly session cookies (invisible to JavaScript).
    // The hash router means the app lives under `/#/...`, so the redirect must point
    // there too. No tokens in the URL => they stay out of browser history and logs.
    let cookies = session_cookies(&state.cfg, &access, &refresh);
    let redirect = format!("{}/#/auth/callback", state.cfg.frontend_url);
    Ok(with_cookies(Redirect::to(&redirect).into_response(), cookies))
}

async fn logout(
    State(state): State<AppState>,
    parts: Parts,
    body: Option<Json<LogoutPayload>>,
) -> ApiResult<impl IntoResponse> {
    // Revoke the refresh session when the client sends its refresh token, so a
    // logged-out device cannot mint new access tokens. The token comes from the
    // `brd_refresh` cookie or (backwards compatible) the request body.
    let refresh_token = parse_cookies(parts.headers.get(COOKIE))
        .get(REFRESH_COOKIE)
        .cloned()
        .filter(|t| !t.is_empty())
        .or_else(|| {
            body.as_ref()
                .map(|Json(p)| p.refresh_token.clone())
                .filter(|t| !t.is_empty())
        });

    if let Some(token) = refresh_token {
        let hash = sha256_b64(&token);
        sqlx::query("UPDATE refresh_sessions SET revoked_at = now() WHERE token_hash = $1")
            .bind(&hash)
            .execute(&state.db)
            .await?;
    }

    Ok(with_cookies(StatusCode::NO_CONTENT.into_response(), clear_session_cookies(&state.cfg)))
}

#[derive(Debug, Deserialize)]
pub struct LogoutPayload {
    #[serde(default)]
    refresh_token: String,
}

#[derive(Debug, Deserialize)]
pub struct MePatch {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    bio: Option<String>,
    #[serde(default)]
    avatar_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RefreshPayload {
    refresh_token: String,
}

/// POST /api/auth/refresh — use the 30-day refresh cookie (or body token) to get a
/// fresh 1h access token. The refresh token is rotated: the used token is invalidated
/// and a new one is issued (extending the sliding 30-day window). Reusing a rotated
/// token revokes the whole family.
async fn refresh(
    State(state): State<AppState>,
    parts: Parts,
    body: Option<Json<RefreshPayload>>,
) -> ApiResult<impl IntoResponse> {
    // The refresh token travels in the `brd_refresh` cookie; accept it in the body
    // too so API clients that don't use cookies can still refresh.
    let refresh_token = parse_cookies(parts.headers.get(COOKIE))
        .get(REFRESH_COOKIE)
        .cloned()
        .filter(|t| !t.is_empty())
        .or_else(|| {
            body.as_ref()
                .map(|Json(p)| p.refresh_token.clone())
                .filter(|t| !t.is_empty())
        })
        .ok_or(ApiError::Unauthorized("missing refresh token"))?;

    let token_hash = sha256_b64(&refresh_token);

    let row = sqlx::query_as::<_, (Uuid, Uuid, chrono::DateTime<Utc>)>(
        "SELECT user_id, family_id, expires_at FROM refresh_sessions WHERE token_hash = $1",
    )
    .bind(&token_hash)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::Unauthorized("invalid or expired refresh token"))?;

    let (user_id, family_id, expires_at) = row;

    // A rotated token must never be reused. If `rotated_at` is set, treat it as replay
    // and revoke the whole family.
    let used_before = sqlx::query_scalar::<_, Option<chrono::DateTime<Utc>>>(
        "SELECT rotated_at FROM refresh_sessions WHERE token_hash = $1",
    )
    .bind(&token_hash)
    .fetch_one(&state.db)
    .await?;
    if used_before.is_some() {
        sqlx::query("UPDATE refresh_sessions SET revoked_at = now() WHERE family_id = $1")
            .bind(family_id)
            .execute(&state.db)
            .await?;
        return Err(ApiError::Unauthorized("refresh token reuse detected"));
    }

    if expires_at < Utc::now() {
        return Err(ApiError::Unauthorized("refresh token expired; please sign in again"));
    }

    // Mark this token as rotated, then issue a fresh pair.
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE refresh_sessions SET rotated_at = now() WHERE token_hash = $1",
    )
    .bind(&token_hash)
    .execute(&mut *tx)
    .await?;

    let new_refresh = opaque_token();
    sqlx::query(
        "INSERT INTO refresh_sessions (user_id, token_hash, family_id, expires_at) \
         VALUES ($1, $2, $3, now() + $4 * interval '1 second')",
    )
    .bind(user_id)
    .bind(sha256_b64(&new_refresh))
    .bind(family_id)
    .bind(REFRESH_SESSION_TTL_SECS)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let user = sqlx::query_scalar::<_, Option<String>>("SELECT email FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&state.db)
        .await?
        .flatten();

    let access = issue_access_token(&state.cfg, user_id, user)?;

    // Refresh succeeded: rotate the cookies (access + refresh) and respond 204.
    Ok(with_cookies(StatusCode::NO_CONTENT.into_response(), session_cookies(&state.cfg, &access, &new_refresh)))
}

fn me_json(user: &AuthUser, created_at: chrono::DateTime<Utc>) -> Value {
    serde_json::json!({
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "avatar_url": user.avatar_url,
        "display_name": user.display_name,
        "bio": user.bio,
        "created_at": created_at,
    })
}

async fn me(user: AuthUser, State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let created_at = sqlx::query_scalar::<_, chrono::DateTime<Utc>>("SELECT created_at FROM users WHERE id = $1")
        .bind(user.id)
        .fetch_one(&state.db)
        .await?;
    Ok(Json(me_json(&user, created_at)))
}

async fn update_me(
    user: AuthUser,
    State(state): State<AppState>,
    Json(patch): Json<MePatch>,
) -> ApiResult<Json<Value>> {
    let row = sqlx::query_as::<_, (chrono::DateTime<Utc>, Option<String>, String, String, Option<String>)>(
        "UPDATE users SET \
            display_name = COALESCE($2, display_name), \
            bio = COALESCE($3, bio), \
            avatar_url = COALESCE($4, avatar_url) \
         WHERE id = $1 \
         RETURNING created_at, display_name, bio, \
                   COALESCE(NULLIF(display_name, ''), name) AS name, avatar_url",
    )
    .bind(user.id)
    .bind(patch.display_name.as_deref())
    .bind(patch.bio.as_deref())
    .bind(patch.avatar_url.as_deref())
    .fetch_one(&state.db)
    .await?;

    let updated = AuthUser {
        id: user.id,
        sub: user.sub,
        email: user.email,
        name: row.3,
        avatar_url: row.4,
        display_name: row.1,
        bio: row.2,
    };
    Ok(Json(me_json(&updated, row.0)))
}

// ---------------------------------------------------------------------------
// Misc helpers
// ---------------------------------------------------------------------------

/// For the token endpoint: an error (even HTTP 401/400) is an RFC 6749 JSON body
/// `{ error, error_description? }`. If the status is 2xx we parse JSON as-is.
async fn parse_oauth_response(resp: reqwest::Response, step: &str) -> ApiResult<Value> {
    let status = resp.status();
    let body = resp
        .json::<Value>()
        .await
        .map_err(|e| ApiError::Oauth(format!("{step}: failed to parse response: {e}")))?;

    if !status.is_success() {
        let code = body.get("error").and_then(Value::as_str).unwrap_or("oauth_error");
        let desc = body
            .get("error_description")
            .and_then(Value::as_str)
            .map(|s| format!(": {s}"))
            .unwrap_or_default();
        return Err(ApiError::Oauth(format!("{step} failed ({code}){desc}")));
    }
    Ok(body)
}

/// For endpoints (userinfo) that return JSON on success and an error body on failure.
async fn oauth_response_ok(resp: reqwest::Response, step: &str) -> ApiResult<Value> {
    let status = resp.status();
    if !status.is_success() {
        let text = resp
            .text()
            .await
            .unwrap_or_else(|_| "<unreadable response>".into());
        return Err(ApiError::Oauth(format!("{step} failed (HTTP {status}): {text}")));
    }
    resp.json::<Value>()
        .await
        .map_err(|e| ApiError::Oauth(format!("{step}: failed to parse response: {e}")))
}

async fn upsert_user(
    db: &PgPool,
    sub: &str,
    name: &str,
    email: Option<&str>,
    avatar: Option<&str>,
) -> ApiResult<Uuid> {
    let row = sqlx::query_scalar::<_, Uuid>(
        r#"
        INSERT INTO users (sub, name, email, avatar_url)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (sub) DO UPDATE SET
            name = EXCLUDED.name,
            email = EXCLUDED.email,
            avatar_url = EXCLUDED.avatar_url
        RETURNING id
        "#,
    )
    .bind(sub)
    .bind(name)
    .bind(email)
    .bind(avatar)
    .fetch_one(db)
    .await?;
    Ok(row)
}