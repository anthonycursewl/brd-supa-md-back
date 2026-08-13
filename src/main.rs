use sqlx::postgres::PgPoolOptions;
use tower_http::cors::CorsLayer;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "brd_supa_md=info,tower_http=debug".into()),
        )
        .init();

    let cfg = brd_supa_md::config::Config::from_env();

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&cfg.database_url)
        .await?;

    // Apply database migrations on startup.
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await?;

    let cors = CorsLayer::new()
        .allow_origin(
            cfg.frontend_url
                .split(',')
                .filter_map(|o| o.trim().parse::<axum::http::HeaderValue>().ok())
                .collect::<Vec<_>>(),
        )
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::PATCH,
            axum::http::Method::DELETE,
            axum::http::Method::OPTIONS,
        ])
        // `allow_headers(Any)` is incompatible with `allow_credentials(true)`,
        // so list the headers the web app actually sends.
        .allow_headers([
            axum::http::header::CONTENT_TYPE,
            axum::http::header::AUTHORIZATION,
            axum::http::header::ACCEPT,
        ])
        // The web app authenticates with HttpOnly cookies, so cross-origin
        // requests must be allowed to send them.
        .allow_credentials(true);

    let app = brd_supa_md::build_router(pool)
        .layer(cors)
        .layer(tower_http::trace::TraceLayer::new_for_http());

    let listener = tokio::net::TcpListener::bind(&cfg.bind_addr).await?;
    tracing::info!("listening on {}", cfg.bind_addr);
    axum::serve(listener, app).await?;
    Ok(())
}