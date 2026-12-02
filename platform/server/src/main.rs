use clap::Parser;
use fasttier_platform_server::{App, open, router};

#[derive(Parser)]
#[command(version, about = "FastTier platform API server")]
struct Args {
    /// Address to listen on.
    #[arg(long, default_value = "127.0.0.1:8788", env = "FASTTIER_LISTEN")]
    listen: String,
    /// SQLite database path, or `:memory:`.
    #[arg(long, default_value = "fasttier-platform.db", env = "FASTTIER_DATABASE")]
    database: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())).init();
    let args = Args::parse();
    let pool = open(&args.database).await?;
    let app = router(App { pool, backend: "rust" });
    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    tracing::info!("listening on http://{}", listener.local_addr()?);
    axum::serve(listener, app).with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; }).await?;
    Ok(())
}
