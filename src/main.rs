//! Binary entrypoint for the `veco` CLI and server.

use clap::Parser;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    oath::tls::install_pq_crypto_provider();

    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let json_logs = std::env::var("VECO_LOG_FORMAT")
        .map(|v| v.trim().eq_ignore_ascii_case("json"))
        .unwrap_or(false);
    if json_logs {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(env_filter)
            .with_writer(std::io::stderr)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_writer(std::io::stderr)
            .init();
    }

    let cli = veco::cli::Cli::parse();
    let json = cli.json;
    if let Err(err) = veco::cli::run(cli).await {
        if json {
            let payload = serde_json::json!({
                "error": err.to_string(),
                "code": err.code(),
                "status": err.http_status(),
            });
            eprintln!("{payload}");
        } else {
            eprintln!("error: {err}");
        }
        std::process::exit(err.exit_code());
    }
}
