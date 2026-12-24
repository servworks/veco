//! Binary entrypoint for the `veco` CLI and server.

use clap::Parser;
use tracing_subscriber::EnvFilter;
use veco::error::VecoError;

#[tokio::main]
async fn main() {
    oath::tls::install_pq_crypto_provider();

    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    match oath::observability::resolve_log_format("VECO") {
        oath::observability::LogFormat::Json => {
            tracing_subscriber::fmt()
                .json()
                .with_env_filter(env_filter)
                .with_writer(std::io::stderr)
                .init();
        }
        oath::observability::LogFormat::Pretty => {
            tracing_subscriber::fmt()
                .with_env_filter(env_filter)
                .with_writer(std::io::stderr)
                .init();
        }
    }

    let raw: Vec<_> = std::env::args_os().collect();
    let wants_json = raw.iter().any(|a| a == "--json");
    let prepared = match veco::cli::context::prepare(raw) {
        Ok(prepared) => prepared,
        Err(err) => fail(&err, wants_json),
    };
    let cli = veco::cli::Cli::parse_from(&prepared.args);
    if prepared.jq.is_some() || !prepared.fields.is_empty() {
        match prepared.run_filtered() {
            Ok(code) => std::process::exit(code),
            Err(err) => fail(&err, false),
        }
    }
    let plain = std::env::var_os(veco::cli::context::PLAIN_ERRORS).is_some();
    let json = cli.global.is_json() && !plain;
    if let Err(err) = veco::cli::run(cli).await {
        fail(&err, json);
    }
}

fn fail(err: &VecoError, json: bool) -> ! {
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
    std::process::exit(err.exit_code())
}
