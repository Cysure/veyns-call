//! Runs one Palmwire node without the desktop window, for development:
//!   palmwire-engine [app folder]
//! The app folder holds .env, public/ and whisper/ (default: the repo root), and a bootstrap.txt
//! only to use a local meeting point instead of the public network.
//! PALMWIRE_PORT, PALMWIRE_DATA and PALMWIRE_BOOTSTRAP override the defaults.

use palmwire_engine::app::{start_app, AppPaths};
use std::path::PathBuf;
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let app_dir = std::env::args().nth(1).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(".."));
    let data_dir = std::env::var("PALMWIRE_DATA").map(PathBuf::from).unwrap_or_else(|_| app_dir.join("data").join("me"));
    let port = std::env::var("PALMWIRE_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(7100);
    match start_app(AppPaths { app_dir, data_dir, port }, Arc::new(|m| println!("{m}"))).await {
        Ok(node) => {
            println!("Palmwire engine at {}", node.url);
            let _ = tokio::signal::ctrl_c().await;
            node.close().await;
        }
        Err(e) => {
            eprintln!("{e:#}");
            std::process::exit(1);
        }
    }
}
