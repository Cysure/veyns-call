//! Starting a real node from the app folder: reads the pinned settings and picks the paths.

use crate::palm::{Alg, JwksSource};
use crate::{start_node, Node, Options};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Reads only our own .env file; never a machine-wide variable.
pub fn read_env_file(path: &Path) -> HashMap<String, String> {
    let mut env = HashMap::new();
    let Ok(text) = std::fs::read_to_string(path) else { return env };
    for line in text.lines() {
        let line = line.trim();
        let Some((k, v)) = line.split_once('=') else { continue };
        let k = k.trim();
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
            continue;
        }
        let v = v.trim();
        let v = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(v);
        env.insert(k.to_string(), v.to_string());
    }
    env
}

/// Boot node addresses: one multiaddr per line, `#` starts a comment.
pub fn parse_bootstrap(text: &str) -> Vec<libp2p::Multiaddr> {
    text.split(['\n', ','])
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .filter_map(|l| l.parse().ok())
        .collect()
}

pub struct AppPaths {
    /// Holds .env, bootstrap.txt, public/ and whisper/.
    pub app_dir: PathBuf,
    pub data_dir: PathBuf,
    pub port: u16,
}

pub async fn start_app(paths: AppPaths, log: Arc<dyn Fn(String) + Send + Sync>) -> Result<Node> {
    // Every line gets the local time, so a call can be matched up across two people's logs.
    let log: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |m: String| log(format!("{} {m}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"))));
    let env = read_env_file(&paths.app_dir.join(".env"));
    let get = |k: &str| env.get(k).cloned().filter(|v| !v.is_empty());
    let issuer = get("VEYNS_ISSUER").unwrap_or("https://uae.id.veyns.io".into()).trim_end_matches('/').to_string();
    // The client ID is the node's trust anchor: palm proofs must be issued for exactly this app.
    // It is pinned in the app's own .env, never fetched from the relay.
    let Some(client_id) = get("VEYNS_CLIENT_ID") else { bail!("Set VEYNS_CLIENT_ID in .env.") };
    let relay = get("VEYNS_CALL_RELAY");
    let backend_secret = if relay.is_none() { get("VEYNS_BACKEND_SECRET") } else { None };
    if relay.is_none() && backend_secret.is_none() {
        bail!("Set VEYNS_CALL_RELAY in .env.");
    }
    let bootstrap_text = std::env::var("PALMWIRE_BOOTSTRAP").ok()
        .or_else(|| std::fs::read_to_string(paths.app_dir.join("bootstrap.txt")).ok())
        .unwrap_or_default();
    let p2p_port = std::env::var("PALMWIRE_P2P_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(0);
    let mut whisper_dirs = vec![paths.app_dir.join("whisper"), paths.app_dir.join("vendor").join("whisper")];
    if let Ok(w) = std::env::var("VEYNS_CALL_WHISPER") {
        whisper_dirs.insert(0, PathBuf::from(w));
    }
    start_node(Options {
        name: get("VEYNS_CALL_NAME").unwrap_or("me".into()),
        port: paths.port,
        data_dir: paths.data_dir,
        public_dir: paths.app_dir.join("public"),
        whisper_dirs,
        issuer,
        client_id,
        token_alg: Alg::parse(&get("VEYNS_TOKEN_ALG").unwrap_or("ES256".into()))?,
        relay,
        backend_secret,
        simulated: false,
        bootstrap: parse_bootstrap(&bootstrap_text),
        p2p_port,
        jwks: JwksSource::Http,
        log,
    })
    .await
    .context("starting the call engine")
}
