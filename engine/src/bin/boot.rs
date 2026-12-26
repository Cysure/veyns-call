//! The Palmwire meeting point: a Kademlia node that stores who serves which topic, and a
//! relay used only to coordinate hole punching. Calls never pass through it.
//!   palmwire-boot [--ip 0.0.0.0] [--port 7199] [--key boot-key]
//! A local meeting point for tests. Prints the address to put in PALMWIRE_BOOTSTRAP or bootstrap.txt.

use palmwire_engine::net::start_boot;
use std::path::PathBuf;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let ip = arg("--ip").unwrap_or("127.0.0.1".into());
    let port: u16 = arg("--port").and_then(|p| p.parse().ok()).unwrap_or(7199);
    let key = PathBuf::from(arg("--key").unwrap_or("boot-key".into()));
    let boot = start_boot(&key, port, &ip).await?;
    for a in &boot.addrs {
        println!("{a}");
    }
    tokio::signal::ctrl_c().await?;
    boot.stop();
    Ok(())
}
