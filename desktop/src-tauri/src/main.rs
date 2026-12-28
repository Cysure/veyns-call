// Palmwire desktop app. It runs the call engine (Rust, inside this process) and shows its
// screens in a native window. This shell adds an installer, a window of its own, and a
// per-user data folder that survives updates. The engine stops when the app does.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime};

use tauri::{Manager, RunEvent, Url, WebviewWindow};

/// 7100 unless PALMWIRE_PORT says otherwise (used to test beside a running copy).
fn port() -> u16 {
    std::env::var("PALMWIRE_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(7100)
}

static MESSAGE: AtomicUsize = AtomicUsize::new(0);

/// True while the main window shows the engine's own page. WebView2 asks before a page may use
/// the mic or camera, and an answer of "no" (or a prompt closed by mistake) is remembered, which
/// left calls with no sound. The engine page is ours, so it gets them without asking; any other
/// page keeps the normal prompt.
static ON_ENGINE_PAGE: AtomicBool = AtomicBool::new(false);

fn is_engine_page(url: &Url) -> bool {
    matches!(url.host_str(), Some("localhost") | Some("127.0.0.1")) && url.port() == Some(port())
}

/// Stops the engine when the app exits.
struct Engine(Mutex<Option<tokio::sync::oneshot::Sender<()>>>);

fn engine_up() -> bool {
    TcpStream::connect_timeout(&([127, 0, 0, 1], port()).into(), Duration::from_millis(300)).is_ok()
}

/// Shows text on the loading page. The page may not have loaded yet when this runs (a message
/// sent before it exists is lost and the spinner turns forever), so keep sending it for a while.
fn problem(win: &WebviewWindow, text: &str) {
    say(win, text, false);
}

fn say(win: &WebviewWindow, text: &str, busy: bool) {
    // Only the newest message keeps being sent.
    let mine = MESSAGE.fetch_add(1, Ordering::SeqCst) + 1;
    let script = format!("window.palmwireProblem && window.palmwireProblem({:?}, {busy})", text);
    let win = win.clone();
    thread::spawn(move || {
        for _ in 0..60 {
            if MESSAGE.load(Ordering::SeqCst) != mine {
                return;
            }
            let _ = win.eval(&script);
            thread::sleep(Duration::from_millis(500));
        }
    });
}

/// The last few lines the engine printed, to show when it stops.
fn engine_log_tail(app: &tauri::AppHandle) -> String {
    let data = match std::env::var_os("PALMWIRE_HOME") {
        Some(home) => PathBuf::from(home),
        None => match app.path().app_data_dir() {
            Ok(d) => d,
            Err(_) => return String::new(),
        },
    }
    .join("data")
    .join("engine-output.log");
    let text = fs::read_to_string(data).unwrap_or_default();
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(4)..].join("\n")
}

/// Finds the newest identity left by an unzipped download (a folder holding server.js and
/// data/node.json) in Downloads, Desktop or Documents.
fn find_old_identity() -> Option<PathBuf> {
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?;
    let home = PathBuf::from(home);
    let mut best: Option<(SystemTime, PathBuf)> = None;
    for top in ["Downloads", "Desktop", "Documents"] {
        search(&home.join(top), 0, &mut best);
    }
    best.map(|(_, dir)| dir)
}

fn search(dir: &Path, depth: usize, best: &mut Option<(SystemTime, PathBuf)>) {
    let node = dir.join("data").join("node.json");
    if dir.join("server.js").is_file() && node.is_file() {
        if let Ok(modified) = fs::metadata(&node).and_then(|m| m.modified()) {
            if best.as_ref().map_or(true, |(t, _)| modified > *t) {
                *best = Some((modified, dir.join("data")));
            }
        }
        return;
    }
    if depth >= 3 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() && !name.starts_with('.') && name != "node_modules" {
            search(&path, depth + 1, best);
        }
    }
}

fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// First start only: bring over the account, contacts and recordings from an older
/// unzipped copy, so moving to the installed app keeps the same identity.
fn import_old_identity(data: &Path) {
    if data.join("node.json").exists() {
        return;
    }
    if let Some(old) = find_old_identity() {
        if copy_dir(&old, data).is_ok() {
            let _ = fs::write(data.join("imported-from.txt"), old.to_string_lossy().as_bytes());
        }
    }
}

/// The engine log is kept across starts, so a call is still there to look at after Palmwire
/// is reopened. Past 2 MB it moves to engine-output.old.log (one older file is kept).
fn open_log(path: &Path) -> std::io::Result<fs::File> {
    if fs::metadata(path).map(|m| m.len() > 2 * 1024 * 1024).unwrap_or(false) {
        let _ = fs::rename(path, path.with_file_name("engine-output.old.log"));
    }
    let mut f = fs::OpenOptions::new().create(true).append(true).open(path)?;
    let _ = writeln!(f, "---- Palmwire {} starting", env!("CARGO_PKG_VERSION"));
    Ok(f)
}

fn data_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    // PALMWIRE_HOME moves the data folder elsewhere, for testing beside a real install.
    let data = match std::env::var_os("PALMWIRE_HOME") {
        Some(home) => PathBuf::from(home),
        None => app.path().app_data_dir().map_err(|e| e.to_string())?,
    }
    .join("data");
    fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    Ok(data)
}

/// Starts the engine on its own thread and async runtime. Returns once it serves its page.
fn start_engine(app: &tauri::AppHandle) -> Result<tokio::sync::oneshot::Sender<()>, String> {
    // PALMWIRE_ENGINE points at another settings folder (.env, and a bootstrap.txt for a local meeting point), for testing.
    let engine = match std::env::var_os("PALMWIRE_ENGINE") {
        Some(dir) => PathBuf::from(dir),
        None => app.path().resource_dir().map_err(|e| e.to_string())?.join("engine"),
    };
    let data = data_dir(app)?;
    import_old_identity(&data);
    let log = Arc::new(Mutex::new(open_log(&data.join("engine-output.log")).map_err(|e| e.to_string())?));
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    thread::spawn(move || {
        let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
            Ok(r) => r,
            Err(e) => return ready_tx.send(Err(e.to_string())).unwrap_or(()),
        };
        runtime.block_on(async move {
            let write = log.clone();
            let paths = palmwire_engine::app::AppPaths { app_dir: engine, data_dir: data, port: port() };
            let started = palmwire_engine::app::start_app(paths, Arc::new(move |line| {
                let _ = writeln!(write.lock().unwrap(), "{line}");
            }))
            .await;
            match started {
                Ok(node) => {
                    let _ = ready_tx.send(Ok(()));
                    let _ = stop_rx.await;
                    node.close().await;
                }
                Err(e) => {
                    let _ = writeln!(log.lock().unwrap(), "{e:#}");
                    let _ = ready_tx.send(Err(format!("{e:#}")));
                }
            }
        });
    });
    match ready_rx.recv_timeout(Duration::from_secs(120)) {
        Ok(Ok(())) => Ok(stop_tx),
        Ok(Err(e)) => Err(format!("The call engine stopped. Close Palmwire and open it again.\n\n{e}")),
        Err(_) => Err("The call engine did not start. Close Palmwire and open it again.".into()),
    }
}

fn main() {
    tauri::Builder::default()
        .manage(Engine(Mutex::new(None)))
        .on_page_load(|webview, payload| {
            if webview.label() == "main" {
                ON_ENGINE_PAGE.store(is_engine_page(payload.url()), Ordering::SeqCst);
            }
        })
        .on_permission_request(|webview, kind| {
            use tauri::webview::{PermissionKind, PermissionResponse};
            let media = matches!(kind, PermissionKind::Microphone | PermissionKind::Camera);
            if media && webview.label() == "main" && ON_ENGINE_PAGE.load(Ordering::SeqCst) {
                PermissionResponse::Allow
            } else {
                PermissionResponse::Default
            }
        })
        .setup(|app| {
            let win = app.get_webview_window("main").expect("main window");
            if std::env::var_os("PALMWIRE_DEVTOOLS").is_some() {
                win.open_devtools();
            }
            if engine_up() {
                problem(
                    &win,
                    "Palmwire is already running in another window. Close the old \"Start Veyns Call\" window, then open Palmwire again.",
                );
                return Ok(());
            }
            // Everything slow (looking for an old copy, starting the engine) happens off the main
            // thread, so the window paints at once.
            let handle = app.handle().clone();
            thread::spawn(move || {
                let slow = win.clone();
                thread::spawn(move || {
                    thread::sleep(Duration::from_secs(30));
                    if !engine_up() {
                        say(&slow, "Still starting. The first start on a new computer can take a minute.", true);
                    }
                });
                match start_engine(&handle) {
                    Ok(stop) => *handle.state::<Engine>().0.lock().unwrap() = Some(stop),
                    Err(e) => {
                        let tail = engine_log_tail(&handle);
                        return problem(&win, if tail.is_empty() { e } else { format!("{e}\n\n{tail}") }.as_str());
                    }
                }
                let _ = win.navigate(Url::parse(&format!("http://localhost:{}/", port())).unwrap());
            });
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("Palmwire could not start")
        .run(|app, event| {
            if let RunEvent::Exit = event {
                if let Some(stop) = app.state::<Engine>().0.lock().unwrap().take() {
                    let _ = stop.send(());
                    // A moment for the engine to say goodbye to peers.
                    thread::sleep(Duration::from_millis(300));
                }
            }
        });
}
