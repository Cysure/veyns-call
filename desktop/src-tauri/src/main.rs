// Palmwire desktop app. It runs the call engine (Node, bundled) in the background and shows
// its screens in a native window. The engine and the page are the same ones the zip download
// uses; this shell adds an installer, a window of its own, and a per-user data folder that
// survives updates.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, SystemTime};

use tauri::{Manager, RunEvent, Url, WebviewWindow};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// 7100 unless PALMWIRE_PORT says otherwise (used to test beside a running copy).
fn port() -> u16 {
    std::env::var("PALMWIRE_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(7100)
}

struct Engine(Mutex<Option<Child>>);

fn engine_up() -> bool {
    TcpStream::connect_timeout(&([127, 0, 0, 1], port()).into(), Duration::from_millis(300)).is_ok()
}

fn problem(win: &WebviewWindow, text: &str) {
    let quoted = format!("{:?}", text);
    let _ = win.eval(&format!("window.palmwireProblem && window.palmwireProblem({quoted})"));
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

fn start_engine(app: &tauri::AppHandle) -> Result<Child, String> {
    let engine = app
        .path()
        .resource_dir()
        .map_err(|e| e.to_string())?
        .join("engine");
    // PALMWIRE_HOME moves the data folder elsewhere, for testing beside a real install.
    let data = match std::env::var_os("PALMWIRE_HOME") {
        Some(home) => PathBuf::from(home),
        None => app.path().app_data_dir().map_err(|e| e.to_string())?,
    }
    .join("data");
    fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    import_old_identity(&data);

    let log = fs::File::create(data.join("engine-output.log")).map_err(|e| e.to_string())?;
    let node = if cfg!(windows) {
        engine.join("node").join("node.exe")
    } else {
        engine.join("node").join("node")
    };
    let mut cmd = Command::new(node);
    cmd.arg("server.js")
        .current_dir(&engine)
        .env("PALMWIRE_DATA", &data)
        .env("PALMWIRE_PARENT", std::process::id().to_string())
        .env("PALMWIRE_PORT", port().to_string())
        .stdin(Stdio::null())
        .stdout(log.try_clone().map_err(|e| e.to_string())?)
        .stderr(log);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: no console behind the app
    cmd.spawn().map_err(|e| format!("Could not start the call engine: {e}"))
}

fn main() {
    tauri::Builder::default()
        .manage(Engine(Mutex::new(None)))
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
            match start_engine(app.handle()) {
                Ok(child) => *app.state::<Engine>().0.lock().unwrap() = Some(child),
                Err(e) => {
                    problem(&win, &e);
                    return Ok(());
                }
            }
            let handle = app.handle().clone();
            thread::spawn(move || {
                for _ in 0..200 {
                    if engine_up() {
                        let _ = win.navigate(Url::parse(&format!("http://localhost:{}/", port())).unwrap());
                        return;
                    }
                    let exited = handle
                        .state::<Engine>()
                        .0
                        .lock()
                        .unwrap()
                        .as_mut()
                        .map_or(true, |c| matches!(c.try_wait(), Ok(Some(_))));
                    if exited {
                        break;
                    }
                    thread::sleep(Duration::from_millis(150));
                }
                problem(&win, "The call engine did not start. Close Palmwire and open it again.");
            });
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("Palmwire could not start")
        .run(|app, event| {
            if let RunEvent::Exit = event {
                if let Some(mut child) = app.state::<Engine>().0.lock().unwrap().take() {
                    let _ = child.kill();
                }
            }
        });
}
