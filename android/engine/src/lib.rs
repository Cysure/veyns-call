//! JNI entry point for the Android app. `EngineRunner.run(appDir, dataDir)` starts the engine
//! on the calling thread and only returns if it fails to start or stops.
//!
//! appDir holds .env and public/ (unpacked from the APK). dataDir holds the identity and
//! recordings. Everything the engine prints goes to logcat and to dataDir/engine-output.log,
//! which the app shows if the engine never comes up.

use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use palmwire_engine::app::{start_app, AppPaths};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const PORT: u16 = 7100;
/// The log is kept across starts and moves to engine-output.old.log past this size.
const LOG_ROTATE: u64 = 2 * 1024 * 1024;

#[link(name = "log")]
extern "C" {
    fn __android_log_write(prio: i32, tag: *const std::ffi::c_char, text: *const std::ffi::c_char) -> i32;
}

fn logcat(prio: i32, text: &str) {
    let tag = c"palmwire-engine";
    if let Ok(t) = std::ffi::CString::new(text.replace('\0', " ")) {
        // SAFETY: both pointers are valid NUL-terminated strings for the duration of the call.
        unsafe { __android_log_write(prio, tag.as_ptr(), t.as_ptr()) };
    }
}

fn append(file: &Path, line: &str, limit: Option<u64>) {
    if let Some(max) = limit {
        if std::fs::metadata(file).map(|m| m.len() >= max).unwrap_or(false) {
            return;
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(file) {
        let _ = writeln!(f, "{line}");
    }
}

/// Seconds since the epoch; enough to order lines in a crash report.
fn now() -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    format!("{}.{:03}", t.as_secs(), t.subsec_millis())
}

fn run(app_dir: PathBuf, data_dir: PathBuf) -> Result<(), String> {
    let output = data_dir.join("engine-output.log");
    let errors = data_dir.join("engine.log");
    if std::fs::metadata(&output).map(|m| m.len() > LOG_ROTATE).unwrap_or(false) {
        let _ = std::fs::rename(&output, data_dir.join("engine-output.old.log"));
    }
    append(&output, &format!("---- Palmwire {} starting", env!("CARGO_PKG_VERSION")), None);
    {
        let errors = errors.clone();
        std::panic::set_hook(Box::new(move |info| {
            let line = format!("{} panic: {info}", now());
            logcat(6, &line);
            append(&errors, &line, None);
        }));
    }
    let out = output.clone();
    let log: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |m: String| {
        logcat(4, &m);
        append(&out, &m, Some(2 * LOG_ROTATE));
    });
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("palmwire-engine")
        .build()
        .map_err(|e| format!("could not start the runtime: {e}"))?;
    rt.block_on(async move {
        let node = start_app(AppPaths { app_dir, data_dir, port: PORT }, log.clone())
            .await
            .map_err(|e| format!("{e:#}"))?;
        log(format!("Palmwire engine at {}", node.url));
        // The engine runs until Android ends the process.
        std::future::pending::<()>().await;
        Ok::<(), String>(())
    })
    .inspect_err(|e| {
        let line = format!("{} the engine could not start: {e}", now());
        logcat(6, &line);
        append(&errors, &line, None);
    })
}

#[no_mangle]
pub extern "system" fn Java_io_palmwire_app_EngineRunner_run<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    app_dir: JString<'l>,
    data_dir: JString<'l>,
) -> jstring {
    let read = |env: &mut JNIEnv<'l>, s: &JString<'l>| env.get_string(s).map(|v| PathBuf::from(String::from(v)));
    let result = match (read(&mut env, &app_dir), read(&mut env, &data_dir)) {
        (Ok(a), Ok(d)) => std::panic::catch_unwind(|| run(a, d)).unwrap_or_else(|_| Err("the engine panicked".into())),
        _ => Err("bad folder names".into()),
    };
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => env.new_string(e).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}
