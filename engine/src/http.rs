//! The node's own page and API on localhost: the same `/api/*` routes and `/ws` socket the
//! old engine served, so the UI in public/ runs unchanged.

use crate::node::{Inner, WsOut};
use axum::body::{to_bytes, Body};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Request};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use futures::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::sync::Arc;

fn status(code: u16) -> Response {
    StatusCode::from_u16(code).unwrap().into_response()
}

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

pub(crate) async fn serve(inner: Arc<Inner>, port: u16) -> anyhow::Result<(String, tokio::sync::oneshot::Sender<()>)> {
    // "localhost" resolves to ::1 first on Windows, so listen there on the same port too.
    // Otherwise another program that holds [::1]:port answers in our place: the page and
    // the tests then hit resets and connect timeouts. With a random port, pick one that is
    // free on both.
    let mut tries = 0;
    let (v4, v6) = loop {
        let v4 = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
        let got = v4.local_addr()?.port();
        match tokio::net::TcpListener::bind(("::1", got)).await {
            Ok(v6) => break (v4, Some(v6)),
            Err(_) if port == 0 && tries < 20 => tries += 1,
            // No IPv6 loopback on this machine, or the fixed port is taken there.
            Err(_) => break (v4, None),
        }
    };
    let port = v4.local_addr()?.port();
    *inner.port.lock().unwrap() = port;
    let i = inner.clone();
    let app = Router::new().fallback(move |req: Request| {
        let i = i.clone();
        async move { handle(i, req).await }
    });
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (stop6, stopped6) = tokio::sync::oneshot::channel::<()>();
    if let Some(v6) = v6 {
        let app = app.clone();
        tokio::spawn(async move {
            let _ = axum::serve(v6, app).with_graceful_shutdown(async { let _ = stopped6.await; }).await;
        });
    }
    tokio::spawn(async move {
        let _ = axum::serve(v4, app).with_graceful_shutdown(async { let _ = stopped.await; }).await;
        let _ = stop6.send(());
    });
    Ok((format!("http://localhost:{port}"), stop))
}

async fn handle(inner: Arc<Inner>, req: Request) -> Response {
    let port = *inner.port.lock().unwrap();
    let headers = req.headers().clone();
    // DNS rebinding guard: a hostile site that points its own name at 127.0.0.1 gets nothing.
    let host = header_str(&headers, "host").unwrap_or("");
    if host != format!("localhost:{port}") && host != format!("127.0.0.1:{port}") && host != format!("[::1]:{port}") {
        return status(421);
    }
    let origin = header_str(&headers, "origin");
    let local_origin = origin.is_none_or(|o| o == format!("http://localhost:{port}") || o == format!("http://127.0.0.1:{port}"));
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();

    if path == "/ws" {
        if !local_origin {
            return status(403);
        }
        let (mut parts, _) = req.into_parts();
        let Ok(ws) = WebSocketUpgrade::from_request_parts(&mut parts, &()).await else { return status(400) };
        return ws.max_message_size(2 * 1024 * 1024).on_upgrade(move |socket| socket_loop(inner, socket));
    }

    // Recording audio from this node's own page: raw PCM, written straight to this computer's disk.
    if method == Method::POST && path == "/api/rec/pcm" {
        if !local_origin {
            return status(403);
        }
        let id = query.split('&').find_map(|kv| kv.strip_prefix("id=")).unwrap_or("").to_string();
        let Ok(bytes) = to_bytes(req.into_body(), 2 * 1024 * 1024).await else { return status(409) };
        return status(if inner.write_pcm(&id, &bytes) { 204 } else { 409 });
    }

    if method == Method::GET {
        if let Some(rest) = path.strip_prefix("/api/recordings/") {
            if let Some((id, name)) = rest.split_once('/') {
                if !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') && (name == "audio.wav" || name == "transcript.txt") {
                    // Only this node's own page: another site could otherwise embed a recording in an <audio> tag.
                    let site = header_str(&headers, "sec-fetch-site");
                    if !local_origin || site.is_some_and(|s| s != "same-origin" && s != "none") {
                        return status(403);
                    }
                    let Some(file) = inner.recording_file(id, name).filter(|f| f.is_file()) else { return status(404) };
                    let Ok(bytes) = tokio::fs::read(&file).await else { return status(404) };
                    let mut res = Response::builder()
                        .status(200)
                        .header(header::CONTENT_TYPE, if name.ends_with(".wav") { "audio/wav" } else { "text/plain; charset=utf-8" })
                        .header(header::CACHE_CONTROL, "no-store");
                    if query.split('&').any(|kv| kv == "download" || kv.starts_with("download=")) {
                        res = res.header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"palmwire-{id}-{name}\""));
                    }
                    return res.body(Body::from(bytes)).unwrap();
                }
            }
        }
    }

    if path.starts_with("/api/") {
        // Only this node's own page may drive it.
        if !local_origin {
            return status(403);
        }
        let body: Value = if method == Method::POST {
            match to_bytes(req.into_body(), 512 * 1024).await {
                Ok(b) => serde_json::from_slice(&b).unwrap_or(json!({})),
                Err(_) => json!({}),
            }
        } else {
            json!({})
        };
        let key = format!("{method} {path}");
        return match inner.route(&key, body).await {
            Ok(out) => ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], out.to_string()).into_response(),
            Err(e) if e.status == 404 && e.message == "Not found" => static_file(&inner, &path, port).await,
            Err(e) => (StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), [(header::CONTENT_TYPE, "application/json")], json!({ "error": e.message }).to_string()).into_response(),
        };
    }
    static_file(&inner, &path, port).await
}

async fn static_file(inner: &Inner, path: &str, port: u16) -> Response {
    let rel = if path == "/" { "index.html" } else { &path[1..] };
    let safe = !rel.is_empty() && rel.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != ".." && !seg.contains(['\\', '%', ':']));
    let file = inner.public_dir.join(rel);
    if !safe || !file.is_file() {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    }
    let Ok(bytes) = tokio::fs::read(&file).await else { return status(404) };
    let ext = file.extension().and_then(|e| e.to_str()).unwrap_or("");
    let kind = match ext {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript",
        "css" => "text/css",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        _ => "application/octet-stream",
    };
    let issuer = &inner.issuer;
    let csp = [
        "default-src 'self'".to_string(),
        format!("script-src 'self' {issuer}"),
        format!("connect-src 'self' ws://localhost:{port} ws://127.0.0.1:{port}"),
        "img-src 'self' data: blob:".into(),
        "media-src 'self' blob:".into(),
        format!("frame-src {issuer}"),
        "style-src 'self' 'unsafe-inline'".into(),
        "object-src 'none'".into(),
        "base-uri 'none'".into(),
    ]
    .join("; ");
    ([(header::CONTENT_TYPE, kind.to_string()), (header::CONTENT_SECURITY_POLICY, csp), (header::CACHE_CONTROL, "no-store".to_string())], bytes).into_response()
}

async fn socket_loop(inner: Arc<Inner>, socket: WebSocket) {
    let (mut tx, mut rx) = socket.split();
    let mut events = inner.ws.subscribe();
    let first = json!({ "type": "state", "state": inner.view() }).to_string();
    if tx.send(Message::Text(first.into())).await.is_err() {
        return;
    }
    loop {
        tokio::select! {
            ev = events.recv() => match ev {
                Ok(WsOut::Text(t)) => { if tx.send(Message::Text(t.into())).await.is_err() { break; } }
                Ok(WsOut::Binary(b)) => { if tx.send(Message::Binary(b.into())).await.is_err() { break; } }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            },
            msg = rx.next() => match msg {
                Some(Ok(Message::Binary(b))) => inner.media_out(b.to_vec()),
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            },
        }
    }
}
