package io.palmwire.app;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.WindowManager;
import android.webkit.PermissionRequest;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import java.io.File;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;

/**
 * Shows the Palmwire screens from the engine running on this phone, at localhost:7100,
 * exactly as the laptop app shows them in a browser. Veyns sign-in needs pop-ups and
 * passkeys, which a web view lacks, so it runs in the phone's browser and comes back
 * through the palmwire://signin intent. Every other outside link opens the browser.
 */
public class MainActivity extends Activity {
    private static final String HOME = "http://localhost:7100/";
    private static final String RETURN_PAGE = "https://veyns-call.vercel.app/app-return.html";
    private static final int ASK_MEDIA = 1;

    private WebView web;
    private PermissionRequest pending;
    private boolean engineUp;
    private final Handler main = new Handler(Looper.getMainLooper());

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        web = new WebView(this);
        web.setBackgroundColor(Color.parseColor("#0b0b0b"));
        setContentView(web);

        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setMediaPlaybackRequiresUserGesture(false);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);

        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean onRenderProcessGone(WebView view, android.webkit.RenderProcessGoneDetail detail) {
                // The page's renderer died. Without this the whole app would close: rebuild instead.
                Diagnostics.step(MainActivity.this, "page renderer gone, crashed=" + detail.didCrash());
                recreate();
                return true;
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest req) {
                Uri u = req.getUrl();
                if ("palmwire-start".equals(u.getScheme())) { startEngine(); return true; }
                String host = u.getHost() == null ? "" : u.getHost();
                if (host.equals("veyns-call.vercel.app") && "/signin.html".equals(u.getPath())) {
                    Uri browser = u.buildUpon().clearQuery()
                            .appendQueryParameter("nonce", u.getQueryParameter("nonce"))
                            .appendQueryParameter("return", RETURN_PAGE)
                            .build();
                    openOutside(browser);
                    return true;
                }
                if (host.equals("localhost") || host.equals("127.0.0.1")) return false;
                openOutside(u);
                return true;
            }
        });

        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onPermissionRequest(PermissionRequest request) {
                // Only our own local page may use the microphone or camera.
                String origin = request.getOrigin() == null ? "" : request.getOrigin().toString();
                if (!origin.startsWith("http://localhost:7100") && !origin.startsWith("http://127.0.0.1:7100")) {
                    request.deny();
                    return;
                }
                if (hasMedia()) request.grant(request.getResources());
                else {
                    pending = request;
                    requestPermissions(new String[] { Manifest.permission.RECORD_AUDIO, Manifest.permission.CAMERA }, ASK_MEDIA);
                }
            }
        });

        Diagnostics.catchJavaCrashes(getApplicationContext());
        Diagnostics.step(this, "window opened");
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED && android.os.Build.VERSION.SDK_INT >= 33)
            requestPermissions(new String[] { Manifest.permission.POST_NOTIFICATIONS }, 2);
        String crash = Diagnostics.lastCrash(getApplicationContext());
        if (crash != null) showCrash(crash);
        else startEngine();
    }

    private void startEngine() {
        web.loadDataWithBaseURL(null, "<html><body style='background:#0b0b0b;color:#f5f5f5;font-family:sans-serif;display:grid;place-items:center;height:90vh;margin:0'><p>Starting Palmwire…</p></body></html>", "text/html", "utf-8", null);
        Diagnostics.step(this, "starting engine service");
        try {
            startForegroundService(new Intent(this, EngineService.class));
        } catch (Exception e) {
            Diagnostics.step(this, "could not start engine service: " + e);
        }
        waitForEngine(0);
    }

    /** Shows why the last run stopped, before starting again, so a screenshot can fix it. */
    private void showCrash(String report) {
        String safe = report.replace("&", "&amp;").replace("<", "&lt;");
        web.loadDataWithBaseURL("https://palmwire.local/", "<body style='background:#0b0b0b;color:#f5f5f5;font-family:sans-serif;padding:20px'>"
                + "<h3>Palmwire stopped last time</h3><p>Please send a screenshot of this screen, then tap Start Palmwire.</p>"
                + "<p><a href='palmwire-start:go' style='display:inline-block;background:#f5f5f5;color:#0b0b0b;padding:12px 18px;border-radius:12px;text-decoration:none;font-weight:600'>Start Palmwire</a></p>"
                + "<pre style='white-space:pre-wrap;font-size:10.5px;color:#bbb'>" + safe + "</pre></body>", "text/html", "utf-8", null);
    }

    private void openOutside(Uri u) {
        try { startActivity(new Intent(Intent.ACTION_VIEW, u)); } catch (Exception ignored) { }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (engineUp) takeSignin(intent);
    }

    /** Hands a Veyns token from the browser sign-in to the local page, which checks it. */
    private boolean takeSignin(Intent intent) {
        Uri data = intent == null ? null : intent.getData();
        if (data == null || !"palmwire".equals(data.getScheme()) || !"signin".equals(data.getHost())) return false;
        String token = data.getQueryParameter("veyns_token");
        intent.setData(null);
        if (token == null || !token.matches("[A-Za-z0-9._~-]{20,8000}")) return false;
        web.loadUrl(HOME + "?signin=" + System.currentTimeMillis() + "#veyns_token=" + Uri.encode(token));
        return true;
    }

    private boolean hasMedia() {
        return checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
                && checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED;
    }

    @Override
    public void onRequestPermissionsResult(int code, String[] perms, int[] results) {
        if (code != ASK_MEDIA || pending == null) return;
        boolean mic = checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED;
        boolean cam = checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED;
        List<String> ok = new ArrayList<>();
        for (String r : pending.getResources()) {
            if (r.equals(PermissionRequest.RESOURCE_AUDIO_CAPTURE) && mic) ok.add(r);
            if (r.equals(PermissionRequest.RESOURCE_VIDEO_CAPTURE) && cam) ok.add(r);
        }
        if (ok.isEmpty()) pending.deny(); else pending.grant(ok.toArray(new String[0]));
        pending = null;
    }

    /** Polls the local engine until it answers, then opens the app page. */
    private void waitForEngine(int tries) {
        new Thread(() -> {
            boolean up = false;
            try {
                HttpURLConnection c = (HttpURLConnection) new URL(HOME + "api/state").openConnection();
                c.setConnectTimeout(800);
                c.setReadTimeout(800);
                up = c.getResponseCode() > 0;
                c.disconnect();
            } catch (Exception ignored) { }
            final boolean ready = up;
            main.post(() -> {
                if (ready) {
                    engineUp = true;
                    Diagnostics.step(this, "engine answered");
                    if (!takeSignin(getIntent())) web.loadUrl(HOME);
                }
                else if (tries < 80) main.postDelayed(() -> waitForEngine(tries + 1), 250);
                else showFailure();
            });
        }).start();
    }

    /** Shows why the engine did not start, so a screenshot is enough to fix it. */
    private void showFailure() {
        Diagnostics.step(this, "engine did not answer");
        String detail = Diagnostics.lastCrash(getApplicationContext());
        if (detail == null) {
            File d = Diagnostics.dir(this);
            detail = "Steps:\n" + Diagnostics.tail(new File(d, "steps.log"), 1500)
                    + "\nLast engine output:\n" + Diagnostics.tail(new File(d, "engine-output.log"), 2500)
                    + "\nEngine errors:\n" + Diagnostics.tail(new File(d, "engine.log"), 1500);
        }
        String safe = detail.replace("&", "&amp;").replace("<", "&lt;");
        web.loadDataWithBaseURL(null, "<body style='background:#0b0b0b;color:#f5f5f5;font-family:sans-serif;padding:20px'>"
                + "<h3>Palmwire could not start</h3><p>Close the app and open it again. If this stays, send a screenshot of this screen.</p>"
                + "<pre style='white-space:pre-wrap;font-size:11px;color:#aaa'>" + safe + "</pre></body>", "text/html", "utf-8", null);
    }

    @Override
    public void onBackPressed() {
        if (web.canGoBack()) web.goBack();
        else moveTaskToBack(true);
    }
}
