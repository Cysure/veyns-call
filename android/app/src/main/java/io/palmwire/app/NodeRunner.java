package io.palmwire.app;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Runs the Palmwire engine (the same code as the laptop app) inside Node.js for mobile.
 * The engine is unpacked from the APK once per app version. The person's identity and
 * recordings live in a separate folder, so an update never touches them.
 */
final class NodeRunner {
    static {
        System.loadLibrary("native-lib");
    }

    private static native String loadNode();
    private static native int startNode(String[] arguments);

    private static boolean started;

    static synchronized void start(Context context) {
        if (started) return;
        started = true;
        File engine = new File(context.getFilesDir(), "engine");
        File data = new File(context.getFilesDir(), "data");
        data.mkdirs();
        new Thread(() -> {
            File errors = new File(data, "engine.log");
            try {
                unpackIfNew(context, engine);
            } catch (Exception e) {
                Log.e("palmwire", "could not unpack the engine", e);
                note(errors, "Could not unpack the engine: " + e);
                return;
            }
            Diagnostics.step(context, "engine unpacked, loading Node.js");
            String loadError = loadNode();
            if (loadError != null) {
                note(errors, "Could not load Node.js: " + loadError);
                return;
            }
            Diagnostics.step(context, "Node.js loaded, starting engine");
            int code = startNode(new String[] {
                "node",
                new File(engine, "main.mjs").getAbsolutePath(),
                data.getAbsolutePath(),
                context.getApplicationInfo().nativeLibraryDir,
            });
            note(errors, "The engine stopped (exit code " + code + ").");
        }, "palmwire-node").start();
    }

    /** Appends a line to the log the app shows if the engine never comes up. */
    static void note(File log, String line) {
        try (FileOutputStream fo = new FileOutputStream(log, true)) {
            fo.write((line + "\n").getBytes());
        } catch (Exception ignored) { }
    }

    private static void unpackIfNew(Context context, File engine) throws Exception {
        PackageInfo info = context.getPackageManager().getPackageInfo(context.getPackageName(), 0);
        String stamp = info.versionCode + ":" + info.lastUpdateTime;
        File stampFile = new File(engine, ".stamp");
        if (stampFile.exists() && stamp.equals(new String(java.nio.file.Files.readAllBytes(stampFile.toPath())))) return;
        deleteTree(engine);
        engine.mkdirs();
        byte[] buf = new byte[1 << 16];
        try (InputStream raw = context.getAssets().open("nodejs-project.zip");
             ZipInputStream zip = new ZipInputStream(raw)) {
            ZipEntry entry;
            String root = engine.getCanonicalPath() + File.separator;
            while ((entry = zip.getNextEntry()) != null) {
                String name = entry.getName().replace('\\', '/');
                while (name.startsWith("./")) name = name.substring(2);
                if (name.isEmpty() || name.equals(".")) continue;
                File out = new File(engine, name);
                // Refuse any entry that would land outside the engine folder.
                if (!out.getCanonicalPath().startsWith(root)) throw new SecurityException("bad entry " + entry.getName());
                if (entry.isDirectory()) { out.mkdirs(); continue; }
                out.getParentFile().mkdirs();
                try (FileOutputStream fo = new FileOutputStream(out)) {
                    int n;
                    while ((n = zip.read(buf)) > 0) fo.write(buf, 0, n);
                }
            }
        }
        try (FileOutputStream fo = new FileOutputStream(stampFile)) { fo.write(stamp.getBytes()); }
    }

    private static void deleteTree(File f) {
        File[] kids = f.listFiles();
        if (kids != null) for (File k : kids) deleteTree(k);
        f.delete();
    }
}
