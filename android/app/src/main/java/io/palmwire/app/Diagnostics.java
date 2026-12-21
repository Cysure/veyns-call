package io.palmwire.app;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;

import java.io.File;
import java.io.FileOutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.util.List;

/**
 * Records why the app stopped, so the next launch can show it and a screenshot is enough
 * to fix it: Java crashes are written down as they happen, native crashes and other exits
 * come from Android's own record, and the engine's last output comes from its log file.
 */
final class Diagnostics {
    private Diagnostics() { }

    static File dir(Context c) {
        File d = new File(c.getFilesDir(), "data");
        d.mkdirs();
        return d;
    }

    static void catchJavaCrashes(Context c) {
        Thread.UncaughtExceptionHandler next = Thread.getDefaultUncaughtExceptionHandler();
        File out = new File(dir(c), "java-crash.txt");
        Thread.setDefaultUncaughtExceptionHandler((thread, e) -> {
            try (FileOutputStream fo = new FileOutputStream(out)) {
                StringWriter sw = new StringWriter();
                e.printStackTrace(new PrintWriter(sw));
                fo.write(("Thread " + thread.getName() + "\n" + sw).getBytes());
            } catch (Exception ignored) { }
            if (next != null) next.uncaughtException(thread, e);
        });
    }

    /** A report about the last run if it ended in a crash we have not shown yet, else null. */
    static String lastCrash(Context c) {
        StringBuilder r = new StringBuilder();
        File javaCrash = new File(dir(c), "java-crash.txt");
        if (javaCrash.exists()) {
            r.append("Java crash:\n").append(tail(javaCrash, 3000)).append("\n");
            javaCrash.delete();
        }
        if (Build.VERSION.SDK_INT >= 30) {
            SharedPreferences prefs = c.getSharedPreferences("diagnostics", Context.MODE_PRIVATE);
            long seen = prefs.getLong("seen", 0);
            ActivityManager am = (ActivityManager) c.getSystemService(Context.ACTIVITY_SERVICE);
            // Every process of the app (window and engine) that ended for any reason other than
            // the person closing it, since the last report.
            List<ApplicationExitInfo> exits = am.getHistoricalProcessExitReasons(c.getPackageName(), 0, 8);
            long newest = seen;
            for (ApplicationExitInfo e : exits) {
                if (e.getTimestamp() <= seen) continue;
                newest = Math.max(newest, e.getTimestamp());
                int why = e.getReason();
                if (why == ApplicationExitInfo.REASON_USER_REQUESTED || why == ApplicationExitInfo.REASON_USER_STOPPED
                        || why == ApplicationExitInfo.REASON_PACKAGE_UPDATED) continue;
                r.append("Android says ").append(e.getProcessName()).append(" ended: reason ").append(reasonName(why))
                        .append(", status ").append(e.getStatus()).append(", ").append(e.getDescription())
                        .append(" (").append(new java.util.Date(e.getTimestamp())).append(")\n");
            }
            prefs.edit().putLong("seen", newest).apply();
        }
        if (r.length() == 0) return null;
        File steps = new File(dir(c), "steps.log");
        if (steps.exists()) r.append("\nSteps:\n").append(tail(steps, 1500));
        File out = new File(dir(c), "engine-output.log");
        if (out.exists()) r.append("\nLast engine output:\n").append(tail(out, 2500));
        File log = new File(dir(c), "engine.log");
        if (log.exists()) r.append("\nEngine errors:\n").append(tail(log, 1500));
        r.append("\nApp ").append(BuildConfigLite.version(c)).append(" · Android ").append(Build.VERSION.RELEASE)
                .append(" · ").append(Build.MANUFACTURER).append(' ').append(Build.MODEL);
        return r.toString();
    }

    static String reasonName(int why) {
        switch (why) {
            case ApplicationExitInfo.REASON_CRASH: return "Java crash";
            case ApplicationExitInfo.REASON_CRASH_NATIVE: return "native crash";
            case ApplicationExitInfo.REASON_ANR: return "not responding";
            case ApplicationExitInfo.REASON_LOW_MEMORY: return "low memory";
            case ApplicationExitInfo.REASON_SIGNALED: return "signalled";
            case ApplicationExitInfo.REASON_EXIT_SELF: return "exited itself";
            case ApplicationExitInfo.REASON_INITIALIZATION_FAILURE: return "failed to start";
            case ApplicationExitInfo.REASON_DEPENDENCY_DIED: return "a part it needs died";
            case ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE: return "too much battery or CPU";
            case ApplicationExitInfo.REASON_PERMISSION_CHANGE: return "permission changed";
            case ApplicationExitInfo.REASON_OTHER: return "other";
            default: return "code " + why;
        }
    }

    /** Appends a timestamped breadcrumb, so a report shows how far the last run got. */
    static synchronized void step(Context c, String what) {
        File f = new File(dir(c), "steps.log");
        try {
            if (f.length() > 32768) f.delete();
            try (FileOutputStream fo = new FileOutputStream(f, true)) {
                fo.write((new java.util.Date() + " [" + android.os.Process.myPid() + "] " + what + "\n").getBytes());
            }
        } catch (Exception ignored) { }
    }

    static String tail(File f, int max) {
        try {
            String all = new String(Files.readAllBytes(f.toPath()));
            return all.length() > max ? all.substring(all.length() - max) : all;
        } catch (Exception e) {
            return "(could not read " + f.getName() + ")";
        }
    }

    /** The app's version name without needing the generated BuildConfig class. */
    static final class BuildConfigLite {
        static String version(Context c) {
            try { return c.getPackageManager().getPackageInfo(c.getPackageName(), 0).versionName; }
            catch (Exception e) { return "?"; }
        }
    }
}
