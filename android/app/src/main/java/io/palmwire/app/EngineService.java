package io.palmwire.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;

/**
 * Runs the Palmwire engine in its own process (":engine"), as a foreground service so it
 * keeps calls alive while the screen is off. If the engine crashes, only this process ends:
 * the app window stays open and shows why.
 */
public class EngineService extends Service {
    private static final String CHANNEL = "engine";

    @Override
    public void onCreate() {
        super.onCreate();
        Diagnostics.catchJavaCrashes(getApplicationContext());
        Diagnostics.step(getApplicationContext(), "engine service created");
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CHANNEL, "Palmwire running", NotificationManager.IMPORTANCE_LOW));
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n = new Notification.Builder(this, CHANNEL)
                .setContentTitle("Palmwire is running")
                .setContentText("Ready for palm-verified calls")
                .setSmallIcon(R.drawable.ic_waves)
                .setContentIntent(open)
                .setOngoing(true)
                .build();
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        else startForeground(1, n);
        EngineRunner.start(getApplicationContext());
        return START_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
