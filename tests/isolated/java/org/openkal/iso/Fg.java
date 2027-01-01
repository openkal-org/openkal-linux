package org.openkal.iso;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.IBinder;

/** A foreground service of the application's, to see what it does for the isolated process the application has bound. */
public class Fg extends Service {
    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        getSystemService(NotificationManager.class).createNotificationChannel(new NotificationChannel("iso", "iso", NotificationManager.IMPORTANCE_LOW));
        final Notification n = new Notification.Builder(this, "iso").setSmallIcon(android.R.drawable.ic_dialog_info).setContentTitle("iso").build();
        if (android.os.Build.VERSION.SDK_INT >= 34) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        else startForeground(1, n);
        Main.say("ISO 5 foreground-service started");
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
