package org.openkal.iso;

import android.app.ZygotePreload;
import android.content.pm.ApplicationInfo;

/** What the application zygote does once, before any service is made from it. */
public class Preload implements ZygotePreload {
    @Override
    public void doPreload(ApplicationInfo info) {
        System.loadLibrary("iso");
    }
}
