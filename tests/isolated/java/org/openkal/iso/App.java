package org.openkal.iso;

import android.app.Application;
import android.content.Context;

/** The first of our code a process of this application runs: when that was (CLOCK_MONOTONIC, one clock for all processes). */
public class App extends Application {
    static long attached;

    @Override
    protected void attachBaseContext(Context base) {
        attached = System.nanoTime();
        super.attachBaseContext(base);
    }
}
