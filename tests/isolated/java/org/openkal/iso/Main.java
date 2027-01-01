package org.openkal.iso;

import android.app.Activity;
import android.app.ActivityManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.res.AssetFileDescriptor;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/** One phase of the measurements, named by the intent that started it. What it says goes to the log with the tag ISO. */
public class Main extends Activity {
    private final Executor callbacks = Executors.newSingleThreadExecutor();
    private static boolean begun;
    private static int instances;

    static void say(String s) {
        Log.i("ISO", s);
    }

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        if (begun) return;
        begun = true;
        final String phase = getIntent().getStringExtra("phase");
        final String kind = getIntent().getStringExtra("kind");
        final int run = getIntent().getIntExtra("run", 0);
        new Thread(() -> {
            try {
                if ("probe".equals(phase)) probe();
                else if ("start".equals(phase)) start("zygote".equals(kind), run);
                else if ("max".equals(phase)) max("zygote".equals(kind));
                else if ("phantom".equals(phase)) { Bound b = bind(false); if (b != null) serve(b, "sleepers", 60, 75); }
                else if ("phantom-app".equals(phase)) Native.sleepers(60, 75);
                else if ("background".equals(phase)) background();
                else if ("ends".equals(phase)) ends();
            } catch (Throwable e) {
                say("ISO error " + phase + " " + Log.getStackTraceString(e).replace('\n', ' '));
            }
            say("ISO done " + phase);
        }).start();
    }

    /** One instance of an isolated service. */
    private static final class Bound implements ServiceConnection {
        final CountDownLatch connected = new CountDownLatch(1);
        volatile IBinder binder;
        volatile long connectedAt, asked;
        volatile String lost;
        long attached, created, replied;
        int pid, uid;

        public void onServiceConnected(ComponentName n, IBinder b) {
            connectedAt = System.nanoTime();
            binder = b;
            connected.countDown();
        }

        public void onServiceDisconnected(ComponentName n) { lost = "disconnected"; }
        @Override public void onBindingDied(ComponentName n) { lost = "binding-died"; connected.countDown(); }
        @Override public void onNullBinding(ComponentName n) { lost = "null-binding"; connected.countDown(); }
    }

    private final List<Bound> all = new ArrayList<>();
    private String refusal = "";

    private Bound bind(boolean zygote) throws Exception {
        final Bound b = new Bound();
        final Intent i = new Intent(this, zygote ? IsoZ.class : Iso.class);
        b.asked = System.nanoTime();
        final boolean taken;
        try {
            taken = bindIsolatedService(i, Context.BIND_AUTO_CREATE, "i" + (instances++), callbacks, b);
        } catch (Exception e) {
            refusal = e.toString();
            return null;
        }
        if (!taken) { refusal = "bindIsolatedService returned false"; return null; }
        if (!b.connected.await(20, TimeUnit.SECONDS)) { refusal = "not connected in 20 s"; return null; }
        if (b.binder == null) { refusal = String.valueOf(b.lost); return null; }
        final Parcel data = Parcel.obtain(), reply = Parcel.obtain();
        try {
            b.binder.transact(Iso.INFO, data, reply, 0);
            b.replied = System.nanoTime();
            b.attached = reply.readLong();
            b.created = reply.readLong();
            b.pid = reply.readInt();
            b.uid = reply.readInt();
        } catch (Exception e) {
            refusal = e.toString();
            return null;
        } finally {
            data.recycle();
            reply.recycle();
        }
        all.add(b);
        return b;
    }

    /** Asks the service to run `what' over a socket, and serves that socket until it is closed. */
    private void serve(Bound b, String what, int n, int seconds) throws Exception {
        final int[] p = Native.pair();
        final ParcelFileDescriptor theirs = ParcelFileDescriptor.adoptFd(p[1]);
        final Parcel data = Parcel.obtain();
        data.writeFileDescriptor(theirs.getFileDescriptor());
        data.writeString(what);
        data.writeInt(n);
        data.writeInt(seconds);
        try {
            b.binder.transact(Iso.RUN, data, null, IBinder.FLAG_ONEWAY);
        } catch (Exception e) {
            say("ISO 2 handing-the-socket-over no " + e);
            return;
        }
        theirs.close();
        data.recycle();
        int assetFd = -1;
        long assetOff = 0;
        final AssetFileDescriptor asset = getAssets().openFd("stub");
        assetFd = asset.getParcelFileDescriptor().getFd();
        assetOff = asset.getStartOffset();
        Native.serve(p[0], new File(getFilesDir(), "work").getPath(), getFilesDir().getPath(), getApplicationInfo().nativeLibraryDir,
                getApplicationInfo().sourceDir, assetFd, assetOff);
        asset.close();
    }

    private static void write(File f, byte[] bytes) throws Exception {
        try (FileOutputStream o = new FileOutputStream(f)) {
            o.write(bytes);
        }
    }

    private void prepare() throws Exception {
        final File work = new File(getFilesDir(), "work"), dir = new File(work, "dir100");
        dir.mkdirs();
        for (int i = 0; i < 100; ++i) write(new File(dir, "f" + i), new byte[] {'x'});
        write(new File(work, "given.txt"), "given-by-the-application\n".getBytes());
        final byte[] four = new byte[4096], many = new byte[1 << 20];
        new Random(1).nextBytes(four);
        new Random(2).nextBytes(many);
        write(new File(work, "bench4k"), four);
        write(new File(work, "bench1m"), many);
        final byte[] stub = new byte[4096];
        System.arraycopy(new byte[] {(byte) 0xb8, 42, 0, 0, 0, (byte) 0xc3}, 0, stub, 0, 6);
        write(new File(getFilesDir(), "stub"), stub);
        final File hello = new File(getFilesDir(), "hello");
        try (InputStream in = getAssets().open("hello"); FileOutputStream o = new FileOutputStream(hello)) {
            final byte[] b = new byte[65536];
            for (int n; (n = in.read(b)) > 0;) o.write(b, 0, n);
        }
        hello.setExecutable(true);
        final File[][] copies = {{hello, new File(work, "hello")}, {new File(getApplicationInfo().nativeLibraryDir, "libbusybox.so"), new File(work, "busybox")}};
        for (File[] c : copies) {
            java.nio.file.Files.copy(c[0].toPath(), c[1].toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            c[1].setExecutable(true, false);
        }
    }

    private void probe() throws Exception {
        prepare();
        say("ISO 2 app uid=" + android.os.Process.myUid() + " pid=" + android.os.Process.myPid());
        Native.directBench(new File(getFilesDir(), "work").getPath());
        final Bound p = bind(false);
        if (p == null) { say("ISO 1 bind no " + refusal); return; }
        say("ISO 1 bind yes isolated_uid=" + p.uid + " pid=" + p.pid);
        serve(p, "probes", 0, 0);
        final Bound s = bind(false);
        if (s == null) { say("ISO 3 bind no " + refusal); return; }
        serve(s, "shell", 0, 0);
    }

    private static String ms(long from, long to) {
        return String.format("%.1f", (to - from) / 1e6);
    }

    private void start(boolean zygote, int run) throws Exception {
        final String kind = zygote ? "zygote" : "plain";
        Thread.sleep(2500);
        Bound second = null;
        for (int n = 1; n <= 10; ++n) {
            final Bound b = bind(zygote);
            if (b == null) { say("ISO 4 start-" + kind + " run=" + run + " n=" + n + " no " + refusal); return; }
            if (n == 2) second = b;
            say("ISO 4 start-" + kind + " run=" + run + " n=" + n + " first_code_ms=" + ms(b.asked, b.attached) + " service_created_ms=" + ms(b.asked, b.created)
                    + " connected_ms=" + ms(b.asked, b.connectedAt) + " first_reply_ms=" + ms(b.asked, b.replied));
            Thread.sleep(150);
        }
        if (run == 5) {
            say("ISO hold " + kind + " pids " + all.get(0).pid + " " + second.pid + " " + all.get(9).pid);
            Thread.sleep(20000);
        }
    }

    private void max(boolean zygote) throws Exception {
        final String kind = zygote ? "zygote" : "plain";
        final int most = zygote ? 160 : 400;
        final ActivityManager am = (ActivityManager) getSystemService(ACTIVITY_SERVICE);
        final ActivityManager.MemoryInfo before = new ActivityManager.MemoryInfo(), after = new ActivityManager.MemoryInfo();
        am.getMemoryInfo(before);
        final long began = System.nanoTime();
        int n = 0;
        for (; n < most; ++n) {
            if (bind(zygote) == null) break;
            if ((n + 1) % 20 == 0) say("ISO 4 max-" + kind + " reached " + (n + 1));
        }
        say("ISO 4 max-" + kind + " connected=" + n + " of " + most + (n < most ? " then: " + refusal : "") + " took_ms=" + ms(began, System.nanoTime()));
        Thread.sleep(10000);
        int alive = 0, lost = 0;
        for (Bound b : all) {
            if (b.binder.pingBinder()) ++alive;
            if (b.lost != null) ++lost;
        }
        am.getMemoryInfo(after);
        say("ISO 4 max-" + kind + " after_10s alive=" + alive + " lost=" + lost + " avail_mem_mib_before=" + (before.availMem >> 20)
                + " after=" + (after.availMem >> 20) + " low_memory=" + after.lowMemory);
        for (Bound b : all) unbindService(b);
    }

    /** Processes are left behind in a service, which is then unbound; or stays bound for the application to be killed. */
    private void ends() throws Exception {
        final Bound b = bind(false);
        if (b == null) { say("ISO 5 bind no " + refusal); return; }
        serve(b, "orphans", 0, 0);
        say("ISO 5 ends-bound isolated_pid=" + b.pid + " app_pid=" + android.os.Process.myPid());
        if (getIntent().getBooleanExtra("unbind", false)) {
            Thread.sleep(3000);
            unbindService(b);
            say("ISO 5 ends-unbound");
        }
        Thread.sleep(30000);
    }

    private void background() throws Exception {
        prepare();
        if (getIntent().getBooleanExtra("fgs", false)) {
            startForegroundService(new Intent(this, Fg.class));
            say("ISO 5 foreground-service asked");
        }
        final Bound b = bind(false);
        if (b == null) { say("ISO 5 bind no " + refusal); return; }
        say("ISO 5 bound isolated_pid=" + b.pid + " app_pid=" + android.os.Process.myPid());
        new Thread(() -> {
            long last = android.os.SystemClock.uptimeMillis();
            for (int i = 1; i < 400; ++i) {
                android.os.SystemClock.sleep(1000);
                final long t = android.os.SystemClock.uptimeMillis();
                if (t - last > 1500 || i % 10 == 0) say("ISO 5 tick app n=" + i + " gap_ms=" + (t - last));
                last = t;
            }
        }).start();
        serve(b, "ticks", 0, 330);
        say("ISO 5 served to the end lost=" + b.lost);
    }
}
