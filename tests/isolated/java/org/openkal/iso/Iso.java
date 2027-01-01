package org.openkal.iso;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.os.Process;

/** The isolated service: says when it began, and runs what it is asked with the descriptor it is handed. */
public class Iso extends Service {
    static final int INFO = 1, RUN = 2;
    private long created;

    @Override
    public void onCreate() {
        created = System.nanoTime();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return new Binder() {
            @Override
            protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) {
                if (code == INFO) {
                    reply.writeLong(App.attached);
                    reply.writeLong(created);
                    reply.writeInt(Process.myPid());
                    reply.writeInt(Process.myUid());
                    return true;
                }
                if (code == RUN) {
                    final int fd = data.readFileDescriptor().detachFd();
                    final String what = data.readString();
                    final int n = data.readInt(), seconds = data.readInt();
                    new Thread(() -> Native.run(fd, what, getApplicationInfo().nativeLibraryDir, n, seconds)).start();
                    return true;
                }
                return false;
            }
        };
    }
}
