package org.openkal.iso;

final class Native {
    static {
        System.loadLibrary("iso");
    }

    static native int[] pair();
    static native void serve(int sock, String work, String files, String nativeDir, String apk, int assetFd, long assetOff);
    static native void run(int sock, String what, String nativeDir, int n, int seconds);
    static native void sleepers(int n, int seconds);
    static native void directBench(String work);
}
