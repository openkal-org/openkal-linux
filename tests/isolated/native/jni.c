/* The doors from Java, and the same on plain Linux is host.c. */
#include "iso.h"
#include <android/log.h>
#include <jni.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/prctl.h>

void say(const char* fmt, ...) {
    char b[1200];
    va_list a;
    va_start(a, fmt);
    vsnprintf(b, sizeof b, fmt, a);
    va_end(a);
    __android_log_write(ANDROID_LOG_INFO, "ISO", b);
}
#define J(type, name, ...) JNIEXPORT type JNICALL Java_org_openkal_iso_Native_##name(JNIEnv* env, jclass cls, ##__VA_ARGS__)
static void text(JNIEnv* env, jstring s, char* into, size_t room) {
    const char* c = (*env)->GetStringUTFChars(env, s, NULL);
    snprintf(into, room, "%s", c);
    (*env)->ReleaseStringUTFChars(env, s, c);
}

J(jintArray, pair) {
    int p[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, p)) say("ISO 2 relay-socketpair no errno=%d", errno);
    const jintArray out = (*env)->NewIntArray(env, 2);
    (*env)->SetIntArrayRegion(env, out, 0, 2, p);
    return out;
}
J(void, serve, jint sock, jstring work, jstring files, jstring native, jstring apk, jint assetFd, jlong assetOff) {
    struct served s = { .asset_fd = assetFd, .asset_off = assetOff };
    text(env, work, s.work, sizeof s.work), text(env, files, s.files, sizeof s.files);
    text(env, native, s.native, sizeof s.native), text(env, apk, s.apk, sizeof s.apk);
    relay_serve(sock, &s);
}
J(void, run, jint sock, jstring what, jstring native, jint n, jint seconds) {
    char w[64], lib[512];
    text(env, what, w, sizeof w), text(env, native, lib, sizeof lib);
    signal(SIGPIPE, SIG_IGN);
    if (strcmp(w, "probes") == 0) run_probes(sock, lib);
    else if (strcmp(w, "shell") == 0) run_shell(sock, lib);
    else if (strcmp(w, "sleepers") == 0) run_sleepers("isolated-children", n, seconds);
    else if (strcmp(w, "ticks") == 0) run_ticks(seconds);
    else if (strcmp(w, "orphans") == 0) run_orphans(sock);
    close(sock);    /* the application's server ends by this */
}
J(void, sleepers, jint n, jint seconds) { run_sleepers("app-children", n, seconds); }
J(void, directBench, jstring work) {
    char w[512];
    text(env, work, w, sizeof w);
    direct_bench(w);
}
