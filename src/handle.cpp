// The operations every handle has (openkal 0.27): its release and its stream, dispatched on its kind
// to the unit of the interface the kind belongs to.
#include "sys.h"
#include "handle.h"
#include "internal.h"
#include <openkal/event.h>

namespace okl {
// openkal.event (0.27.1): a source released completes what is submitted upon it, in every queue.
void event_forget(int fd, kal_uintptr process_word);
void event_close(kal_event q);
}

extern "C" {

void kal_close(kal_handle h) {
    // Before the descriptor goes: an operation a queue holds upon it completes with kal_err_closed
    // (clause 7.24, item 1), and the descriptor leaves the queue's set while it is still this one.
    switch (h.kind) {
        case KAL_KIND_STREAM_OWNED: okl::event_forget(static_cast<int>(h.h), 0); break;
        case KAL_KIND_FILE: case KAL_KIND_CONN: case KAL_KIND_LISTENER: case KAL_KIND_DIR:
            if (const int fd = okl::unpack(h.h); fd >= 0) okl::event_forget(fd, 0);
            break;
        case KAL_KIND_PROCESS: okl::event_forget(-1, h.h); break;
        default: break;
    }
    okl_release(h);
}

void okl_release(kal_handle h) {
    switch (h.kind) {
        case KAL_KIND_EVENT:        okl::event_close(kal_event{ h.h }); return;
        case KAL_KIND_DIR:          okl_fs_close_dir(kal_dir{ h.h }); return;
        case KAL_KIND_FILE:         okl_fs_close_file(kal_file{ h.h }); return;
        case KAL_KIND_CONN:         okl_net_close(kal_conn{ h.h }); return;
        case KAL_KIND_LISTENER:     okl_net_close_listener(kal_listener{ h.h }); return;
        case KAL_KIND_PROCESS:      okl_process_close(kal_process{ h.h }); return;
        case KAL_KIND_JOB:          okl_job_close(kal_job{ h.h }); return;
        case KAL_KIND_SECRET:       okl_secret_close(kal_secret_store{ h.h }); return;
        case KAL_KIND_DATAGRAM:     okl_datagram_close(kal_datagram{ h.h }); return;
        case KAL_KIND_STREAM_OWNED: okl_pipe_close(kal_stream{ h.h }); return;
        default: return;   // a borrowed stream, or a kind this version does not assign
    }
}

kal_stream kal_stream_of(kal_handle h) {
    switch (h.kind) {
        case KAL_KIND_FILE:         return okl_fs_stream(kal_file{ h.h });
        case KAL_KIND_CONN:         return okl_net_stream(kal_conn{ h.h });
        case KAL_KIND_STREAM:
        case KAL_KIND_STREAM_OWNED: return kal_stream{ h.h };
        default:                    return kal_stream{ ~kal_uintptr{0} };   // every operation on it is invalid
    }
}

}  // extern "C"
