// A stream is received by a program that closed its standard input (0.28.8).
//
// A received stream is a descriptor, and its word the descriptor's number. The lowest free number is 0 where the
// program closed its input, as one that lives on its own does; 0.28.7 took that word for "no room", closed the
// stream and answered kal_err_no_memory, so what the message said was lost with it.
#include <cstring>
#include <unistd.h>
import openkal.types;
import openkal.conn;
import openkal.stream;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

UTest a_stream_is_received_at_the_number_of_the_input{"a_stream_is_received_at_the_number_of_the_input", [] {
    const auto two = kal::conn::pair(kal::conn::messages_with_handles);
    expect(fatal(two.e == kal_ok));
    int ends[2] = {-1, -1};
    expect(fatal(::pipe(ends) == 0));
    char said[] = "stream";
    kal_handle sent[2] = {{kal::kind::stream, static_cast<kal_uintptr>(ends[0])},
                          {kal::kind::stream, static_cast<kal_uintptr>(ends[1])}};
    const kal_message m{sizeof(kal_message), said, 6, sent, 2};
    kal_uintptr n = 0;
    expect(fatal(kal_conn_send(two.a, &m, &n) == kal_ok));
    ::close(ends[0]);
    ::close(ends[1]);

    const int input = ::dup(0);   // none where the test was started without one
    ::close(0);
    char bytes[16]{}, through[8]{};
    kal_handle got[4]{};
    kal_message r{sizeof(kal_message), bytes, sizeof bytes, got, 4};
    const int answer = kal_conn_recv(two.b, &r);
    const bool whole = answer == kal_ok && r.count == 2;
    kal_intptr read = 0;
    if (whole) {
        kal_stream_write(kal_stream_of(got[1]), "through", 7);
        read = kal_stream_read(kal_stream_of(got[0]), through, sizeof through);
        kal_close(got[0]);
        kal_close(got[1]);
    }
    if (input >= 0) { ::dup2(input, 0); ::close(input); }

    expect(answer == kal_ok) << "the answer was " << answer;
    expect(fatal(whole)) << r.count << " handles";
    expect(r.len == 6 && std::memcmp(bytes, "stream", 6) == 0);
    expect(got[0].kind == kal::kind::stream_owned && got[0].h == 0) << "the lowest free number is the input's";
    expect(read == 7 && std::memcmp(through, "through", 7) == 0) << "what one end writes the other reads";
    kal::conn::close(two.a);
    kal::conn::close(two.b);
}};
