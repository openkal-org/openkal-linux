// A program written above openkal that is composed with something which defines `openkal_process_lent' for every program
// it is put in (openkal 0.27.5, clause 10.2): the program defines `openkal_process_own', which stands over it, and its
// process is arranged as any such program's.
#include <csignal>
import openkal.macros;
import openkal.version;
import openkal.process;
import openkal.fs;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

extern "C" const int openkal_process_lent = 1;
extern "C" const int openkal_process_own = 1;

UTest a_programs_own_statement_stands{"the_process_is_the_programs", [] {
    const auto process = kal_props(kal::macros::KAL_IFACE_PROCESS_M);
    expect((process & kal::macros::KAL_PROCESS_PROP_LENT_M) == 0) << "it is not another's";
    expect((process & kal::macros::KAL_PROCESS_PROP_STOP_REQUESTED_M) != 0) << "requests to end are taken";
    struct sigaction now{};
    ::sigaction(SIGPIPE, nullptr, &now);
    expect(now.sa_handler == SIG_IGN) << "the signal of a write that nobody reads was set aside before the program began";
}};
