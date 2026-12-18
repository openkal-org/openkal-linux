# openkal-linux

The reference implementation of [openkal](https://github.com/openkal-org/openkal) for Linux,
written on the kernel's own system-call interface: no C library beneath it, so a C library can be
built above it.

```toml
[dependencies]
openkal = "^0.27.1"

[target.'cfg(os = "linux")'.dependencies]
openkal-linux = "^0.28.2"
```

| | |
|---|---|
| Release | 0.28.2, for openkal 0.27.1 |
| Interfaces | every interface of `SURFACE.txt`, `openkal.event` (epoll, eventfd, pidfd) and `openkal.secret` (the Secret Service) among them |
| Architectures | `x86_64`, `aarch64`, `i386` |
| Dependencies | none at run time: the kernel's calling convention and layouts are in `src/sys.h` |

## What it is

- **Beneath a C library, not upon one.** A C library ported onto openkal defines `write`, `malloc`
  and `open`; an implementation that called the host's would call the ported one and recurse.
  This one references no C library symbol, and CI checks the objects' undefined symbols.
- **The kernel's layouts.** A structure passed to the kernel has the kernel's layout, declared
  here, not a C library's.
- **Two arrangements.** By default it borrows the program's runtime (its entry and its threads).
  The `standalone` feature makes it the whole environment: `_start`, thread-local storage from the
  program's `PT_TLS`, and contexts by `clone`. `openkal-musl` declares it.
- **Completion over readiness.** `openkal.event` performs the submitted operation inside the
  caller's own `kal_event_wait` once epoll reports it; nothing watches between two waits.

## Build and test

```bash
mcpp build
mcpp test                                    # this package's own suites
git clone https://github.com/openkal-org/openkal .spec
bash .spec/tools/run-conformance.sh openkal-linux . full,optional,event
```

The conformance suite is the specification's, the same one every implementation runs. Its
`secret` feature writes into a store only with `OPENKAL_CONFORMANCE_SECRET=1`; CI gives it a
scratch one (`tools/scratch-secret-service.sh`).

## Documentation

- [Design notes](docs/design.md): why no C library, the stack and region a context is given,
  observable process units, the `standalone` feature, conformance and verification, and points of
  interest for other implementations.
- [Changes](docs/changes.md): what each release added, changed or fixed.
- The specification: [openkal](https://github.com/openkal-org/openkal) (`SPEC.md`, `docs/model.md`).

## License

Apache-2.0.
