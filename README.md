# openkal-linux

[openkal](https://github.com/openkal-org/openkal) on Linux, the reference implementation. It is written on the
kernel's own system calls and uses no C library, so a C library can be built above it.

```toml
[dependencies]
openkal = "^0.27.9"

[target.'cfg(os = "linux")'.dependencies]
openkal-linux = "^0.28.19"
```

Every interface of openkal is provided, on `x86_64`, `aarch64`, `riscv64` and `i386`. By default it borrows the
program's runtime; with the feature `standalone` it is the whole environment of a program.

Such a `standalone` program, started as process 1 under the name `init` where no `/proc` is mounted, is a machine's
first program: a Linux needs nothing else in its initial files. The head of [src/first.cpp](src/first.cpp) states what
it is told.

## What a start may ask for

| Asked for | Made with | Needs |
|---|---|---|
| a unit that keeps its programs | a control group | the user's `systemd`, or a group handed to the program |
| names, confinement, a network of its own | namespaces | Linux 5.12 |
| names, where no namespace is given (Android) | the program mapped by its loader | the feature `linux-programs` |
| confinement and a network of its own there | Landlock, a filter and a guard | Linux 6.2; Android 16 |
| images started like programs | a list of formats of the namespace | Linux 6.7 |
| changes kept apart | an overlay | ext4, btrfs, xfs or f2fs; tmpfs from Linux 6.6 |

None needs a privilege. What a system does not allow is not claimed, and a start that asks for it is refused.
Ubuntu lets no ordinary program use a namespace it makes; there an administrator installs a helper once:

```bash
sudo okrun --prepare          # /usr/local/libexec/openkal-start, and the rule that lets it
```

## Build and test

```bash
mcpp build
mcpp test
git clone https://github.com/openkal-org/openkal .spec
bash .spec/tools/run-conformance.sh openkal-linux . full,optional,event,unit,apart
```

[Design notes](docs/design.md) say why it is built as it is, [changes](docs/changes.md) what each version changed.
Apache-2.0.
