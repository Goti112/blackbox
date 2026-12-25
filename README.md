# blackbox

**The black box of a Linux server.** It records what happens on the machine and, when something goes down, explains why and who caused it.

```
$ sudo blackbox --lang en why pedidos

2026-12-24 01:08:17  pedidos.py exits with code 1 (up 35 s)
           01:08:17  pedidos.py cannot write: the kernel returns ENOSPC on write
           01:08:17  /datos runs out of space
           01:08:02  copia-nocturna.sh writes 48.3 MB (94% of writes to that disk)
           01:08:01  “/bin/bash /opt/copia-nocturna.sh” started by cron (user root)
           01:07:43  /etc/cron.d/copia created by ana
                         +* * * * * root /opt/copia-nocturna.sh

Probable cause: disk full on /datos: filled by copia-nocturna.sh
(high confidence)
```

![Timeline in the browser, with the failures, resource graphs and the explanation of one of them](docs/web.png)

[![CI](https://github.com/Goti112/blackbox/actions/workflows/ci.yml/badge.svg)](https://github.com/Goti112/blackbox/actions/workflows/ci.yml) · [Español](README.es.md)

Everything stays on the machine: nothing is sent anywhere. It only observes, it never fixes anything. If it has no evidence, it says it doesn't know.

*Diagnoses and the web are in English or Spanish, following the system language or `--lang en|es`. `--help` and the code comments are only in Spanish.*

## What you can do

| Command | What for |
| --- | --- |
| `blackbox why [service]` | Why it failed. With no name, the latest failure. `--at 03:12` for another moment |
| `blackbox incidents --since -24h` | List of failures with their cause |
| `blackbox at 03:12` | The machine as it was: processes, memory, disks, ports |
| `blackbox events -g nginx` | What happened, in order |
| `blackbox web` | Timeline in the browser, only on `127.0.0.1` and behind a key |
| `blackbox report report.html` | A period in a single HTML file, to share it |
| `blackbox export folder` | A copy of a period, to analyse it on another machine |

`why`, `incidents`, `at` and `events` accept `--json`.

**What it recognises:** full disks or inodes, out of memory (and whether the victim was innocent), signals and manual stops, changed configuration, deleted or unreadable files, missing executables, ports in use, dependencies that are down, descriptor limits, crashes, reboots and power cuts. It follows the chain back to the origin: who typed the command, which cron job started it or which change caused it.

## How it works

```mermaid
flowchart LR
    Kernel -->|eBPF: execs, exits, signals,<br/>sockets, failed calls| Recorder
    Files[File changes] -->|fanotify| Recorder
    Logs[Journal and logs] --> Recorder
    Proc["/proc"] -->|periodic samples| Recorder
    Recorder -->|secrets redacted| Store[(WAL + compressed segments)]
    Store --> Engine[Causal engine]
    Engine --> CLI
    Engine --> Web[Web and HTML report]
```

| Piece | What it does | Where |
| --- | --- | --- |
| Probes | Report what happens in the kernel | [`bpf/`](bpf/blackbox.bpf.c) |
| Recorder | Puts every source together | [`src/recorder.rs`](src/recorder.rs) |
| Redaction | Hides secrets before they are stored | [`src/redact.rs`](src/redact.rs) |
| Store | Its own time-series database | [`src/store.rs`](src/store.rs) |
| Engine | Scores hypotheses and follows dependencies back | [`src/analyze.rs`](src/analyze.rs) |

## Design decisions

- **Evidence, not coincidence.** A cause scores for what the kernel saw (it returned `ENOSPC` to this very process), not because two things happened close together. See [`src/analyze.rs`](src/analyze.rs).
- **It survives a power cut.** Data goes first to a log with a CRC per frame. Closing a segment writes a temporary file, syncs it, renames it and only then deletes the log, so a cut at any point always leaves one of the two. See [`src/store.rs`](src/store.rs).
- **It keeps recording with a full disk.** It reserves 16 MB and releases them when space runs out, which is just when the recording matters most.
- **Sharing a systemd unit doesn't make two processes the same program.** All cron jobs live in `cron.service`. The engine only relates processes of the same tree.
- **It works without eBPF.** If the probes can't be loaded, it falls back to the [proc connector](src/procconn.rs) and `/proc`, with less detail.

## How often it is right

`bench/run.py` causes real failures, surrounded by distractions, and requires both the right cause **and** the right culprit.

| Test | Result |
| --- | --- |
| First held-out set, first run | 33 of 42; 3 high-confidence errors |
| Second held-out set, first run | 56 of 60; in the other 4 it said “I don't know” |
| All three sets, on GitHub Actions | 152 of 152 (50, 42 and 60), accepting “I don't know” in one scenario |
| Without eBPF (earlier version) | 28 of 50; no high-confidence errors |

The first two rows measure failures the rules had never seen. The third doesn't, because the mistakes were fixed afterwards. **The scenarios were written by whoever wrote the rules**, so expect less on your server.

The first time the bench ran on GitHub it got 22 of 49: everything there shares one `.service`, and the engine mixed up unrelated programs. That is fixed, and CI repeats the three sets on every change. The first runs are kept in [`bench/reserva-1.json`](bench/reserva-1.json) and [`bench/reserva2-1.json`](bench/reserva2-1.json).

CI also causes failures in real containers with Docker and Podman ([`bench/docker.sh`](bench/docker.sh)), and plants fake secrets to check that none ends up in the recording ([`bench/secretos.sh`](bench/secretos.sh)).

```sh
cargo test                       # 43 tests, no root needed
sudo python3 bench/run.py        # real failures; creates and deletes things in /srv, /etc/bbx-bench and /var/tmp
sudo bench/secretos.sh
```

⚠️ `bench/docker.sh` deletes **every** container on the machine: run it only on a disposable one.

## What it costs

Measured on a 4-core virtual machine **with an earlier version**; not repeated since:

- 14–17 MB of RAM and about 0.2% of a core when idle.
- Between 50 and 130 ns more per write call.
- About 35 MB of disk a day on a simulated server with 200 processes and 5 new ones per second. Its size is capped and the oldest data is deleted.
- With 1,700 new processes per second for 20 minutes: a steady 33 MB of RAM, 2.5% of a core and no lost executions.
- With that whole day recorded, `why` takes 1–2 s and `incidents` 4 s, and they use up to 530 MB of RAM while they work.

## Running it

You need Linux with systemd, root, and Rust 1.87 or later. It needs neither clang nor kernel headers.

```sh
git clone https://github.com/Goti112/blackbox.git && cd blackbox
cargo build --release
sudo target/release/blackbox install
```

`sudo blackbox uninstall` removes it; with `--purge`, the recordings too.

For a static binary you can copy to any server: `rustup target add x86_64-unknown-linux-musl` and `cargo build --release --target x86_64-unknown-linux-musl`.

If you change `bpf/blackbox.bpf.c`, rebuild the objects with `bpf/build.sh` (this one does need clang).

## Known limits

- **Secrets.** It hides passwords and keys by their name, and doesn't store the contents of private files (`.env`, `*.key`, those not readable by everyone). It is a safety net, not a guarantee: check a report before sharing it.
- **Without eBPF** (a kernel without BTF, or a container without permissions) it sees who dies, but not who sent the signal or which call failed.
- **One machine.** If the cause is on another server, you will only see that the connection failed.
- **ARM64.** An earlier version was tested on emulated ARM64. The current probes compile, but haven't been loaded there.
- **Containers.** Tested with Docker and Podman as root. Rootless Podman was tested with an earlier version; Kubernetes, never. When a container loses another one, it only names it if it was the only one serving that port.
- A program's internal logic is invisible: if it fails because of its own bug, you get its last error with low confidence.
- A power cut, a reset and a hung kernel all look the same.

## License

[GPL-2.0](LICENSE)
