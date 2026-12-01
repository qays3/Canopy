# Canopy

> A fake internet for malware analysis labs. One static binary that answers DNS, HTTP, HTTPS, SMTP, FTP, IRC and anything else a sample reaches for, so the sample behaves as if it were online while nothing ever leaves the machine.

**Status:** Design / early build. Written from scratch in Rust.

**Releases:**

| Artifact | Target | Purpose |
|---|---|---|
| `canopy.exe` | Windows x86_64 | Run the fake internet on a Windows host or inside a Windows lab network |
| `canopy` (ELF) | Linux x86_64 / aarch64 | Run it on a Linux host, a bridge, or a router virtual machine |

> **Safety notice:** Canopy is built to sit in front of hostile software. Run it on an isolated network. `passthrough` mode sends real traffic to the real internet and needs an explicit flag before it will start.

---

## Table of Contents

1. [What it is](#1-what-it-is)
2. [Why it exists](#2-why-it-exists)
3. [Architecture](#3-architecture)
4. [Services](#4-services)
5. [Modes](#5-modes)
6. [CLI Reference](#6-cli-reference)
7. [Rules](#7-rules)
8. [Events](#8-events)
9. [Transport Layer Security interception](#9-transport-layer-security-interception)
10. [Packet capture](#10-packet-capture)
11. [Using Canopy as a library](#11-using-canopy-as-a-library)
12. [Repository layout](#12-repository-layout)
13. [Build and test](#13-build-and-test)
14. [Roadmap](#14-roadmap)
15. [Prior art](#15-prior-art)
16. [Contributing and license](#16-contributing-and-license)

---

## 1. What it is

A sample that cannot reach the internet usually does nothing worth watching. It resolves a name, gets no answer, and exits. Canopy answers instead: every name resolves, every connection is accepted, every protocol gets a plausible reply, and every byte is recorded.

It runs on the network side, not inside the guest, so the sample cannot see it, stop it, or tamper with what it records.

```mermaid
flowchart LR
    S["Sample on the lab network"] -->|"dns, http, smtp, anything"| C["Canopy"]
    C -->|"plausible answers"| S
    C --> L["Event stream: NDJSON or human readable"]
    C --> P["PCAPNG capture"]
    C -.->|"only in controlled mode, allow list only"| I["The real internet"]
```

## 2. Why it exists

FakeNet-NG is the tool everyone reaches for, and it is good. Two things pushed this one:

- It runs on the same machine as the sample, which puts it inside the blast radius. Canopy is built to run on the other side of the bridge, where the sample cannot touch it.
- It needs Python installed. Canopy is one static binary per platform, with nothing to install in the lab image.

Canopy is also a library, not only a tool. The protocol handlers are a crate that another program can embed, which is how the Vivarium sandbox uses it instead of growing its own copy.

## 3. Architecture

```mermaid
flowchart TB
    subgraph BIN["canopy binary"]
        CLI["canopy-cli<br/>flags, config, output format"]
    end
    subgraph LIB["library crates, embeddable"]
        CORE["canopy-core<br/>config, modes, rules, services, event sink"]
        PROTO["canopy-proto<br/>protocol sniffing and handlers"]
        TLS["canopy-tls<br/>certificate authority, per name minting"]
        CAP["canopy-capture<br/>PCAPNG writer"]
    end
    NET["Lab network"] --> LISTEN["Listeners: one per service, plus extra ports"]
    CLI --> CORE
    LISTEN --> PROTO
    PROTO --> CORE
    TLS --> PROTO
    CORE --> SINK{"Event sink, provided by the caller"}
    SINK -->|"canopy binary"| OUT["stdout, human readable or NDJSON"]
    SINK -->|"embedded in another tool"| HOST["that tool's own event store"]
    CORE --> CAP
```

The split that matters: `canopy-core` never prints, never reads a file on its own, and never holds global state. It takes a config struct and an event sink from the caller. The binary passes a sink that prints; an embedding tool passes a sink that stores.

### How a connection is handled

```mermaid
flowchart TD
    A["Connection accepted"] --> B{"Mode"}
    B -->|"passthrough"| FWD["Forward to the real host, record both directions"]
    B -->|"controlled, destination on the allow list"| FWD
    B -->|"otherwise"| SNIFF["Read the first bytes"]
    SNIFF --> D{"What does it look like"}
    D -->|"TLS record"| TLSH["Mint a certificate for the requested name, then treat the inner stream as HTTP"]
    D -->|"HTTP verb"| HTTP["Match the path against the rules, send the response"]
    D -->|"EHLO or HELO"| SMTP["Accept the mail, store message and attachments"]
    D -->|"USER or PASS"| FTP["Accept the login, record transfers"]
    D -->|"NICK or PRIVMSG"| IRC["Minimal server, log the channel traffic"]
    D -->|"nothing recognized"| CATCH["Catch all: optional banner for the port, then record the payload"]
    TLSH --> EV
    HTTP --> EV
    SMTP --> EV
    FTP --> EV
    IRC --> EV
    CATCH --> EV
    FWD --> EV
    EV["Emit an event, append to the capture"]
```

Protocol sniffing means a sample talking HTTP on port 8443 is still answered as HTTP, and a TLS handshake on port 9001 still gets a certificate.

## 4. Services

| Service | Default port | Transport | Behavior |
|---|---|---|---|
| Domain Name System (DNS) | 53 | UDP | Every name resolves to the gateway address unless a rule says otherwise. Queries are logged |
| HTTP | 80 | TCP | Templated responses per path, fake payload bodies, request lines and headers logged |
| HTTPS | 443 | TCP | Certificate minted on the fly for the requested name, then handled as HTTP |
| Simple Mail Transfer Protocol (SMTP) | 25 | TCP | Full session accepted, message and attachments recorded |
| Internet Message Access Protocol (IMAP) | 143 | TCP | Minimal session, enough for a mail client to believe it |
| Post Office Protocol version 3 (POP3) | 110 | TCP | Minimal session |
| File Transfer Protocol (FTP) | 21 | TCP | Login always succeeds, uploads and downloads recorded |
| Trivial File Transfer Protocol (TFTP) | 69 | UDP | Read and write requests accepted |
| Internet Relay Chat (IRC) | 6667 | TCP | Numeric replies, channel traffic logged, enough for legacy bots |
| Catch all | any | TCP and UDP | Accepts anything, optional banner per well known port, records the payload |

## 5. Modes

```mermaid
flowchart TD
    M{"Mode"} -->|"isolated, the default"| I["Nothing leaves the machine. Every destination is answered locally"]
    M -->|"controlled"| C{"Destination on the allow list"}
    M -->|"passthrough"| P["Real traffic to the real internet. Needs --i-understand-the-risk"]
    C -->|"yes"| OUT["Forwarded, both directions recorded"]
    C -->|"no"| I
```

`isolated` is the default and needs no flag. `passthrough` refuses to start without the acknowledgement flag, and a configuration file can forbid it outright.

## 6. CLI Reference

```text
canopy [modifiers]
canopy <action flag>
```

| Flag | Short | Value | Meaning |
|---|---|---|---|
| `--services` | `-s` | list | Services to run, comma separated. Defaults to dns, http, https, smtp, ftp, catchall |
| `--mode` | `-m` | `isolated`, `controlled`, `passthrough` | How traffic is treated. Default `isolated` |
| `--bind` | `-b` | address | Listen address. Default `0.0.0.0` |
| `--answer-with` | | address | The address DNS hands out. Default `10.66.0.1` |
| `--allow` | | list | Destinations permitted in `controlled` mode |
| `--rules` | `-r` | path | Rule file, see [Rules](#7-rules) |
| `--config` | `-c` | path | Full configuration file |
| `--capture` | | path | Write a PCAPNG capture to this path |
| `--extra-port` | | list | Extra ports for the catch all listener |
| `--tls-intercept` / `--no-tls-intercept` | | | Mint certificates for TLS connections. On by default |
| `--export-ca` | | path | Write the root certificate so it can be trusted inside the lab image |
| `--i-understand-the-risk` | | | Required with `--mode=passthrough` |
| `--list-services` | | | Print the service table and exit |
| `--rules-check` | | path | Parse a rule file, print what it holds, exit |
| `--json` | | | Emit events as newline delimited JSON on stdout |
| `--quiet` | `-q` | | Errors only |

Examples:

```bash
canopy
```

```bash
canopy --services=dns,http,https,smtp --answer-with=10.66.0.1 --capture=./lab.pcapng
```

```bash
canopy --rules=./rules/example.toml --json
```

```bash
canopy --mode=controlled --allow=update.example,ocsp.example
```

```bash
canopy --export-ca=./canopy-root.pem
```

Exit codes: `0` success, `1` generic error, `2` usage error including two action flags in one invocation.

## 7. Rules

Rules are TOML. Without a rule file every name resolves to the gateway and every path returns a small HTML page.

```toml
[[rules.dns]]
host = "*.example"

[[rules.dns]]
host = "blocked.test"
nxdomain = true

[[rules.dns]]
host = "pinned.example"
answer = "10.66.0.9"

[[rules.http]]
path = "/gate.php"
status = 200
content_type = "text/plain; charset=utf-8"
body = "ok"
```

Matching: DNS patterns may start with `*.` to cover subdomains, and the longest matching HTTP path wins, so `/update/payload.exe` beats `/`.

## 8. Events

Every handler emits a structured event. The binary prints them; an embedding tool stores them.

| Field | Meaning |
|---|---|
| `ts` | Coordinated Universal Time (UTC) timestamp |
| `kind` | `listening`, `connection`, `dns_query`, `http_request`, `mail_message`, `file_transfer`, `irc_line`, `raw_payload`, `tls_handshake`, `error` |
| `service` | Which handler produced it |
| `direction` | `in` or `out` |
| `peer` | Socket address of the other side |
| `summary` | One readable line |
| `data` | Handler specific detail, such as the requested host, the path, byte counts |

```bash
canopy --json | jq 'select(.kind=="http_request")'
```

## 9. Transport Layer Security interception

Canopy generates its own certificate authority at start, keeps it in memory, and mints a certificate per requested name using Server Name Indication (SNI), caching each one. `--export-ca` writes the root certificate so it can be installed in the lab image. Nothing is written to disk unless that flag is used.

A sample that pins a certificate will still fail to connect, and that failure is itself a useful signal, recorded as a TLS handshake event.

## 10. Packet capture

With `--capture` a PCAPNG file is written that Wireshark and `tshark` read directly. The writer is part of `canopy-capture` and emits a section header block, an interface description block, and one enhanced packet block per packet, so the file stays valid even if the process is killed mid run.

## 11. Using Canopy as a library

The reason the crates are split. An embedding tool depends on `canopy-core` and `canopy-proto`, supplies its own config and event sink, and keeps its own network setup.

```rust
use canopy_core::{Config, Event, EventSink, FnSink, Mode};

let config = Config { mode: Mode::Isolated, ..Default::default() };
let sink = FnSink(|event: Event| my_store.append(event));
```

Three rules keep the boundary honest:

- The core takes a config struct. It never reads a file or argv.
- The core emits to a sink the caller provides. It never prints or logs on its own.
- No global state, so several gateways can run at once for parallel labs.

This is how the Vivarium sandbox consumes it: Vivarium keeps the bridge, the mode enforcement tied to its own safety settings, the mapping of events into its schema, and the merge with process attribution from its in-guest agent. The protocol handling comes from here.

## 12. Repository layout

```mermaid
flowchart LR
    ROOT["canopy/"] --> META["Cargo.toml workspace<br/>rust-toolchain.toml, rustfmt.toml, deny.toml"]
    ROOT --> CRATES["crates/"]
    ROOT --> RULES["rules/<br/>example rule files"]
    CRATES --> C1["canopy-cli<br/>binary: canopy, canopy.exe"]
    CRATES --> C2["canopy-core<br/>config, modes, rules, services, events"]
    CRATES --> C3["canopy-proto<br/>sniffing, dns, http, smtp, ftp, tftp, irc, catchall"]
    CRATES --> C4["canopy-tls<br/>certificate authority and per name minting"]
    CRATES --> C5["canopy-capture<br/>PCAPNG writer"]
```

## 13. Build and test

```bash
cargo build --release -p canopy-cli --target x86_64-unknown-linux-musl
```

```bash
cargo build --release -p canopy-cli --target x86_64-pc-windows-msvc
```

```bash
cargo fmt --all
cargo clippy --workspace --all-targets
cargo test --workspace
```

Tests cover the parts that are easy to get wrong and expensive to debug later: protocol sniffing on non standard ports, rule precedence, DNS name parsing including refusing compression pointers, PCAPNG block lengths, certificate minting and caching, and that passthrough refuses to start without the acknowledgement flag.

## 14. Roadmap

```mermaid
flowchart LR
    P0["Phase 0<br/>Core, config, modes, rules, event sink"] --> P1
    P1["Phase 1<br/>TCP services: http, smtp, ftp, irc, catch all<br/>protocol sniffing"] --> P2
    P2["Phase 2<br/>UDP services: dns, tftp<br/>real reply packets"] --> P3
    P3["Phase 3<br/>TLS interception end to end<br/>certificate export and trust"] --> P4
    P4["Phase 4<br/>Packet capture on the wire, not only at the socket"] --> P5
    P5["Phase 5<br/>Controlled mode forwarding, allow list, both directions recorded"] --> P6
    P6["Phase 6<br/>Embedded in Vivarium, adapter proven from both sides"]
    P1 -.->|"the sink and config shape must not change after this"| P6
```

## 15. Prior art

Worth reading before adding a handler. Studied, not copied.

- FakeNet-NG, Mandiant FLARE: https://github.com/mandiant/flare-fakenet-ng
- INetSim: https://www.inetsim.org/
- dnschef: https://github.com/iphelix/dnschef
- mitmproxy: https://mitmproxy.org/
- pcapng format, current Internet-Draft: https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/
- Wireshark and tshark: https://www.wireshark.org/docs/

## 16. Contributing and license

- Open an issue before large changes.
- Every parser and protocol handler needs tests, and a fuzz target once the handler is real.
- No real malware in the repository, in issues, or in tests.
- Run `cargo fmt`, `cargo clippy --workspace --all-targets` and `cargo test --workspace` before opening a pull request.

License: choose before the first public commit, Apache-2.0 or MIT, and add the file.

Canopy is for defensive research and analysis labs. The authors accept no liability for misuse or for running hostile software on an inadequately isolated network.
