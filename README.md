# Canopy

> A fake internet for malware analysis labs. One static binary that answers DNS, HTTP, HTTPS, SMTP, FTP, IRC and anything else a sample reaches for, so the sample behaves as if it were online while nothing ever leaves the machine.

**Status:** Working. Written from scratch in Rust. DNS, HTTP, HTTPS with on the fly certificates, SMTP, IMAP, POP3, FTP, TFTP, IRC and the catch all are implemented, with packet capture and controlled mode forwarding.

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
13. [Trying it without malware](#13-trying-it-without-malware)
14. [Build and test](#14-build-and-test)
15. [Roadmap](#15-roadmap)
16. [Prior art](#16-prior-art)
17. [Contributing and license](#17-contributing-and-license)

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
| Domain Name System (DNS) | 53 | UDP | Real response packets. Every name resolves to the gateway address unless a rule pins another address or returns NXDOMAIN. Queries logged |
| HTTP | 80 | TCP | Templated responses per path, bodies can come from a file on disk, keep alive honored, request line and headers logged, longest matching path wins |
| HTTPS | 443 | TCP | Handshake terminated with a certificate minted for the requested name, then handled as HTTP |
| Simple Mail Transfer Protocol (SMTP) | 25 | TCP | Greeting and the full verb set, session data recorded |
| Internet Message Access Protocol (IMAP) | 143 | TCP | Tagged replies for capability, login, select, list and logout |
| Post Office Protocol version 3 (POP3) | 110 | TCP | Login, stat, list and quit |
| File Transfer Protocol (FTP) | 21 | TCP | Login always succeeds, transfer commands answered and recorded |
| Trivial File Transfer Protocol (TFTP) | 69 | UDP | Read and write requests acknowledged |
| Internet Relay Chat (IRC) | 6667 | TCP | Numeric welcome, ping and join answered, channel traffic logged |
| Catch all | any | TCP | Accepts anything on the ports given with `--extra-port`, optional banner per well known port, records the payload |

Protocol detection runs before the handler, so a sample speaking HTTP on port 8443 is answered as HTTP and a TLS handshake on port 9001 still gets a certificate. The detector waits a short moment for the client to speak first; if the protocol is one where the server greets first, the configured service is used instead.

## 5. Modes

```mermaid
flowchart TD
    M{"Mode"} -->|"isolated, the default"| I["Nothing leaves the machine. Every destination is answered locally"]
    M -->|"controlled"| C{"Destination on the allow list"}
    M -->|"passthrough"| P["Real traffic to the real internet. Needs --i-understand-the-risk"]
    C -->|"yes"| OUT["Forwarded to the real host, both directions copied and recorded"]
    C -->|"no"| I
```

In controlled mode the destination is taken from the HTTP Host header or the TLS server name, so the allow list is matched against the name the sample asked for rather than an address it was redirected to.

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

A rule can serve a file instead of an inline string, which is how a sample gets handed something that looks like a real payload. If the file is missing the inline body is used instead, so a broken path never kills the response.

```toml
[[rules.http]]
path = "/update/payload.exe"
status = 200
content_type = "application/octet-stream"
body_file = "./payloads/fake.bin"
body = "MZ"
```

Connections are kept open for HTTP/1.1 unless the client sends `Connection: close`, and closed for HTTP/1.0 unless it asks for keep alive. A sample that reuses one socket for several requests behaves as it would against a real server.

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

Canopy generates its own certificate authority at start, keeps it in memory, and mints a leaf certificate per requested name from the Server Name Indication (SNI) field, caching each one. The handshake is terminated with `rustls`, and the decrypted stream is handled as HTTP. `--export-ca` writes the root certificate so it can be installed in the lab image. Nothing is written to disk unless that flag is used.

A sample that pins a certificate will still fail to connect, and that failure is itself a useful signal, recorded as a TLS handshake event.

## 10. Packet capture

With `--capture` a PCAPNG file is written that Wireshark and `tshark` read directly. The writer is part of `canopy-capture`: a section header block, an interface description block with link type raw, and one enhanced packet block per record, flushed after every write so the file stays valid even if the process is killed mid run.

Canopy sees traffic at the socket, not on the wire, so each payload is wrapped in a synthesized IPv4 header with a correct header checksum, plus a TCP or UDP header carrying the real ports and addresses. That is enough for Wireshark to dissect the streams and for `tshark` filters to work. For true wire level capture, run Canopy behind a bridge and capture there as well.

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
    ROOT --> SAMPLE["sample/<br/>beacon.rs and language testers, build scripts"]
    CRATES --> C1["canopy-cli<br/>binary: canopy, canopy.exe"]
    CRATES --> C2["canopy-core<br/>config, modes, rules, services, events"]
    CRATES --> C3["canopy-proto<br/>sniffing, dns, http, smtp, ftp, tftp, irc, catchall"]
    CRATES --> C4["canopy-tls<br/>certificate authority and per name minting"]
    CRATES --> C5["canopy-capture<br/>PCAPNG writer"]
```

## 13. Trying it without malware

The `sample/` folder holds benign test clients that generate the traffic Canopy answers, the same idea as the probes shipped with other analysis tools. None of them carry a payload or do anything harmful: they resolve a name, open a connection, and print what came back. They are how you check a rule file or a handler without touching a real sample.

| Tester | Language | Exercises |
|---|---|---|
| `beacon.rs` | Rust, compiled | dns, http GET and POST, smtp, ftp, irc in one run |
| `http_test.py` | Python, stdlib | GET, POST with a body, a file download |
| `dns_test.py` | Python, stdlib | A, AAAA, CNAME, MX, TXT queries against the resolver |
| `smtp_test.py` | Python, stdlib | a full mail session, the message is captured by Canopy |
| `ftp_test.py` | Python, stdlib | login and a STOR upload over the data channel |
| `net_test.sh` | shell, curl and dig | http, https, dns from the command line |

Compile the Rust one, the rest run as is:

```bash
cd sample
./build.sh          # or build.ps1 on Windows, needs rustc
```

Start Canopy, then run a tester against it:

```bash
canopy --services=dns,http,https,smtp,ftp,irc --rules=./rules/qayssarayra.toml --dump=./loot --summary=./run.json --json
```

```bash
cd sample
./beacon 10.66.0.1
python3 dns_test.py 10.66.0.1 c2.qayssarayra.com
python3 smtp_test.py 10.66.0.1
python3 ftp_test.py 10.66.0.1
```

The Python HTTP tester resolves by name through the system resolver, so for it to reach Canopy by name the host's resolver must point at the Canopy address. Point it there, then:

```bash
python3 http_test.py c2.qayssarayra.com
```

Every line a tester prints has a matching event on the Canopy side. After a run, `loot/` holds every upload and `run.json` holds the totals.

`rules/qayssarayra.toml` is a ready rule file that pins `*.qayssarayra.com` to the gateway and answers a few paths, so a client that beacons to that domain is fully served inside the lab while nothing reaches the real domain.

## 14. Build and test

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

58 tests cover the parts that are easy to get wrong and expensive to debug later: protocol detection on non standard ports, rule precedence, DNS name parsing including refusing compression pointers, DNS response building for answers and NXDOMAIN, PCAPNG block lengths and padding, IPv4 header checksums, certificate minting and caching into rustls, keep alive decided per version and header, serving a body from a file and falling back when it is missing, and that passthrough refuses to start without the acknowledgement flag. Three of them are end to end: a real HTTP request over a socket, a full SMTP greeting and session, and a DNS query answered with the gateway address.

Release binaries:

```bash
cargo build --release -p canopy-cli
```

The Linux build is dynamically linked against the system C library. For a fully static binary add the musl target with `rustup target add x86_64-unknown-linux-musl` and build with `--target x86_64-unknown-linux-musl`.

## 15. Roadmap

```mermaid
flowchart LR
    P0["Done<br/>Core, config, modes, rules, event sink"] --> P1
    P1["Done<br/>TCP services, protocol detection<br/>http, smtp, imap, pop3, ftp, irc, catch all"] --> P2
    P2["Done<br/>UDP services: dns with real reply packets, tftp"] --> P3
    P3["Done<br/>TLS termination, per name minting, root export"] --> P4
    P4["Done<br/>Capture to PCAPNG with synthesized headers"] --> P5
    P5["Done<br/>Controlled mode forwarding by host name"] --> P6
    P6["Next<br/>Wire level capture behind a bridge"] --> P7
    P7["Next<br/>Embedded in Vivarium, adapter proven from both sides"] --> P8
    P8["Later<br/>Fuzz targets for every parser, IPv6, TLS forwarding in controlled mode"]
```

## 16. Prior art

Worth reading before adding a handler. Studied, not copied.

- FakeNet-NG, Mandiant FLARE: https://github.com/mandiant/flare-fakenet-ng
- INetSim: https://www.inetsim.org/
- dnschef: https://github.com/iphelix/dnschef
- mitmproxy: https://mitmproxy.org/
- pcapng format, current Internet-Draft: https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/
- Wireshark and tshark: https://www.wireshark.org/docs/

## 17. Contributing and license

- Open an issue before large changes.
- Every parser and protocol handler needs tests, and a fuzz target once the handler is real.
- No real malware in the repository, in issues, or in tests.
- Run `cargo fmt`, `cargo clippy --workspace --all-targets` and `cargo test --workspace` before opening a pull request.

License: choose before the first public commit, Apache-2.0 or MIT, and add the file.

Canopy is for defensive research and analysis labs. The authors accept no liability for misuse or for running hostile software on an inadequately isolated network.
