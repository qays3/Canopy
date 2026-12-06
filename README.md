# Canopy

> A fake internet for malware analysis labs. One binary that answers DNS, HTTP, HTTPS, SMTP, FTP, IRC and anything else a sample reaches for, so the sample behaves as if it were online while nothing ever leaves the machine.

**Status:** Working. Written from scratch in Rust. DNS, HTTP, HTTPS with on the fly certificates, SMTP, IMAP, POP3, FTP, TFTP, IRC and the catch all are implemented, with packet capture, controlled mode forwarding, colored live output, log files, and a Sigma and YARA scanning layer.

**Releases:**

| Artifact | Target | Purpose |
|---|---|---|
| `canopy-0.1.0-x86_64-windows.zip` | Windows x86_64 | Run the fake internet on a Windows host or inside a Windows lab network |
| `canopy-0.1.0-x86_64-linux-gnu.tar.gz` | Linux x86_64 | Run it on a Linux host, a bridge, or a router virtual machine |

> **Safety notice:** Canopy is built to sit in front of hostile software. Run it on an isolated network. `passthrough` mode sends real traffic to the real internet and needs an explicit flag before it will start.

---

## Table of Contents

1. [What it is](#1-what-it-is)
2. [Why it exists](#2-why-it-exists)
3. [Architecture](#3-architecture)
4. [Services](#4-services)
5. [Modes](#5-modes)
6. [CLI reference](#6-cli-reference)
7. [Terminal output, logs and live view](#7-terminal-output-logs-and-live-view)
8. [Rules](#8-rules)
9. [Detection: Sigma and YARA](#9-detection-sigma-and-yara)
10. [Events](#10-events)
11. [Transport Layer Security interception](#11-transport-layer-security-interception)
12. [Packet capture](#12-packet-capture)
13. [Testing it without malware](#13-testing-it-without-malware)
14. [Using Canopy as a library](#14-using-canopy-as-a-library)
15. [Repository layout](#15-repository-layout)
16. [Build](#16-build)
17. [Roadmap](#17-roadmap)
18. [Prior art](#18-prior-art)
19. [Contributing and license](#19-contributing-and-license)

---

## 1. What it is

A sample that cannot reach the internet usually does nothing worth watching. It resolves a name, gets no answer, and exits. Canopy answers instead: every name resolves, every connection is accepted, every protocol gets a plausible reply, and every byte is recorded.

It runs on the network side, not inside the guest, so the sample cannot see it, stop it, or tamper with what it records.

```mermaid
flowchart LR
    S["Sample on the lab network"] -->|"dns, http, smtp, anything"| C["Canopy"]
    C -->|"plausible answers"| S
    C --> L["Event stream: colored, NDJSON, or log files"]
    C --> P["PCAPNG capture"]
    C --> D["Loot: saved uploads, scanned with YARA"]
    C -.->|"only in controlled mode, allow list only"| I["The real internet"]
```

## 2. Why it exists

FakeNet-NG is the tool everyone reaches for, and it is good. Two things pushed this one:

- It runs on the same machine as the sample, which puts it inside the blast radius. Canopy is built to run on the other side of the bridge, where the sample cannot touch it.
- It needs Python installed. Canopy is one binary per platform, with nothing to install in the lab image.

## 3. Architecture

Five crates. The binary is a thin shell over a core that never touches the network, so the same engine drives the command line tool and an embedding sandbox.

```mermaid
flowchart TD
    CLI["canopy-cli<br/>argument parsing, colored output, logs, scanning, binding sockets"] --> CORE["canopy-core<br/>config, modes, rules, services, events, stats, loot"]
    CLI --> PROTO["canopy-proto<br/>protocol detection and replies"]
    CLI --> TLS["canopy-tls<br/>certificate authority, per name minting"]
    CLI --> CAP["canopy-capture<br/>PCAPNG writer"]
    CLI --> RULES["canopy-rules<br/>Sigma and YARA download and scanning"]
    PROTO --> CORE
    TLS --> CORE
```

### How a connection is handled

```mermaid
flowchart TD
    A["Accept a connection"] --> B["Peek the first bytes"]
    B --> C{"What protocol?"}
    C -->|"TLS ClientHello"| T["Terminate TLS with a minted certificate"]
    T --> D["Handle the decrypted stream as HTTP"]
    C -->|"HTTP request line"| D
    C -->|"SMTP, FTP, IRC, ..."| E["Run that handler"]
    C -->|"unknown"| F["Catch all: banner, record payload"]
    D --> G["Emit events, save uploads, scan with YARA, capture packets"]
    E --> G
    F --> G
```

## 4. Services

| Service | Port | Behavior |
|---|---|---|
| DNS | 53 udp | Real response packets. Every name resolves to the gateway unless a rule pins an address or returns NXDOMAIN |
| HTTP | 80 tcp | Templated responses per path, longest matching path wins, request line and headers logged, POST bodies saved to loot |
| HTTPS | 443 tcp | Handshake terminated with a certificate minted for the requested name, then handled as HTTP |
| SMTP | 25 tcp | Greeting and the full verb set, the DATA message captured |
| IMAP | 143 tcp | Tagged replies for capability, login, select, list, logout |
| POP3 | 110 tcp | Login, stat, list, quit |
| FTP | 21 tcp | Login always succeeds, PASV opens a real data channel, STOR uploads saved |
| TFTP | 69 udp | Read and write requests acknowledged |
| IRC | 6667 tcp | Numeric welcome, ping and join answered |
| Catch all | any tcp | Banner per well known port, records the payload |

Protocol detection runs before the handler, so HTTP on port 8443 is still answered as HTTP and a TLS handshake on port 9001 still gets a certificate.

## 5. Modes

| Mode | What it does | Guard |
|---|---|---|
| `isolated` | Everything is answered locally. Nothing leaves the machine. The default | none |
| `controlled` | Hosts on the allow list are forwarded to the real internet, everything else is faked | `--allow` list |
| `passthrough` | All traffic is forwarded to the real internet | refuses to start without `--i-understand-the-risk` |

## 6. CLI reference

```text
canopy [options]
canopy <action>
```

| Flag | Short | Value | Meaning |
|---|---|---|---|
| `--services` | `-s` | list | Services to run, comma separated. Defaults to dns, http, https, smtp, ftp, catchall |
| `--mode` | `-m` | `isolated`, `controlled`, `passthrough` | How traffic is treated. Default `isolated` |
| `--bind` | `-b` | address | Listen address. Default `0.0.0.0` |
| `--answer-with` | | address | The address DNS hands out. Default `10.66.0.1` |
| `--allow` | | list | Destinations permitted in `controlled` mode |
| `--rules` | `-r` | path | Fake network TOML rule file, or `*`, `sigma`, `yara` to scan with detection rules |
| `--scan` | | selector | Load detection rules and scan traffic: `*`, `sigma`, `yara`, or a path to a file or folder |
| `--rules-dir` | | dir | Where synced detection rules live. Default `./rules` |
| `--sync-rules` | | which | Download rules into the rules dir: `all`, `sigma`, or `yara` |
| `--config` | `-c` | path | Full configuration file |
| `--capture` | | path | Write a PCAPNG capture to this path |
| `--dump` | | dir | Save what samples upload into this directory |
| `--summary` | | path | Write a run summary JSON on exit |
| `--log-dir` | | dir | Write `events.jsonl` and `canopy.log` into this directory |
| `--hexdump` | | | Print a hexdump of every captured payload |
| `--stats-interval` | | seconds | Print a live traffic line every N seconds |
| `--extra-port` | | list | Extra ports for the catch all listener |
| `--tls-intercept` / `--no-tls-intercept` | | | Mint certificates for TLS connections. On by default |
| `--export-ca` | | path | Write the root certificate so it can be trusted inside the lab image |
| `--i-understand-the-risk` | | | Required with `--mode=passthrough` |
| `--kill-conflicts` | | | Kill whatever already holds the ports, then bind |
| `--sync-rules` | | which | Download Sigma and YARA rules, then exit |
| `--list-services` | | | Print the service table and exit |
| `--rules-check` | | path | Parse a rule file, print what it holds, exit |
| `--json` | | | Emit events as newline delimited JSON on stdout |
| `--quiet` | `-q` | | Errors only |
| `--no-banner` | | | Skip the startup logo |
| `--no-color` | | | Disable colored output |
| `--man` | | topic | The built in manual, a topic, or `list` |
| `--examples` | | | Copy and paste recipes |
| `--explain` | | code | What an exit code means |

The built in manual, `canopy --man`:

```text
canopy - a fake internet for malware analysis labs

USAGE
    canopy [options]
    canopy <action>

COMMON OPTIONS
    -s, --services <list>     services to run, comma separated
    -m, --mode <mode>         isolated (default), controlled, passthrough
    -b, --bind <address>      listen address, default 0.0.0.0
        --answer-with <ip>    address DNS hands out, default 10.66.0.1
    -r, --rules <path>        TOML rule file, or *, sigma, yara to scan with
        --scan <selector>     load detection rules (* sigma yara or a path)
        --rules-dir <dir>     where synced rules live, default ./rules
        --capture <path>      write a PCAPNG capture
        --dump <dir>          save what samples upload into this directory
        --summary <path>      write a run summary JSON on exit
        --log-dir <dir>       write events.jsonl and canopy.log into this dir
        --hexdump             print a hexdump of every captured payload
        --stats-interval <s>  print a live traffic line every s seconds
        --json                emit events as newline delimited JSON
    -q, --quiet               errors only
        --no-banner           skip the startup logo
        --no-color            disable colored output

ACTIONS
        --sync-rules <which>  download rules into ./rules: all, sigma, or yara
        --list-services       print the service table and exit
        --rules-check <path>  parse a rule file, print what it holds, exit
        --export-ca <path>    write the root certificate and exit
        --kill-conflicts      kill whatever holds the ports, then bind
        --man [topic]         this manual, or one topic, or "list"
        --examples            copy and paste recipes
        --explain <code>      what an exit code means
```

`canopy --man list` prints the full topic catalogue, and `canopy --man <topic>` prints one topic in depth. `canopy --examples` prints ready to paste recipes.

Exit codes: `0` success, `1` generic error, `2` usage error including two action flags in one invocation.

## 7. Terminal output, logs and live view

On a terminal Canopy opens with a colored logo and a short loading animation, then prints one aligned row per event: a dim timestamp, the service, a short tag, and a readable detail. Colors are disabled automatically on a pipe, with `--no-color`, or when `NO_COLOR` is set. `--no-banner` drops the logo. `--json` and `--quiet` keep the stream clean for machines and scripts.

```text
  20:25:04  http  up     listening on 127.0.0.1:80
  20:25:15  http  conn   connection from 127.0.0.1:51900
  20:25:15  http  file   upload saved  ./loot/http-body-0000-...bin  26 B
  20:25:15  http  req    POST /upload  (c2.qayssarayra.com)
```

- **Port conflicts.** On start Canopy checks the ports it wants. If any are held it lists each one with its PID and the process name, then asks whether to kill them. `--kill-conflicts` answers yes without the prompt, useful in scripts.
- **Hexdump.** `--hexdump` prints an offset, hex and ASCII dump of every captured payload, so an uploaded body is visible inline without opening the loot file.
- **Live counter.** `--stats-interval <s>` prints a running line every s seconds: connections, pcap packets, loot artifacts, bytes in, and the top host.
- **Log files.** `--log-dir <dir>` writes `events.jsonl` (one JSON event per line) and `canopy.log` (plain readable lines). Both are written regardless of what the terminal shows.
- **Summary.** On Ctrl-C a summary block prints: connections, bytes, packets, loot count, counts by service, and the top hosts. `--summary <path>` also writes it as JSON.

## 8. Rules

Fake network rules are TOML. Without a rule file every name resolves to the gateway and every path returns a small HTML page.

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

Check a rule file without starting the server:

```bash
canopy --rules-check ./rules/qayssarayra.toml
```

## 9. Detection: Sigma and YARA

Canopy can download public detection rules and scan the traffic it captures against them.

Download once. Rules land in `rules/sigma` and `rules/yara`, one rule per file. Sigma comes from the SigmaHQ repository, YARA from the YARAHQ (YARA Forge) full ruleset.

```bash
canopy --sync-rules=all      # both sets
canopy --sync-rules=sigma    # sigma only
canopy --sync-rules=yara     # yara only
```

Then load them while serving. `--scan` takes `*` for both, `sigma`, `yara`, or a path to a single `.yar` / `.yml` file or a folder. `--rules=yara` is the same shorthand on the rules flag.

```bash
canopy --services=http,ftp,smtp --scan=yara --dump=./loot --hexdump
```

Every saved upload is scanned with the YARA rules, and the event text (hosts, paths, user agents, payloads) is matched against Sigma. A match is a `HIT` event:

```text
  20:25:53  http  HIT    yara BINARYALERT_Eicar_Av_Test
  20:25:53  http  HIT    yara TRELLIX_ARC_Malw_Eicar
```

YARA scanning of loot runs for real. Sigma matching over network traffic is best effort, since most Sigma rules target Windows host logs rather than packets.

## 10. Events

Every handler emits a structured event. The binary prints them; an embedding tool stores them.

| Field | Meaning |
|---|---|
| `ts` | Coordinated Universal Time (UTC) timestamp |
| `kind` | `listening`, `connection`, `dns_query`, `http_request`, `mail_message`, `file_transfer`, `irc_line`, `raw_payload`, `tls_handshake`, `detection`, `error` |
| `service` | Which handler produced it |
| `direction` | `in` or `out` |
| `peer` | Socket address of the other side |
| `summary` | One readable line |
| `data` | Handler specific detail, such as the requested host, the path, byte counts, a matched rule |

```bash
canopy --json | jq 'select(.kind=="http_request")'
canopy --json | jq 'select(.kind=="detection")'
```

## 11. Transport Layer Security interception

Canopy generates its own certificate authority at start, keeps it in memory, and mints a leaf certificate per requested name from the Server Name Indication (SNI) field, caching each one. The handshake is terminated with `rustls` pinned to the ring provider, and the decrypted stream is handled as HTTP. `--export-ca` writes the root certificate so it can be installed in the lab image. Nothing is written to disk unless that flag is used.

A sample that pins a certificate will still fail to connect, and that failure is itself a useful signal, recorded as a TLS handshake event.

## 12. Packet capture

With `--capture` a PCAPNG file is written that Wireshark and `tshark` read directly. The writer is part of `canopy-capture`: a section header block, an interface description block with link type raw, and one enhanced packet block per record, flushed after every write so the file stays valid even if the process is killed mid run.

Canopy sees traffic at the socket, not on the wire, so each payload is wrapped in a synthesized IPv4 header with a correct header checksum, plus a TCP or UDP header carrying the real ports and addresses. That is enough for Wireshark to dissect the streams and for `tshark` filters to work. For true wire level capture, run Canopy behind a bridge and capture there as well.

## 13. Testing it without malware

The `sample/` folder holds benign test clients that generate the traffic Canopy answers, the same idea as the probes shipped with other analysis tools. None of them carry a payload or do anything harmful: they resolve a name, open a connection, and print what came back.

| Tester | Language | Exercises |
|---|---|---|
| `beacon.rs` | Rust, compiled | dns, http GET and POST, smtp, ftp, irc in one run |
| `http_test.py` | Python, stdlib | GET, POST with a body, a file download |
| `dns_test.py` | Python, stdlib | A, AAAA, CNAME, MX, TXT queries against the resolver |
| `smtp_test.py` | Python, stdlib | a full mail session, the message is captured by Canopy |
| `ftp_test.py` | Python, stdlib | login and a STOR upload over the data channel |
| `net_test.sh` | shell, curl and dig | http, https, dns from the command line |

Start Canopy with the sample rule file, loot, logs, capture and the live view:

```bash
sudo ./canopy --services=dns,http,https,smtp,ftp,irc --bind=127.0.0.1 \
  --answer-with=127.0.0.1 --rules=./rules/qayssarayra.toml \
  --dump=./loot --log-dir=./logs --capture=./lab.pcapng \
  --summary=./run.json --hexdump --stats-interval=5
```

If the ports are already held from a previous run, Canopy lists them with PID and process and offers to kill them; add `--kill-conflicts` to skip the prompt.

### DNS

```bash
dig @127.0.0.1 c2.qayssarayra.com +short
```

### HTTP

```bash
curl -s -o /dev/null -w "HTTP %{http_code}\n" http://127.0.0.1/status -H "Host: c2.qayssarayra.com"
curl -s -o /dev/null -X POST --data "cmd=whoami&id=42" http://127.0.0.1/upload -H "Host: c2.qayssarayra.com"
```

### HTTPS

The certificate is minted for the requested name, so resolve the name to the bind address and allow the self signed root with `-k`:

```bash
curl -sk --resolve c2.qayssarayra.com:443:127.0.0.1 -o /dev/null -w "HTTPS %{http_code}\n" https://c2.qayssarayra.com/
curl -sk --resolve c2.qayssarayra.com:443:127.0.0.1 -X POST --data "test=1" -o /dev/null -w "POST %{http_code}\n" https://c2.qayssarayra.com/upload
```

### FTP and SMTP

```bash
cd sample
python3 ftp_test.py 127.0.0.1
python3 smtp_test.py 127.0.0.1
```

### The compiled beacon

```bash
cd sample
./build.sh          # or build.ps1 on Windows, needs rustc
./beacon 127.0.0.1
```

### Scanning with YARA

Download the rules once, run with `--scan`, then upload a test payload. The EICAR string is the standard benign antivirus test and the YARA Forge set has rules for it:

```bash
./canopy --sync-rules=all
sudo ./canopy --services=http --bind=127.0.0.1 --scan=yara --dump=./loot --hexdump
```

```bash
curl -s -o /dev/null -X POST \
  --data 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' \
  http://127.0.0.1/upload -H "Host: c2.qayssarayra.com"
```

The server window shows `HIT  yara ...` rows. After a run, `loot/` holds every upload, `logs/` holds `events.jsonl` and `canopy.log`, `run.json` holds the totals, and `lab.pcapng` opens in Wireshark.

`rules/qayssarayra.toml` is a ready rule file that pins `*.qayssarayra.com` to the gateway and answers a few paths, so a client that beacons to that domain is fully served inside the lab while nothing reaches the real domain.

## 14. Using Canopy as a library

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

## 15. Repository layout

```mermaid
flowchart LR
    ROOT["canopy/"] --> META["Cargo.toml workspace"]
    ROOT --> CRATES["crates/"]
    ROOT --> RULES["rules/<br/>example rule files, synced sigma and yara"]
    ROOT --> SAMPLE["sample/<br/>beacon.rs and language testers, build scripts"]
    CRATES --> C1["canopy-cli<br/>binary: canopy, canopy.exe"]
    CRATES --> C2["canopy-core<br/>config, modes, rules, services, events, stats"]
    CRATES --> C3["canopy-proto<br/>sniffing, dns, http, smtp, ftp, tftp, irc, catchall"]
    CRATES --> C4["canopy-tls<br/>certificate authority and per name minting"]
    CRATES --> C5["canopy-capture<br/>PCAPNG writer"]
    CRATES --> C6["canopy-rules<br/>sigma and yara download and scanning"]
```

## 16. Build

```bash
cargo build --release -p canopy-cli
```

The binary lands at `target/release/canopy` (`canopy.exe` on Windows). The Linux build is dynamically linked against the system C library.

```bash
cargo fmt --all
cargo clippy --workspace --all-targets
cargo test --workspace
```

69 tests cover the parts that are easy to get wrong and expensive to debug later: protocol detection on non standard ports, rule precedence, DNS name parsing including refusing compression pointers, DNS response building for answers and NXDOMAIN, PCAPNG block lengths and padding, IPv4 header checksums, certificate minting and caching into rustls, keep alive decided per version and header, serving a body from a file and falling back when it is missing, and that passthrough refuses to start without the acknowledgement flag. Three of them are end to end: a real HTTP request over a socket, a full SMTP greeting and session, and a DNS query answered with the gateway address.

## 17. Roadmap

```mermaid
flowchart LR
    P0["Done<br/>Core, config, modes, rules, event sink"] --> P1
    P1["Done<br/>TCP services, protocol detection<br/>http, smtp, imap, pop3, ftp, irc, catch all"] --> P2
    P2["Done<br/>UDP services: dns with real reply packets, tftp"] --> P3
    P3["Done<br/>TLS termination, per name minting, root export"] --> P4
    P4["Done<br/>Capture to PCAPNG with synthesized headers"] --> P5
    P5["Done<br/>Controlled mode forwarding by host name"] --> P6
    P6["Done<br/>Colored live output, logs, hexdump, Sigma and YARA scanning"] --> P7
    P7["Next<br/>Wire level capture behind a bridge"] --> P8
    P8["Later<br/>IPv6, TLS forwarding in controlled mode, fuzz targets for every parser"]
```

## 18. Prior art

Worth reading before adding a handler. Studied, not copied.

- FakeNet-NG, Mandiant FLARE: https://github.com/mandiant/flare-fakenet-ng
- INetSim: https://www.inetsim.org/
- dnschef: https://github.com/iphelix/dnschef
- mitmproxy: https://mitmproxy.org/
- SigmaHQ: https://github.com/SigmaHQ/sigma
- YARA Forge, YARAHQ: https://github.com/YARAHQ/yara-forge
- pcapng format, current Internet-Draft: https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/

## 19. Contributing and license

- Open an issue before large changes.
- Every parser and protocol handler needs tests.
- No real malware in the repository, in issues, or in tests.
- Run `cargo fmt`, `cargo clippy --workspace --all-targets` and `cargo test --workspace` before opening a pull request.

License: Apache-2.0.

Canopy is for defensive research and analysis labs. The authors accept no liability for misuse or for running hostile software on an inadequately isolated network.
