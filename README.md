<h1 align="center">Canopy</h1>

<p align="center">
  A fake internet for malware analysis labs. One binary that answers DNS, HTTP, HTTPS, SMTP, FTP, IRC and anything else a sample reaches for, so the sample behaves as if it were online while nothing ever leaves the machine.
</p>

<p align="center">
  <a href="https://github.com/qays3/Canopy/releases/tag/v0.1.0"><img src="https://img.shields.io/github/v/release/qays3/Canopy?color=6e40c9&label=release" alt="release"></a>
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="license">
  <img src="https://img.shields.io/badge/rust-2021-CE422B?logo=rust&logoColor=white" alt="rust">
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows-555" alt="platform">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/DNS-6e40c9" alt="dns">
  <img src="https://img.shields.io/badge/HTTP%2FHTTPS-6e40c9" alt="http">
  <img src="https://img.shields.io/badge/TLS%20intercept-6e40c9" alt="tls">
  <img src="https://img.shields.io/badge/SMTP%20%7C%20FTP%20%7C%20IRC-6e40c9" alt="protocols">
  <img src="https://img.shields.io/badge/PCAPNG-6e40c9" alt="pcapng">
  <img src="https://img.shields.io/badge/YARA-6e40c9" alt="yara">
  <img src="https://img.shields.io/badge/Sigma-6e40c9" alt="sigma">
</p>

**Safety:** Canopy sits in front of hostile software. Run it on an isolated network. `passthrough` mode sends real traffic to the real internet and refuses to start without an explicit flag.

---

## Table of Contents

1. [What it is](#1-what-it-is)
2. [Why it exists](#2-why-it-exists)
3. [Quick start](#3-quick-start)
4. [Architecture](#4-architecture)
5. [Services](#5-services)
6. [Modes](#6-modes)
7. [CLI reference](#7-cli-reference)
8. [Terminal output, logs and live view](#8-terminal-output-logs-and-live-view)
9. [Port conflicts](#9-port-conflicts)
10. [Rules](#10-rules)
11. [Detection: Sigma and YARA](#11-detection-sigma-and-yara)
12. [Events](#12-events)
13. [Transport Layer Security interception](#13-transport-layer-security-interception)
14. [Packet capture](#14-packet-capture)
15. [Testing it without malware](#15-testing-it-without-malware)
16. [Using Canopy as a library](#16-using-canopy-as-a-library)
17. [Repository layout](#17-repository-layout)
18. [Build](#18-build)
19. [Troubleshooting](#19-troubleshooting)
20. [Prior art](#20-prior-art)
21. [Contributing and license](#21-contributing-and-license)

---

## 1. What it is

A sample that cannot reach the internet usually does nothing worth watching. It resolves a name, gets no answer, and exits. Canopy answers instead: every name resolves, every connection is accepted, every protocol gets a plausible reply, and every byte is recorded, scanned, and captured.

It runs on the network side, not inside the guest, so the sample cannot see it, stop it, or tamper with what it records.

```mermaid
flowchart LR
    S["Sample on the lab network"] -->|"dns, http, smtp, anything"| C["Canopy"]
    C -->|"plausible answers"| S
    C --> L["Event stream: colored, NDJSON, or log files"]
    C --> P["PCAPNG capture"]
    C --> D["Loot: saved uploads, scanned with YARA and Sigma"]
    C -.->|"only in controlled mode, allow list only"| I["The real internet"]
```

## 2. Why it exists

FakeNet-NG is the tool everyone reaches for, and it is good. Two things pushed this one:

- It runs on the same machine as the sample, which puts it inside the blast radius. Canopy is built to run on the other side of the bridge, where the sample cannot touch it.
- It needs Python installed. Canopy is one binary per platform, with nothing to install in the lab image.

## 3. Quick start

```bash
# answer everything, capture, save uploads, keep logs, scan with YARA, watch live
canopy --sync-rules=all
sudo ./canopy \
  --services=dns,http,https,smtp,ftp,irc \
  --bind=127.0.0.1 --answer-with=127.0.0.1 \
  --rules=./rules/qayssarayra.toml \
  --scan=yara --dump=./loot --log-dir=./logs \
  --capture=./lab.pcapng --summary=./run.json \
  --hexdump --stats-interval=5
```

What comes up:

```text
   ██████╗ █████╗ ███╗   ██╗ ██████╗ ██████╗ ██╗   ██╗
  ██╔════╝██╔══██╗████╗  ██║██╔═══██╗██╔══██╗╚██╗ ██╔╝
  ██║     ███████║██╔██╗ ██║██║   ██║██████╔╝ ╚████╔╝
  ██║     ██╔══██║██║╚██╗██║██║   ██║██╔═══╝   ╚██╔╝
  ╚██████╗██║  ██║██║ ╚████║╚██████╔╝██║        ██║
   ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝        ╚═╝
  ═══════════════════════════════════════════════════
  canopy 0.1.0  fake internet for malware analysis labs

  * network ready

  loaded 11855 yara rules and 0 sigma rules for scanning
  20:25:04  ftp   up     listening on 127.0.0.1:21
  20:25:04  smtp  up     listening on 127.0.0.1:25
  20:25:04  dns   up     listening on 127.0.0.1:53
  20:25:04  http  up     listening on 127.0.0.1:80
  20:25:04  https up     listening on 127.0.0.1:443
  20:25:04  irc   up     listening on 127.0.0.1:6667
```

## 4. Architecture

Six crates. The binary is a thin shell over a core that never touches the network, so the same engine drives the command line tool and an embedding sandbox.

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
    D --> G["Emit events, save uploads, scan with YARA and Sigma, capture packets"]
    E --> G
    F --> G
```

## 5. Services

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

Protocol detection runs before the handler, so HTTP on port 8443 is still answered as HTTP and a TLS handshake on port 9001 still gets a certificate. List the table at any time:

```bash
canopy --list-services
```

## 6. Modes

| Mode | What it does | Guard |
|---|---|---|
| `isolated` | Everything is answered locally. Nothing leaves the machine. The default | none |
| `controlled` | Hosts on the allow list are forwarded to the real internet, everything else is faked | `--allow` list |
| `passthrough` | All traffic is forwarded to the real internet | refuses to start without `--i-understand-the-risk` |

```bash
canopy --mode=controlled --allow=update.vendor.example,ocsp.vendor.example
```

## 7. CLI reference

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
| `--sync-rules` | | which | Download rules into the rules dir: `all`, `sigma`, or `yara`, then exit |
| `--config` | `-c` | path | Full configuration file |
| `--capture` | | path | Write the PCAPNG capture to an exact path instead of the per-run folder |
| `--no-capture` | | | Turn off the automatic per-run capture |
| `--dump` | | dir | Save uploads under `dir/<run>`, a new folder per run |
| `--summary` | | path | Write the run summary JSON to an exact path |
| `--log-dir` | | dir | Write `events.jsonl` and `canopy.log` under `dir/<run>`, a new folder per run |
| `--hexdump` | | | Print a hexdump of every captured payload |
| `--stats-interval` | | seconds | Print a live traffic line every N seconds |
| `--extra-port` | | list | Extra ports for the catch all listener |
| `--tls-intercept` / `--no-tls-intercept` | | | Mint certificates for TLS connections. On by default |
| `--export-ca` | | path | Write the root certificate so it can be trusted inside the lab image |
| `--i-understand-the-risk` | | | Required with `--mode=passthrough` |
| `--kill-conflicts` | | | Kill whatever already holds the ports, then bind |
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

`canopy --man list` prints the full topic catalogue, `canopy --man <topic>` prints one topic in depth, and `canopy --examples` prints ready to paste recipes.

Exit codes: `0` success, `1` generic error, `2` usage error including two action flags in one invocation. `canopy --explain <code>` spells each one out.

## 8. Terminal output, logs and live view

On a terminal Canopy opens with a colored logo and a short loading animation, then prints one aligned row per event: a dim timestamp, the service, a short tag, and a readable detail. Colors are disabled automatically on a pipe, with `--no-color`, or when `NO_COLOR` is set. `--no-banner` drops the logo. `--json` and `--quiet` keep the stream clean for machines and scripts.

A real session, a POST to the gateway over HTTP:

```text
  20:25:04  http  conn   connection from 127.0.0.1:51900
  20:25:15  http  file   upload saved  ./loot/http-body-0000-58fd677f27fcbfd7.bin  26 B
    00000000  63 6d 64 3d 77 68 6f 61  6d 69 26 70 6f 77 65 72  |cmd=whoami&power|
    00000010  73 68 65 6c 6c 20 2d 65  6e 63                    |shell -enc|
  20:25:15  http  req    POST /upload  (c2.qayssarayra.com)
```

Tags: `up` a listener is bound, `conn` a new connection, `dns` a resolve, `req` an HTTP request, `tls` a completed handshake, `mail` an SMTP or IMAP or POP3 line, `file` an upload saved, `irc` an IRC line, `raw` a catch all payload, `HIT` a detection match, `err` an error.

- **Hexdump.** `--hexdump` prints an offset, hex and ASCII dump of every captured payload, so an uploaded body is visible inline without opening the loot file.
- **Live counter.** `--stats-interval <s>` prints a running line every s seconds: `live  conn 2  pkts 0  loot 1  in 276 B  top c2.qayssarayra.com x2`.
- **Log files.** `--log-dir <dir>` writes `events.jsonl` (one JSON event per line) and `canopy.log` (plain readable lines). Both are written regardless of what the terminal shows.
- **Per-run folders.** `--dump` and `--log-dir` each create a timestamped subfolder per run, like `loot/20261208-101618`, so runs do not overwrite each other and stay as a history. A `capture.pcapng` and a `summary.json` are written into that folder automatically, so a plain `--dump` run already gives you a capture. Use `--capture <path>` to put the pcap at an exact path instead, or `--no-capture` to turn the automatic one off. Canopy prints the run folder on start.
- **Summary.** On Ctrl-C a summary block prints, and `--summary <path>` also writes it as JSON. The `pcap packets` line shows only when a capture is active:

```text
  canopy session summary
  ----------------------------------
  connections     1
  bytes captured  178 B
  pcap packets    0
  loot artifacts  1
  by service
    http    4
  top hosts
    c2.qayssarayra.com            1
```

## 9. Port conflicts

A listener cannot bind a port another process already holds. Instead of failing with a bare error, Canopy checks the ports it wants first, lists every conflict with its PID and process name, and asks whether to clear them:

```text
These ports are already in use:
  port   proto pid      process
  21     tcp   1267451  canopy
  25     tcp   1267451  canopy
  53     udp   1267451  canopy
  80     tcp   1267451  canopy
  443    tcp   1267451  canopy
  6667   tcp   1267451  canopy
Kill them and continue? [y/N] y
killed 1 process(es)
```

Answer `y` and it kills the holders and binds. `--kill-conflicts` answers yes without the prompt, which is what you want in a script. Say no, or run with no terminal attached and no flag, and it leaves them alone and binds only the free ports.

## 10. Rules

Fake network rules are TOML. Without a rule file every name resolves to the gateway and every path returns a small HTML page.

```toml
[[rules.dns]]
host = "*.qayssarayra.com"

[[rules.dns]]
host = "blocked.test"
nxdomain = true

[[rules.dns]]
host = "pinned.qayssarayra.com"
answer = "10.66.0.9"

[[rules.http]]
path = "/status"
status = 200
content_type = "text/plain; charset=utf-8"
body = "ok"
```

Matching: DNS patterns may start with `*.` to cover subdomains, and the longest matching HTTP path wins, so `/update/payload.exe` beats `/`.

A rule can serve a file instead of an inline string, which is how a sample gets handed something that looks like a real payload. If the file is missing the inline body is used instead, so a broken path never kills the response.

```toml
[[rules.http]]
path = "/files/sample.bin"
status = 200
content_type = "application/octet-stream"
body_file = "./payloads/fake.bin"
body = "MZ"
```

Connections are kept open for HTTP/1.1 unless the client sends `Connection: close`, and closed for HTTP/1.0 unless it asks for keep alive. A sample that reuses one socket for several requests behaves as it would against a real server.

Check a rule file without starting the server:

```bash
canopy --rules-check ./rules/qayssarayra.toml
# 2 dns rules, 3 http rules
# dns   *.qayssarayra.com           gateway
# ...
```

`rules/qayssarayra.toml` ships in the repo. It pins `*.qayssarayra.com` and `qayssarayra.com` to the gateway, sets mail MX and TXT, and answers `/`, `/status`, and `/files/sample.bin`, so a client that beacons to that domain is fully served inside the lab while nothing reaches the real domain.

## 11. Detection: Sigma and YARA

Canopy can download public detection rules and scan the traffic it captures against them.

Download once. Rules land in `rules/sigma` and `rules/yara`, one rule per file. Sigma comes from the SigmaHQ repository, YARA from the YARAHQ (YARA Forge) full ruleset.

```bash
canopy --sync-rules=all      # both sets
canopy --sync-rules=sigma    # sigma only
canopy --sync-rules=yara     # yara only
# downloading rules into ./rules
# done: 3200 sigma rules in ./rules/sigma, 11855 yara rules in ./rules/yara
```

Then load them while serving. `--scan` takes `*` for both, `sigma`, `yara`, or a path to a single `.yar` / `.yml` file or a folder. `--rules=yara` is the same shorthand on the rules flag.

```bash
canopy --services=http,ftp,smtp --scan=yara --dump=./loot --hexdump
```

Every saved upload is scanned with the YARA rules, and the event text (hosts, paths, user agents, payloads) is matched against Sigma. A match is a `HIT` event. Uploading the EICAR test string, the standard benign antivirus test, lights up several YARA Forge rules at once:

```text
  20:25:53  http  file   upload saved  ./loot/http-body-0001-275a021bbfb6489e.bin  68 B
    00000000  58 35 4f 21 50 25 40 41  50 5b 34 5c 50 5a 58 35  |X5O!P%@AP[4\PZX5|
    00000010  34 28 50 5e 29 37 43 43  29 37 7d 24 45 49 43 41  |4(P^)7CC)7}$EICA|
    00000020  52 2d 53 54 41 4e 44 41  52 44 2d 41 4e 54 49 56  |R-STANDARD-ANTIV|
    00000030  49 52 55 53 2d 54 45 53  54 2d 46 49 4c 45 21 24  |IRUS-TEST-FILE!$|
    00000040  48 2b 48 2a                                       |H+H*|
  20:25:53  http  HIT    yara BINARYALERT_Eicar_Av_Test
  20:25:53  http  HIT    yara BINARYALERT_Eicar_Substring_Test
  20:25:53  http  HIT    yara TRELLIX_ARC_Malw_Eicar
  20:25:53  http  HIT    yara SIGNATURE_BASE_SUSP_Just_EICAR
  20:25:53  http  req    POST /upload  (c2.qayssarayra.com)
```

YARA scanning of loot runs for real against the full ruleset. Sigma matching over network traffic is best effort, since most Sigma rules target Windows host logs rather than packets, so a `--scan=yara` run shows `0 sigma rules` by design and `--scan=sigma` or `--scan=*` loads them for the cases where a URI or user agent string does match.

## 12. Events

Every handler emits a structured event. The binary prints them; an embedding tool stores them. The same events feed the live rows, the log files, and `--json`.

| Field | Meaning |
|---|---|
| `ts` | Coordinated Universal Time (UTC) timestamp |
| `kind` | `listening`, `connection`, `dns_query`, `http_request`, `mail_message`, `file_transfer`, `irc_line`, `raw_payload`, `tls_handshake`, `detection`, `error` |
| `service` | Which handler produced it |
| `direction` | `in` or `out` |
| `peer` | Socket address of the other side |
| `summary` | One readable line |
| `data` | Handler specific detail, such as the requested host, the path, byte counts, a sha256, a matched rule |

A real `--json` stream from an HTTPS POST to the gateway:

```json
{"ts":"2026-12-06T19:31:59.454627654Z","kind":"connection","service":"https","direction":"in","peer":"127.0.0.1:47674","summary":"connection from 127.0.0.1:47674","data":{"port":443}}
{"ts":"2026-12-06T19:31:59.458563712Z","kind":"tls_handshake","service":"https","direction":"in","peer":"127.0.0.1:47674","summary":"handshake completed"}
{"ts":"2026-12-06T19:31:59.467513501Z","kind":"file_transfer","service":"http","direction":"in","peer":"127.0.0.1:47684","summary":"upload saved","data":{"bytes_in":6,"path":"./loot/http-body-0000-7e146944c8d418cc.bin","sha256":"7e146944c8d418cc02ce1e44196d3d4a22a72c4e921d961ac2bc7154dee6986c"}}
{"ts":"2026-12-06T19:31:59.467585025Z","kind":"http_request","service":"http","direction":"in","peer":"127.0.0.1:47684","summary":"POST /upload","data":{"bytes_in":163,"host":"c2.qayssarayra.com","user_agent":"curl/8.23.0"}}
```

Filter it with jq:

```bash
canopy --json | jq 'select(.kind=="http_request") | .data.host'
canopy --json | jq 'select(.kind=="file_transfer") | {path:.data.path, sha256:.data.sha256}'
canopy --json | jq 'select(.kind=="detection") | .data.rule'
```

## 13. Transport Layer Security interception

Canopy generates its own certificate authority at start, keeps it in memory, and mints a leaf certificate per requested name from the Server Name Indication (SNI) field, caching each one. The handshake is terminated with `rustls` pinned to the ring crypto provider, and the decrypted stream is handled as HTTP. `--export-ca` writes the root certificate so it can be installed in the lab image. Nothing is written to disk unless that flag is used.

```bash
canopy --export-ca=./canopy-root.pem
```

A sample that pins a certificate will still fail to connect, and that failure is itself a useful signal, recorded as a TLS handshake event.

## 14. Packet capture

With `--capture` a PCAPNG file is written that Wireshark and `tshark` read directly. The writer is part of `canopy-capture`: a section header block, an interface description block with link type raw, and one enhanced packet block per record, flushed after every write so the file stays valid even if the process is killed mid run.

Canopy sees traffic at the socket, not on the wire, so each payload is wrapped in a synthesized IPv4 header with a correct header checksum, plus a TCP or UDP header carrying the real ports and addresses. That is enough for Wireshark to dissect the streams and for `tshark` filters to work. For true wire level capture, run Canopy behind a bridge and capture there as well.

```bash
tshark -r lab.pcapng -Y 'http.request' -T fields -e ip.dst -e http.request.full_uri
```

## 15. Testing it without malware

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

### DNS

```bash
dig @127.0.0.1 c2.qayssarayra.com +short
# 127.0.0.1
```

### HTTP

```bash
curl -s -o /dev/null -w "HTTP %{http_code}\n" http://127.0.0.1/status -H "Host: c2.qayssarayra.com"
# HTTP 200
curl -s -o /dev/null -X POST --data "cmd=whoami&id=42" http://127.0.0.1/upload -H "Host: c2.qayssarayra.com"
```

Server side:

```text
  http  conn   connection from 127.0.0.1:51900
  http  file   upload saved  ./loot/http-body-0000-...bin  16 B
  http  req    POST /upload  (c2.qayssarayra.com)
```

### HTTPS

The certificate is minted for the requested name, so resolve the name to the bind address and allow the self signed root with `-k`:

```bash
curl -sk --resolve c2.qayssarayra.com:443:127.0.0.1 -o /dev/null -w "HTTPS %{http_code}\n" https://c2.qayssarayra.com/
# HTTPS 200
curl -sk --resolve c2.qayssarayra.com:443:127.0.0.1 -X POST --data "test=1" -o /dev/null -w "POST %{http_code}\n" https://c2.qayssarayra.com/upload
# POST 200
```

Server side the handshake and the body both show:

```text
  https conn   connection from 127.0.0.1:47674
  https tls    handshake completed
  http  file   upload saved  ./loot/http-body-0000-...bin  6 B
  http  req    POST /upload  (c2.qayssarayra.com)
```

### FTP and SMTP

```bash
cd sample
python3 ftp_test.py 127.0.0.1    # login, STOR upload saved to loot over the data channel
python3 smtp_test.py 127.0.0.1   # full session, the DATA message captured
```

### The compiled beacon

```bash
cd sample
./build.sh          # or build.ps1 on Windows, needs rustc
./beacon 127.0.0.1  # dns, http GET and POST, smtp, ftp, irc in one run
```

### Scanning with YARA

Download the rules once, run with `--scan`, then upload the EICAR test string:

```bash
./canopy --sync-rules=all
sudo ./canopy --services=http --bind=127.0.0.1 --scan=yara --dump=./loot --hexdump
```

```bash
curl -s -o /dev/null -X POST \
  --data 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' \
  http://127.0.0.1/upload -H "Host: c2.qayssarayra.com"
```

The server window shows the hexdump and four `HIT  yara ...` rows (see [Detection](#11-detection-sigma-and-yara)).

After a run, `loot/` holds every upload named by its sha256, `logs/` holds `events.jsonl` and `canopy.log`, `run.json` holds the totals, and `lab.pcapng` opens in Wireshark. The Python HTTP tester resolves by name through the system resolver, so point the host resolver at the Canopy address for it to reach Canopy by name:

```bash
python3 http_test.py c2.qayssarayra.com
```

## 16. Using Canopy as a library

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

## 17. Repository layout

```mermaid
flowchart LR
    ROOT["canopy/"] --> META["Cargo.toml workspace"]
    ROOT --> CRATES["crates/"]
    ROOT --> RULES["rules/<br/>example rule files, synced sigma and yara"]
    ROOT --> SAMPLE["sample/<br/>beacon.rs and language testers, build scripts"]
    ROOT --> DIST["dist/<br/>release archives and SHA256SUMS"]
    CRATES --> C1["canopy-cli<br/>binary: canopy, canopy.exe"]
    CRATES --> C2["canopy-core<br/>config, modes, rules, services, events, stats"]
    CRATES --> C3["canopy-proto<br/>sniffing, dns, http, smtp, ftp, tftp, irc, catchall"]
    CRATES --> C4["canopy-tls<br/>certificate authority and per name minting"]
    CRATES --> C5["canopy-capture<br/>PCAPNG writer"]
    CRATES --> C6["canopy-rules<br/>sigma and yara download and scanning"]
```

## 18. Build

```bash
cargo build --release -p canopy-cli
```

The binary lands at `target/release/canopy` (`canopy.exe` on Windows). The first build pulls the YARA engine and a wasm runtime, so it takes a few minutes. The Linux build is dynamically linked against the system C library.

```bash
cargo fmt --all
cargo clippy --workspace --all-targets
cargo test --workspace
```

69 tests cover the parts that are easy to get wrong and expensive to debug later: protocol detection on non standard ports, rule precedence, DNS name parsing including refusing compression pointers, DNS response building for answers and NXDOMAIN, PCAPNG block lengths and padding, IPv4 header checksums, certificate minting and caching into rustls, keep alive decided per version and header, serving a body from a file and falling back when it is missing, and that passthrough refuses to start without the acknowledgement flag. Three of them are end to end: a real HTTP request over a socket, a full SMTP greeting and session, and a DNS query answered with the gateway address.

## 19. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `cannot bind 127.0.0.1:80: Address already in use` | A previous Canopy or another service holds the port. Canopy lists the holders with PID on start, answer `y` or pass `--kill-conflicts`. |
| HTTPS returns `000` from curl | TLS interception was off, or the binary predates the ring crypto provider fix. Use the 0.1.0 build and keep `--tls-intercept` on (the default). |
| `loaded 0 yara rules` | The rules were not synced yet, or `--rules-dir` points elsewhere. Run `canopy --sync-rules=yara` first, then `--scan=yara`. |
| A sample that pins a certificate will not connect | Expected. Install the root with `--export-ca` in the lab image, or read the failure as a signal; it is logged as a `tls` event. |
| Need a privileged port under 1024 | Run with `sudo` on Linux, or bind a high port and use `--extra-port`. |

## 20. Prior art

Worth reading before adding a handler. Studied, not copied.

- FakeNet-NG, Mandiant FLARE: https://github.com/mandiant/flare-fakenet-ng
- INetSim: https://www.inetsim.org/
- dnschef: https://github.com/iphelix/dnschef
- mitmproxy: https://mitmproxy.org/
- SigmaHQ: https://github.com/SigmaHQ/sigma
- YARA Forge, YARAHQ: https://github.com/YARAHQ/yara-forge
- pcapng format, current Internet-Draft: https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/

## 21. Contributing and license

- Open an issue before large changes.
- Every parser and protocol handler needs tests.
- No real malware in the repository, in issues, or in tests.
- Run `cargo fmt`, `cargo clippy --workspace --all-targets` and `cargo test --workspace` before opening a pull request.

License: MIT.

Canopy is for defensive research and analysis labs. The authors accept no liability for misuse or for running hostile software on an inadequately isolated network.
