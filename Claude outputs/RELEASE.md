# Canopy 0.1.0

First release. A fake internet for malware analysis labs: one binary that answers every service a sample reaches for, so the sample behaves as if it were online while nothing leaves the machine. It runs on the network side, outside the guest, so the sample cannot see it, stop it, or tamper with what it records.

## Services

| Service | Port | Behavior |
|---|---|---|
| DNS | 53 udp | Real response packets. Every name resolves to the gateway unless a rule pins an address or returns NXDOMAIN |
| HTTP | 80 tcp | Templated responses per path, longest matching path wins, request line and headers logged, POST bodies saved |
| HTTPS | 443 tcp | Handshake terminated with a certificate minted for the requested name, then handled as HTTP |
| SMTP | 25 tcp | Greeting and the full verb set, the DATA message captured |
| IMAP | 143 tcp | Tagged replies for capability, login, select, list, logout |
| POP3 | 110 tcp | Login, stat, list, quit |
| FTP | 21 tcp | Login always succeeds, PASV data channel real, STOR uploads saved |
| TFTP | 69 udp | Read and write requests acknowledged |
| IRC | 6667 tcp | Numeric welcome, ping and join answered |
| Catch all | any tcp | Banner per well known port, records the payload |

Protocol detection runs before the handler, so HTTP on port 8443 is still answered as HTTP and a TLS handshake on port 9001 still gets a certificate.

## New in this release

- **Terminal output.** A colored startup logo with a short loading animation, then clean aligned event rows instead of raw log lines. Colors turn off on a pipe, with `--no-color`, or when `NO_COLOR` is set. `--no-banner` skips the logo.
- **Port conflict handling.** On start Canopy checks the ports it wants. If any are busy it lists each one with its PID and process name and asks whether to kill them. `--kill-conflicts` answers yes without the prompt.
- **Live traffic view.** `--hexdump` prints an offset, hex and ASCII dump of every captured payload. `--stats-interval <s>` prints a running line with connection, packet, loot and byte counts and the top host. A session summary prints on exit.
- **Log files.** `--log-dir <dir>` writes `events.jsonl` (one JSON event per line) and `canopy.log` (plain readable lines) alongside the capture and the loot.
- **Detection rules.** `--sync-rules all|sigma|yara` downloads SigmaHQ and YARAHQ (YARA Forge) rules into `rules/sigma` and `rules/yara`, one rule per file. `--scan *|sigma|yara|<path>` loads them and scans captured traffic, raising `HIT` events. YARA scanning of uploaded payloads runs for real; Sigma matching over network traffic is best effort, since most Sigma rules target host logs.

## Also in this release

Packet capture to PCAPNG that Wireshark and tshark read. Three network modes: isolated by default, controlled with an allow list and real forwarding by host name, and passthrough which refuses to start without an explicit acknowledgement flag. Events as newline delimited JSON for piping into jq or a log pipeline. A certificate authority generated at start, kept in memory, exportable with a flag so the lab image can trust it.

## Running it

```bash
canopy
canopy --services=dns,http,https,smtp --capture=./lab.pcapng
canopy --rules=./rules/example.toml --json
canopy --sync-rules=all
canopy --services=http,ftp,smtp --scan=yara --dump=./loot --hexdump
canopy --list-services
canopy --man
```

## Artifacts

| File | Target | Verify |
|---|---|---|
| `canopy-0.1.0-x86_64-linux-gnu.tar.gz` | Linux x86_64, dynamically linked against glibc | `sha256sum -c SHA256SUMS` |
| `canopy-0.1.0-x86_64-windows.zip` | Windows x86_64 | `Get-FileHash` against `SHA256SUMS` |

Each archive holds the binary and the README. `SHA256SUMS` covers both archives.

```
94f446cb68d774fb4b5c32ffecb4904349c0a1fd843072dc0d5154fa1e779450  canopy-0.1.0-x86_64-linux-gnu.tar.gz
48a2e11133cf008f692b92425d86a00b2b5933d45ab81e8f9ea02af0498745d8  canopy-0.1.0-x86_64-windows.zip
```

## Not in this release

Wire level capture behind a bridge, TLS forwarding in controlled mode, IPv6, and fuzz targets for the parsers.
