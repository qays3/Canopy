pub const TOPICS: &[(&str, &str)] = &[
    ("quickstart", "First run, from --list-services to a captured session"),
    ("services", "Every service, its port, transport and behavior"),
    ("modes", "isolated, controlled and passthrough, and when each applies"),
    ("rules", "The TOML rule file: DNS records and HTTP responses"),
    ("dns", "How names are answered, A AAAA CNAME MX TXT, pinning and NXDOMAIN"),
    ("tls", "On the fly certificate authority, SNI minting, exporting the root"),
    ("capture", "PCAPNG output and how the packets are synthesized"),
    ("dump", "Saving what samples upload, where files land and how they are named"),
    ("summary", "The run summary JSON written on exit"),
    ("events", "The event stream, fields and how to filter the JSON"),
    ("embedding", "Using the canopy crates inside another tool"),
    ("lab", "Pointing a sample at Canopy on a Linux bridge or namespace"),
    ("exitcodes", "Every exit code and its cause"),
    ("troubleshooting", "Ports in use, no answer, certificate errors"),
];

pub fn list() -> String {
    let mut out = String::from("Canopy manual topics\n\n");
    for (name, summary) in TOPICS {
        out.push_str(&format!("  {name:<16}{summary}\n"));
    }
    out.push_str("\nRead one with --man <topic>, for example --man rules\n");
    out
}

pub fn page(topic: &str) -> Option<String> {
    let body = match topic {
        "quickstart" => QUICKSTART,
        "services" => SERVICES,
        "modes" => MODES,
        "rules" => RULES,
        "dns" => DNS,
        "tls" => TLS,
        "capture" => CAPTURE,
        "dump" => DUMP,
        "summary" => SUMMARY,
        "events" => EVENTS,
        "embedding" => EMBEDDING,
        "lab" => LAB,
        "exitcodes" => EXITCODES,
        "troubleshooting" => TROUBLESHOOTING,
        _ => return None,
    };
    Some(format!("CANOPY: {}\n\n{}\n", topic.to_uppercase(), body.trim()))
}

pub fn examples() -> String {
    EXAMPLES.trim().to_string()
}

pub fn overview() -> String {
    OVERVIEW.trim().to_string()
}

const OVERVIEW: &str = r#"
canopy - a fake internet for malware analysis labs

A single binary that answers every service a sample reaches for, so the
sample behaves as if it were online while nothing leaves the machine.
It runs on the network side, outside the guest, so the sample cannot see
it or stop it.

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
        --capture <path>      write a PCAPNG capture to an exact path
        --no-capture          turn off the automatic per-run capture
        --dump <dir>          save uploads under dir/<run>, one folder per run
        --summary <path>      write a run summary JSON on exit
        --log-dir <dir>       write logs under dir/<run>, one folder per run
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

Read --man list for the full topic catalogue.
"#;

const EXAMPLES: &str = r#"
Answer everything on every interface, the simplest run:

    canopy

Pick services, set the address DNS hands out, capture the traffic:

    canopy --services=dns,http,https,smtp,ftp --answer-with=10.66.0.1 --capture=./lab.pcapng

Load a rule file and stream events as JSON into jq:

    canopy --rules=./rules/example.toml --json | jq 'select(.kind=="http_request")'

Save everything a sample uploads and write a summary at the end:

    canopy --dump=./loot --summary=./run.json

Use your own C2 domain, pin it, and watch the beacons:

    canopy --rules=./rules/qayssarayra.toml --dump=./loot

Watch traffic live with hexdumps and a running counter, keep log files:

    canopy --services=http,https,dns --hexdump --stats-interval=5 --log-dir=./logs

Download SigmaHQ and YARAhub rules once, then scan uploads against them:

    canopy --sync-rules=all
    canopy --services=http,ftp,smtp --scan=yara --dump=./loot

Export the root certificate so the lab image can trust intercepted HTTPS:

    canopy --export-ca=./canopy-root.pem

Controlled mode, let two domains reach the real internet, fake the rest:

    canopy --mode=controlled --allow=update.microsoft.com,ocsp.digicert.com

Run only the services whose ports are free:

    canopy --services=http,https,smtp,irc,dns --bind=127.0.0.1
"#;

const QUICKSTART: &str = r#"
1. See what Canopy can answer:

       canopy --list-services

2. Start it. On Linux, ports under 1024 need root or a capability:

       sudo canopy --capture=./lab.pcapng --dump=./loot --json

3. Point a sample at it. Either run the sample on the same host with its
   DNS set to 127.0.0.1, or put the sample on a bridge whose gateway and
   resolver is the machine running Canopy. See --man lab.

4. Watch the event stream. Every DNS query, HTTP request, mail message
   and upload is printed. With --json pipe it into jq.

5. Stop with Ctrl-C. The capture is a valid PCAPNG, the dump directory
   holds every upload, and --summary wrote the totals.
"#;

const SERVICES: &str = r#"
service   port    transport  behavior
dns       53      udp        A AAAA CNAME MX TXT, every name resolves to the
                             gateway unless a rule says otherwise
http      80      tcp        rule driven responses, bodies from a file, POST
                             bodies saved, keep alive honored
https     443     tcp        handshake terminated with a minted certificate,
                             then handled as HTTP
smtp      25      tcp        full session, the message after DATA is captured
imap      143     tcp        tagged replies for a mail client
pop3      110     tcp        login, stat, list, quit
ftp       21      tcp        login always succeeds, PASV opens a real data
                             channel, STOR uploads are saved
tftp      69      udp        read and write requests acknowledged
irc       6667    tcp        welcome, ping, join, channel traffic logged
catchall  any     tcp        banner per well known port, records the payload

Protocol detection runs before the handler, so HTTP on 8443 is still HTTP
and a TLS handshake on 9001 still gets a certificate. Pick a subset with
--services, and add catch all ports with --extra-port.
"#;

const MODES: &str = r#"
isolated     the default. Nothing leaves the machine. Every name resolves
             to the gateway and every connection is answered locally.

controlled   destinations on --allow reach the real internet, everything
             else is faked. The match is on the name the sample asked for,
             taken from the HTTP Host header or the TLS server name.

passthrough  real traffic to the real internet. Refuses to start without
             --i-understand-the-risk, and a config file can forbid it.

Use isolated for unknown samples. Use controlled when a sample needs one
real service, such as an update check, to proceed.
"#;

const RULES: &str = r#"
Rules are TOML. Without a rule file every name resolves to the gateway and
every path returns a small HTML page.

    [[rules.dns]]
    host = "*.qayssarayra.com"          # wildcard covers subdomains

    [[rules.dns]]
    host = "c2.qayssarayra.com"
    answer = "10.66.0.1"                # pin an A record

    [[rules.dns]]
    host = "mail.qayssarayra.com"
    mx = "mail.qayssarayra.com"         # answer MX queries
    txt = "v=spf1 -all"                 # answer TXT queries

    [[rules.dns]]
    host = "sinkhole.bad"
    nxdomain = true                     # refuse this name

    [[rules.http]]
    path = "/gate.php"
    status = 200
    content_type = "text/plain; charset=utf-8"
    body = "ok"

    [[rules.http]]
    path = "/update/payload.exe"
    content_type = "application/octet-stream"
    body_file = "./payloads/fake.bin"   # serve a file as the body

DNS host patterns may start with "*." to cover subdomains. The longest
matching HTTP path wins, so /update/payload.exe beats /. If body_file is
missing, the inline body is used instead. Check a file with:

    canopy --rules-check ./rules/example.toml
"#;

const DNS: &str = r#"
Canopy answers A, AAAA, CNAME, MX and TXT. For a name with no rule in
isolated mode, A and AAAA return --answer-with, and other types return
NOERROR with no record, which keeps a resolver from failing.

A rule can pin an A record with answer, set cname, mx or txt, or refuse a
name with nxdomain. MX and TXT let samples that check mail routing or read
TXT based configuration proceed. See --man rules for the syntax.

Replies are built by hand, with the query id preserved and a compression
pointer back to the question, so the packet is small and standard.
"#;

const TLS: &str = r#"
Canopy generates its own certificate authority at start and keeps it in
memory. For each HTTPS connection it reads the Server Name Indication,
mints a leaf certificate for that name, caches it, and terminates the
handshake with rustls. The decrypted stream is then handled as HTTP.

A sample that pins a certificate will fail to connect, which is itself a
signal, recorded as a TLS handshake event.

To let a sample accept the intercepted certificate, export the root and
install it in the lab image:

    canopy --export-ca ./canopy-root.pem

Nothing is written to disk unless you use --export-ca.
"#;

const CAPTURE: &str = r#"
With --capture Canopy writes a PCAPNG that Wireshark and tshark read
directly: a section header block, an interface description with link type
raw, and one enhanced packet block per record, flushed after every write
so the file stays valid even if the process is killed.

Canopy sees traffic at the socket, not on the wire, so each payload is
wrapped in a synthesized IPv4 header with a correct checksum and a TCP or
UDP header carrying the real ports and addresses. That is enough for
Wireshark to dissect the streams. For true wire level capture run Canopy
behind a bridge and capture there as well.
"#;

const DUMP: &str = r#"
With --dump <dir> Canopy saves what a sample uploads:

    http  POST and PUT request bodies
    ftp   STOR data, received over the real passive data channel
    smtp  the message after DATA, up to the lone dot
    tftp  the write request packet
    catchall  the raw payload on an extra port

Each file is named <service>-<kind>-<seq>-<sha256 prefix>.bin and the full
SHA-256 is printed in the event for that upload. Uploads are capped at 1 MiB
each.

Every run gets its own folder. With --dump <dir> and --log-dir <dir> Canopy
creates dir/<run> where <run> is a timestamp like 20261208-101618, so runs do
not overwrite each other and stay as a history. A per-run capture.pcapng and
summary.json are written into that folder automatically, so a plain run with
--dump already produces a capture. Pass --capture <path> to put the pcap at an
exact path instead, or --no-capture to turn the automatic one off.
"#;

const SUMMARY: &str = r#"
With --summary <path> Canopy writes a JSON summary when it stops:

    started_at, finished_at
    connections, bytes_in
    events_by_kind, events_by_service
    top_hosts         the names asked for most often
    artifacts         how many uploads were saved
    packets           how many packets were captured

This is the quick read of a run without replaying the event stream.
"#;

const EVENTS: &str = r#"
Every handler emits a structured event. Without --json they are printed as
readable log lines. With --json each is one line of JSON:

    ts         timestamp, UTC
    kind       listening, connection, dns_query, http_request, mail_message,
               file_transfer, irc_line, raw_payload, tls_handshake, error
    service    which handler produced it
    peer       the other side, address and port
    summary    one readable line
    data       per handler detail: host, path, qtype, bytes_in, sha256, path

Filter with jq:

    canopy --json | jq 'select(.kind=="http_request") | .data.host'
    canopy --json | jq 'select(.kind=="file_transfer")'
"#;

const EMBEDDING: &str = r#"
Canopy is a library as well as a tool. Another program depends on
canopy-core and canopy-proto, supplies its own config and event sink, and
keeps its own network setup.

    use canopy_core::{Config, Event, FnSink, Mode};

    let config = Config { mode: Mode::Isolated, ..Default::default() };
    let sink = FnSink(|event: Event| my_store.append(event));

Three rules keep the boundary honest:
    - the core takes a config struct, it never reads a file or argv
    - the core emits to a sink the caller provides, it never prints
    - no global state, so several gateways can run at once

This is how the Vivarium sandbox consumes Canopy: Vivarium keeps the
bridge, the mode enforcement and the mapping into its own event schema,
and takes the protocol handling from here.
"#;

const LAB: &str = r#"
Canopy answers traffic that reaches it. Two ways to send a sample's
traffic to it on Linux.

SAME HOST
    Run the sample on the machine running Canopy and point its resolver at
    127.0.0.1. Start canopy with DNS, then in the sample's environment set
    the DNS server to the loopback. Any name then resolves to --answer-with,
    and that address must route back to Canopy.

BRIDGE OR NAMESPACE
    Put the sample in a network namespace or a VM on a bridge. Give that
    network a default route and a resolver of the Canopy host. For a quick
    namespace test:

        sudo ip netns add lab
        sudo ip link add veth0 type veth peer name veth1
        sudo ip link set veth1 netns lab
        sudo ip addr add 10.66.0.1/24 dev veth0
        sudo ip netns exec lab ip addr add 10.66.0.2/24 dev veth1
        sudo ip link set veth0 up
        sudo ip netns exec lab ip link set veth1 up
        sudo ip netns exec lab ip route add default via 10.66.0.1

    Run canopy on the host bound to 10.66.0.1, set the namespace resolver
    to 10.66.0.1, and run the sample inside the namespace.

For full traffic diversion, so a sample that ignores DNS is still caught,
redirect with nftables or iptables to the Canopy ports. That redirection
is a lab task, not something Canopy does for you yet.
"#;

const EXITCODES: &str = r#"
0   success
1   generic error
2   usage error, including two action flags in one invocation
"#;

const TROUBLESHOOTING: &str = r#"
"cannot bind 0.0.0.0:53"
    Another process owns the port. On startup Canopy lists every port it
    wants that is already taken, with the pid and process name, and asks
    whether to kill them. Answer yes, or pass --kill-conflicts to skip the
    prompt, or stop the owner yourself. A common holder of 53 on Linux is
    systemd-resolved, and a leftover canopy from an earlier run holds all
    of them.

"no listener could be bound"
    Every requested port was taken or needs privileges. Ports under 1024
    need root or CAP_NET_BIND_SERVICE. Try higher ports or sudo.

The sample reports no network
    Its traffic is not reaching Canopy. Confirm DNS resolves to the Canopy
    address and that address routes back. See --man lab.

HTTPS fails in the sample
    It is rejecting the minted certificate. Export the root with
    --export-ca and install it in the lab image, or expect the failure as
    a pinning signal.
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_listed_topic_has_a_page() {
        for (name, _) in TOPICS {
            assert!(page(name).is_some(), "missing page for {name}");
        }
    }

    #[test]
    fn an_unknown_topic_has_no_page() {
        assert!(page("nope").is_none());
    }

    #[test]
    fn the_catalogue_lists_every_topic() {
        let listed = list();
        for (name, _) in TOPICS {
            assert!(listed.contains(name));
        }
    }
}
