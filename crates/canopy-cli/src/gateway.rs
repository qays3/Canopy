use crate::args::{Args, ModeArg};
use anyhow::{anyhow, Context};
use canopy_capture::{Capture, Transport};
use canopy_core::{
    Config, Dump, Event, EventKind, EventSink, Mode, RuleSet, Service, ServiceSet, Stats,
};
use canopy_proto::{
    answer_for, build_response, catchall_banner, ftp_greeting, ftp_reply_for, imap_greeting,
    imap_reply_for, irc_greeting, irc_reply_for, parse_question, parse_request_line, pop3_greeting,
    pop3_reply_for, qtype_name, render_response, smtp_greeting, smtp_reply_for, tftp_opcode,
    wants_keep_alive,
};
use crate::term;
use canopy_tls::{Authority, SniResolver};
use std::fs::File;
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;

const PEEK_WAIT: Duration = Duration::from_millis(400);
const DATA_WAIT: Duration = Duration::from_secs(5);
const MAX_BODY: usize = 1024 * 1024;

pub struct Runtime {
    pub config: Arc<Config>,
    pub sink: Arc<dyn EventSink>,
    pub capture: Option<Arc<Capture>>,
    pub authority: Arc<Authority>,
    pub dump: Option<Arc<Dump>>,
    pub stats: Arc<Stats>,
    pub human_output: bool,
    pub yara: Option<Arc<canopy_rules::YaraSet>>,
    pub sigma: Option<Arc<canopy_rules::SigmaSet>>,
}

struct LogWriters {
    jsonl: File,
    human: File,
}

struct CliSink {
    json: bool,
    quiet: bool,
    color: bool,
    hexdump: bool,
    stats: Arc<Stats>,
    logs: Option<Mutex<LogWriters>>,
}

impl CliSink {
    fn open_logs(dir: &Path) -> anyhow::Result<Mutex<LogWriters>> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("creating log dir {}", dir.display()))?;
        let jsonl = File::create(dir.join("events.jsonl"))?;
        let human = File::create(dir.join("canopy.log"))?;
        Ok(Mutex::new(LogWriters { jsonl, human }))
    }

    fn write_logs(&self, event: &Event) {
        let Some(lock) = self.logs.as_ref() else { return };
        let Ok(mut writers) = lock.lock() else { return };
        if let Ok(line) = serde_json::to_string(event) {
            let _ = writeln!(writers.jsonl, "{line}");
        }
        let plain = term::render_event(event, false);
        let _ = writeln!(writers.human, "{}", plain.trim_start());
    }
}

impl EventSink for CliSink {
    fn emit(&self, event: Event) {
        self.stats.record(&event);
        self.write_logs(&event);
        if self.json {
            if let Ok(line) = serde_json::to_string(&event) {
                println!("{line}");
            }
            return;
        }
        if self.quiet && event.kind != EventKind::Error {
            return;
        }
        println!("{}", term::render_event(&event, self.color));
        if self.hexdump {
            if let Some(payload) = event.payload.as_ref() {
                if !payload.is_empty() {
                    print!("{}", term::hexdump(payload, 512));
                }
            }
        }
    }
}

pub fn start(args: Args) -> anyhow::Result<ExitCode> {
    let mut config = build_config(&args)?;
    let run = canopy_core::run_id();
    let mut log_dir = args.log_dir.clone();

    if let Some(base) = args.dump.clone() {
        let run_dir = base.join(&run);
        std::fs::create_dir_all(&run_dir)
            .with_context(|| format!("creating {}", run_dir.display()))?;
        config.dump = Some(run_dir);
    }
    if let Some(base) = log_dir.clone() {
        let run_dir = base.join(&run);
        std::fs::create_dir_all(&run_dir)
            .with_context(|| format!("creating {}", run_dir.display()))?;
        log_dir = Some(run_dir);
    }
    let run_folder = config.dump.clone().or_else(|| log_dir.clone());
    if config.capture.is_none() && !args.no_capture {
        if let Some(folder) = run_folder.as_ref() {
            config.capture = Some(folder.join("capture.pcapng"));
        }
    }
    if config.summary.is_none() {
        if let Some(folder) = run_folder.as_ref() {
            config.summary = Some(folder.join("summary.json"));
        }
    }

    let services = if args.services.is_empty() {
        ServiceSet::new(config.services.clone())
    } else {
        ServiceSet::parse_list(&args.services).map_err(|name| anyhow!("unknown service: {name}"))?
    };

    preflight_check(&args, &services);

    let color = term::color_enabled();
    if !args.json && !args.quiet && !args.no_banner {
        term::banner(env!("CARGO_PKG_VERSION"), color);
    }

    let logs = match log_dir.as_ref() {
        Some(dir) => Some(CliSink::open_logs(dir)?),
        None => None,
    };

    if !args.json && !args.quiet {
        if let Some(folder) = run_folder.as_ref() {
            println!("  run {run}  {}", folder.display());
        }
    }

    let stats = Arc::new(Stats::new());
    let sink: Arc<dyn EventSink> = Arc::new(CliSink {
        json: args.json,
        quiet: args.quiet,
        color,
        hexdump: args.hexdump,
        stats: stats.clone(),
        logs,
    });
    let capture = match config.capture.as_ref() {
        Some(path) => Some(Arc::new(Capture::create(path)?)),
        None => None,
    };
    let dump = match config.dump.as_ref() {
        Some(path) => Some(Arc::new(Dump::new(path)?)),
        None => None,
    };

    let (yara, sigma) = load_detection(&args)?;

    let runtime = Arc::new(Runtime {
        config: Arc::new(config),
        sink,
        capture,
        authority: Arc::new(Authority::generate("Canopy Root")?),
        dump,
        stats,
        human_output: !args.json && !args.quiet,
        yara,
        sigma,
    });

    let tokio_runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    tokio_runtime.block_on(serve(runtime, services, args.extra_port.clone(), args.stats_interval))?;
    Ok(ExitCode::SUCCESS)
}

fn spawn_ticker(runtime: Arc<Runtime>, secs: u64) {
    if secs == 0 {
        return;
    }
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(secs));
        interval.tick().await;
        loop {
            interval.tick().await;
            let packets = runtime.capture.as_ref().map(|c| c.packets()).unwrap_or(0);
            let artifacts = runtime.dump.as_ref().map(|d| d.count()).unwrap_or(0);
            let snapshot = runtime.stats.snapshot(artifacts, packets);
            println!("{}", term::ticker_line(&snapshot));
        }
    });
}

fn rules_as_scan(args: &Args) -> Option<String> {
    let value = args.rules.as_ref()?.to_string_lossy().to_string();
    let low = value.to_ascii_lowercase();
    if matches!(low.as_str(), "*" | "all" | "sigma" | "yara") {
        return Some(value);
    }
    if low.ends_with(".toml") {
        return None;
    }
    if low.ends_with(".yar")
        || low.ends_with(".yara")
        || low.ends_with(".yml")
        || low.ends_with(".yaml")
        || args.rules.as_ref().map(|p| p.is_dir()).unwrap_or(false)
    {
        return Some(value);
    }
    None
}

fn scan_selector(args: &Args) -> Option<String> {
    args.scan.clone().or_else(|| rules_as_scan(args))
}

type Detection = (Option<Arc<canopy_rules::YaraSet>>, Option<Arc<canopy_rules::SigmaSet>>);

fn load_detection(args: &Args) -> anyhow::Result<Detection> {
    let Some(selector) = scan_selector(args) else {
        return Ok((None, None));
    };
    let dir = &args.rules_dir;
    let low = selector.to_ascii_lowercase();
    let mut yara = None;
    let mut sigma = None;
    match low.as_str() {
        "*" | "all" => {
            yara = Some(load_yara(&dir.join("yara"))?);
            sigma = Some(load_sigma(&dir.join("sigma"))?);
        }
        "yara" => yara = Some(load_yara(&dir.join("yara"))?),
        "sigma" => sigma = Some(load_sigma(&dir.join("sigma"))?),
        _ => {
            let path = Path::new(&selector);
            if path.is_dir() {
                yara = Some(load_yara(path)?);
                sigma = Some(load_sigma(path)?);
            } else if low.ends_with(".yar") || low.ends_with(".yara") {
                yara = Some(load_yara(path)?);
            } else {
                sigma = Some(load_sigma(path)?);
            }
        }
    }
    if !args.json {
        let yc = yara.as_ref().map(|y| y.count()).unwrap_or(0);
        let sc = sigma.as_ref().map(|s| s.count()).unwrap_or(0);
        println!("  loaded {yc} yara rules and {sc} sigma rules for scanning");
    }
    Ok((yara, sigma))
}

fn load_yara(path: &Path) -> anyhow::Result<Arc<canopy_rules::YaraSet>> {
    let (set, _) = canopy_rules::YaraSet::load(path)?;
    Ok(Arc::new(set))
}

fn load_sigma(path: &Path) -> anyhow::Result<Arc<canopy_rules::SigmaSet>> {
    let (set, _) = canopy_rules::SigmaSet::load(path)?;
    Ok(Arc::new(set))
}

fn run_detection(
    runtime: &Runtime,
    service: &str,
    peer: Option<SocketAddr>,
    bytes: Option<&[u8]>,
    text: Option<&str>,
) {
    if let (Some(yara), Some(bytes)) = (runtime.yara.as_ref(), bytes) {
        if !yara.is_empty() {
            for hit in yara.scan(bytes) {
                let mut event =
                    Event::new(EventKind::Detection, service, format!("yara {}", hit.rule))
                        .with("engine", "yara")
                        .with("rule", hit.rule.clone());
                if !hit.tags.is_empty() {
                    event = event.with("tags", hit.tags.join(","));
                }
                if let Some(peer) = peer {
                    event = event.peer(peer);
                }
                runtime.sink.emit(event);
            }
        }
    }
    if let Some(sigma) = runtime.sigma.as_ref() {
        if sigma.is_empty() {
            return;
        }
        let mut haystack = String::new();
        if let Some(text) = text {
            haystack.push_str(text);
            haystack.push(' ');
        }
        if let Some(bytes) = bytes {
            let take = bytes.len().min(8192);
            haystack.push_str(&String::from_utf8_lossy(&bytes[..take]));
        }
        if haystack.trim().is_empty() {
            return;
        }
        for hit in sigma.match_text(&haystack) {
            let mut event =
                Event::new(EventKind::Detection, service, format!("sigma {}", hit.title))
                    .with("engine", "sigma")
                    .with("rule", hit.title.clone());
            if let Some(peer) = peer {
                event = event.peer(peer);
            }
            runtime.sink.emit(event);
        }
    }
}

fn preflight_check(args: &Args, services: &ServiceSet) {
    let bind: Option<IpAddr> = args.bind.parse().ok();
    let _ = bind;
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    for service in services.iter() {
        if service == Service::Catchall {
            continue;
        }
        if service.is_udp() {
            udp.push(service.port());
        } else {
            tcp.push(service.port());
        }
    }
    for port in &args.extra_port {
        tcp.push(*port);
    }

    let conflicts = crate::preflight::find(&tcp, &udp);
    if conflicts.is_empty() {
        return;
    }
    crate::preflight::print(&conflicts);

    let kill = args.kill_conflicts || crate::preflight::prompt_yes();
    if !kill {
        eprintln!("leaving them alone, canopy will bind only the free ports");
        return;
    }
    let killed = crate::preflight::kill(&conflicts);
    eprintln!("killed {killed} process(es)");
    std::thread::sleep(Duration::from_millis(500));
}

fn build_config(args: &Args) -> anyhow::Result<Config> {
    let mut config = match args.config.as_ref() {
        Some(path) => Config::load(path).with_context(|| format!("reading {}", path.display()))?,
        None => Config::default(),
    };
    if let Some(path) = args.rules.as_ref() {
        if rules_as_scan(args).is_none() {
            let raw = std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?;
            config.rules = parse_rules(&raw)?;
        }
    }
    config.mode = match args.mode {
        ModeArg::Isolated => Mode::Isolated,
        ModeArg::Controlled => Mode::Controlled,
        ModeArg::Passthrough => Mode::Passthrough,
    };
    config.bind = args.bind.parse().context("parsing the bind address")?;
    config.answer_with = args.answer_with.parse().context("parsing the answer address")?;
    if !args.allow.is_empty() {
        config.allow = args.allow.clone();
    }
    if args.no_tls_intercept {
        config.tls_intercept = false;
    }
    if args.capture.is_some() {
        config.capture = args.capture.clone();
    }
    if args.dump.is_some() {
        config.dump = args.dump.clone();
    }
    if args.summary.is_some() {
        config.summary = args.summary.clone();
    }
    config.passthrough_acknowledged = args.i_understand_the_risk;
    config.validate()?;
    Ok(config)
}

fn parse_rules(raw: &str) -> anyhow::Result<RuleSet> {
    #[derive(serde::Deserialize)]
    struct Wrapper {
        #[serde(default)]
        rules: RuleSet,
    }
    let wrapper: Wrapper = toml::from_str(raw)?;
    Ok(wrapper.rules)
}

async fn serve(
    runtime: Arc<Runtime>,
    services: ServiceSet,
    extra_ports: Vec<u16>,
    stats_interval: u64,
) -> anyhow::Result<()> {
    let mut bound = 0usize;
    for service in services.iter() {
        if service == Service::Catchall {
            continue;
        }
        let addr = SocketAddr::new(runtime.config.bind, service.port());
        if service.is_udp() {
            match UdpSocket::bind(addr).await {
                Ok(socket) => {
                    emit_listening(&runtime, service, addr);
                    bound += 1;
                    tokio::spawn(udp_loop(socket, service, runtime.clone()));
                }
                Err(err) => emit_bind_error(&runtime, service, addr, err),
            }
            continue;
        }
        match TcpListener::bind(addr).await {
            Ok(listener) => {
                emit_listening(&runtime, service, addr);
                bound += 1;
                tokio::spawn(accept_loop(listener, service, runtime.clone()));
            }
            Err(err) => emit_bind_error(&runtime, service, addr, err),
        }
    }

    for port in extra_ports {
        let addr = SocketAddr::new(runtime.config.bind, port);
        match TcpListener::bind(addr).await {
            Ok(listener) => {
                emit_listening(&runtime, Service::Catchall, addr);
                bound += 1;
                tokio::spawn(accept_loop(listener, Service::Catchall, runtime.clone()));
            }
            Err(err) => emit_bind_error(&runtime, Service::Catchall, addr, err),
        }
    }

    if bound == 0 {
        return Err(anyhow!("no listener could be bound, try a higher port or more privileges"));
    }

    spawn_ticker(runtime.clone(), stats_interval);

    tokio::signal::ctrl_c().await?;
    shutdown(&runtime);
    Ok(())
}

fn shutdown(runtime: &Runtime) {
    let packets = runtime.capture.as_ref().map(|c| c.packets()).unwrap_or(0);
    let artifacts = runtime.dump.as_ref().map(|d| d.count()).unwrap_or(0);
    let snapshot = runtime.stats.snapshot(artifacts, packets);
    runtime.sink.emit(
        Event::new(EventKind::Listening, "canopy", "shutting down")
            .with("packets", packets)
            .with("artifacts", artifacts)
            .with("connections", snapshot.connections),
    );
    if let Some(path) = runtime.config.summary.as_ref() {
        if let Ok(json) = serde_json::to_string_pretty(&snapshot) {
            if std::fs::write(path, json).is_ok() {
                runtime.sink.emit(
                    Event::new(EventKind::Listening, "canopy", "summary written")
                        .with("path", path.to_string_lossy().to_string()),
                );
            }
        }
    }
    if runtime.human_output {
        print!("{}", term::summary_block(&snapshot, runtime.capture.is_some()));
    }
}

fn emit_listening(runtime: &Runtime, service: Service, addr: SocketAddr) {
    runtime.sink.emit(
        Event::new(EventKind::Listening, service.name(), format!("listening on {addr}"))
            .with("port", addr.port()),
    );
}

fn emit_bind_error(runtime: &Runtime, service: Service, addr: SocketAddr, err: std::io::Error) {
    runtime.sink.emit(
        Event::new(EventKind::Error, service.name(), format!("cannot bind {addr}: {err}"))
            .with("port", addr.port()),
    );
}

async fn udp_loop(socket: UdpSocket, service: Service, runtime: Arc<Runtime>) {
    let local = socket.local_addr().ok();
    let mut buffer = vec![0u8; 4096];
    loop {
        let Ok((read, peer)) = socket.recv_from(&mut buffer).await else { continue };
        let payload = &buffer[..read];
        if let (Some(capture), Some(local)) = (runtime.capture.as_ref(), local) {
            capture.record(peer, local, Transport::Udp, payload);
        }
        match service {
            Service::Dns => {
                let question = parse_question(payload);
                let host = question.as_ref().map(|q| q.name.clone()).unwrap_or_default();
                let qtype = question.as_ref().map(|q| q.qtype).unwrap_or(1);
                let local_answer = runtime.config.answers_locally(&host);
                let reply = answer_for(
                    &host,
                    qtype,
                    &runtime.config.rules,
                    runtime.config.answer_with,
                    local_answer,
                );
                runtime.sink.emit(
                    Event::new(
                        EventKind::DnsQuery,
                        "dns",
                        format!("{} query {host}", qtype_name(qtype)),
                    )
                    .peer(peer)
                    .with("host", host.clone())
                    .with("qtype", qtype_name(qtype))
                    .with("reply", format!("{reply:?}")),
                );
                run_detection(&runtime, "dns", Some(peer), None, Some(&host));
                if let Some(response) = build_response(payload, &reply, 60) {
                    let _ = socket.send_to(&response, peer).await;
                    if let (Some(capture), Some(local)) = (runtime.capture.as_ref(), local) {
                        capture.record(local, peer, Transport::Udp, &response);
                    }
                }
            }
            Service::Tftp => {
                let opcode = tftp_opcode(payload);
                runtime.sink.emit(
                    Event::new(EventKind::FileTransfer, "tftp", format!("{opcode:?}"))
                        .peer(peer)
                        .with("bytes_in", read as u64),
                );
                if let Some(dump) = runtime.dump.as_ref() {
                    let _ = dump.save("tftp", "request", payload);
                }
                let ack = [0u8, 4, 0, 0];
                let _ = socket.send_to(&ack, peer).await;
            }
            _ => {
                runtime.sink.emit(
                    Event::new(EventKind::RawPayload, service.name(), format!("{read} bytes"))
                        .peer(peer)
                        .with("bytes_in", read as u64),
                );
            }
        }
    }
}

async fn accept_loop(listener: TcpListener, service: Service, runtime: Arc<Runtime>) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else { continue };
        let runtime = runtime.clone();
        tokio::spawn(async move {
            if let Err(err) = handle(stream, peer, service, runtime.clone()).await {
                runtime
                    .sink
                    .emit(Event::new(EventKind::Error, service.name(), err.to_string()).peer(peer));
            }
        });
    }
}

async fn handle(
    stream: TcpStream,
    peer: SocketAddr,
    service: Service,
    runtime: Arc<Runtime>,
) -> anyhow::Result<()> {
    let local = stream.local_addr()?;
    runtime.sink.emit(
        Event::new(EventKind::Connection, service.name(), format!("connection from {peer}"))
            .peer(peer)
            .with("port", local.port()),
    );

    let detected = sniff_first(&stream).await.unwrap_or(service);

    if detected == Service::Https && runtime.config.tls_intercept {
        let config = SniResolver::server_config(runtime.authority.clone(), "canopy.local");
        let acceptor = TlsAcceptor::from(config);
        let tls = acceptor.accept(stream).await?;
        runtime
            .sink
            .emit(Event::new(EventKind::TlsHandshake, "https", "handshake completed").peer(peer));
        return dispatch(tls, peer, local, Service::Http, runtime).await;
    }

    dispatch(stream, peer, local, detected, runtime).await
}

async fn sniff_first(stream: &TcpStream) -> Option<Service> {
    let mut head = [0u8; 16];
    let peeked = tokio::time::timeout(PEEK_WAIT, stream.peek(&mut head)).await.ok()?.ok()?;
    canopy_proto::detect(&head[..peeked])
}

async fn dispatch<S>(
    stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    service: Service,
    runtime: Arc<Runtime>,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match service {
        Service::Http | Service::Https => serve_http(stream, peer, local, runtime).await,
        Service::Smtp => serve_smtp(stream, peer, local, runtime).await,
        Service::Ftp => serve_ftp(stream, peer, local, runtime).await,
        Service::Irc | Service::Imap | Service::Pop3 => {
            serve_line(stream, peer, local, service, runtime).await
        }
        _ => serve_raw(stream, peer, local, service, runtime).await,
    }
}

async fn serve_http<S>(
    mut stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    runtime: Arc<Runtime>,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        let mut payload = buffer[..read].to_vec();
        record(&runtime, peer, local, &payload);

        let Some(request) = parse_request_line(&payload) else {
            return Ok(());
        };

        let host = request.host.clone().unwrap_or_default();
        if !host.is_empty() && !runtime.config.answers_locally(&host) {
            runtime.sink.emit(
                Event::new(EventKind::Connection, "forward", format!("forwarding to {host}"))
                    .peer(peer)
                    .with("host", host.clone()),
            );
            forward(&mut stream, &host, local.port(), &payload, &runtime).await?;
            return Ok(());
        }

        if let Some(total) = request.content_length {
            let header_end = find_header_end(&payload).unwrap_or(payload.len());
            let want = header_end + total.min(MAX_BODY);
            while payload.len() < want {
                let mut more = vec![0u8; 16 * 1024];
                let n = match tokio::time::timeout(DATA_WAIT, stream.read(&mut more)).await {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => return Err(e.into()),
                };
                payload.extend_from_slice(&more[..n]);
                record(&runtime, peer, local, &more[..n]);
            }
            if let Some(body) = payload.get(header_end..) {
                if !body.is_empty() {
                    if let Some(dump) = runtime.dump.as_ref() {
                        if let Ok(saved) = dump.save("http", "body", body) {
                            runtime.sink.emit(
                                Event::new(EventKind::FileTransfer, "http", "upload saved")
                                    .peer(peer)
                                    .with("path", saved.path)
                                    .with("sha256", saved.sha256)
                                    .with("bytes_in", saved.bytes as u64)
                                    .payload(body),
                            );
                        }
                    }
                    run_detection(&runtime, "http", Some(peer), Some(body), None);
                }
            }
        }

        runtime.sink.emit(
            Event::new(
                EventKind::HttpRequest,
                "http",
                format!("{} {}", request.method, request.path),
            )
            .peer(peer)
            .with("host", host.clone())
            .with("user_agent", request.user_agent.clone().unwrap_or_default())
            .with("bytes_in", read as u64),
        );
        let request_text = format!(
            "{} {} {}",
            request.path,
            host,
            request.user_agent.clone().unwrap_or_default()
        );
        run_detection(&runtime, "http", Some(peer), None, Some(&request_text));

        let keep_alive = wants_keep_alive(&request);
        let out = render_response(&runtime.config.rules, &request.path, keep_alive);
        stream.write_all(&out).await?;
        stream.flush().await?;
        record(&runtime, local, peer, &out);
        if !keep_alive {
            return Ok(());
        }
    }
}

async fn serve_smtp<S>(
    mut stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    runtime: Arc<Runtime>,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let greeting = smtp_greeting("mail.local");
    stream.write_all(greeting.as_bytes()).await?;
    record(&runtime, local, peer, greeting.as_bytes());

    let mut lines = LineBuf::default();
    let mut buffer = vec![0u8; 16 * 1024];
    let mut in_data = false;
    let mut message: Vec<u8> = Vec::new();

    loop {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        record(&runtime, peer, local, &buffer[..read]);
        runtime.sink.emit(
            Event::new(EventKind::MailMessage, "smtp", format!("{read} bytes"))
                .peer(peer)
                .with("bytes_in", read as u64),
        );
        lines.push(&buffer[..read]);

        while let Some(line) = lines.next_line() {
            if in_data {
                if line == "." {
                    in_data = false;
                    save_upload(&runtime, "smtp", "message", &message, peer);
                    message.clear();
                    let reply = "250 2.0.0 queued\r\n";
                    stream.write_all(reply.as_bytes()).await?;
                    record(&runtime, local, peer, reply.as_bytes());
                } else {
                    let stripped = line.strip_prefix('.').unwrap_or(&line);
                    message.extend_from_slice(stripped.as_bytes());
                    message.push(b'\n');
                }
                continue;
            }
            if let Some(reply) = smtp_reply_for(&line) {
                stream.write_all(reply.as_bytes()).await?;
                record(&runtime, local, peer, reply.as_bytes());
            }
            if line.to_ascii_uppercase().starts_with("DATA") {
                in_data = true;
            }
            if line.to_ascii_uppercase().starts_with("QUIT") {
                return Ok(());
            }
        }
    }
}

async fn serve_ftp<S>(
    mut stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    runtime: Arc<Runtime>,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let greeting = ftp_greeting();
    stream.write_all(greeting.as_bytes()).await?;
    record(&runtime, local, peer, greeting.as_bytes());

    let mut lines = LineBuf::default();
    let mut buffer = vec![0u8; 8 * 1024];
    let mut pasv: Option<TcpListener> = None;

    loop {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        record(&runtime, peer, local, &buffer[..read]);
        lines.push(&buffer[..read]);

        while let Some(line) = lines.next_line() {
            let upper = line.trim_end().to_ascii_uppercase();
            runtime.sink.emit(
                Event::new(EventKind::FileTransfer, "ftp", line.trim_end().to_string())
                    .peer(peer)
                    .with("bytes_in", line.len() as u64),
            );

            if upper.starts_with("PASV") {
                match open_pasv(local.ip()).await {
                    Some((listener, reply)) => {
                        pasv = Some(listener);
                        stream.write_all(reply.as_bytes()).await?;
                        record(&runtime, local, peer, reply.as_bytes());
                    }
                    None => {
                        let reply = "425 cannot open data connection\r\n";
                        stream.write_all(reply.as_bytes()).await?;
                    }
                }
                continue;
            }

            if upper.starts_with("STOR") {
                let name =
                    line.trim_end().split_once(' ').map(|x| x.1).unwrap_or("upload").to_string();
                let open = "150 opening data connection\r\n";
                stream.write_all(open.as_bytes()).await?;
                record(&runtime, local, peer, open.as_bytes());
                if let Some(listener) = pasv.take() {
                    if let Some(data) = accept_data(&listener).await {
                        let bytes = read_all(data, &runtime, peer, local).await;
                        save_upload(&runtime, "ftp", "stor", &bytes, peer);
                        runtime.sink.emit(
                            Event::new(EventKind::FileTransfer, "ftp", format!("STOR {name}"))
                                .peer(peer)
                                .with("bytes_in", bytes.len() as u64),
                        );
                    }
                }
                let done = "226 transfer complete\r\n";
                stream.write_all(done.as_bytes()).await?;
                record(&runtime, local, peer, done.as_bytes());
                continue;
            }

            if upper.starts_with("RETR") {
                let open = "150 opening data connection\r\n";
                stream.write_all(open.as_bytes()).await?;
                if let Some(listener) = pasv.take() {
                    if let Some(mut data) = accept_data(&listener).await {
                        let payload = b"MZ\x90\x00 canopy fake payload\n";
                        let _ = data.write_all(payload).await;
                        record(&runtime, local, peer, payload);
                    }
                }
                let done = "226 transfer complete\r\n";
                stream.write_all(done.as_bytes()).await?;
                continue;
            }

            if upper.starts_with("QUIT") {
                let bye = "221 goodbye\r\n";
                stream.write_all(bye.as_bytes()).await?;
                record(&runtime, local, peer, bye.as_bytes());
                return Ok(());
            }

            if let Some(reply) = ftp_reply_for(&line) {
                stream.write_all(reply.as_bytes()).await?;
                record(&runtime, local, peer, reply.as_bytes());
            }
        }
    }
}

async fn serve_line<S>(
    mut stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    service: Service,
    runtime: Arc<Runtime>,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let greeting = match service {
        Service::Irc => Some(irc_greeting("guest", "irc.local")),
        Service::Imap => Some(imap_greeting().to_string()),
        Service::Pop3 => Some(pop3_greeting().to_string()),
        _ => None,
    };
    if let Some(greeting) = greeting {
        stream.write_all(greeting.as_bytes()).await?;
        record(&runtime, local, peer, greeting.as_bytes());
    }

    let mut lines = LineBuf::default();
    let mut buffer = vec![0u8; 8 * 1024];
    loop {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        record(&runtime, peer, local, &buffer[..read]);
        let kind = match service {
            Service::Irc => EventKind::IrcLine,
            _ => EventKind::MailMessage,
        };
        runtime.sink.emit(
            Event::new(kind, service.name(), format!("{read} bytes"))
                .peer(peer)
                .with("bytes_in", read as u64),
        );

        lines.push(&buffer[..read]);
        while let Some(line) = lines.next_line() {
            let reply = match service {
                Service::Irc => irc_reply_for(&line, "irc.local"),
                Service::Imap => imap_reply_for(&line),
                Service::Pop3 => pop3_reply_for(&line),
                _ => None,
            };
            if let Some(reply) = reply {
                stream.write_all(reply.as_bytes()).await?;
                record(&runtime, local, peer, reply.as_bytes());
            }
            if line.to_ascii_uppercase().starts_with("QUIT")
                || line.to_ascii_uppercase().contains("LOGOUT")
            {
                return Ok(());
            }
        }
    }
}

async fn serve_raw<S>(
    mut stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    service: Service,
    runtime: Arc<Runtime>,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Some(banner) = catchall_banner(local.port()) {
        stream.write_all(banner.as_bytes()).await?;
        record(&runtime, local, peer, banner.as_bytes());
    }
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        record(&runtime, peer, local, &buffer[..read]);
        if let Some(dump) = runtime.dump.as_ref() {
            let _ = dump.save(service.name(), "raw", &buffer[..read]);
        }
        run_detection(&runtime, service.name(), Some(peer), Some(&buffer[..read]), None);
        runtime.sink.emit(
            Event::new(
                EventKind::RawPayload,
                service.name(),
                format!("{read} bytes on port {}", local.port()),
            )
            .peer(peer)
            .with("bytes_in", read as u64)
            .payload(&buffer[..read]),
        );
    }
}

async fn forward<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    first: &[u8],
    runtime: &Runtime,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let target = if host.contains(':') { host.to_string() } else { format!("{host}:{port}") };
    let mut upstream = TcpStream::connect(&target).await?;
    upstream.write_all(first).await?;
    let (sent, received) = tokio::io::copy_bidirectional(stream, &mut upstream).await?;
    runtime.sink.emit(
        Event::new(EventKind::Connection, "forward", format!("closed {target}"))
            .with("bytes_out", sent)
            .with("bytes_in", received),
    );
    Ok(())
}

async fn open_pasv(ip: IpAddr) -> Option<(TcpListener, String)> {
    let IpAddr::V4(v4) = ip else {
        return None;
    };
    let listener = TcpListener::bind(SocketAddr::new(ip, 0)).await.ok()?;
    let port = listener.local_addr().ok()?.port();
    let octets = v4.octets();
    let reply = format!(
        "227 Entering Passive Mode ({},{},{},{},{},{})\r\n",
        octets[0],
        octets[1],
        octets[2],
        octets[3],
        port >> 8,
        port & 0xFF
    );
    Some((listener, reply))
}

async fn accept_data(listener: &TcpListener) -> Option<TcpStream> {
    tokio::time::timeout(DATA_WAIT, listener.accept()).await.ok()?.ok().map(|(s, _)| s)
}

async fn read_all(
    mut stream: TcpStream,
    runtime: &Runtime,
    peer: SocketAddr,
    local: SocketAddr,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        match tokio::time::timeout(DATA_WAIT, stream.read(&mut buffer)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                record(runtime, peer, local, &buffer[..n]);
                out.extend_from_slice(&buffer[..n]);
                if out.len() >= MAX_BODY {
                    break;
                }
            }
            Ok(Err(_)) => break,
        }
    }
    out
}

fn save_upload(runtime: &Runtime, service: &str, kind: &str, data: &[u8], peer: SocketAddr) {
    if data.is_empty() {
        return;
    }
    if let Some(dump) = runtime.dump.as_ref() {
        if let Ok(saved) = dump.save(service, kind, data) {
            runtime.sink.emit(
                Event::new(EventKind::FileTransfer, service, "upload saved")
                    .peer(peer)
                    .with("path", saved.path)
                    .with("sha256", saved.sha256)
                    .with("bytes_in", saved.bytes as u64)
                    .payload(data),
            );
        }
    }
    run_detection(runtime, service, Some(peer), Some(data), None);
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn record(runtime: &Runtime, from: SocketAddr, to: SocketAddr, payload: &[u8]) {
    if let Some(capture) = runtime.capture.as_ref() {
        capture.record(from, to, Transport::Tcp, payload);
    }
}

#[derive(Default)]
struct LineBuf {
    pending: Vec<u8>,
}

impl LineBuf {
    fn push(&mut self, data: &[u8]) {
        self.pending.extend_from_slice(data);
    }

    fn next_line(&mut self) -> Option<String> {
        let pos = self.pending.iter().position(|b| *b == b'\n')?;
        let line: Vec<u8> = self.pending.drain(..=pos).collect();
        Some(String::from_utf8_lossy(&line).trim_end_matches(['\r', '\n']).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use canopy_core::NullSink;
    use std::net::Ipv4Addr;

    fn runtime_for(config: Config) -> Arc<Runtime> {
        Arc::new(Runtime {
            config: Arc::new(config),
            sink: Arc::new(NullSink),
            capture: None,
            authority: Arc::new(Authority::generate("Canopy Test Root").unwrap()),
            dump: None,
            stats: Arc::new(Stats::new()),
            human_output: false,
            yara: None,
            sigma: None,
        })
    }

    #[test]
    fn rules_are_read_from_the_table() {
        let raw = "[[rules.http]]\npath = \"/gate.php\"\nbody = \"ok\"\n";
        let rules = parse_rules(raw).unwrap();
        assert_eq!(rules.http.len(), 1);
        assert_eq!(rules.http[0].path, "/gate.php");
    }

    #[test]
    fn line_buf_splits_on_newlines_and_keeps_remainder() {
        let mut buf = LineBuf::default();
        buf.push(b"USER a\r\nPASS b\r\nPAR");
        assert_eq!(buf.next_line().as_deref(), Some("USER a"));
        assert_eq!(buf.next_line().as_deref(), Some("PASS b"));
        assert_eq!(buf.next_line(), None);
        buf.push(b"T\r\n");
        assert_eq!(buf.next_line().as_deref(), Some("PART"));
    }

    #[tokio::test]
    async fn an_http_request_gets_a_rule_driven_response() {
        let runtime = runtime_for(Config::default());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            handle(stream, peer, Service::Http, runtime).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /anything HTTP/1.1\r\nHost: gate.example\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        server.await.unwrap();

        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.contains("Content-Length:"));
        assert!(text.contains("Connection: close"));
    }

    #[tokio::test]
    async fn a_post_body_is_dumped_to_disk() {
        let dir = std::env::temp_dir().join(format!("canopy-gw-dump-{}", std::process::id()));
        let mut config = Config::default();
        config.dump = Some(dir.clone());
        let dump = Arc::new(Dump::new(&dir).unwrap());
        let runtime = Arc::new(Runtime {
            config: Arc::new(config),
            sink: Arc::new(NullSink),
            capture: None,
            authority: Arc::new(Authority::generate("t").unwrap()),
            dump: Some(dump.clone()),
            stats: Arc::new(Stats::new()),
            human_output: false,
            yara: None,
            sigma: None,
        });
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let _ = handle(stream, peer, Service::Http, runtime).await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let body = "id=0001&stage=exfil";
        let req = format!(
            "POST /gate.php HTTP/1.1\r\nHost: gate.example\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(dump.count(), 1);
        let saved: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).collect();
        let found = saved.iter().any(|e| std::fs::read(e.path()).unwrap() == body.as_bytes());
        assert!(found, "post body not found on disk");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn an_ftp_upload_travels_over_the_data_channel() {
        let dir = std::env::temp_dir().join(format!("canopy-ftp-dump-{}", std::process::id()));
        let mut config = Config::default();
        config.dump = Some(dir.clone());
        let dump = Arc::new(Dump::new(&dir).unwrap());
        let runtime = Arc::new(Runtime {
            config: Arc::new(config),
            sink: Arc::new(NullSink),
            capture: None,
            authority: Arc::new(Authority::generate("t").unwrap()),
            dump: Some(dump.clone()),
            stats: Arc::new(Stats::new()),
            human_output: false,
            yara: None,
            sigma: None,
        });
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let _ = handle(stream, peer, Service::Ftp, runtime).await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 256];
        client.read(&mut buf).await.unwrap(); // greeting
        client.write_all(b"USER a\r\n").await.unwrap();
        client.read(&mut buf).await.unwrap();
        client.write_all(b"PASV\r\n").await.unwrap();
        let n = client.read(&mut buf).await.unwrap();
        let reply = String::from_utf8_lossy(&buf[..n]).to_string();
        let data_port =
            parse_pasv_port(&reply).unwrap_or_else(|| panic!("pasv reply was: {reply:?}"));
        client.write_all(b"STOR loot.bin\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut data = TcpStream::connect((Ipv4Addr::LOCALHOST, data_port)).await.unwrap();
        data.write_all(b"stolen-secret-bytes").await.unwrap();
        drop(data);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(dump.count(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    fn parse_pasv_port(reply: &str) -> Option<u16> {
        let start = reply.find('(')?;
        let end = reply.find(')')?;
        let nums: Vec<u16> =
            reply[start + 1..end].split(',').filter_map(|p| p.trim().parse().ok()).collect();
        if nums.len() == 6 {
            Some((nums[4] << 8) | nums[5])
        } else {
            None
        }
    }

    #[tokio::test]
    async fn an_smtp_message_is_captured() {
        let dir = std::env::temp_dir().join(format!("canopy-smtp-dump-{}", std::process::id()));
        let mut config = Config::default();
        config.dump = Some(dir.clone());
        let dump = Arc::new(Dump::new(&dir).unwrap());
        let runtime = Arc::new(Runtime {
            config: Arc::new(config),
            sink: Arc::new(NullSink),
            capture: None,
            authority: Arc::new(Authority::generate("t").unwrap()),
            dump: Some(dump.clone()),
            stats: Arc::new(Stats::new()),
            human_output: false,
            yara: None,
            sigma: None,
        });
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let _ = handle(stream, peer, Service::Smtp, runtime).await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 256];
        client.read(&mut buf).await.unwrap();
        for line in ["EHLO x\r\n", "MAIL FROM:<a@b>\r\n", "RCPT TO:<c@d>\r\n", "DATA\r\n"] {
            client.write_all(line.as_bytes()).await.unwrap();
            let _ = client.read(&mut buf).await.unwrap();
        }
        client.write_all(b"Subject: hi\r\n\r\nexfiltrated body\r\n.\r\nQUIT\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(dump.count(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn a_dns_query_is_answered_with_the_gateway_address() {
        let config =
            Config { answer_with: IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1)), ..Default::default() };
        let runtime = runtime_for(config);
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(udp_loop(socket, Service::Dns, runtime));

        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut query = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["gate", "example"] {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&[0, 1, 0, 1]);
        client.send_to(&query, addr).await.unwrap();

        let mut buffer = [0u8; 512];
        let read = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let response = &buffer[..read];
        assert_eq!(&response[0..2], &[0xAB, 0xCD]);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
        assert_eq!(&response[read - 4..], &[10, 66, 0, 1]);
    }
}
