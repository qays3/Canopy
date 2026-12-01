use crate::args::{Args, ModeArg};
use anyhow::{anyhow, Context};
use canopy_capture::{Capture, Transport};
use canopy_core::{
    Config, Event, EventKind, EventSink, FnSink, Mode, RuleSet, Service, ServiceSet,
};
use canopy_proto::{
    answer_for, build_response, catchall_banner, ftp_greeting, ftp_reply_for, imap_greeting,
    imap_reply_for, irc_greeting, irc_reply_for, parse_query_name, parse_request_line,
    pop3_greeting, pop3_reply_for, render_response, smtp_greeting, smtp_reply_for, tftp_opcode,
};
use canopy_tls::{Authority, SniResolver};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;

const PEEK_WAIT: std::time::Duration = std::time::Duration::from_millis(400);

pub struct Runtime {
    pub config: Arc<Config>,
    pub sink: Arc<dyn EventSink>,
    pub capture: Option<Arc<Capture>>,
    pub authority: Arc<Authority>,
}

pub fn start(args: Args) -> anyhow::Result<ExitCode> {
    let config = build_config(&args)?;
    let services = if args.services.is_empty() {
        ServiceSet::new(config.services.clone())
    } else {
        ServiceSet::parse_list(&args.services).map_err(|name| anyhow!("unknown service: {name}"))?
    };
    let json = args.json;
    let sink: Arc<dyn EventSink> = Arc::new(FnSink(move |event: Event| {
        if json {
            if let Ok(line) = serde_json::to_string(&event) {
                println!("{line}");
            }
        } else {
            tracing::info!(service = %event.service, kind = ?event.kind, "{}", event.summary);
        }
    }));
    let capture = match config.capture.as_ref() {
        Some(path) => Some(Arc::new(Capture::create(path)?)),
        None => None,
    };
    let runtime = Runtime {
        config: Arc::new(config),
        sink,
        capture,
        authority: Arc::new(Authority::generate("Canopy Root")?),
    };

    let tokio_runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    tokio_runtime.block_on(serve(Arc::new(runtime), services, args.extra_port.clone()))?;
    Ok(ExitCode::SUCCESS)
}

fn build_config(args: &Args) -> anyhow::Result<Config> {
    let mut config = match args.config.as_ref() {
        Some(path) => Config::load(path).with_context(|| format!("reading {}", path.display()))?,
        None => Config::default(),
    };
    if let Some(path) = args.rules.as_ref() {
        let raw =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        config.rules = parse_rules(&raw)?;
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

    tokio::signal::ctrl_c().await?;
    let packets = runtime.capture.as_ref().map(|c| c.packets()).unwrap_or(0);
    runtime
        .sink
        .emit(Event::new(EventKind::Listening, "canopy", "shutting down").with("packets", packets));
    Ok(())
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
                let host = parse_query_name(payload).unwrap_or_default();
                let local_answer = runtime.config.answers_locally(&host);
                let reply = answer_for(
                    &host,
                    &runtime.config.rules,
                    runtime.config.answer_with,
                    local_answer,
                );
                runtime.sink.emit(
                    Event::new(EventKind::DnsQuery, "dns", format!("query {host}"))
                        .peer(peer)
                        .with("host", host.clone())
                        .with("reply", format!("{reply:?}")),
                );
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
                        .with("bytes_in", read),
                );
                let ack = [0u8, 4, 0, 0];
                let _ = socket.send_to(&ack, peer).await;
            }
            _ => {
                runtime.sink.emit(
                    Event::new(EventKind::RawPayload, service.name(), format!("{read} bytes"))
                        .peer(peer)
                        .with("bytes_in", read),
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
        return speak(tls, peer, local, Service::Http, runtime).await;
    }

    speak(stream, peer, local, detected, runtime).await
}

async fn sniff_first(stream: &TcpStream) -> Option<Service> {
    let mut head = [0u8; 16];
    let peeked = tokio::time::timeout(PEEK_WAIT, stream.peek(&mut head)).await.ok()?.ok()?;
    canopy_proto::detect(&head[..peeked])
}

async fn speak<S>(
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
        Service::Smtp => Some(smtp_greeting("mail.local")),
        Service::Ftp => Some(ftp_greeting().to_string()),
        Service::Irc => Some(irc_greeting("guest", "irc.local")),
        Service::Imap => Some(imap_greeting().to_string()),
        Service::Pop3 => Some(pop3_greeting().to_string()),
        Service::Catchall => catchall_banner(local.port()).map(|banner| banner.to_string()),
        _ => None,
    };
    if let Some(greeting) = greeting {
        stream.write_all(greeting.as_bytes()).await?;
        record(&runtime, local, peer, greeting.as_bytes());
    }

    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        let payload = &buffer[..read];
        record(&runtime, peer, local, payload);

        let mut out: Vec<u8> = Vec::new();
        let mut close = false;

        match service {
            Service::Http | Service::Https => {
                if let Some(request) = parse_request_line(payload) {
                    let host = request.host.clone().unwrap_or_default();
                    if !host.is_empty() && !runtime.config.answers_locally(&host) {
                        runtime.sink.emit(
                            Event::new(
                                EventKind::Connection,
                                "forward",
                                format!("forwarding to {host}"),
                            )
                            .peer(peer)
                            .with("host", host.clone()),
                        );
                        forward(&mut stream, &host, local.port(), payload, &runtime).await?;
                        return Ok(());
                    }
                    runtime.sink.emit(
                        Event::new(
                            EventKind::HttpRequest,
                            "http",
                            format!("{} {}", request.method, request.path),
                        )
                        .peer(peer)
                        .with("host", request.host.clone().unwrap_or_default())
                        .with("user_agent", request.user_agent.clone().unwrap_or_default())
                        .with("bytes_in", read),
                    );
                    out = render_response(&runtime.config.rules, &request.path);
                }
                close = true;
            }
            Service::Smtp | Service::Ftp | Service::Irc | Service::Imap | Service::Pop3 => {
                let text = String::from_utf8_lossy(payload).to_string();
                for line in text.lines() {
                    let reply = match service {
                        Service::Smtp => smtp_reply_for(line),
                        Service::Ftp => ftp_reply_for(line),
                        Service::Irc => irc_reply_for(line, "irc.local"),
                        Service::Imap => imap_reply_for(line),
                        Service::Pop3 => pop3_reply_for(line),
                        _ => None,
                    };
                    if let Some(reply) = reply {
                        out.extend_from_slice(reply.as_bytes());
                    }
                    if line.to_ascii_uppercase().starts_with("QUIT") {
                        close = true;
                    }
                }
                let kind = match service {
                    Service::Smtp | Service::Imap | Service::Pop3 => EventKind::MailMessage,
                    Service::Ftp => EventKind::FileTransfer,
                    _ => EventKind::IrcLine,
                };
                runtime.sink.emit(
                    Event::new(kind, service.name(), format!("{read} bytes"))
                        .peer(peer)
                        .with("bytes_in", read),
                );
            }
            _ => {
                runtime.sink.emit(
                    Event::new(
                        EventKind::RawPayload,
                        service.name(),
                        format!("{read} bytes on port {}", local.port()),
                    )
                    .peer(peer)
                    .with("bytes_in", read),
                );
            }
        }

        if !out.is_empty() {
            stream.write_all(&out).await?;
            stream.flush().await?;
            record(&runtime, local, peer, &out);
        }
        if close {
            return Ok(());
        }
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

fn record(runtime: &Runtime, from: SocketAddr, to: SocketAddr, payload: &[u8]) {
    if let Some(capture) = runtime.capture.as_ref() {
        capture.record(from, to, Transport::Tcp, payload);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use canopy_core::NullSink;
    use std::net::{IpAddr, Ipv4Addr};

    fn runtime_for(config: Config) -> Arc<Runtime> {
        Arc::new(Runtime {
            config: Arc::new(config),
            sink: Arc::new(NullSink),
            capture: None,
            authority: Arc::new(Authority::generate("Canopy Test Root").unwrap()),
        })
    }

    #[test]
    fn rules_are_read_from_the_table() {
        let raw = "[[rules.http]]\npath = \"/gate.php\"\nbody = \"ok\"\n";
        let rules = parse_rules(raw).unwrap();
        assert_eq!(rules.http.len(), 1);
        assert_eq!(rules.http[0].path, "/gate.php");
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
        client.write_all(b"GET /anything HTTP/1.1\r\nHost: gate.example\r\n\r\n").await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        server.await.unwrap();

        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.contains("Content-Length:"));
    }

    #[tokio::test]
    async fn an_smtp_session_is_greeted_and_answered() {
        let runtime = runtime_for(Config::default());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let _ = handle(stream, peer, Service::Smtp, runtime).await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut greeting = [0u8; 64];
        let read = client.read(&mut greeting).await.unwrap();
        assert!(String::from_utf8_lossy(&greeting[..read]).starts_with("220 "));
        client.write_all(b"EHLO victim\r\nQUIT\r\n").await.unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        server.await.unwrap();
        let text = String::from_utf8_lossy(&rest);
        assert!(text.contains("250-"));
        assert!(text.contains("221 "));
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
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(5), client.recv(&mut buffer))
                .await
                .unwrap()
                .unwrap();
        let response = &buffer[..read];
        assert_eq!(&response[0..2], &[0xAB, 0xCD]);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
        assert_eq!(&response[read - 4..], &[10, 66, 0, 1]);
    }
}
