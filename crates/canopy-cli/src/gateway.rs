use crate::args::{Args, ModeArg};
use anyhow::{anyhow, Context};
use canopy_core::{
    Config, Event, EventKind, EventSink, FnSink, Mode, RuleSet, Service, ServiceSet,
};
use canopy_proto::{
    catchall_banner, ftp_greeting, ftp_reply_for, irc_greeting, parse_request_line,
    render_response, smtp_greeting, smtp_reply_for,
};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    runtime.block_on(serve(Arc::new(config), services, args.extra_port.clone(), sink))?;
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
        config.rules = toml_rules(&raw)?;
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
    config.capture = args.capture.clone();
    config.passthrough_acknowledged = args.i_understand_the_risk;
    config.validate()?;
    Ok(config)
}

fn toml_rules(raw: &str) -> anyhow::Result<RuleSet> {
    let parsed: RuleSet = toml_from(raw)?;
    Ok(parsed)
}

fn toml_from(raw: &str) -> anyhow::Result<RuleSet> {
    let value: RuleSet = toml::from_str(raw)?;
    Ok(value)
}

async fn serve(
    config: Arc<Config>,
    services: ServiceSet,
    extra_ports: Vec<u16>,
    sink: Arc<dyn EventSink>,
) -> anyhow::Result<()> {
    let mut handles = Vec::new();
    for service in services.iter() {
        if service.is_udp() || service == Service::Catchall {
            continue;
        }
        let addr = SocketAddr::new(config.bind, service.port());
        let listener = match TcpListener::bind(addr).await {
            Ok(listener) => listener,
            Err(err) => {
                sink.emit(
                    Event::new(
                        EventKind::Error,
                        service.name(),
                        format!("cannot bind {addr}: {err}"),
                    )
                    .with("port", service.port()),
                );
                continue;
            }
        };
        sink.emit(Event::new(EventKind::Listening, service.name(), format!("listening on {addr}")));
        handles.push(tokio::spawn(accept_loop(listener, service, config.clone(), sink.clone())));
    }

    for port in extra_ports {
        let addr = SocketAddr::new(config.bind, port);
        let Ok(listener) = TcpListener::bind(addr).await else { continue };
        sink.emit(Event::new(EventKind::Listening, "catchall", format!("listening on {addr}")));
        handles.push(tokio::spawn(accept_loop(
            listener,
            Service::Catchall,
            config.clone(),
            sink.clone(),
        )));
    }

    if handles.is_empty() {
        return Err(anyhow!("no listener could be bound"));
    }
    tokio::signal::ctrl_c().await?;
    Ok(())
}

async fn accept_loop(
    listener: TcpListener,
    service: Service,
    config: Arc<Config>,
    sink: Arc<dyn EventSink>,
) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else { continue };
        let config = config.clone();
        let sink = sink.clone();
        tokio::spawn(async move {
            if let Err(err) = handle(stream, peer, service, config, sink.clone()).await {
                sink.emit(Event::new(EventKind::Error, service.name(), err.to_string()).peer(peer));
            }
        });
    }
}

pub async fn handle(
    mut stream: TcpStream,
    peer: SocketAddr,
    service: Service,
    config: Arc<Config>,
    sink: Arc<dyn EventSink>,
) -> anyhow::Result<()> {
    sink.emit(
        Event::new(EventKind::Connection, service.name(), format!("connection from {peer}"))
            .peer(peer),
    );
    let local_port = stream.local_addr().map(|addr| addr.port()).unwrap_or(0);

    match service {
        Service::Smtp => {
            stream.write_all(smtp_greeting("mail.local").as_bytes()).await?;
        }
        Service::Ftp => {
            stream.write_all(ftp_greeting().as_bytes()).await?;
        }
        Service::Irc => {
            stream.write_all(irc_greeting("guest", "irc.local").as_bytes()).await?;
        }
        Service::Catchall => {
            if let Some(banner) = catchall_banner(local_port) {
                stream.write_all(banner.as_bytes()).await?;
            }
        }
        _ => {}
    }

    let mut buffer = vec![0u8; 8192];
    let read = stream.read(&mut buffer).await?;
    if read == 0 {
        return Ok(());
    }
    let first = &buffer[..read];
    let detected = canopy_proto::detect(first).unwrap_or(service);

    match detected {
        Service::Http => {
            if let Some(request) = parse_request_line(first) {
                sink.emit(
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
                stream.write_all(&render_response(&config.rules, &request.path)).await?;
            }
        }
        Service::Smtp => {
            let text = String::from_utf8_lossy(first).to_string();
            for line in text.lines() {
                if let Some(reply) = smtp_reply_for(line) {
                    stream.write_all(reply.as_bytes()).await?;
                }
            }
            sink.emit(
                Event::new(EventKind::MailMessage, "smtp", "session data")
                    .peer(peer)
                    .with("bytes_in", read),
            );
        }
        Service::Ftp => {
            let text = String::from_utf8_lossy(first).to_string();
            for line in text.lines() {
                if let Some(reply) = ftp_reply_for(line) {
                    stream.write_all(reply.as_bytes()).await?;
                }
            }
            sink.emit(
                Event::new(EventKind::FileTransfer, "ftp", "command batch")
                    .peer(peer)
                    .with("bytes_in", read),
            );
        }
        _ => {
            sink.emit(
                Event::new(
                    EventKind::RawPayload,
                    service.name(),
                    format!("{read} bytes on port {local_port}"),
                )
                .peer(peer)
                .with("bytes_in", read),
            );
        }
    }
    stream.flush().await?;
    Ok(())
}
