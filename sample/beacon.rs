use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

fn main() {
    let mut args = std::env::args().skip(1);
    let host = args.next().unwrap_or_else(|| "gate.example".to_string());

    match resolve(&host) {
        Some(address) => println!("dns      {host} resolves to {address}"),
        None => {
            println!("dns      {host} did not resolve, is canopy answering on port 53");
            return;
        }
    }

    http_get(&host, "/");
    http_post(&host, "/gate.php", "id=0001&stage=hello");
    http_get(&host, "/update/payload.exe");
    smtp(&host);
    ftp(&host);
    irc(&host);
}

fn resolve(host: &str) -> Option<String> {
    let target = format!("{host}:80");
    target.to_socket_addrs().ok()?.next().map(|address| address.ip().to_string())
}

fn connect(host: &str, port: u16) -> Option<TcpStream> {
    let address = format!("{host}:{port}").to_socket_addrs().ok()?.next()?;
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(3)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    Some(stream)
}

fn http_get(host: &str, path: &str) {
    let Some(mut stream) = connect(host, 80) else {
        println!("http     no answer on port 80");
        return;
    };
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: canopy-beacon/1.0\r\nConnection: close\r\n\r\n");
    if stream.write_all(request.as_bytes()).is_err() {
        return;
    }
    let mut body = Vec::new();
    let _ = stream.read_to_end(&mut body);
    println!("http     GET {path} answered {} bytes, {}", body.len(), first_line(&body));
}

fn http_post(host: &str, path: &str, body: &str) {
    let Some(mut stream) = connect(host, 80) else {
        println!("http     no answer on port 80");
        return;
    };
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: canopy-beacon/1.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return;
    }
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    println!("http     POST {path} answered {} bytes, {}", answer.len(), first_line(&answer));
}

fn smtp(host: &str) {
    let Some(stream) = connect(host, 25) else {
        println!("smtp     no answer on port 25");
        return;
    };
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    let greeting = read_line(&mut reader);
    println!("smtp     greeting {}", greeting.trim_end());
    for line in [
        "EHLO beacon\r\n",
        "MAIL FROM:<beacon@local>\r\n",
        "RCPT TO:<drop@gate.example>\r\n",
        "DATA\r\n",
        "Subject: hello\r\n\r\nbody\r\n.\r\n",
        "QUIT\r\n",
    ] {
        if writer.write_all(line.as_bytes()).is_err() {
            return;
        }
    }
    let mut rest = String::new();
    let _ = reader.read_to_string(&mut rest);
    println!("smtp     {} reply lines", rest.lines().count());
}

fn ftp(host: &str) {
    let Some(stream) = connect(host, 21) else {
        println!("ftp      no answer on port 21");
        return;
    };
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    println!("ftp      greeting {}", read_line(&mut reader).trim_end());
    for line in ["USER anonymous\r\n", "PASS beacon@local\r\n", "STOR loot.bin\r\n", "QUIT\r\n"] {
        if writer.write_all(line.as_bytes()).is_err() {
            return;
        }
    }
    let mut rest = String::new();
    let _ = reader.read_to_string(&mut rest);
    println!("ftp      {} reply lines", rest.lines().count());
}

fn irc(host: &str) {
    let Some(stream) = connect(host, 6667) else {
        println!("irc      no answer on port 6667");
        return;
    };
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    println!("irc      greeting {}", read_line(&mut reader).trim_end());
    for line in ["NICK beacon0001\r\n", "JOIN #drop\r\n", "PING :1234\r\n"] {
        if writer.write_all(line.as_bytes()).is_err() {
            return;
        }
    }
    let mut rest = String::new();
    let _ = reader.read_to_string(&mut rest);
    println!("irc      {} reply lines", rest.lines().count());
}

fn read_line(reader: &mut BufReader<TcpStream>) -> String {
    let mut line = String::new();
    let _ = reader.read_line(&mut line);
    line
}

fn first_line(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).lines().next().unwrap_or_default().to_string()
}
