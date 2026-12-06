use canopy_core::{HttpRule, RuleSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestLine {
    pub method: String,
    pub path: String,
    pub version: String,
    pub host: Option<String>,
    pub user_agent: Option<String>,
    pub connection: Option<String>,
    pub content_length: Option<usize>,
}

pub fn parse_request_line(raw: &[u8]) -> Option<HttpRequestLine> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let version = parts.next().unwrap_or("HTTP/1.0").to_string();
    let mut host = None;
    let mut user_agent = None;
    let mut connection = None;
    let mut content_length = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else { continue };
        match name.trim().to_ascii_lowercase().as_str() {
            "host" => host = Some(value.trim().to_string()),
            "user-agent" => user_agent = Some(value.trim().to_string()),
            "connection" => connection = Some(value.trim().to_string()),
            "content-length" => content_length = value.trim().parse().ok(),
            _ => {}
        }
    }
    Some(HttpRequestLine { method, path, version, host, user_agent, connection, content_length })
}

pub fn wants_keep_alive(request: &HttpRequestLine) -> bool {
    match request.connection.as_deref() {
        Some(value) if value.eq_ignore_ascii_case("close") => false,
        Some(value) if value.eq_ignore_ascii_case("keep-alive") => true,
        _ => request.version.trim() != "HTTP/1.0",
    }
}

pub fn render_response(rules: &RuleSet, path: &str, keep_alive: bool) -> Vec<u8> {
    let fallback = HttpRule {
        path: "/".into(),
        status: 200,
        content_type: "text/html; charset=utf-8".into(),
        body: "<html><body>ok</body></html>".into(),
        body_file: None,
    };
    let rule = rules.http_for(path).unwrap_or(&fallback);
    let body = body_bytes(rule);
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
        rule.status,
        reason(rule.status),
        rule.content_type,
        body.len(),
        if keep_alive { "keep-alive" } else { "close" }
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(&body);
    out
}

fn body_bytes(rule: &HttpRule) -> Vec<u8> {
    match rule.body_file.as_deref() {
        Some(path) => std::fs::read(path).unwrap_or_else(|_| rule.body.as_bytes().to_vec()),
        None => rule.body.as_bytes().to_vec(),
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_line_and_headers_are_parsed() {
        let raw =
            b"POST /gate.php HTTP/1.1\r\nHost: evil.example\r\nUser-Agent: Mozilla/4.0\r\n\r\nbody";
        let parsed = parse_request_line(raw).unwrap();
        assert_eq!(parsed.method, "POST");
        assert_eq!(parsed.path, "/gate.php");
        assert_eq!(parsed.host.as_deref(), Some("evil.example"));
        assert_eq!(parsed.user_agent.as_deref(), Some("Mozilla/4.0"));
    }

    #[test]
    fn the_default_response_is_well_formed() {
        let out = render_response(&RuleSet::default(), "/anything", false);
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Length: 28\r\n"));
        assert!(text.contains("Connection: close\r\n"));
    }

    #[test]
    fn keep_alive_follows_the_version_and_the_header() {
        let one_one = parse_request_line(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        assert!(wants_keep_alive(&one_one));
        let one_zero = parse_request_line(b"GET / HTTP/1.0\r\n\r\n").unwrap();
        assert!(!wants_keep_alive(&one_zero));
        let asked_close =
            parse_request_line(b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n").unwrap();
        assert!(!wants_keep_alive(&asked_close));
        let asked_open =
            parse_request_line(b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n").unwrap();
        assert!(wants_keep_alive(&asked_open));
    }

    #[test]
    fn a_body_file_is_served_when_it_exists() {
        let path = std::env::temp_dir().join("canopy-body-test.bin");
        std::fs::write(&path, b"MZ\x90\x00payload").unwrap();
        let rules = RuleSet {
            dns: Vec::new(),
            http: vec![HttpRule {
                path: "/update".into(),
                status: 200,
                content_type: "application/octet-stream".into(),
                body: "fallback".into(),
                body_file: Some(path.to_string_lossy().to_string()),
            }],
        };
        let out = render_response(&rules, "/update/payload.exe", false);
        assert!(out.ends_with(b"MZ\x90\x00payload"));
        assert!(String::from_utf8_lossy(&out).contains("Content-Length: 11"));
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn a_missing_body_file_falls_back_to_the_inline_body() {
        let rules = RuleSet {
            dns: Vec::new(),
            http: vec![HttpRule {
                path: "/x".into(),
                status: 200,
                content_type: "text/plain".into(),
                body: "inline".into(),
                body_file: Some("/no/such/file".into()),
            }],
        };
        let out = render_response(&rules, "/x", false);
        assert!(out.ends_with(b"inline"));
    }

    #[test]
    fn garbage_is_not_parsed_as_a_request() {
        assert!(parse_request_line(&[0xFF, 0xFE]).is_none());
    }
}
