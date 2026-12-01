use canopy_core::{HttpRule, RuleSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestLine {
    pub method: String,
    pub path: String,
    pub version: String,
    pub host: Option<String>,
    pub user_agent: Option<String>,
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
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else { continue };
        match name.trim().to_ascii_lowercase().as_str() {
            "host" => host = Some(value.trim().to_string()),
            "user-agent" => user_agent = Some(value.trim().to_string()),
            _ => {}
        }
    }
    Some(HttpRequestLine { method, path, version, host, user_agent })
}

pub fn render_response(rules: &RuleSet, path: &str) -> Vec<u8> {
    let fallback = HttpRule {
        path: "/".into(),
        status: 200,
        content_type: "text/html; charset=utf-8".into(),
        body: "<html><body>ok</body></html>".into(),
        body_file: None,
    };
    let rule = rules.http_for(path).unwrap_or(&fallback);
    let body = rule.body.as_bytes();
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        rule.status,
        reason(rule.status),
        rule.content_type,
        body.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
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
        let out = render_response(&RuleSet::default(), "/anything");
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Length: 28\r\n"));
    }

    #[test]
    fn garbage_is_not_parsed_as_a_request() {
        assert!(parse_request_line(&[0xFF, 0xFE]).is_none());
    }
}
