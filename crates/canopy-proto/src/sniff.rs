use canopy_core::Service;

pub fn detect(first_bytes: &[u8]) -> Option<Service> {
    if first_bytes.len() < 3 {
        return None;
    }
    if first_bytes[0] == 0x16 && first_bytes[1] == 0x03 {
        return Some(Service::Https);
    }
    let text =
        String::from_utf8_lossy(&first_bytes[..first_bytes.len().min(16)]).to_ascii_uppercase();
    for verb in ["GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "] {
        if text.starts_with(verb) {
            return Some(Service::Http);
        }
    }
    if text.starts_with("EHLO") || text.starts_with("HELO") || text.starts_with("MAIL FROM") {
        return Some(Service::Smtp);
    }
    if text.starts_with("USER ") || text.starts_with("PASS ") {
        return Some(Service::Ftp);
    }
    if text.starts_with("NICK ") || text.starts_with("PRIVMSG") || text.starts_with("CAP ") {
        return Some(Service::Irc);
    }
    if text.starts_with("A001 ") || text.starts_with("A1 LOGIN") {
        return Some(Service::Imap);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_records_are_recognized() {
        assert_eq!(detect(&[0x16, 0x03, 0x01, 0x02, 0x00]), Some(Service::Https));
    }

    #[test]
    fn http_verbs_are_recognized_on_any_port() {
        assert_eq!(detect(b"POST /gate.php HTTP/1.1"), Some(Service::Http));
        assert_eq!(detect(b"get /x HTTP/1.0"), Some(Service::Http));
    }

    #[test]
    fn mail_and_chat_are_separated() {
        assert_eq!(detect(b"EHLO victim"), Some(Service::Smtp));
        assert_eq!(detect(b"NICK bot0001"), Some(Service::Irc));
    }

    #[test]
    fn unknown_payloads_fall_through() {
        assert_eq!(detect(&[0x00, 0x01, 0x02, 0x03]), None);
        assert_eq!(detect(b"ab"), None);
    }
}
