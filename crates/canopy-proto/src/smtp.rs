pub fn smtp_greeting(hostname: &str) -> String {
    format!("220 {hostname} ESMTP ready\r\n")
}

pub fn smtp_reply_for(line: &str) -> Option<String> {
    let upper = line.trim_end().to_ascii_uppercase();
    let reply = if upper.starts_with("EHLO") {
        "250-mail\r\n250 SIZE 52428800\r\n"
    } else if upper.starts_with("HELO") {
        "250 mail\r\n"
    } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
        "250 2.1.0 ok\r\n"
    } else if upper.starts_with("DATA") {
        "354 end with a single dot\r\n"
    } else if upper == "." {
        "250 2.0.0 queued\r\n"
    } else if upper.starts_with("QUIT") {
        "221 2.0.0 bye\r\n"
    } else if upper.starts_with("RSET") || upper.starts_with("NOOP") {
        "250 2.0.0 ok\r\n"
    } else {
        return None;
    };
    Some(reply.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_walks_through_the_usual_replies() {
        assert!(smtp_greeting("mail.local").starts_with("220 "));
        assert!(smtp_reply_for("EHLO victim").unwrap().starts_with("250-"));
        assert_eq!(smtp_reply_for("DATA").unwrap(), "354 end with a single dot\r\n");
        assert_eq!(smtp_reply_for(".").unwrap(), "250 2.0.0 queued\r\n");
        assert!(smtp_reply_for("QUIT").unwrap().starts_with("221 "));
    }

    #[test]
    fn unknown_verbs_are_left_to_the_caller() {
        assert!(smtp_reply_for("WHAT").is_none());
    }
}
