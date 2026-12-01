pub fn imap_greeting() -> &'static str {
    "* OK [CAPABILITY IMAP4rev1 LOGIN] ready\r\n"
}

pub fn imap_reply_for(line: &str) -> Option<String> {
    let trimmed = line.trim_end();
    let (tag, rest) = trimmed.split_once(' ')?;
    let upper = rest.to_ascii_uppercase();
    let reply = if upper.starts_with("CAPABILITY") {
        format!("* CAPABILITY IMAP4rev1 LOGIN\r\n{tag} OK done\r\n")
    } else if upper.starts_with("LOGIN") {
        format!("{tag} OK logged in\r\n")
    } else if upper.starts_with("SELECT") {
        format!("* 0 EXISTS\r\n* 0 RECENT\r\n{tag} OK selected\r\n")
    } else if upper.starts_with("LIST") {
        format!("* LIST () \"/\" INBOX\r\n{tag} OK done\r\n")
    } else if upper.starts_with("LOGOUT") {
        format!("* BYE\r\n{tag} OK logout\r\n")
    } else {
        format!("{tag} OK done\r\n")
    };
    Some(reply)
}

pub fn pop3_greeting() -> &'static str {
    "+OK pop3 ready\r\n"
}

pub fn pop3_reply_for(line: &str) -> Option<String> {
    let upper = line.trim_end().to_ascii_uppercase();
    let reply = if upper.starts_with("USER") || upper.starts_with("PASS") {
        "+OK accepted\r\n"
    } else if upper.starts_with("STAT") {
        "+OK 0 0\r\n"
    } else if upper.starts_with("LIST") {
        "+OK 0 messages\r\n.\r\n"
    } else if upper.starts_with("QUIT") {
        "+OK bye\r\n"
    } else {
        return None;
    };
    Some(reply.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imap_keeps_the_tag_of_the_command() {
        assert_eq!(imap_reply_for("a001 LOGIN user pass").unwrap(), "a001 OK logged in\r\n");
        assert!(imap_reply_for("a002 SELECT INBOX").unwrap().contains("* 0 EXISTS"));
    }

    #[test]
    fn imap_needs_a_tag() {
        assert!(imap_reply_for("LOGIN").is_none());
    }

    #[test]
    fn pop3_accepts_any_login() {
        assert!(pop3_reply_for("USER bot").unwrap().starts_with("+OK"));
        assert!(pop3_reply_for("WHAT").is_none());
    }
}
