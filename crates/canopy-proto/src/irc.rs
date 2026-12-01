pub fn irc_greeting(nick: &str, server: &str) -> String {
    format!(
        ":{server} 001 {nick} :welcome\r\n:{server} 002 {nick} :your host is {server}\r\n:{server} 376 {nick} :end of motd\r\n"
    )
}

pub fn irc_reply_for(line: &str, server: &str) -> Option<String> {
    let trimmed = line.trim_end();
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("PING") {
        let token = trimmed.split_once(' ').map(|(_, rest)| rest).unwrap_or("");
        return Some(format!("PONG {server} {token}\r\n"));
    }
    if upper.starts_with("JOIN") {
        let channel = trimmed.split_once(' ').map(|(_, rest)| rest).unwrap_or("#chan");
        return Some(format!(":{server} 332 bot {channel} :topic\r\n"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_greeting_carries_the_numeric_replies() {
        let greeting = irc_greeting("bot0001", "irc.local");
        assert!(greeting.contains(" 001 bot0001 "));
        assert!(greeting.contains(" 376 "));
    }

    #[test]
    fn ping_is_answered_with_the_token() {
        assert_eq!(irc_reply_for("PING :1234", "irc.local").unwrap(), "PONG irc.local :1234\r\n");
    }
}
