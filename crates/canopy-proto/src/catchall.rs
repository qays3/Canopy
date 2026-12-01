pub fn catchall_banner(port: u16) -> Option<&'static str> {
    Some(match port {
        22 => "SSH-2.0-OpenSSH_9.6\r\n",
        23 => "\r\nlogin: ",
        110 => "+OK pop3 ready\r\n",
        143 => "* OK imap ready\r\n",
        587 => "220 submission ready\r\n",
        3306 => "\x4a\x00\x00\x00\x0a8.0.36\x00",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_ports_get_a_plausible_banner() {
        assert!(catchall_banner(22).unwrap().starts_with("SSH-2.0"));
        assert!(catchall_banner(110).unwrap().starts_with("+OK"));
    }

    #[test]
    fn unknown_ports_stay_silent_until_the_sample_speaks() {
        assert!(catchall_banner(49152).is_none());
    }
}
