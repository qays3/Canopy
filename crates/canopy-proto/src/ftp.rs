pub fn ftp_greeting() -> &'static str {
    "220 service ready\r\n"
}

pub fn ftp_reply_for(line: &str) -> Option<String> {
    let upper = line.trim_end().to_ascii_uppercase();
    let reply = if upper.starts_with("USER") {
        "331 password required\r\n"
    } else if upper.starts_with("PASS") {
        "230 logged in\r\n"
    } else if upper.starts_with("SYST") {
        "215 UNIX Type: L8\r\n"
    } else if upper.starts_with("TYPE") {
        "200 type set\r\n"
    } else if upper.starts_with("PASV") {
        "227 entering passive mode (10,66,0,1,200,0)\r\n"
    } else if upper.starts_with("STOR") || upper.starts_with("RETR") {
        "150 opening data connection\r\n"
    } else if upper.starts_with("QUIT") {
        "221 goodbye\r\n"
    } else {
        return None;
    };
    Some(reply.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_is_always_accepted() {
        assert!(ftp_reply_for("USER anonymous").unwrap().starts_with("331"));
        assert!(ftp_reply_for("PASS x").unwrap().starts_with("230"));
    }

    #[test]
    fn uploads_get_a_data_connection_reply() {
        assert!(ftp_reply_for("STOR loot.zip").unwrap().starts_with("150"));
    }
}
