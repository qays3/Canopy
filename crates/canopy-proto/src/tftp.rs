#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TftpOpcode {
    ReadRequest,
    WriteRequest,
    Data,
    Ack,
    Error,
}

pub fn tftp_opcode(packet: &[u8]) -> Option<TftpOpcode> {
    let code = u16::from_be_bytes([*packet.first()?, *packet.get(1)?]);
    Some(match code {
        1 => TftpOpcode::ReadRequest,
        2 => TftpOpcode::WriteRequest,
        3 => TftpOpcode::Data,
        4 => TftpOpcode::Ack,
        5 => TftpOpcode::Error,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opcodes_are_decoded() {
        assert_eq!(tftp_opcode(&[0, 2, b'x']), Some(TftpOpcode::WriteRequest));
        assert_eq!(tftp_opcode(&[0, 9]), None);
        assert_eq!(tftp_opcode(&[0]), None);
    }
}
