import socket
import struct
import sys

QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}

def build_query(name, qtype):
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    question = b""
    for label in name.split("."):
        question += bytes([len(label)]) + label.encode()
    question += b"\x00" + struct.pack(">HH", qtype, 1)
    return header + question

def query(server, name, qtype):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3)
    try:
        sock.sendto(build_query(name, QTYPES[qtype]), (server, 53))
        data, _ = sock.recvfrom(512)
    except OSError as exc:
        return f"no answer ({exc})"
    finally:
        sock.close()
    answers = struct.unpack(">H", data[6:8])[0]
    rcode = data[3] & 0x0F
    if rcode == 3:
        return "NXDOMAIN"
    if answers == 0:
        return "no record"
    tail = data[-4:]
    return ".".join(str(b) for b in tail) if qtype in ("A",) else f"{answers} record(s)"

def main():
    server = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    name = sys.argv[2] if len(sys.argv) > 2 else "test.local"
    for qtype in ("A", "AAAA", "CNAME", "MX", "TXT"):
        print(f"dns   {qtype:<5} {name}  ->  {query(server, name, qtype)}")

if __name__ == "__main__":
    main()
