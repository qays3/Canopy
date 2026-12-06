import socket
import sys
import urllib.request

def resolve(host):
    try:
        return socket.gethostbyname(host)
    except OSError:
        return None

def fetch(url, data=None):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "canopy-test/1.0"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, resp.read()

def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "test.local"
    base = f"http://{host}"
    address = resolve(host)
    if address is None:
        print(f"dns   {host} did not resolve, is canopy answering on port 53")
        return
    print(f"dns   {host} -> {address}")

    status, body = fetch(f"{base}/")
    print(f"http  GET /  ->  {status}  {len(body)} bytes")

    status, body = fetch(f"{base}/status", data=b"host=lab01&state=ok")
    print(f"http  POST /status  ->  {status}  {len(body)} bytes")

    status, body = fetch(f"{base}/files/sample.bin")
    print(f"http  GET /files/sample.bin  ->  {status}  {len(body)} bytes")

if __name__ == "__main__":
    main()
