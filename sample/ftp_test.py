import ftplib
import io
import sys

def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    try:
        ftp = ftplib.FTP()
        ftp.connect(host, 21, timeout=5)
    except OSError as exc:
        print(f"ftp   no answer on {host}:21 ({exc})")
        return
    ftp.login("anonymous", "analyst@lab.local")
    payload = io.BytesIO(b"canopy ftp test payload\n")
    ftp.storbinary("STOR upload.bin", payload)
    print(f"ftp   stored upload.bin on {host}:21")
    ftp.quit()

if __name__ == "__main__":
    main()
