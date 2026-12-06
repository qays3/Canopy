import smtplib
import sys

def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    try:
        server = smtplib.SMTP(host, 25, timeout=5)
    except OSError as exc:
        print(f"smtp  no answer on {host}:25 ({exc})")
        return
    server.ehlo("lab01")
    server.sendmail(
        "analyst@lab.local",
        "inbox@test.local",
        "Subject: canopy test\r\n\r\nThis is a test message for the canopy mail handler.\r\n",
    )
    server.quit()
    print(f"smtp  message delivered to {host}:25")

if __name__ == "__main__":
    main()
