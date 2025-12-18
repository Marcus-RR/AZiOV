import socket
import threading
import time
from collections import defaultdict

PORTS = [2222, 8080, 8443, 2323]
WHITELIST = ["127.0.0.1"]
LOG_FILE = "honeypot.log"
SCAN_THRESHOLD = 3      # количество портов
TIME_WINDOW = 5         # секунд

connections = defaultdict(list)

def log(message):
    with open(LOG_FILE, "a") as f:
        f.write(f"{time.ctime()} {message}\n")

def detect_scan(ip):
    now = time.time()
    connections[ip] = [t for t in connections[ip] if now - t < TIME_WINDOW]
    if len(connections[ip]) >= SCAN_THRESHOLD:
        log(f"[SCAN DETECTED] Possible port scan from {ip}")

def handler(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("0.0.0.0", port))
    sock.listen(5)

    while True:
        conn, addr = sock.accept()
        ip = addr[0]
        log(f"Connection from {ip} to port {port}")
        connections[ip].append(time.time())
        detect_scan(ip)
        conn.close()

def main():
    for port in PORTS:
        t = threading.Thread(target=handler, args=(port,), daemon=True)
        t.start()

    log("Honeypot started")
    print("Honeypot is running...")
    while True:
        time.sleep(1)

if __name__ == "__main__":
    main()
