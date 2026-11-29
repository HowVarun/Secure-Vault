import csv
import os
import shutil
import socket
import statistics
import sys
import threading
import time
from tqdm import tqdm
from zeroconf import ServiceBrowser, ServiceInfo, ServiceListener, Zeroconf

PORT = 50505
NUM_FILES = 1000
FILE_SIZE = 1024*1024# 1 KB
SERVICE_TYPE = "_rawbench._tcp.local."


def get_local_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except Exception:
        return socket.gethostbyname(socket.gethostname())
    finally:
        s.close()


def print_stats(label: str, times_ms: list, wall_s: float):
    s = sorted(times_ms)
    p95 = s[int(0.95 * len(s))]
    p99 = s[int(0.99 * len(s))]
    std = statistics.stdev(times_ms) if len(times_ms) > 1 else 0.0
    print(f"\n================ {label} ================")
    print(f"Wall-Clock Time : {wall_s:.3f} s")
    print(f"Throughput      : {len(times_ms) / wall_s:.2f} files/s")
    print(f"Mean            : {statistics.mean(times_ms):.3f} ms/file")
    print(f"Median (P50)    : {statistics.median(times_ms):.3f} ms/file")
    print(f"StdDev          : {std:.3f} ms")
    print(f"Min / Max       : {min(times_ms):.3f} ms / {max(times_ms):.3f} ms")
    print(f"P95 / P99       : {p95:.3f} ms / {p99:.3f} ms")


def recv_exact(conn: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Socket closed early.")
        buf.extend(chunk)
    return bytes(buf)


def run_server():
    out_dir = "raw_received"
    os.makedirs(out_dir, exist_ok=True)
    local_ip = get_local_ip()

    zc = Zeroconf()
    info = ServiceInfo(
        SERVICE_TYPE,
        f"RawBenchServer.{SERVICE_TYPE}",
        addresses=[socket.inet_aton(local_ip)],
        port=PORT,
    )
    zc.register_service(info)
    print(f"[*] Broadcasting via Zeroconf on {local_ip}:{PORT}...")

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.bind(("0.0.0.0", PORT))
            s.listen(1)
            conn, addr = s.accept()
            print(f"[+] Connected by {addr[0]}:{addr[1]}")

            with conn:
                for i in tqdm(range(1, NUM_FILES + 1), desc="Receiving Raw", unit="file"):
                    size = int.from_bytes(recv_exact(conn, 4), "big")
                    data = recv_exact(conn, size)
                    file_path = os.path.join(out_dir, f"file_{i:05d}.bin")
                    with open(file_path, "wb") as f:
                        f.write(data)
                    conn.sendall(b"\x01")  # ACK
    finally:
        zc.unregister_service(info)
        zc.close()
        shutil.rmtree(out_dir, ignore_errors=True)
        print("[+] Done. Cleaned up raw_received/.")


class BenchListener(ServiceListener):
    def __init__(self):
        self.found = threading.Event()
        self.host = None
        self.port = None

    def add_service(self, zc: Zeroconf, type_: str, name: str):
        info = zc.get_service_info(type_, name)
        if info and info.parsed_addresses():
            self.host = info.parsed_addresses()[0]
            self.port = info.port
            self.found.set()

    def update_service(self, zc: Zeroconf, type_: str, name: str):
        pass

    def remove_service(self, zc: Zeroconf, type_: str, name: str):
        pass


def run_client():
    print("[*] Scanning LAN via Zeroconf for RawBenchServer...")
    zc = Zeroconf()
    listener = BenchListener()
    ServiceBrowser(zc, SERVICE_TYPE, listener)

    if not listener.found.wait(timeout=10):
        zc.close()
        print("[-] Server not found within 10 seconds.")
        sys.exit(1)

    host, port = listener.host, listener.port
    zc.close()

    payload = os.urandom(FILE_SIZE)
    header = FILE_SIZE.to_bytes(4, "big")
    packet = header + payload
    times_ms = []

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.connect((host, port))
        print(f"[+] Discovered and connected to {host}:{port}. Sending {NUM_FILES} x 1 KB raw files...")

        t_start = time.perf_counter()
        for _ in tqdm(range(1, NUM_FILES + 1), desc="Sending Raw", unit="file"):
            t0 = time.perf_counter()
            s.sendall(packet)
            recv_exact(s, 1)  # wait for ACK
            times_ms.append((time.perf_counter() - t0) * 1000.0)
        wall_s = time.perf_counter() - t_start

    csv_name = f"raw_sync_{NUM_FILES}files.csv"
    with open(csv_name, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["file_index", "raw_ms"])
        for idx, ms in enumerate(times_ms, 1):
            w.writerow([idx, f"{ms:.4f}"])

    print_stats("RAW TCP 1 KB TRANSFER", times_ms, wall_s)
    print(f"[+] Saved per-file data to {csv_name}")


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in ("server", "client"):
        print("Usage:")
        print("  Laptop B (Receiver): python bench_raw.py server")
        print("  Laptop A (Sender)  : python bench_raw.py client")
        sys.exit(1)

    if sys.argv[1] == "server":
        run_server()
    else:
        run_client()