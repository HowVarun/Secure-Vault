"""Raw TCP baseline for the SecureVault sync benchmark.

Sends N files at each size of a sweep (default 500 files at 8 KB, 32 KB, ...,
128 MB) over a bare TCP socket: no encryption, no vault, nothing on the wire
but a 4 byte length prefix per file and a 1 byte ACK back. The receiver writes
every file to disk before it ACKs, and the sender times each file from the
first byte sent to the ACK. These numbers are the ceiling that bench_app.py
(the real encrypted vault sync) is measured against.

    Laptop B (receiver):  python apps/bench_raw.py server
    Laptop A (sender):    python apps/bench_raw.py client [--files 500] [--sizes 8K,32K,128K]

The client finds the server with Zeroconf (_rawbench._tcp.local.), or pass
--host to skip discovery. Results go to bench_results/raw_<timestamp>/.

Protocol (one connection for the whole sweep):
    client -> server   plan: "RAWB", version, step count, then (size, count) per step
    server -> client   1 byte status (0x01 ready, or 0x00 + reason)
    per file           client sends 4 byte length + payload, server replies 0x01
    per step           server deletes the step's files, then sends 0x02
"""
import argparse
import csv
import os
import shutil
import socket
import statistics
import struct
import sys
import threading
import time
from datetime import datetime

from tqdm import tqdm
from zeroconf import ServiceBrowser, ServiceInfo, ServiceListener, Zeroconf

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS_DIR = os.path.join(ROOT, "bench_results")
RECEIVE_DIR = os.path.join(RESULTS_DIR, "_raw_received")

PORT = 50505
SERVICE_TYPE = "_rawbench._tcp.local."
DEFAULT_FILES = 500
DEFAULT_SIZES = "8K,32K,128K,512K,2M,8M,32M,128M"   # x4 steps, straddling the vault's 2 MB chunk

SOCK_BUF = 4 * 1024 * 1024       # the same buffers SecureNetworkTransport uses
IO_BLOCK = 4 * 1024 * 1024       # receiver: socket -> disk in blocks of this size
DISK_MARGIN = 512 * 1024 * 1024  # free space the receiver always leaves alone

MAGIC = b"RAWB"
VERSION = 2
READY, REFUSED = b"\x01", b"\x00"
ACK = 0x01
STEP_DONE = 0x02
WRITE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)


# ---------------------------------------------------------------- helpers
_UNITS = {"": 1, "B": 1, "K": 1024, "KB": 1024, "KIB": 1024,
          "M": 1024 ** 2, "MB": 1024 ** 2, "MIB": 1024 ** 2,
          "G": 1024 ** 3, "GB": 1024 ** 3, "GIB": 1024 ** 3}


def parse_size(text: str) -> int:
    """'8K', '2MB', '512KiB', '4096' -> bytes (binary units)."""
    t = text.strip().upper()
    number = t.rstrip("KMGIB")
    return int(float(number) * _UNITS[t[len(number):]])


def size_label(n: int) -> str:
    for unit, scale in (("GB", 1024 ** 3), ("MB", 1024 ** 2), ("KB", 1024)):
        if n >= scale and n % scale == 0:
            return f"{n // scale}{unit}"
    return f"{n}B"


def human_bytes(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024


def configure_socket(sock: socket.socket):
    """Nagle off and 4 MB buffers, exactly as SecureNetworkTransport configures
    its sockets, so raw and vault numbers differ only by the vault's work.
    Call before connect()/listen() so the receive window can scale."""
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCK_BUF)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCK_BUF)


def get_local_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except Exception:
        return socket.gethostbyname(socket.gethostname())
    finally:
        s.close()


def recv_exact_into(conn: socket.socket, view: memoryview):
    """Fills `view` completely, straight from the kernel buffer: no per-chunk
    bytes objects, no concatenation."""
    got, want = 0, len(view)
    while got < want:
        n = conn.recv_into(view[got:], want - got)
        if n == 0:
            raise ConnectionError("peer closed the connection")
        got += n


def recv_exact(conn: socket.socket, n: int) -> bytes:
    buf = bytearray(n)
    recv_exact_into(conn, memoryview(buf))
    return bytes(buf)


def write_all(fd: int, view: memoryview):
    while len(view):
        view = view[os.write(fd, view):]


def percentile(sorted_values: list, q: float) -> float:
    return sorted_values[min(int(q * len(sorted_values)), len(sorted_values) - 1)]


def step_stats(times_ms: list, wall_s: float, size: int) -> dict:
    s = sorted(times_ms)
    return {
        "files": len(times_ms),
        "wall_s": wall_s,
        "files_per_s": len(times_ms) / wall_s if wall_s else 0.0,
        "mib_per_s": len(times_ms) * size / (1024 ** 2) / wall_s if wall_s else 0.0,
        "mean_ms": statistics.mean(times_ms),
        "median_ms": statistics.median(times_ms),
        "stdev_ms": statistics.stdev(times_ms) if len(times_ms) > 1 else 0.0,
        "min_ms": s[0],
        "max_ms": s[-1],
        "p95_ms": percentile(s, 0.95),
        "p99_ms": percentile(s, 0.99),
    }


def print_stats(label: str, st: dict):
    print(f"\n================ {label} ================")
    print(f"Wall-Clock Time : {st['wall_s']:.3f} s")
    print(f"Throughput      : {st['files_per_s']:.2f} files/s  |  {st['mib_per_s']:.2f} MiB/s")
    print(f"Mean            : {st['mean_ms']:.3f} ms/file")
    print(f"Median (P50)    : {st['median_ms']:.3f} ms/file")
    print(f"StdDev          : {st['stdev_ms']:.3f} ms")
    print(f"Min / Max       : {st['min_ms']:.3f} ms / {st['max_ms']:.3f} ms")
    print(f"P95 / P99       : {st['p95_ms']:.3f} ms / {st['p99_ms']:.3f} ms")


# ---------------------------------------------------------------- server
def receive_to_file(conn: socket.socket, block: memoryview, size: int, path: str):
    """Streams one file from the socket to disk through a fixed buffer, so a
    128 MB file costs 4 MB of RAM, and is written with raw os.write calls
    (no second userspace buffer)."""
    fd = os.open(path, WRITE_FLAGS, 0o644)
    try:
        remaining = size
        capacity = len(block)
        while remaining:
            view = block[:remaining if remaining < capacity else capacity]
            recv_exact_into(conn, view)
            write_all(fd, view)
            remaining -= len(view)
    finally:
        os.close(fd)


def refuse(conn: socket.socket, reason: str):
    print(f"[-] Refusing the plan: {reason}")
    msg = reason.encode()
    conn.sendall(REFUSED + struct.pack(">H", len(msg)) + msg)


def serve_plan(conn: socket.socket, force_rolling: bool):
    magic, version, n_steps = struct.unpack(">4sBH", recv_exact(conn, 7))
    if magic != MAGIC or version != VERSION:
        refuse(conn, f"protocol mismatch (got {magic!r} v{version}, expected {MAGIC!r} v{VERSION}): "
                     f"run the same bench_raw.py on both laptops")
        return
    steps = [struct.unpack(">QI", recv_exact(conn, 12)) for _ in range(n_steps)]

    free = shutil.disk_usage(RECEIVE_DIR).free
    largest_file = max(size for size, _ in steps)
    if free < largest_file + DISK_MARGIN:
        refuse(conn, f"only {human_bytes(free)} free on the receiver, cannot hold even one "
                     f"{size_label(largest_file)} file")
        return
    # A step's files are kept until the step ends (then deleted). A step that
    # would not fit runs "rolling": each file is deleted right after its ACK.
    rolling = [force_rolling or size * count + DISK_MARGIN > free for size, count in steps]

    print(f"[+] Plan: {n_steps} steps, {sum(c for _, c in steps)} files, "
          f"{human_bytes(sum(s * c for s, c in steps))} in total. {human_bytes(free)} free.")
    for (size, count), roll in zip(steps, rolling):
        if roll and not force_rolling:
            print(f"    [!] {size_label(size)} x {count} = {human_bytes(size * count)} does not fit: "
                  f"files are deleted as they arrive for this step")
    conn.sendall(READY)

    block = memoryview(bytearray(IO_BLOCK))
    header = memoryview(bytearray(4))
    for idx, ((size, count), roll) in enumerate(zip(steps, rolling), 1):
        step_dir = os.path.join(RECEIVE_DIR, f"step{idx:02d}_{size_label(size)}")
        os.makedirs(step_dir, exist_ok=True)
        t0 = time.perf_counter()
        for k in tqdm(range(1, count + 1), desc=f"Step {idx}/{n_steps} {size_label(size):>6}",
                      unit="file", mininterval=0.25):
            recv_exact_into(conn, header)
            length = int.from_bytes(header, "big")
            if length != size:
                raise ValueError(f"step {idx}: file {k} is {length} bytes, the plan said {size}")
            path = os.path.join(step_dir, f"file_{k:05d}.bin")
            receive_to_file(conn, block, length, path)
            conn.sendall(b"\x01")
            if roll:
                os.remove(path)
        wall = time.perf_counter() - t0
        shutil.rmtree(step_dir, ignore_errors=True)   # never carry a step's data into the next
        conn.sendall(bytes([STEP_DONE]))
        print(f"    step {idx}: {count} x {size_label(size)} in {wall:.2f} s "
              f"({count * size / (1024 ** 2) / wall:.2f} MiB/s received and written)")


def run_server(args):
    shutil.rmtree(RECEIVE_DIR, ignore_errors=True)    # data left behind by an earlier run
    os.makedirs(RECEIVE_DIR, exist_ok=True)
    local_ip = get_local_ip()

    zc = Zeroconf()
    info = ServiceInfo(
        SERVICE_TYPE,
        f"RawBenchServer.{SERVICE_TYPE}",
        addresses=[socket.inet_aton(local_ip)],
        port=args.port,
    )
    zc.register_service(info)
    print(f"[*] Broadcasting via Zeroconf on {local_ip}:{args.port}. Waiting for the client...")

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            configure_socket(s)        # accepted sockets inherit these
            s.bind(("0.0.0.0", args.port))
            s.listen(1)
            conn, addr = s.accept()
            print(f"[+] Connected by {addr[0]}:{addr[1]}")
            with conn:
                configure_socket(conn)
                serve_plan(conn, args.rolling)
    except KeyboardInterrupt:
        print("\n[!] Stopped by user.")
    finally:
        zc.unregister_service(info)
        zc.close()
        shutil.rmtree(RECEIVE_DIR, ignore_errors=True)
        print(f"[+] Done. Cleaned up {RECEIVE_DIR}.")


# ---------------------------------------------------------------- client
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
        self.add_service(zc, type_, name)

    def remove_service(self, zc: Zeroconf, type_: str, name: str):
        pass


def discover(timeout: float = 10.0):
    print("[*] Scanning LAN via Zeroconf for RawBenchServer...")
    zc = Zeroconf()
    try:
        listener = BenchListener()
        ServiceBrowser(zc, SERVICE_TYPE, listener)
        if not listener.found.wait(timeout=timeout):
            return None, None
        return listener.host, listener.port
    finally:
        zc.close()


SUMMARY_FIELDS = ["step", "size_bytes", "size", "files", "wall_s", "files_per_s", "mib_per_s",
                  "mean_ms", "median_ms", "stdev_ms", "min_ms", "max_ms", "p95_ms", "p99_ms"]


def run_client(args):
    sizes = [parse_size(x) for x in args.sizes.split(",") if x.strip()]
    count = args.files
    total = sum(sizes) * count
    print(f"[*] Plan: {count} files at each of {', '.join(size_label(s) for s in sizes)}")
    print(f"    {count * len(sizes)} files, {human_bytes(total)} over the wire.")
    if not args.yes and input("    Proceed? (y/n): ").strip().lower() != "y":
        return

    host, port = (args.host, args.port) if args.host else discover()
    if not host:
        print("[-] Server not found within 10 seconds (or pass --host).")
        sys.exit(1)

    run_dir = os.path.join(RESULTS_DIR, f"raw_{datetime.now():%Y%m%d_%H%M%S}")
    os.makedirs(run_dir, exist_ok=True)
    summary_path = os.path.join(run_dir, "summary.csv")
    with open(summary_path, "w", newline="") as f:
        csv.writer(f).writerow(SUMMARY_FIELDS)

    rows = []
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        configure_socket(s)
        s.connect((host, port))
        print(f"[+] Connected to {host}:{port}")

        plan = struct.pack(">4sBH", MAGIC, VERSION, len(sizes))
        plan += b"".join(struct.pack(">QI", size, count) for size in sizes)
        s.sendall(plan)
        if recv_exact(s, 1) != READY:
            reason_len = struct.unpack(">H", recv_exact(s, 2))[0]
            print(f"[-] Server refused: {recv_exact(s, reason_len).decode(errors='replace')}")
            sys.exit(1)

        reply = bytearray(1)
        reply_view = memoryview(reply)
        perf_ns = time.perf_counter_ns
        for idx, size in enumerate(sizes, 1):
            label = size_label(size)
            # One prebuilt packet per step: one sendall per file, no per-file
            # header concatenation or allocation inside the timed loop.
            packet = size.to_bytes(4, "big") + os.urandom(size)
            times_ms = [0.0] * count

            t_start = perf_ns()
            for k in tqdm(range(count), desc=f"Step {idx}/{len(sizes)} {label:>6}",
                          unit="file", mininterval=0.25):
                t0 = perf_ns()
                s.sendall(packet)
                recv_exact_into(s, reply_view)
                times_ms[k] = (perf_ns() - t0) / 1e6
                if reply[0] != ACK:
                    raise ConnectionError(f"bad ACK {reply[0]:#x} for file {k + 1}")
            wall_s = (perf_ns() - t_start) / 1e9
            del packet

            recv_exact_into(s, reply_view)    # server has deleted the step's files
            if reply[0] != STEP_DONE:
                raise ConnectionError(f"expected end of step, got {reply[0]:#x}")

            st = step_stats(times_ms, wall_s, size)
            with open(os.path.join(run_dir, f"raw_step{idx:02d}_{label}_x{count}.csv"), "w", newline="") as f:
                w = csv.writer(f)
                w.writerow(["file_index", "raw_ms"])
                w.writerows((i, f"{ms:.4f}") for i, ms in enumerate(times_ms, 1))
            row = {"step": idx, "size_bytes": size, "size": label, **st}
            rows.append(row)
            with open(summary_path, "a", newline="") as f:      # written per step: survives an abort
                csv.writer(f).writerow([row[k] if not isinstance(row[k], float) else f"{row[k]:.4f}"
                                        for k in SUMMARY_FIELDS])
            print_stats(f"RAW TCP {label} x {count}", st)

    print("\n" + "=" * 92)
    print(f"{'size':>7} {'files':>6} {'wall s':>9} {'files/s':>10} {'MiB/s':>9} "
          f"{'mean ms':>9} {'p50 ms':>9} {'p95 ms':>9} {'p99 ms':>9}")
    for r in rows:
        print(f"{r['size']:>7} {r['files']:>6} {r['wall_s']:>9.2f} {r['files_per_s']:>10.1f} "
              f"{r['mib_per_s']:>9.2f} {r['mean_ms']:>9.3f} {r['median_ms']:>9.3f} "
              f"{r['p95_ms']:>9.3f} {r['p99_ms']:>9.3f}")
    print("=" * 92)
    print(f"[+] Results saved to {run_dir}")


def main():
    parser = argparse.ArgumentParser(description="Raw TCP baseline for the SecureVault sync benchmark.")
    sub = parser.add_subparsers(dest="role", required=True)

    srv = sub.add_parser("server", help="Laptop B: receive and write the files")
    srv.add_argument("--port", type=int, default=PORT)
    srv.add_argument("--rolling", action="store_true",
                     help="delete every file right after its ACK (for small disks)")

    cli = sub.add_parser("client", help="Laptop A: send the files and time them")
    cli.add_argument("--files", type=int, default=DEFAULT_FILES, help="files per size step")
    cli.add_argument("--sizes", default=DEFAULT_SIZES, help="comma separated sizes, e.g. 8K,1M,128M")
    cli.add_argument("--host", help="server IP (skips Zeroconf discovery)")
    cli.add_argument("--port", type=int, default=PORT)
    cli.add_argument("--yes", action="store_true", help="do not ask for confirmation")

    args = parser.parse_args()
    if args.role == "server":
        run_server(args)
    else:
        run_client(args)


if __name__ == "__main__":
    main()
