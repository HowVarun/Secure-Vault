"""SecureVault end-to-end benchmark: vault ingest + encrypted P2P sync, swept from 8 KB to 128 MB.

The same two measurements as before -- the sender's ingest time and storage
inflation, the receiver's arrival timing -- now run as a sweep over file
sizes (default 500 files at 8 KB, 32 KB, ..., 128 MB) through the optimized
paths: each step is ingested as ONE LOCAL_BATCH commit (or one LOCAL_INGEST
per file, to compare with the legacy path), synced with the checkpointed
network receive, then deleted and vacuumed on both laptops before the next
step, so no step inherits the previous one's data.

The sender drives every sync session itself and times it end to end. A
session returns only after the receiver has committed its last checkpoint,
so that time covers handshake, transfer, decryption checks and commits.
AutoSync stays OFF on both laptops for the whole benchmark, so no other
session can start in the middle of a measurement.

    Laptop A:  python apps/bench_app.py  -> 1 Create vault  -> 1 Pairing mode
    Laptop B:  python apps/bench_app.py  -> 3 Clone vault from peer
    Laptop B:  2 Receiver sweep   (start it first; it waits for data)
    Laptop A:  3 Sender sweep

Results go to bench_results/app_<timestamp>_<role>/.
"""
import os
import sys

# This app lives in apps/. Put the project root (which holds modules/ and
# Vaults/) on the import path and make it the working directory, so the app
# behaves exactly as it did at the root, whichever folder it is launched from.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
if not getattr(sys, "frozen", False):
    os.chdir(ROOT)

import csv
import math
import re
import shutil
import sqlite3
import statistics
import threading
import time
from datetime import datetime

from tqdm import tqdm

from modules.orchestrator import VaultManager
from modules.daemons import TaSkewer
from modules.network.network_worker import NetworkWorker
from modules.system import LocalOpcodes, TransferProgress
from modules.crypto_core import hashing

VAULTS_DIR = os.path.join(ROOT, "Vaults")
RESULTS_DIR = os.path.join(ROOT, "bench_results")
STAGE_DIR = os.path.join(RESULTS_DIR, "_stage")

DEFAULT_FILES = 500
DEFAULT_SIZES = "8K,32K,128K,512K,2M,8M,32M,128M"   # x4 steps, straddling the 2 MB chunk size
BENCH_ROOT = "/bench/"
STEP_RE = re.compile(r"^/bench/step(\d+)of(\d+)_(\w+?)_x(\d+)/$")
DISK_MARGIN = 512 * 1024 * 1024
POLL_S = 0.02
MAX_LINKS = 1000            # NTFS allows 1024 hard links per file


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


def mib_per_s(nbytes: int, seconds: float) -> float:
    return nbytes / (1024 ** 2) / seconds if seconds else 0.0


def print_stats(label: str, times_ms: list):
    if not times_ms:
        print(f"[!] No timing data recorded for {label}.")
        return
    s = sorted(times_ms)
    p95 = s[min(int(0.95 * len(s)), len(s) - 1)]
    std = statistics.stdev(times_ms) if len(times_ms) > 1 else 0.0
    print(f"\n--- {label} (N={len(times_ms)}) ---")
    print(f"Total  : {sum(times_ms) / 1000:.3f} s")
    print(f"Mean   : {statistics.mean(times_ms):.3f} ms/file")
    print(f"Median : {statistics.median(times_ms):.3f} ms/file")
    print(f"StdDev : {std:.3f} ms")
    print(f"P95    : {p95:.3f} ms")


class CsvLog:
    """A CSV written one row at a time, so an aborted sweep keeps every finished step."""

    def __init__(self, path: str, fields: list):
        self.path, self.fields = path, fields
        with open(path, "w", newline="") as f:
            csv.writer(f).writerow(fields)

    def add(self, row: dict):
        with open(self.path, "a", newline="") as f:
            csv.writer(f).writerow([f"{row[k]:.4f}" if isinstance(row.get(k), float) else row.get(k, "")
                                    for k in self.fields])


# ---------------------------------------------------------------- services
def start_vault_services(manager: VaultManager):
    """Progress tracker, TaSkewer and NetworkWorker. AutoSync is never started
    by the benchmark: the sender opens every session itself."""
    if not getattr(manager, 'progress', None):
        manager.progress = TransferProgress()
    if not getattr(manager, 'skewer', None):
        manager.skewer = TaSkewer(manager)
    if not getattr(manager, 'worker', None):
        manager.worker = NetworkWorker(vault_manager=manager)
    if not manager.worker.is_running:
        manager.worker.start()


def stop_vault_services(manager: VaultManager):
    for attr in ('sync_daemon', 'worker', 'skewer'):
        svc = getattr(manager, attr, None)
        if svc:
            try:
                svc.stop()
            except Exception:
                pass
            setattr(manager, attr, None)


def run_skewer(manager: VaultManager, opcode: bytes, **kwargs):
    """Every vault mutation goes through the skewer, the vault's only writer."""
    manager.skewer.push(opcode, **kwargs)
    manager.skewer.task_queue.join()


def vacuum(manager: VaultManager) -> float:
    t0 = time.perf_counter()
    run_skewer(manager, LocalOpcodes.VACUUM)
    return time.perf_counter() - t0


# ---------------------------------------------------------------- vault queries
def bench_counts(manager: VaultManager) -> dict:
    """{step folder: active file count} under /bench/. One aggregate query on
    its own cursor, under io_lock so it never reads half of a commit."""
    with manager.io_lock:
        rows = manager.vaultdb.db.execute(
            "SELECT parent_folder, COUNT(*) FROM files "
            "WHERE is_active = 1 AND parent_folder LIKE '/bench/%' GROUP BY parent_folder"
        ).fetchall()
    return {folder: n for folder, n in rows}


def bench_files(manager: VaultManager, folder: str = None) -> list:
    """[(uuid, v_ts)] of the active files in one step folder, or under /bench/."""
    with manager.io_lock:
        if folder:
            rows = manager.vaultdb.db.execute(
                "SELECT uuid, v_ts FROM files WHERE is_active = 1 AND parent_folder = ?", (folder,)
            ).fetchall()
        else:
            rows = manager.vaultdb.db.execute(
                "SELECT uuid, v_ts FROM files WHERE is_active = 1 AND parent_folder LIKE '/bench/%'"
            ).fetchall()
    return [(u, t) for u, t in rows]


# ---------------------------------------------------------------- peers
def scan_and_connect_peer(worker: NetworkWorker) -> bool:
    """Pairing / clone: scan PAIR beacons and connect to the chosen one."""
    print("\n[*] Scanning LAN for peers (5s, PAIR mode)...")
    peers = worker.discovery.scan_for_devices(scan_time_seconds=5, mode="PAIR")
    if not peers:
        input("[-] No peers found. Press Enter.")
        return False

    peer_list = list(peers.items())
    for i, (raw_name, data) in enumerate(peer_list, 1):
        name = raw_name.replace("._monolog-pair._tcp.local.", "")
        print(f"  {i}. {name} ({data['ip']}:{data['port']})")

    choice = input("Select peer (0 to cancel): ").strip()
    if not choice.isdigit() or not (1 <= int(choice) <= len(peer_list)):
        return False

    _, data = peer_list[int(choice) - 1]
    expected_hash = hashing.hash_convert_bytes(data["ML-DSA-HASH"])
    worker._route_outbound_connection(data["ip"], data["port"], expected_hash)
    return True


def choose_sync_peer(worker: NetworkWorker):
    """A trusted, unpaused peer advertising the SYNC beacon."""
    print("\n[*] Scanning LAN for trusted peers (5s, SYNC mode)...")
    peers = worker.discovery.scan_for_devices(scan_time_seconds=5, mode="SYNC") or {}
    eligible = []
    for raw_name, data in peers.items():
        raw_hash = data.get("ML-DSA-HASH", "")
        if not raw_hash:
            continue
        peer_hash = hashing.hash_convert_bytes(raw_hash)
        trust = worker.peers.is_device_trusted(peer_hash, worker.vault_id)
        if not trust or trust.get("is_paused") == 1:
            continue
        name = trust.get("nickname") or trust.get("device_name") or raw_name
        eligible.append({"name": name, "ip": data["ip"], "port": data["port"], "hash": peer_hash})

    if not eligible:
        print("[-] No trusted peer found. Is the receiver's vault unlocked and paired?")
        return None
    if len(eligible) == 1:
        return eligible[0]
    for i, p in enumerate(eligible, 1):
        print(f"  {i}. {p['name']} ({p['ip']}:{p['port']})")
    choice = input("Select the receiver (0 to cancel): ").strip()
    if not choice.isdigit() or not (1 <= int(choice) <= len(eligible)):
        return None
    return eligible[int(choice) - 1]


def sync_with(worker: NetworkWorker, peer: dict, attempts: int = 5):
    """One full sync session, timed from dial to graceful teardown. The peer
    still finishing its previous session answers BUSY, so retry briefly."""
    status, elapsed = None, 0.0
    for attempt in range(attempts):
        t0 = time.perf_counter()
        status = worker._route_outbound_connection(peer["ip"], peer["port"], peer["hash"])
        elapsed = time.perf_counter() - t0
        if status == "SYNC_OK":
            break
        print(f"    [!] session returned {status}; retrying ({attempt + 1}/{attempts})")
        time.sleep(1.0 + attempt)
    return status, elapsed


# ---------------------------------------------------------------- staging
def write_random_file(path: str, size: int, block: int = 4 * 1024 * 1024):
    with open(path, "wb") as f:
        remaining = size
        while remaining:
            n = min(block, remaining)
            f.write(os.urandom(n))
            remaining -= n


def stage_step(label: str, size: int, count: int):
    """A folder of `count` files of `size` bytes for batch_ingest to walk.

    The files are hard links to one random seed file, so a 500 x 128 MB step
    costs 128 MB of staging disk instead of 64 GB. Like the old benchmark's
    single payload file, every file has the same plaintext; the vault still
    encrypts each one separately under its own IVs. Falls back to real copies
    where hard links are unsupported (FAT/exFAT).
    """
    folder = os.path.join(STAGE_DIR, label)
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    seeds, method = [], "hardlink"
    for k in range(count):
        if k % MAX_LINKS == 0:
            seeds.append(os.path.join(STAGE_DIR, f"{label}.seed{len(seeds)}"))
            write_random_file(seeds[-1], size)
        dst = os.path.join(folder, f"file_{k + 1:05d}.bin")
        if method == "hardlink":
            try:
                os.link(seeds[-1], dst)
                continue
            except OSError:
                method = "copy"
        shutil.copyfile(seeds[-1], dst)
    return folder, seeds, method


def unstage(folder: str, seeds: list):
    shutil.rmtree(folder, ignore_errors=True)
    for s in seeds:
        try:
            os.remove(s)
        except OSError:
            pass


# ---------------------------------------------------------------- plan
def ask_plan():
    files = input(f"\nFiles per size step [{DEFAULT_FILES}]: ").strip()
    sizes = input(f"Sizes [{DEFAULT_SIZES}]: ").strip()
    try:
        files = int(files) if files else DEFAULT_FILES
        sizes = [parse_size(x) for x in (sizes or DEFAULT_SIZES).split(",") if x.strip()]
    except (ValueError, KeyError) as e:
        print(f"[!] Bad plan: {e}")
        return None
    return files, sizes


def step_label(idx: int, n_steps: int, size: int, count: int) -> str:
    return f"step{idx:02d}of{n_steps:02d}_{size_label(size)}_x{count}"


def clear_bench_data(manager: VaultManager, peer: dict, why: str) -> bool:
    """Deletes every /bench/ file, syncs the deletes to the receiver, vacuums.
    Returns True if there was anything to clear."""
    leftovers = bench_files(manager)
    if not leftovers:
        return False
    print(f"[*] {why}: deleting {len(leftovers)} /bench/ files on both laptops...")
    for uuid, v_ts in leftovers:
        manager.skewer.push(LocalOpcodes.LOCAL_DELETE, uuid=uuid, v_ts=v_ts)
    manager.skewer.task_queue.join()
    status, _ = sync_with(manager.worker, peer)
    if status != "SYNC_OK":
        print(f"    [!] delete sync returned {status}; the receiver may keep these files")
    vacuum(manager)
    return True


# =====================================================================
# SENDER SWEEP (Laptop A): ingest -> sync -> delete -> sync -> vacuum
# =====================================================================
SENDER_FIELDS = ["step", "size_bytes", "size", "files", "ingest_mode", "staging",
                 "ingest_s", "ingest_files_per_s", "ingest_mib_per_s",
                 "ingest_mean_ms", "ingest_p95_ms",
                 "raw_bytes", "vault_growth_bytes", "overhead_bytes", "overhead_per_file", "inflation_pct",
                 "sync_status", "sync_s", "sync_files_per_s", "sync_mib_per_s",
                 "delete_sync_s", "vacuum_s"]


def run_sender_sweep(manager: VaultManager, vault_path: str):
    plan = ask_plan()
    if not plan:
        return
    count, sizes = plan
    mode = input("Ingest mode: [b]atch = one LOCAL_BATCH per step (default), "
                 "[s]ingle = LOCAL_INGEST per file (legacy): ").strip().lower()
    mode = "single" if mode.startswith("s") else "batch"

    # ---- disk preflight: the vault grows by a whole step before it is cleaned
    os.makedirs(STAGE_DIR, exist_ok=True)
    free = shutil.disk_usage(os.path.dirname(os.path.abspath(vault_path))).free
    vault_now = os.path.getsize(vault_path)

    def need(size):
        return int(size * count * 1.02) + size * math.ceil(count / MAX_LINKS) + vault_now + DISK_MARGIN

    too_big = [s for s in sizes if need(s) > free]
    print(f"\n[*] Plan: {count} files at each of {', '.join(size_label(s) for s in sizes)} ({mode} ingest)")
    print(f"    {count * len(sizes)} files, {human_bytes(count * sum(sizes))} ingested and synced in total.")
    print(f"    Largest step needs ~{human_bytes(need(max(sizes)))} free here; {human_bytes(free)} available.")
    if too_big:
        print(f"[!] Not enough disk for: {', '.join(size_label(s) for s in too_big)} "
              f"(the receiver needs about the same).")
        if input("    Skip those steps and continue? (y/n): ").strip().lower() != "y":
            return
        sizes = [s for s in sizes if s not in too_big]
        if not sizes:
            return
    if input("    Start? The receiver must already be running its receiver sweep. (y/n): ").strip().lower() != "y":
        return

    worker = manager.worker
    peer = choose_sync_peer(worker)
    if not peer:
        input("Press Enter.")
        return
    print(f"[+] Receiver: {peer['name']} ({peer['ip']}:{peer['port']})")

    run_dir = os.path.join(RESULTS_DIR, f"app_{datetime.now():%Y%m%d_%H%M%S}_sender")
    os.makedirs(run_dir, exist_ok=True)
    summary = CsvLog(os.path.join(run_dir, "sender_summary.csv"), SENDER_FIELDS)

    shutil.rmtree(STAGE_DIR, ignore_errors=True)       # staging left by an earlier run
    os.makedirs(STAGE_DIR, exist_ok=True)
    clear_bench_data(manager, peer, "Data from a previous run")

    rows = []
    settle_until = 0.0
    n_steps = len(sizes)
    try:
        for idx, size in enumerate(sizes, 1):
            label = step_label(idx, n_steps, size, count)
            prefix = BENCH_ROOT + label
            print(f"\n{'=' * 70}\n STEP {idx}/{n_steps}: {count} x {size_label(size)}\n{'=' * 70}")

            folder, seeds, staging = stage_step(label, size, count)
            vault_before = os.path.getsize(vault_path)
            ingest_ms = []

            # ---- ingest
            t0 = time.perf_counter()
            if mode == "batch":
                run_skewer(manager, LocalOpcodes.LOCAL_BATCH, folder_path=folder,
                           vault_prefix=prefix, overwrite_existing=False, show_progress=True)
            else:
                for name in tqdm(sorted(os.listdir(folder)), desc="Ingesting", unit="file"):
                    t_file = time.perf_counter()
                    run_skewer(manager, LocalOpcodes.LOCAL_INGEST,
                               source_path=os.path.join(folder, name), virtual_path=f"{prefix}/{name}")
                    ingest_ms.append((time.perf_counter() - t_file) * 1000.0)
            ingest_s = time.perf_counter() - t0
            unstage(folder, seeds)

            in_vault = bench_counts(manager).get(prefix + "/", 0)
            raw = count * size
            growth = os.path.getsize(vault_path) - vault_before
            overhead = growth - raw
            if in_vault != count:
                print(f"[!] Only {in_vault}/{count} files reached the vault; see the skewer output above.")

            # ---- sync (wait out the receiver's vacuum from the previous step first)
            if time.time() < settle_until:
                time.sleep(settle_until - time.time())
            print(f"[*] Syncing {count} files ({human_bytes(raw)}) to {peer['name']}...")
            status, sync_s = sync_with(worker, peer)

            # ---- clean up on both laptops before the next step
            t_del = time.perf_counter()
            for uuid, v_ts in bench_files(manager, prefix + "/"):
                manager.skewer.push(LocalOpcodes.LOCAL_DELETE, uuid=uuid, v_ts=v_ts)
            manager.skewer.task_queue.join()
            delete_status, delete_sync_s = sync_with(worker, peer)
            if delete_status != "SYNC_OK":
                print(f"[!] Delete sync returned {delete_status}: the receiver keeps this step's files")
            vacuum_s = vacuum(manager)
            # The receiver vacuums once it sees the deletes; give it about as long
            # as ours took before the next session lands on it.
            settle_until = time.time() + max(2.0, 1.5 * vacuum_s)
            print(f"[*] Cleaned up in {time.perf_counter() - t_del:.1f} s "
                  f"(delete sync {delete_sync_s:.1f} s, vacuum {vacuum_s:.1f} s)")

            row = {
                "step": idx, "size_bytes": size, "size": size_label(size), "files": in_vault,
                "ingest_mode": mode, "staging": staging,
                "ingest_s": ingest_s, "ingest_files_per_s": count / ingest_s if ingest_s else 0.0,
                "ingest_mib_per_s": mib_per_s(raw, ingest_s),
                "ingest_mean_ms": statistics.mean(ingest_ms) if ingest_ms else ingest_s * 1000.0 / count,
                "ingest_p95_ms": (sorted(ingest_ms)[min(int(0.95 * len(ingest_ms)), len(ingest_ms) - 1)]
                                  if ingest_ms else ""),
                "raw_bytes": raw, "vault_growth_bytes": growth, "overhead_bytes": overhead,
                "overhead_per_file": overhead / count, "inflation_pct": overhead / raw * 100.0,
                "sync_status": status, "sync_s": sync_s,
                "sync_files_per_s": count / sync_s if sync_s else 0.0,
                "sync_mib_per_s": mib_per_s(raw, sync_s),
                "delete_sync_s": delete_sync_s, "vacuum_s": vacuum_s,
            }
            rows.append(row)
            summary.add(row)
            if ingest_ms:
                with open(os.path.join(run_dir, f"ingest_{label}.csv"), "w", newline="") as f:
                    w = csv.writer(f)
                    w.writerow(["file_index", "ingest_ms"])
                    w.writerows((i, f"{ms:.4f}") for i, ms in enumerate(ingest_ms, 1))

            print("\n================ STORAGE INFLATION ================")
            print(f"Raw Data Ingested : {human_bytes(raw)} ({raw:,} bytes)")
            print(f"Vault Size Growth : {human_bytes(growth)} ({growth:,} bytes)")
            print(f"Total Overhead    : {human_bytes(overhead)} ({overhead:,} bytes)")
            print(f"Inflation Factor  : +{row['inflation_pct']:.2f}% ({row['overhead_per_file']:.1f} bytes/file)")
            print(f"\nIngest : {ingest_s:.3f} s  |  {row['ingest_files_per_s']:.1f} files/s  |  "
                  f"{row['ingest_mib_per_s']:.2f} MiB/s  ({mode})")
            if ingest_ms:
                print_stats("Sender Ingestion (per file)", ingest_ms)
            print(f"Sync   : {sync_s:.3f} s  |  {row['sync_files_per_s']:.1f} files/s  |  "
                  f"{row['sync_mib_per_s']:.2f} MiB/s  [{status}]")
    except KeyboardInterrupt:
        print("\n[!] Sweep stopped by user. Finished steps are saved.")
    finally:
        shutil.rmtree(STAGE_DIR, ignore_errors=True)

    print("\n" + "=" * 96)
    print(f"{'size':>7} {'files':>6} {'ingest s':>9} {'ingest MiB/s':>13} {'inflation':>10} "
          f"{'sync s':>9} {'sync MiB/s':>11} {'files/s':>9}  status")
    for r in rows:
        print(f"{r['size']:>7} {r['files']:>6} {r['ingest_s']:>9.2f} {r['ingest_mib_per_s']:>13.2f} "
              f"{r['inflation_pct']:>9.2f}% {r['sync_s']:>9.2f} {r['sync_mib_per_s']:>11.2f} "
              f"{r['sync_files_per_s']:>9.1f}  {r['sync_status']}")
    print("=" * 96)
    print(f"[+] Results saved to {run_dir}")
    input("\nPress Enter to continue.")


# =====================================================================
# RECEIVER SWEEP (Laptop B): watch arrivals, vacuum after each cleanup
# =====================================================================
RECEIVER_FIELDS = ["step", "size_bytes", "size", "expected", "received", "checkpoints",
                   "session_to_first_s", "first_to_last_s", "session_to_complete_s",
                   "files_per_s", "mib_per_s", "vacuum_s", "vacuum_overlapped_next_session"]


class _Step:
    def __init__(self, folder, idx, n_steps, size, expected, session_start, now):
        self.folder, self.idx, self.n_steps = folder, idx, n_steps
        self.size, self.expected = size, expected
        self.session_start = session_start if session_start is not None else now
        self.first = now
        self.events = []          # (perf time, files in this commit, cumulative)
        self.received = 0
        self.done = None
        self.cleaned = False
        self.vacuum_s = ""
        self.overlap = False
        self.pbar = tqdm(total=expected, desc=f"Step {idx}/{n_steps} {size_label(size):>6}",
                         unit="file", mininterval=0.25)


def run_receiver_sweep(manager: VaultManager, vault_path: str):
    worker = manager.worker
    if getattr(manager, 'sync_daemon', None):
        manager.sync_daemon.stop()
        manager.sync_daemon = None
        print("[*] AutoSync stopped: the sender drives every session.")

    run_dir = os.path.join(RESULTS_DIR, f"app_{datetime.now():%Y%m%d_%H%M%S}_receiver")
    os.makedirs(run_dir, exist_ok=True)
    summary = CsvLog(os.path.join(run_dir, "receiver_summary.csv"), RECEIVER_FIELDS)

    steps = {}
    leftovers = set(bench_counts(manager))     # from an earlier run: not measured, only cleaned
    if leftovers:
        print(f"[*] {len(leftovers)} /bench/ folders left by an earlier run; "
              f"they are vacuumed once the sender deletes them.")
    print(f"[*] Listening on port {worker.port}. Waiting for the sender's sweep (Ctrl+C to stop)...")

    lock_was = False
    session_start = None
    prev_total = sum(bench_counts(manager).values())
    vacuum_pending = False
    vacuum_done = threading.Event()
    vacuum_done.set()
    vacuum_t0 = 0.0
    vacuum_steps = []
    finished = False

    def finish_step(st: _Step):
        st.pbar.close()
        to_first = st.first - st.session_start
        first_to_last = st.done - st.first
        to_complete = st.done - st.session_start
        nbytes = st.received * st.size
        print(f"    step {st.idx}: {st.received} x {size_label(st.size)} in {to_complete:.2f} s from session "
              f"start ({mib_per_s(nbytes, to_complete):.2f} MiB/s, {len(st.events)} checkpoints, "
              f"first commit after {to_first:.2f} s)")
        label = step_label(st.idx, st.n_steps, st.size, st.expected)
        with open(os.path.join(run_dir, f"arrivals_{label}.csv"), "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["checkpoint", "ms_since_session_start", "ms_since_first_commit",
                        "files_in_checkpoint", "cumulative_files", "cumulative_mib"])
            for i, (t, n, cum) in enumerate(st.events, 1):
                w.writerow([i, f"{(t - st.session_start) * 1000:.2f}", f"{(t - st.first) * 1000:.2f}",
                            n, cum, f"{cum * st.size / 1024 ** 2:.3f}"])

    def write_summary(st: _Step):
        end = st.done if st.done is not None else (st.events[-1][0] if st.events else st.first)
        to_complete = end - st.session_start
        summary.add({
            "step": st.idx, "size_bytes": st.size, "size": size_label(st.size),
            "expected": st.expected, "received": st.received, "checkpoints": len(st.events),
            "session_to_first_s": st.first - st.session_start,
            "first_to_last_s": end - st.first,
            "session_to_complete_s": to_complete,
            "files_per_s": st.received / to_complete if to_complete else 0.0,
            "mib_per_s": mib_per_s(st.received * st.size, to_complete),
            "vacuum_s": st.vacuum_s, "vacuum_overlapped_next_session": st.overlap,
        })

    def vacuum_in_background():
        try:
            run_skewer(manager, LocalOpcodes.VACUUM)
        finally:
            vacuum_done.set()

    try:
        while not finished:
            locked = worker.sync_lock.locked()
            now = time.perf_counter()
            if locked and not lock_was:
                session_start = now
                if not vacuum_done.is_set():
                    for st in vacuum_steps:
                        st.overlap = True       # a session landed while we were still vacuuming
            lock_was = locked

            try:
                counts = bench_counts(manager)
            except (sqlite3.ProgrammingError, sqlite3.OperationalError, AttributeError):
                time.sleep(POLL_S)              # the maps are being reloaded; try again
                continue
            now = time.perf_counter()
            total = sum(counts.values())

            for folder, n in counts.items():
                if folder in leftovers:
                    continue
                st = steps.get(folder)
                if st is None:
                    m = STEP_RE.match(folder)
                    if not m:
                        continue
                    st = _Step(folder, int(m.group(1)), int(m.group(2)), parse_size(m.group(3)),
                               int(m.group(4)), session_start, now)
                    steps[folder] = st
                if n > st.received and st.done is None:
                    st.events.append((now, n - st.received, n))
                    st.pbar.update(n - st.received)
                    st.received = n
                    if n >= st.expected:
                        st.done = now
                        finish_step(st)

            # Everything under /bench/ deleted -> the sender has cleaned a step: vacuum.
            if total == 0 and prev_total > 0:
                vacuum_pending = True
            prev_total = total

            if vacuum_done.is_set() and vacuum_steps:
                for st in vacuum_steps:
                    st.vacuum_s = time.perf_counter() - vacuum_t0 if st.vacuum_s == "" else st.vacuum_s
                    st.cleaned = True
                    write_summary(st)
                    if st.idx == st.n_steps:
                        finished = True
                print(f"    vacuumed in {vacuum_steps[0].vacuum_s:.2f} s; vault is "
                      f"{human_bytes(os.path.getsize(vault_path))}")
                vacuum_steps = []

            if vacuum_pending and not locked and vacuum_done.is_set():
                vacuum_pending = False
                leftovers.clear()
                vacuum_steps = [st for st in steps.values() if not st.cleaned]
                for st in vacuum_steps:
                    if st.done is None:
                        st.pbar.close()
                        print(f"[!] step {st.idx} was deleted after only {st.received}/{st.expected} files")
                vacuum_t0 = time.perf_counter()
                vacuum_done.clear()
                threading.Thread(target=vacuum_in_background, name="BenchVacuum", daemon=True).start()

            time.sleep(POLL_S)
    except KeyboardInterrupt:
        print("\n[!] Stopped by user.")
    finally:
        vacuum_done.wait()
        for st in steps.values():
            if not st.cleaned:
                st.pbar.close()
                write_summary(st)

    print(f"[+] Results saved to {run_dir}")
    input("\nPress Enter to continue.")


# =====================================================================
# MINIMAL BENCHMARK CLI
# =====================================================================
def main():
    os.makedirs(VAULTS_DIR, exist_ok=True)
    manager = None
    vault_path = ""

    while True:
        if not manager:
            print("\n=== MONOLOG BENCHMARK CLI ===")
            print("1. Create New Vault (Laptop A)")
            print("2. Unlock Existing Vault")
            print("3. Clone Vault from Peer (Laptop B)")
            print("4. Exit")
            ch = input("Select: ").strip()

            if ch == '1':
                name = input("Vault filename (e.g., bench.scaf): ").strip() or "bench.scaf"
                if not name.endswith('.scaf'):
                    name += '.scaf'
                vault_path = os.path.join(VAULTS_DIR, name)
                mp, wp = input("Master Password: "), input("Weak PIN: ")
                try:
                    manager = VaultManager(vault_path)
                    manager.create_new_vault(mp, wp)
                    start_vault_services(manager)
                    print("[+] Vault created. AutoSync stays off; the sweeps drive every session.")
                except Exception as e:
                    print(f"[!] Error creating vault: {e}")
                    manager = None

            elif ch == '2':
                vaults = [f for f in os.listdir(VAULTS_DIR) if f.endswith('.scaf')]
                if not vaults:
                    print("[!] No .scaf vaults found in 'Vaults'.")
                    continue
                for i, v in enumerate(vaults, 1):
                    print(f"  {i}. {v}")
                idx_str = input("Select vault # (0 to cancel): ").strip()
                if not idx_str.isdigit() or not (1 <= int(idx_str) <= len(vaults)):
                    continue
                vault_path = os.path.join(VAULTS_DIR, vaults[int(idx_str) - 1])
                mp, wp = input("Master Password: "), input("Weak PIN: ")
                try:
                    manager = VaultManager(vault_path)
                    manager.unlock_hash(mp, wp)
                    manager.boot_vault()
                    start_vault_services(manager)
                except Exception as e:
                    print(f"[!] Error unlocking vault: {e}")
                    manager = None

            elif ch == '3':
                name = input("Cloned vault filename (e.g., bench_b.scaf): ").strip() or "bench_b.scaf"
                if not name.endswith('.scaf'):
                    name += '.scaf'
                vault_path = os.path.join(VAULTS_DIR, name)
                temp_mgr = None
                worker = None
                try:
                    temp_mgr = VaultManager(vault_path)
                    temp_mgr.progress = TransferProgress()
                    node_id = int(os.getenv("SV_NODE", "2"))
                    worker = NetworkWorker(vault_manager=temp_mgr, port=65431 + node_id)
                    if scan_and_connect_peer(worker) and getattr(temp_mgr, 'dek', None):
                        worker.stop()
                        manager = temp_mgr
                        start_vault_services(manager)
                        print("[+] Cloned. Run the receiver sweep (option 2) on this laptop.")
                    else:
                        worker.stop()
                        temp_mgr.lock_vault()
                except Exception as e:
                    print(f"[!] Clone error: {e}")
                    if worker:
                        worker.stop()
                    if temp_mgr:
                        try:
                            temp_mgr.lock_vault()
                        except Exception:
                            pass

            elif ch == '4':
                break
        else:
            print(f"\n=== ACTIVE VAULT: {os.path.basename(vault_path)} "
                  f"({human_bytes(os.path.getsize(vault_path))}) ===")
            print("1. Enable Pairing Mode (wait for Laptop B to clone)")
            print("2. Run Receiver Sweep (Laptop B)  -- start this first")
            print("3. Run Sender Sweep (Laptop A)    -- ingest + sync + cleanup, 8 KB -> 128 MB")
            print("4. Lock & Exit")
            ch = input("Select: ").strip()

            if ch == '1':
                manager.worker.enable_pairing_mode()
                print("[*] Pairing Mode ON. Waiting for Laptop B to connect...")
                print("[*] Press Ctrl+C ONLY after cloning finishes.")
                try:
                    while True:
                        time.sleep(1)
                except KeyboardInterrupt:
                    print("\n[*] Exiting Pairing Mode...")
                finally:
                    manager.worker.disable_pairing_mode()
            elif ch == '2':
                run_receiver_sweep(manager, vault_path)
            elif ch == '3':
                run_sender_sweep(manager, vault_path)
            elif ch == '4':
                stop_vault_services(manager)
                manager.lock_vault()
                manager = None


if __name__ == "__main__":
    main()
