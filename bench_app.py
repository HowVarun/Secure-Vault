import csv
import os
import statistics
import tempfile
import time
from tqdm import tqdm

from modules.orchestrator import VaultManager
from modules.daemons import TaSkewer, AutoSyncDaemon
from modules.network.network_worker import NetworkWorker
from modules.system import LocalOpcodes, TransferProgress
from modules.crypto_core import hashing


def start_vault_services(manager: VaultManager, start_auto_sync: bool = True):
    """Boots Progress Tracker, TaSkewer, NetworkWorker, and optionally AutoSyncDaemon."""
    if not getattr(manager, 'progress', None):
        manager.progress = TransferProgress()
    if not getattr(manager, 'skewer', None):
        manager.skewer = TaSkewer(manager)
    if not getattr(manager, 'worker', None):
        manager.worker = NetworkWorker(vault_manager=manager)
    if not manager.worker.is_running:
        manager.worker.start()
    if start_auto_sync and not getattr(manager, 'sync_daemon', None):
        manager.sync_daemon = AutoSyncDaemon(network_worker=manager.worker)
        manager.sync_daemon.start()


def stop_vault_services(manager: VaultManager):
    for attr in ('sync_daemon', 'worker', 'skewer'):
        svc = getattr(manager, attr, None)
        if svc:
            try:
                svc.stop()
            except Exception:
                pass
            setattr(manager, attr, None)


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


def scan_and_connect_peer(worker: NetworkWorker):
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


# ==========================================
# BENCHMARK 1: BATCH INGEST + VAULT INFLATION
# ==========================================
def run_batch_ingest(manager: VaultManager, vault_path: str):
    num_files = int(input("\nNumber of files to ingest (e.g., 1000): ").strip() or "1000")
    size_kb = int(input("Size per file in KB (e.g., 1): ").strip() or "1")
    payload = os.urandom(size_kb * 1024)

    if getattr(manager, 'sync_daemon', None) and manager.sync_daemon.is_running:
        manager.sync_daemon.stop()
        print("[*] AutoSync paused during ingestion.")

    vault_size_before = os.path.getsize(vault_path)
    ingest_times_ms = []
    src_file = os.path.abspath("bench_payload.bin")

    with open(src_file, "wb") as f:
        f.write(payload)

    try:
        print(f"\n[*] Ingesting {num_files} files ({size_kb} KB each)...")
        for i in tqdm(range(1, num_files + 1), desc="Ingesting", unit="file"):
            v_path = f"/bench/file_{i:05d}.bin"
            t0 = time.perf_counter()
            manager.skewer.push(
                LocalOpcodes.LOCAL_INGEST,
                source_path=src_file,
                virtual_path=v_path
            )
            manager.skewer.task_queue.join()
            ingest_times_ms.append((time.perf_counter() - t0) * 1000.0)
    finally:
        if os.path.exists(src_file):
            os.remove(src_file)

    vault_size_after = os.path.getsize(vault_path)
    raw_total_bytes = num_files * size_kb * 1024
    vault_growth_bytes = vault_size_after - vault_size_before
    overhead_bytes = vault_growth_bytes - raw_total_bytes
    inflation_pct = (overhead_bytes / raw_total_bytes) * 100.0 if raw_total_bytes else 0.0

    csv_name = f"sender_ingest_{num_files}x{size_kb}kb.csv"
    with open(csv_name, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["file_index", "ingest_ms"])
        for idx, ms in enumerate(ingest_times_ms, 1):
            w.writerow([idx, f"{ms:.4f}"])

    print("\n================ STORAGE INFLATION ================")
    print(f"Raw Data Ingested : {raw_total_bytes / (1024*1024):.3f} MB ({raw_total_bytes:,} bytes)")
    print(f"Vault Size Growth : {vault_growth_bytes / (1024*1024):.3f} MB ({vault_growth_bytes:,} bytes)")
    print(f"Total Overhead    : {overhead_bytes / (1024*1024):.3f} MB ({overhead_bytes:,} bytes)")
    print(f"Inflation Factor  : +{inflation_pct:.2f}% ({overhead_bytes / num_files:.1f} bytes/file)")
    print_stats("Sender Ingestion", ingest_times_ms)
    print(f"[+] Saved per-file data to {csv_name}")

    if input("\nStart AutoSync now to push to paired laptop? (y/n): ").strip().lower() == 'y':
        manager.sync_daemon = AutoSyncDaemon(network_worker=manager.worker)
        manager.sync_daemon.start()
        print("[+] AutoSync RUNNING. Switch to Laptop B to watch sync progress.")
    input("\nPress Enter to continue.")

    for i in tqdm(range(1, num_files + 1), desc="Ingesting", unit="file"):
        v_path = f"/bench/file_{i:05d}.bin"
        t0 = time.perf_counter()
        success = False

        for attempt in range(3):
            try:
                manager.skewer.push(
                    LocalOpcodes.LOCAL_INGEST,
                    source_path=src_file,
                    virtual_path=v_path
                )
                manager.skewer.task_queue.join()
                success = True
                break
            except Exception as e:
                if attempt == 2:
                    failed_files.append((v_path, str(e)))
                else:
                    time.sleep(0.05)

        if success:
            ingest_times_ms.append((time.perf_counter() - t0) * 1000.0)

    if failed_files:
        print(f"\n[!] {len(failed_files)} files failed after retries. First error: {failed_files[0]}")

    vault_size_after = os.path.getsize(vault_path)
    raw_total_bytes = num_files * size_kb * 1024
    vault_growth_bytes = vault_size_after - vault_size_before
    overhead_bytes = vault_growth_bytes - raw_total_bytes
    inflation_pct = (overhead_bytes / raw_total_bytes) * 100.0 if raw_total_bytes else 0.0

    # Save per-file ingest CSV
    csv_name = f"sender_ingest_{num_files}x{size_kb}kb.csv"
    with open(csv_name, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["file_index", "ingest_ms"])
        for idx, ms in enumerate(ingest_times_ms, 1):
            w.writerow([idx, f"{ms:.4f}"])

    print("\n================ STORAGE INFLATION ================")
    print(f"Raw Data Ingested : {raw_total_bytes / (1024*1024):.3f} MB ({raw_total_bytes:,} bytes)")
    print(f"Vault Size Growth : {vault_growth_bytes / (1024*1024):.3f} MB ({vault_growth_bytes:,} bytes)")
    print(f"Total Overhead    : {overhead_bytes / (1024*1024):.3f} MB ({overhead_bytes:,} bytes)")
    print(f"Inflation Factor  : +{inflation_pct:.2f}% ({overhead_bytes / num_files:.1f} bytes/file)")
    print_stats("Sender Ingestion", ingest_times_ms)
    print(f"[+] Saved per-file data to {csv_name}")

    # Resume AutoSync so Laptop B starts pulling
    if input("\nStart AutoSync now to push to paired laptop? (y/n): ").strip().lower() == 'y':
        manager.sync_daemon = AutoSyncDaemon(network_worker=manager.worker)
        manager.sync_daemon.start()
        print("[+] AutoSync RUNNING. Switch to Laptop B to watch sync progress.")
    input("\nPress Enter to continue.")


# ==========================================
# BENCHMARK 2: RECEIVER SYNC TRACKER
# ==========================================
def run_receiver_monitor(manager: VaultManager):
    expected_new = int(input("\nExpected incoming files to track (e.g., 10000): ").strip() or "10000")
    initial_files = set(manager.vaultdb.get_active_files())
    seen = set(initial_files)
    arrival_deltas_ms = []
    first_arrival_t = None
    last_arrival_t = None

    print(f"[*] Waiting for {expected_new} new files to sync via AutoSync...")
    pbar = tqdm(total=expected_new, desc="Receiving Sync", unit="file")

    try:
        while len(seen) - len(initial_files) < expected_new:
            current = set(manager.vaultdb.get_active_files())
            new_items = current - seen
            if new_items:
                now = time.perf_counter()
                if first_arrival_t is None:
                    first_arrival_t = now
                    last_arrival_t = now
                count = len(new_items)
                # Distribute elapsed time evenly if multiple files committed in one poll tick
                delta_per_file = ((now - last_arrival_t) * 1000.0) / count
                for _ in range(count):
                    arrival_deltas_ms.append(delta_per_file)
                last_arrival_t = now
                seen.update(new_items)
                pbar.update(count)
            time.sleep(0.01)
    except KeyboardInterrupt:
        print("\n[!] Stopped early by user.")
    finally:
        pbar.close()

    total_sync_s = (last_arrival_t - first_arrival_t) if (first_arrival_t and last_arrival_t) else 0.0
    csv_name = f"receiver_sync_{len(arrival_deltas_ms)}files.csv"
    with open(csv_name, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["file_index", "arrival_delta_ms"])
        for idx, ms in enumerate(arrival_deltas_ms, 1):
            w.writerow([idx, f"{ms:.4f}"])

    print(f"\n================ RECEIVER SYNC RESULTS ================")
    print(f"Wall-Clock Sync Time : {total_sync_s:.3f} s")
    print_stats("Receiver Sync Arrival", arrival_deltas_ms)
    print(f"[+] Saved per-file data to {csv_name}")
    input("\nPress Enter to continue.")


# ==========================================
# MINIMAL BENCHMARK CLI
# ==========================================
def main():
    os.makedirs("Vaults", exist_ok=True)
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
                vault_path = os.path.join("Vaults", name)
                mp, wp = input("Master Password: "), input("Weak PIN: ")
                manager = VaultManager(vault_path)
                manager.create_new_vault(mp, wp)
                start_vault_services(manager, start_auto_sync=False)
                print("[+] Vault created (AutoSync paused until pairing/ingest).")

            elif ch == '2':
                vaults = [f for f in os.listdir("Vaults") if f.endswith('.scaf')]
                for i, v in enumerate(vaults, 1):
                    print(f"  {i}. {v}")
                idx = int(input("Select vault #: ").strip()) - 1
                vault_path = os.path.join("Vaults", vaults[idx])
                mp, wp = input("Master Password: "), input("Weak PIN: ")
                manager = VaultManager(vault_path)
                manager.unlock_hash(mp, wp)
                manager.boot_vault()
                start_vault_services(manager, start_auto_sync=True)

            elif ch == '3':
                name = input("Cloned vault filename (e.g., bench_b.scaf): ").strip() or "bench_b.scaf"
                if not name.endswith('.scaf'):
                    name += '.scaf'
                vault_path = os.path.join("Vaults", name)
                temp_mgr = VaultManager(vault_path)
                temp_mgr.progress = TransferProgress()
                node_id = int(os.getenv("SV_NODE", "2"))
                worker = NetworkWorker(vault_manager=temp_mgr, port=65431 + node_id)
                if scan_and_connect_peer(worker) and getattr(temp_mgr, 'dek', None):
                    worker.stop()
                    manager = temp_mgr
                    start_vault_services(manager, start_auto_sync=True)
                    print("[+] Cloned & AutoSync active.")
                else:
                    worker.stop()

            elif ch == '4':
                break
        else:
            print(f"\n=== ACTIVE VAULT: {os.path.basename(vault_path)} ===")
            print("1. Enable Pairing Mode (wait for Laptop B to clone)")
            print("2. Run Batch Ingest + Inflation Benchmark (Laptop A)")
            print("3. Monitor Incoming Sync Benchmark (Laptop B)")
            print("4. Lock & Exit")
            ch = input("Select: ").strip()

            if ch == '1':
                manager.worker.enable_pairing_mode()
                input("[*] Pairing Mode ON. Press Enter after Laptop B finishes cloning...")
                manager.worker.disable_pairing_mode()
            elif ch == '2':
                run_batch_ingest(manager, vault_path)
            elif ch == '3':
                run_receiver_monitor(manager)
            elif ch == '4':
                stop_vault_services(manager)
                manager.lock_vault()
                manager = None


if __name__ == "__main__":
    main()