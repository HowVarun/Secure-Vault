"""SecureVault CLI v4: the app3 interface with the batch and sync-policy features.

New over app3:
   1  Add a file OR a whole folder. A folder is ingested as ONE commit
      (LOCAL_BATCH): one fsync, one map write, one ledger flush.
   3  Delete one file, a list or range (1-10, or 1, 5,6, 10), or a whole folder.
   4  Rename a file or a whole folder.
  11  Network menu: "Sync now" with a trusted peer.
  12  Sync policy: mark a file local only, put a file back into sync, and see
      every file that is not fully synced.
  The file explorer and the ledger view show each file's sync state.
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

import time
import traceback
from modules.orchestrator import VaultManager
from modules.daemons import TaSkewer
from modules.network.network_worker import NetworkWorker
from modules.daemons import AutoSyncDaemon
from modules.system import LocalOpcodes, TransferProgress
from modules.crypto_core import hashing, AesGcm
from modules.system.ghostfile import GhostFileIO
from modules.vaultmap import VaultDatabase

# sync_state of a file (see VaultDatabase): 3 = fully synced, 2/1 = retrying a
# peer version that failed to arrive, 0 = sync disabled after repeated
# failures, -1 = local only (excluded from sync by the user).
SYNC_LABELS = {
    3: "synced",
    2: "⚠️ retrying (2 tries left)",
    1: "⚠️ retrying (1 try left)",
    0: "⛔ sync off (kept failing)",
    -1: "🔒 local only",
}


def sync_tag(state) -> str:
    return f"  [{SYNC_LABELS[state]}]" if state in SYNC_LABELS and state != 3 else ""


def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024


def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')


# ==========================================
# Background Service Lifecycle Helpers
# ==========================================
def start_vault_services(manager: VaultManager):
    """Boots Progress Tracker, TaSkewer, NetworkWorker, and AutoSyncDaemon."""
    if not getattr(manager, 'progress', None):
        manager.progress = TransferProgress()

    if not getattr(manager, 'skewer', None):
        manager.skewer = TaSkewer(manager)

    if not getattr(manager, 'worker', None):
        manager.worker = NetworkWorker(
            vault_manager=manager
        )

    # Start TCP listener and SYNC beacon.
    if not manager.worker.is_running:
        manager.worker.start()

    if not getattr(manager, 'sync_daemon', None):
        manager.sync_daemon = AutoSyncDaemon(network_worker=manager.worker)
        manager.sync_daemon.start()


def stop_vault_services(manager: VaultManager):
    """Cleanly stops AutoSyncDaemon, NetworkWorker, and TaSkewer when locking vault."""
    if getattr(manager, 'sync_daemon', None):
        try:
            manager.sync_daemon.stop()
        except Exception:
            pass
        manager.sync_daemon = None

    if getattr(manager, 'worker', None):
        try:
            manager.worker.stop()
        except Exception:
            pass
        manager.worker = None

    if getattr(manager, 'skewer', None):
        try:
            manager.skewer.stop()
        except Exception:
            pass
        manager.skewer = None


# ==========================================
# The Virtual Directory Explorers
# ==========================================
def parse_selection(text: str, count: int) -> list:
    """'1-10' or '1, 5,6, 10' (spaces ignored, ranges and singles mixed) -> sorted numbers."""
    picked = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            picked.update(range(min(lo, hi), max(lo, hi) + 1))
        else:
            picked.add(int(part))
    bad = sorted(i for i in picked if not 1 <= i <= count)
    if not picked or bad:
        raise ValueError(f"pick numbers between 1 and {count}" + (f" (got {bad[0]})" if bad else ""))
    return sorted(picked)


def explore_vault(manager, include_deleted=False, mode="pick"):
    """Browse the vault.

    mode "pick"   -> (uuid, v_ts) of one file
    mode "delete" -> [(uuid, v_ts, path), ...]: one file, a list or range of
                     items (a folder in the list means everything inside it),
                     or "*" for everything in the current folder
    mode "rename" -> ("file", uuid, v_ts) or ("folder", "/path/")
    """
    current_dir = "/"

    while True:
        clear_screen()
        active_list = manager.vaultdb.get_active_files()
        active_uuids = {u for u, _ in active_list}

        if include_deleted:
            latest_deleted = {}
            for row in manager.vaultdb.get_complete_meta():
                u, ts, is_act = row['uuid'], row['v_ts'], row['is_active']
                if not is_act and u not in active_uuids:
                    if u not in latest_deleted or ts > latest_deleted[u]:
                        latest_deleted[u] = ts
            target_files = [(u, ts) for u, ts in latest_deleted.items()]
        else:
            target_files = active_list

        entries = []          # (path, uuid, v_ts) of every file in view
        for uuid, v_ts in target_files:
            meta = manager.vaultdb.get_meta(uuid, v_ts)
            if not meta or not meta.get('virtual_path'):
                continue
            path = meta['virtual_path'].split('.del_')[0] if include_deleted else meta['virtual_path']
            entries.append((path, uuid, v_ts))

        def files_under(folder):
            return [(u, t, p) for p, u, t in entries if p.startswith(folder)]

        folders = set()
        files = []
        for path, uuid, v_ts in entries:
            if path.startswith(current_dir):
                remainder = path[len(current_dir):]
                if "/" in remainder:
                    folders.add(remainder.split("/")[0])
                elif remainder:
                    files.append((remainder, uuid, v_ts))

        folders = sorted(folders)
        files = sorted(files, key=lambda x: x[0])
        states = {} if include_deleted else manager.vaultdb.get_sync_overrides()

        title = {"pick": "SELECT FILE", "delete": "DELETE", "rename": "RENAME"}[mode]
        view = "DELETED FILES" if include_deleted else "ACTIVE FILES"
        print("\n" + "="*50)
        print(f" 📂 {title} ({view}): {current_dir}")
        print("="*50)
        print("0. [.. Go Back / Cancel]")

        items = []
        for f in folders:
            items.append({"type": "dir", "name": f})
            print(f"{len(items)}. 📁 {f}/")
        for f_name, uuid, v_ts in files:
            items.append({"type": "file", "name": f_name, "uuid": uuid, "v_ts": v_ts})
            print(f"{len(items)}. 📄 {f_name}{sync_tag(states.get(uuid))}")

        if not items:
            print("   (Empty Directory)")

        if mode == "delete":
            print("\nOpen a folder: its number.  Delete: a file's number, a list or range")
            print("(e.g. 1-10 or 1, 5,6, 10; folders in a list delete everything inside),")
            print("or * for everything in this folder.")
        elif mode == "rename" and current_dir != "/":
            print(f"\n* = rename this folder ({current_dir})")

        choice = input("\nSelect: ").strip()

        if choice == "0":
            if current_dir == "/":
                return None
            parts = current_dir.strip("/").split("/")
            parts.pop()
            current_dir = "/" + "/".join(parts) + "/" if parts else "/"
            continue

        if choice == "*":
            if mode == "delete":
                return files_under(current_dir)
            if mode == "rename" and current_dir != "/":
                return ("folder", current_dir)
            continue

        if mode == "delete" and ("," in choice or "-" in choice):
            try:
                picked = parse_selection(choice, len(items))
            except ValueError as e:
                input(f"[!] {e}. Press Enter.")
                continue
            selected = []
            for i in picked:
                item = items[i - 1]
                if item["type"] == "dir":
                    selected.extend(files_under(current_dir + item["name"] + "/"))
                else:
                    selected.append((item["uuid"], item["v_ts"], current_dir + item["name"]))
            return selected

        if choice.isdigit() and 1 <= int(choice) <= len(items):
            item = items[int(choice) - 1]
            if item["type"] == "dir":
                current_dir += item["name"] + "/"
            elif mode == "delete":
                return [(item["uuid"], item["v_ts"], current_dir + item["name"])]
            elif mode == "rename":
                return ("file", item["uuid"], item["v_ts"])
            else:
                return item["uuid"], item["v_ts"]


def pick_directory(manager, action="SAVE FILE IN THIS FOLDER"):
    current_dir = "/"
    while True:
        clear_screen()
        active_files = manager.vaultdb.get_active_files()

        folders = set()
        for uuid, v_ts in active_files:
            meta = manager.vaultdb.get_meta(uuid, v_ts)
            if not meta:
                continue
            path = meta['virtual_path']

            if path.startswith(current_dir):
                remainder = path[len(current_dir):]
                if "/" in remainder:
                    folders.add(remainder.split("/")[0])

        folders = sorted(list(folders))

        print("\n" + "="*40)
        print(f" 🎯 CHOOSE DESTINATION: {current_dir}")
        print("="*40)
        print("0. [.. Go Back / Cancel]")
        print(f"1. [✓ {action}]")
        print("2. [+ Create New Folder Here]")
        print("-" * 40)

        item_map = {}
        index = 3

        for f in folders:
            print(f"{index}. 📁 {f}/")
            item_map[str(index)] = f
            index += 1

        choice = input("\nSelect a number: ").strip()

        if choice == "0":
            if current_dir == "/":
                return None
            else:
                parts = current_dir.strip("/").split("/")
                parts.pop()
                current_dir = "/" + "/".join(parts) + "/" if parts else "/"
            continue
        elif choice == "1":
            return current_dir
        elif choice == "2":
            new_folder = input("\nEnter new folder name: ").strip("/")
            if new_folder:
                current_dir += new_folder + "/"
        elif choice in item_map:
            current_dir += item_map[choice] + "/"


# ==========================================
# Ghost File Launch & Edit Helper
# ==========================================
def open_and_track_ghost_file(manager, uuid: bytes, v_ts: int):
    """Decrypts file via GhostFileIO, launches it, and pushes LOCAL_EDIT on close."""
    import hashlib

    meta = manager.vaultdb.get_meta(uuid, v_ts)
    chunks = manager.hashmap.get_meta(uuid, v_ts)

    if not meta or not chunks:
        raise FileNotFoundError("File metadata or chunks missing in vault.")

    ghost_io = GhostFileIO()
    filename = os.path.basename(meta['virtual_path'])
    ghost_path = ghost_io.create_ghost_path(filename)

    local_aes = AesGcm(manager.dek)
    with manager.io_lock:
        for chunk in chunks:
            ct = manager.vaultio.read_cargo(chunk['start'], chunk['end'])
            pt = local_aes.decrypt_cipherstream(chunk['iv'], ct)
            ghost_io.write_decrypted_chunk(ghost_path, pt)

    with open(ghost_path, 'rb') as f:
        original_hash = hashlib.sha256(f.read()).digest()
    original_mtime = os.path.getmtime(ghost_path)
    original_size = os.path.getsize(ghost_path)

    print(f"\n[*] Launching [{filename}] at: {ghost_path}")
    ghost_io.launch_file(ghost_path)

    input("\n[!] Save your edits in the editor, close it, and press Enter here...")

    manager.skewer.push(
        LocalOpcodes.LOCAL_EDIT,
        ghost_filepath=ghost_path,
        original_hash=original_hash,
        original_mtime=original_mtime,
        original_size=original_size,
        uuid=uuid,
        active_v_ts=v_ts,
        ghost_io=ghost_io
    )
    manager.skewer.task_queue.join()


def fits_path_limit(path: str) -> bool:
    return len(VaultDatabase._normalize_paths(path)[0].encode("utf-8")) <= VaultDatabase.MAX_PATH_BYTES


def delete_entries(manager, entries: list):
    """Deletes the chosen files: one LOCAL_DELETE per file through the skewer."""
    if not entries:
        input("\n[*] Nothing to delete there. Press Enter.")
        return
    print(f"\n{len(entries)} file(s) will be deleted:")
    for _u, _t, path in entries[:10]:
        print(f"   {path}")
    if len(entries) > 10:
        print(f"   ... and {len(entries) - 10} more")
    if input("Delete? (y/n): ").strip().lower() != 'y':
        return
    for uuid, v_ts, _path in entries:
        manager.skewer.push(LocalOpcodes.LOCAL_DELETE, uuid=uuid, v_ts=v_ts)
    manager.skewer.task_queue.join()
    still = {u for u, _ in manager.vaultdb.get_active_files()}
    failed = sum(1 for u, _t, _p in entries if u in still)
    msg = f"[-] Deleted {len(entries) - failed} file(s)."
    if failed:
        msg += f" {failed} failed (see the errors above)."
    input(f"\n{msg} Press Enter.")


def rename_folder(manager, old_dir: str):
    """Renames a folder by renaming every file under it (one LOCAL_RENAME each)."""
    new = input(f"\nNew path for {old_dir} (e.g. /Photos/2024): ").strip().replace("\\", "/").strip("/")
    new_dir = "/" + new + "/" if new else "/"
    if new_dir == old_dir:
        return
    if new_dir.startswith(old_dir):
        input("[!] A folder cannot be moved inside itself. Press Enter.")
        return

    plan = []
    for uuid, v_ts in manager.vaultdb.get_active_files():
        meta = manager.vaultdb.get_meta(uuid, v_ts)
        if meta and meta["virtual_path"].startswith(old_dir):
            plan.append((uuid, v_ts, new_dir + meta["virtual_path"][len(old_dir):]))
    if not plan:
        input("[*] That folder is empty. Press Enter.")
        return
    too_long = [p for _u, _t, p in plan if not fits_path_limit(p)]
    if too_long:
        input(f"[!] {len(too_long)} path(s) would exceed {VaultDatabase.MAX_PATH_BYTES} bytes. Nothing renamed. Press Enter.")
        return
    taken = set(manager._index_active_paths())
    clashes = sum(1 for _u, _t, p in plan if VaultDatabase._normalize_paths(p)[0] in taken)

    print(f"\n{len(plan)} file(s): {old_dir} -> {new_dir}")
    if clashes:
        print(f"[!] {clashes} name(s) already exist in {new_dir}; those get a ' (1)' suffix.")
    if input("Rename? (y/n): ").strip().lower() != 'y':
        return
    for uuid, v_ts, new_path in plan:
        manager.skewer.push(LocalOpcodes.LOCAL_RENAME, uuid=uuid, v_ts=v_ts, new_virtual_path=new_path)
    manager.skewer.task_queue.join()
    input(f"\n[+] Folder renamed to {new_dir}. Press Enter.")


# ==========================================
# Folder Ingest (one commit for the whole folder)
# ==========================================
def ingest_folder(manager, source: str):
    """Ingests a local folder, subfolders included, as ONE LOCAL_BATCH commit."""
    relatives, total_bytes = [], 0
    for root, _dirs, names in os.walk(source):
        for name in names:
            path = os.path.join(root, name)
            try:
                total_bytes += os.path.getsize(path)
                relatives.append(os.path.relpath(path, source))
            except OSError:
                pass
    file_count = len(relatives)
    if not file_count:
        input("[!] That folder has no files. Press Enter.")
        return

    target_dir = pick_directory(manager, action="PUT THE FOLDER HERE")
    if not target_dir:
        return
    default_name = os.path.basename(os.path.normpath(source))
    name = input(f"\nVault folder name (blank = '{default_name}', '.' = straight into {target_dir}): ").strip().strip("/")
    prefix = target_dir if name == "." else target_dir + (name or default_name)

    # Check the destination now, so the question below is only asked when it matters.
    taken = manager._index_active_paths()
    targets = [manager._virtual_join(prefix, rel) for rel in relatives]
    clashes = [t for t in targets if t in taken]
    too_long = sum(1 for t in targets if not fits_path_limit(t))

    print(f"\n[*] {file_count} files ({human_bytes(total_bytes)}) -> {prefix.rstrip('/')}/")
    if too_long:
        print(f"[!] {too_long} file(s) would exceed the {VaultDatabase.MAX_PATH_BYTES}-byte path limit and are skipped.")
    keep = False
    if clashes:
        print(f"[!] {len(clashes)} of them already exist in the vault, e.g. {clashes[0]}")
        answer = input("    [o]verwrite them as new versions, [k]eep both, or [c]ancel? ").strip().lower()
        if answer.startswith("c"):
            return
        keep = answer.startswith("k")
    elif input("Proceed? (y/n): ").strip().lower() != 'y':
        return

    before = len(manager.vaultdb.get_active_files())
    t0 = time.perf_counter()
    manager.skewer.push(
        LocalOpcodes.LOCAL_BATCH,
        folder_path=source,
        vault_prefix=prefix,
        overwrite_existing=not keep,
        show_progress=True
    )
    manager.skewer.task_queue.join()
    elapsed = time.perf_counter() - t0
    added = len(manager.vaultdb.get_active_files()) - before
    rate = total_bytes / (1024 * 1024) / elapsed if elapsed else 0.0
    input(f"\n[+] Done in {elapsed:.2f} s ({rate:.1f} MB/s): {added} new, "
          f"{max(0, file_count - added)} updated or skipped. Press Enter.")


# ==========================================
# Sync Policy (Local Only / Re-enable / Sync Health)
# ==========================================
def sync_policy_menu(manager):
    while True:
        clear_screen()
        report = manager.vaultdb.get_sync_report()
        local_only = sum(1 for r in report if r["sync_state"] == -1)
        disabled = sum(1 for r in report if r["sync_state"] == 0)
        retrying = sum(1 for r in report if r["sync_state"] in (1, 2))
        missing = sum(1 for u in manager.get_sync_states() if manager.vaultdb.get_sync_state(u) is None)

        print("\n" + "="*60 + "\n 🔁 SYNC POLICY\n" + "="*60)
        print(f"Local only : {local_only}    Sync off : {disabled}    Retrying : {retrying}")
        if missing:
            print(f"Peer files failing to arrive: {missing}")
        print("-" * 60)
        print("1. Mark a File Local Only")
        print("2. Put a File Back Into Sync")
        print("3. View Files That Are Not Fully Synced")
        print("0. Back")
        choice = input("\nSelect option: ").strip()

        if choice == '0':
            return

        elif choice == '1':
            selection = explore_vault(manager)
            if not selection:
                continue
            uuid, v_ts = selection
            meta = manager.vaultdb.get_meta(uuid, v_ts)
            if manager.vaultdb.get_sync_state(uuid) == -1:
                input("\n[*] That file is already local only. Press Enter.")
                continue
            print(f"\n{meta['virtual_path']} stops syncing. Copies peers already have stay with them.")
            if input("Mark it local only? (y/n): ").strip().lower() == 'y':
                manager.skewer.push(LocalOpcodes.LOCAL_SYNC_POLICY, uuid=uuid, local_only=True)
                manager.skewer.task_queue.join()
                input("\n[🔒] Local only. Press Enter.")

        elif choice == '2':
            if not report:
                input("\n[*] Every file is already in sync. Press Enter.")
                continue
            print()
            for idx, r in enumerate(report, 1):
                print(f"  {idx}. {r['virtual_path']}{sync_tag(r['sync_state'])}")
            print("  0. Cancel")
            pick = input("\nSelect a file: ").strip()
            if not pick.isdigit() or not (1 <= int(pick) <= len(report)):
                continue
            row = report[int(pick) - 1]
            if row["sync_state"] == -1:
                stem, ext = os.path.splitext(row["virtual_path"])
                print(f"\n[!] It rejoins sync as a new file, {stem} (Conflicted Copy){ext},")
                print("    so it can't overwrite a peer's copy or be overwritten by it.")
            else:
                print("\n[*] Sync will be retried from a full count of 3.")
            if input("Put it back into sync? (y/n): ").strip().lower() == 'y':
                manager.skewer.push(LocalOpcodes.LOCAL_SYNC_POLICY, uuid=row["uuid"], local_only=False)
                manager.skewer.task_queue.join()
                input("\n[🟢] Back in sync. Press Enter.")

        elif choice == '3':
            clear_screen()
            print("\n" + "="*60 + "\n 🩺 FILES NOT FULLY SYNCED\n" + "="*60)
            if not report:
                print("Every active file is in sync.")
            for r in report:
                print(f"  {SYNC_LABELS.get(r['sync_state'], r['sync_state']):<28} {r['virtual_path']}")
            if missing:
                print(f"\n  + {missing} peer file(s) failing to arrive")
            input("\nPress Enter to return.")


# ==========================================
# Peer Discovery & Trusted Device Manager
# ==========================================
def scan_and_connect_peer(worker: NetworkWorker, is_pair_mode: bool = False):
    scan_mode = "PAIR" if is_pair_mode else "SYNC"
    print("\n[*] Scanning for devices (5 s)...")
    peers = worker.discovery.scan_for_devices(scan_time_seconds=5, mode=scan_mode)

    if not peers:
        input("\n[-] No matching peers found on the local network. Press Enter.")
        return False

    print("\n" + "="*65)
    print(" 📡 DISCOVERED PEERS ON NETWORK")
    print("="*65)
    peer_list = []

    for raw_name, data in peers.items():
        display_name = (
            raw_name.replace("._monolog-sync._tcp.local.", "")
            .replace("._monolog-pair._tcp.local.", "")
        )
        raw_hash_str = data.get('ML-DSA-HASH', '')
        short_hash = raw_hash_str[:8] if raw_hash_str else "EMPTY"
        beacon_mode = data.get('mode', 'SYNC')

        peer_bytes = hashing.hash_convert_bytes(raw_hash_str) if raw_hash_str else b""
        is_trusted = worker.peers.is_device_trusted(peer_bytes, worker.vault_id) if peer_bytes else False
        is_compromised = worker.peers.check_if_compromised(peer_bytes) if peer_bytes else False

        # === THE FILTER ===
        # If it's a SYNC beacon from a total stranger, hide it from the UI completely
        if beacon_mode == "SYNC" and not is_trusted and not is_compromised:
            continue

        status_tag = f"NEW / UNPAIRED [{beacon_mode} BEACON]"
        if not is_pair_mode and raw_hash_str:
            if is_compromised:
                status_tag = "☠️ COMPROMISED (WILL WIPE)"
            elif is_trusted:
                nick = is_trusted.get('nickname') or is_trusted.get('device_name')
                paused = " [PAUSED]" if is_trusted.get('is_paused') == 1 else ""
                status_tag = f"✅ TRUSTED ({nick}){paused}"

        peer_list.append((raw_name, data))
        print(f"  {len(peer_list)}. {display_name} ({data['ip']}:{data['port']}) [{short_hash}...] -> {status_tag}")

    if not peer_list:
        input("\n[-] No eligible peers found. Press Enter.")
        return False

    print("  0. Cancel")

    p_choice = input("\nSelect a peer to connect to: ").strip()
    if p_choice == '0' or not p_choice.isdigit() or not (1 <= int(p_choice) <= len(peer_list)):
        return False

    _, selected_data = peer_list[int(p_choice) - 1]
    target_ip = selected_data["ip"]
    target_port = selected_data["port"]
    expected_mdns_hash = hashing.hash_convert_bytes(selected_data["ML-DSA-HASH"])

    print(f"\n[*] Initiating zero-trust connection to {target_ip}:{target_port}...")
    status = worker._route_outbound_connection(target_ip, target_port, expected_mdns_hash)

    if status == "UNPAIRED_BY_PEER":
        retry = input("\n[!] Error connecting: Most likely the peer removed you from pairing. Wish to re-pair now? (y/n): ").strip().lower()
        if retry == 'y':
            print(f"\n[*] Re-initiating connection to {target_ip}:{target_port} for Re-Pairing...")
            worker._route_outbound_connection(target_ip, target_port, expected_mdns_hash)

    return True


def manage_trusted_devices_menu(worker: NetworkWorker):
    while True:
        clear_screen()
        vault_id = worker.vault_id

        vault_peers = worker.peers.get_vault_peers(vault_id)
        peers_dict = {p['ml_dsa_hash']: p for p in vault_peers}
        peers = list(peers_dict.values())

        raw_peers_data = worker.peers.get_all_peers()
        raw_peers_dict = {rp['ml_dsa_hash']: rp for rp in raw_peers_data}
        raw_peers = list(raw_peers_dict.values())

        print("\n" + "="*55)
        print(" ⚙️  TRUSTED DEVICES MANAGER")
        print("="*55)
        print("1. Set Device Nickname (Current Vault)")
        print("2. Pause / Resume Sync (Current Vault)")
        print("3. Soft-Unpair a Device (Current Vault)")
        print("4. ☠️  Mark Device as COMPROMISED (Global)")
        print("5. 🛡️  Remove COMPROMISED Flag (Global)")
        print("0. Back")

        sub = input("\nSelect option: ").strip()
        if sub == '0':
            break
        if sub not in ('1', '2', '3', '4', '5'):
            continue

        use_global_list = sub in ('4', '5')
        active_list = raw_peers if use_global_list else peers
        list_title = "ALL KNOWN DEVICES (Global)" if use_global_list else "TRUSTED DEVICES (Current Vault)"

        print("\n" + "="*55)
        print(f" 🤝 {list_title}")
        print("="*55)

        if not active_list:
            input("   (No devices found in this category). Press Enter.")
            continue

        for idx, p in enumerate(active_list, 1):
            nick = p.get('nickname') or p.get('device_name') or "Unknown"
            dev_type = p.get('device_type') or "Unknown OS"
            short_h = p['ml_dsa_hash'].hex()[:8]

            if p.get('is_compromised') == 1:
                state = "☠️ COMPROMISED"
            elif p.get('is_paused') == 1:
                state = "⏸️ PAUSED"
            else:
                state = "🟢 ACTIVE"

            last_s = int(p.get('last_seen', 0))
            last_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(last_s)) if last_s > 0 else "Never"
            print(f"  {idx}. [{state}] {nick} ({dev_type}) | Hash: {short_h}... | Last Sync: {last_str}")

        print("-" * 55)

        idx_str = input("Select device number (0 to cancel): ").strip()
        if idx_str == '0' or not idx_str.isdigit() or not (1 <= int(idx_str) <= len(active_list)):
            continue

        target_peer = active_list[int(idx_str) - 1]
        t_hash = target_peer['ml_dsa_hash']
        t_name = target_peer.get('nickname') or target_peer.get('device_name')

        if sub == '1':
            new_nick = input(f"Enter new nickname for [{t_name}]: ").strip()
            if new_nick:
                worker.peers.set_nickname(t_hash, vault_id, new_nick)
                input("[+] Nickname updated. Press Enter.")

        elif sub == '2':
            currently_paused = (target_peer.get('is_paused') == 1)
            worker.peers.set_pause_state(t_hash, vault_id, not currently_paused)
            state_lbl = "RESUMED" if currently_paused else "PAUSED"
            input(f"[+] Sync {state_lbl} for [{t_name}]. Press Enter.")

        elif sub == '3':
            confirm = input(f"Soft-unpair [{t_name}]? (y/n): ").strip().lower()
            if confirm == 'y':
                worker.peers.remove_peer(t_hash, vault_id)
                input(f"[-] [{t_name}] unpaired. Press Enter.")

        elif sub == '4':
            confirm = input(f"⚠️ DANGER: Flag [{t_name}] as COMPROMISED? Next time it connects, its vault will self-destruct! (y/n): ").strip().lower()
            if confirm == 'y':
                worker.peers.mark_device_compromised(t_hash)
                input(f"[☠️] Dead Man's Switch ARMED for [{t_name}]. Press Enter.")

        elif sub == '5':
            confirm = input(f"Disarm Dead Man's Switch for [{t_name}]? (y/n): ").strip().lower()
            if confirm == 'y':
                worker.peers.remove_compromise_flag(t_hash)
                input(f"[+] Dead Man's Switch DISARMED for [{t_name}]. Press Enter.")


# ==========================================
# Main Menus
# ==========================================
def main_menu():
    clear_screen()
    node_id = os.getenv("SV_NODE", "1")
    print("\n" + "="*45)
    print(f" 🛡️  MONOLOG VAULT v4 (Node {node_id}) ")
    print("="*45)
    print("1. Create New Vault")
    print("2. Unlock Existing Vault")
    print("3. Clone / Import Vault from Peer (Network)")
    print("4. Exit")
    return input("Select an option: ").strip()


def vault_menu(vault_path, manager):
    clear_screen()
    daemon_active = getattr(manager, 'sync_daemon', None) and manager.sync_daemon.is_running
    sync_badge = "🟢 Auto-Sync" if daemon_active else "⏸️ Auto-Sync paused"
    print("\n" + "="*55)
    print(f" 🔓 ACTIVE VAULT: {os.path.basename(vault_path)} | {sync_badge}")
    print("="*55)
    print("1. Add a File or Folder (Ingest)")
    print("2. Open / Edit a File (Ghost Mode)")
    print("3. Delete Files / Folders")
    print("4. Rename a File / Folder")
    print("5. Restore a Deleted / Archived Version")
    print("6. View Network Sync Ledger")
    print("7. Run Defragmentation (Vacuum)")
    print("8. Rotate Master Encryption Key (Sever & Isolate)")
    print("9. Change Vault Password")
    print("10. Lock & Close Vault")
    print("11. Network Sync, Pairing & Device Manager")
    print("12. Sync Policy (Local-Only Files & Sync Health)")
    return input("Select an option: ").strip()


def run_cli():
    manager = None
    active_vault_path = ""
    vaults_dir = "Vaults"
    os.makedirs(vaults_dir, exist_ok=True)

    ACTION_NAMES = {
        0: "DELETE",
        1: "RENAME",
        2: "EDIT",
        3: "INGEST"
    }

    while True:
        if not manager:
            choice = main_menu()

            # 1. CREATE NEW VAULT
            if choice == '1':
                path = input("\nEnter new vault filename (e.g., test.scaf): ").strip()
                if not path:
                    continue
                if not path.endswith('.scaf'):
                    path += '.scaf'
                active_vault_path = os.path.join(vaults_dir, path)
                mp = input("Enter Master Password: ")
                wp = input("Enter Weak PIN: ")

                try:
                    manager = VaultManager(active_vault_path)
                    manager.create_new_vault(mp, wp)
                    start_vault_services(manager)
                    input("\n[+] Vault created and unlocked. Press Enter.")
                except Exception as e:
                    print(f"\n[!] Error: {e}")
                    manager = None
                    time.sleep(2)

            # 2. UNLOCK EXISTING VAULT
            elif choice == '2':
                existing_vaults = [f for f in os.listdir(vaults_dir) if f.endswith('.scaf')]
                if not existing_vaults:
                    input(f"\n[!] No .scaf vaults found in '{vaults_dir}'. Press Enter.")
                    continue

                print("\n[*] Available Vaults:")
                for idx, v_name in enumerate(existing_vaults, 1):
                    print(f"  {idx}. {v_name}")
                print("  0. Cancel")

                v_choice = input("\nSelect a vault number: ").strip()
                if v_choice == '0' or not v_choice.isdigit() or not (1 <= int(v_choice) <= len(existing_vaults)):
                    continue

                active_vault_path = os.path.join(vaults_dir, existing_vaults[int(v_choice) - 1])
                mp = input("Enter Master Password: ")
                wp = input("Enter Weak PIN: ")


                try:
                    manager = VaultManager(active_vault_path)
                    manager.unlock_hash(mp, wp)
                    manager.boot_vault()
                    start_vault_services(manager)
                    input("\n[+] Vault unlocked. Press Enter.")
                except Exception as e:
                    print(f"\n[!] Error unlocking vault: {e}")
                    manager = None
                    time.sleep(2)

            # 3. CLONE VAULT FROM PEER
            elif choice == '3':
                path = input("\nEnter destination filename for cloned vault (e.g., cloned.scaf): ").strip()
                if not path:
                    continue
                if not path.endswith('.scaf'):
                    path += '.scaf'
                active_vault_path = os.path.join(vaults_dir, path)

                try:
                    temp_manager = VaultManager(active_vault_path)
                    temp_manager.progress = TransferProgress()
                except Exception as e:
                    print(f"\n[!] Error preparing the vault file: {e}")
                    manager = None
                    time.sleep(2)
                    continue

                # DYNAMIC PORT FIX FOR CLONING:
                node_id = int(os.getenv("SV_NODE", "1"))
                listen_port = 65431 + node_id

                worker = NetworkWorker(vault_manager=temp_manager, port=listen_port)

                try:
                    connected = scan_and_connect_peer(worker, is_pair_mode=True)
                    if connected and getattr(temp_manager, 'dek', None):
                        worker.stop()  # Stop temp worker
                        manager = temp_manager
                        start_vault_services(manager) # Boot full services securely
                        input("\n[+] Vault cloned and unlocked. Press Enter.")
                    else:
                        worker.stop()
                        input("\n[-] Clone session ended without importing a vault. Press Enter.")
                except Exception as e:
                    worker.stop()
                    input(f"\n[!] Clone Error: {e}\nPress Enter.")

            # 4. EXIT
            elif choice == '4':
                break

        # =========================================================================
        # INSIDE UNLOCKED VAULT MENU
        # =========================================================================
        else:
            # Failsafe start for daemons
            start_vault_services(manager)
            choice = vault_menu(active_vault_path, manager)

            # 1. INGEST FILE
            if choice == '1':
                source = input("\nEnter full path of a local file or folder to upload: ").strip().strip('"')
                if not os.path.exists(source):
                    input("[!] Local file or folder not found. Press Enter.")
                    continue
                if os.path.isdir(source):
                    try:
                        ingest_folder(manager, source)
                    except Exception as e:
                        input(f"\n[!] Error: {e}\n{traceback.format_exc()}\nPress Enter.")
                    continue

                target_dir = pick_directory(manager)
                if target_dir:
                    default_name, ext = os.path.splitext(os.path.basename(source))
                    user_input = input(f"\nEnter filename [w/o extension] (Leave blank to use '{default_name + ext}'): ").strip()

                    if not user_input:
                        # User left it blank; use original name and extension
                        v_name = default_name + ext
                    else:
                        input_name, input_ext = os.path.splitext(user_input)

                        if input_ext == "":
                            v_name = user_input + ext
                        elif input_ext != ext:

                            print(f"[*] Note: Changed file extension from '{ext}' to '{input_ext}'")
                            v_name = user_input
                        else:
                            v_name = user_input

                    v_path = VaultDatabase._normalize_paths(target_dir + v_name)[0]
                    if not fits_path_limit(v_path):
                        input(f"[!] Path is longer than {VaultDatabase.MAX_PATH_BYTES} bytes. Press Enter.")
                        continue
                    existing = manager._index_active_paths().get(v_path)
                    edit_of = {}
                    if existing:
                        answer = input(f"[!] {v_path} already exists. [o]verwrite as a new version, "
                                       f"[k]eep both, or [c]ancel? ").strip().lower()
                        if answer.startswith("c") or not answer:
                            continue
                        if answer.startswith("k"):
                            v_path = manager.vaultdb.assign_name(v_path)
                        else:
                            edit_of = {"existing_uuid": existing[0], "existing_v_ts": existing[1]}

                    try:
                        manager.skewer.push(
                            LocalOpcodes.LOCAL_INGEST,
                            source_path=source,
                            virtual_path=v_path,
                            **edit_of
                        )
                        manager.skewer.task_queue.join()
                        input(f"\n[+] Added as {v_path}. Press Enter.")
                    except Exception as e:
                        input(f"\n[!] Error: {e}\n{traceback.format_exc()}\nPress Enter.")

            # 2. OPEN / EDIT IN GHOST MODE
            elif choice == '2':
                selection = explore_vault(manager)
                if selection:
                    uuid, v_ts = selection
                    try:
                        open_and_track_ghost_file(manager, uuid, v_ts)
                        input("\n[+] File closed. Edits saved if there were any. Press Enter.")
                    except Exception as e:
                        input(f"\n[!] Error: {e}\n{traceback.format_exc()}\nPress Enter.")

            # 3. DELETE FILES / FOLDERS
            elif choice == '3':
                selection = explore_vault(manager, mode="delete")
                if selection is not None:
                    try:
                        delete_entries(manager, selection)
                    except Exception as e:
                        input(f"\n[!] Error: {e}. Press Enter.")

            # 4. RENAME FILE / FOLDER
            elif choice == '4':
                selection = explore_vault(manager, mode="rename")
                if selection and selection[0] == "folder":
                    try:
                        rename_folder(manager, selection[1])
                    except Exception as e:
                        input(f"\n[!] Error: {e}. Press Enter.")
                elif selection:
                    _, uuid, v_ts = selection
                    new_path = input("Enter new path (e.g. /Photos/vacation.jpg): ").strip()
                    if new_path and not fits_path_limit(new_path):
                        input(f"[!] Path is longer than {VaultDatabase.MAX_PATH_BYTES} bytes. Press Enter.")
                    elif new_path:
                        if not new_path.startswith('/'):
                            new_path = '/' + new_path
                        try:
                            manager.skewer.push(
                                LocalOpcodes.LOCAL_RENAME,
                                uuid=uuid,
                                v_ts=v_ts,
                                new_virtual_path=new_path
                            )
                            manager.skewer.task_queue.join()
                            input("\n[+] Renamed successfully! Press Enter.")
                        except Exception as e:
                            input(f"\n[!] Error: {e}. Press Enter.")

            # 5. RESTORE ARCHIVED / DELETED VERSION
            elif choice == '5':
                selection = explore_vault(manager, include_deleted=True)
                if selection:
                    uuid, archived_v_ts = selection
                    try:
                        active_dict = dict(manager.vaultdb.get_active_files())
                        active_v_ts = active_dict.get(uuid, 0)

                        manager.skewer.push(
                            LocalOpcodes.LOCAL_RESTORE,
                            uuid=uuid,
                            active_v_ts=active_v_ts,
                            archived_v_ts=archived_v_ts
                        )
                        manager.skewer.task_queue.join()
                        input("\n[+] Version restored successfully! Press Enter.")
                    except Exception as e:
                        input(f"\n[!] Error: {e}\n{traceback.format_exc()}\nPress Enter.")

            # 6. VIEW COMPACTED SYNC LEDGER
            elif choice == '6':
                clear_screen()
                print("\n" + "="*65 + "\n 📜 CURRENT COMPACTED SYNC LEDGER\n" + "="*65)
                try:
                    ledger_data = manager.ledger.get_ledger()
                    local_only = manager.local_only_uuids()
                    if not ledger_data:
                        print("Ledger is currently empty.")
                    else:
                        for idx, event in enumerate(ledger_data, 1):
                            uuid, meta_ts, action, data_ts, is_del = event
                            meta = manager.vaultdb.get_meta(uuid, meta_ts)
                            path = meta['virtual_path'] if meta else "DELETED / TOMBSTONE"
                            act_str = ACTION_NAMES.get(action, str(action))
                            note = "  | 🔒 local only, not sent to peers" if uuid in local_only else ""
                            print(f"{idx}. [{act_str:<6}] ...{uuid.hex()[-8:]} | DataTS: {data_ts} | MetaTS: {meta_ts} | Del: {is_del} | {path}{note}")
                except Exception as e:
                    print(f"[!] Could not read ledger: {e}")
                input("\nPress Enter to return.")

            # 7. VACUUM / DEFRAGMENT
            elif choice == '7':
                print("\n" + "="*40 + "\n 🧹 RUNNING DEFRAGMENTATION\n" + "="*40)
                try:
                    manager.skewer.push(LocalOpcodes.VACUUM)
                    manager.skewer.task_queue.join()
                    input("\n[+] Vacuum complete. Press Enter.")
                except Exception as e:
                    input(f"\n[!] Error during defragmentation: {e}\n{traceback.format_exc()}\nPress Enter.")

            # 8. ROTATE TITANIUM DEK + COMPROMISED DEVICE PROMPT
            elif choice == '8':
                print("\n" + "="*45 + "\n 🔑 ROTATING TITANIUM DEK (SEVER & ISOLATE)\n" + "="*45)
                mp = input("Enter Current Master Password: ")
                wp = input("Enter Current Weak PIN: ")

                try:
                    worker = manager.worker
                    worker.peers.create_db()
                    old_vault_id = worker.vault_id
                    paired_peers = worker.peers.get_vault_peers(old_vault_id)

                    if not paired_peers:
                        print("\n[*] No paired devices found for this vault.")
                        print("[*] Skipping network isolation prompt (no peers to flag).")
                    else:
                        print("\n" + "-"*45)
                        print(" ⚠️  NETWORK ISOLATION (DEAD MAN'S SWITCH)")
                        print("-" * 45)
                        print("The Master Key is changing. You can flag currently paired")
                        print("devices as COMPROMISED. The next time they connect, their")
                        print("copy of the vault will self-destruct (Nuclear Wipe).")

                        print("\nCurrently Paired Devices:")
                        for idx, p in enumerate(paired_peers, 1):
                            nick = p.get('nickname') or p.get('device_name') or "Unknown"
                            print(f"  {idx}. {nick}")

                        print("\nOptions:")
                        print("  [all]  Nuke ALL devices")
                        print("  [none] Nuke NO devices (just sever connection)")
                        print("  [1,3]  Nuke specific devices (comma-separated)")

                        nuke_choice = input("\nEnter choice (all/none/1,2...): ").strip().lower()

                        if nuke_choice == 'all':
                            for p in paired_peers:
                                worker.peers.mark_device_compromised(p['ml_dsa_hash'])
                            print("[☠️] All previous peers flagged for NUCLEAR_WIPE.")

                        elif nuke_choice != 'none' and nuke_choice:
                            indices = [i.strip() for i in nuke_choice.split(',')]
                            for i_str in indices:
                                if i_str.isdigit():
                                    idx = int(i_str) - 1
                                    if 0 <= idx < len(paired_peers):
                                        t_hash = paired_peers[idx]['ml_dsa_hash']
                                        worker.peers.mark_device_compromised(t_hash)
                                        print(f"[☠️] {paired_peers[idx].get('device_name', 'Device')} flagged for NUCLEAR_WIPE.")

                    manager.skewer.push(LocalOpcodes.ROTATE_DEK, master_pass=mp, weak_pass=wp)
                    manager.skewer.task_queue.join()

                    print("\n[+] Master Key Rotated & Ledger Wiped!")
                    print("[*] Vault is now LOCKED for security. You must re-authenticate with the new password.")
                    input("Press Enter to return to the Main Menu...")

                    stop_vault_services(manager)
                    manager = None
                    active_vault_path = ""

                except Exception as e:
                    input(f"\n[!] Error rotating key: {e}\n{traceback.format_exc()}\nPress Enter.")

            # 9. CHANGE VAULT PASSWORD
            elif choice == '9':
                print("\n" + "="*40 + "\n 🔄 CHANGING VAULT PASSWORD\n" + "="*40)
                old_mp = input("Enter Current Master Password: ")
                old_wp = input("Enter Current Weak PIN: ")
                print("-" * 40)
                new_mp = input("Enter NEW Master Password: ")
                new_wp = input("Enter NEW Weak PIN: ")

                try:
                    manager.skewer.push(
                        LocalOpcodes.CHANGE_PASS,
                        old_mp=old_mp,
                        old_wp=old_wp,
                        new_mp=new_mp,
                        new_wp=new_wp
                    )
                    manager.skewer.task_queue.join()
                    input("\n[+] Password successfully changed! Vault remains active. Press Enter.")
                except Exception as e:
                    input(f"\n[!] Error changing password: {e}\nPress Enter.")

            # 10. LOCK & CLOSE VAULT
            elif choice == '10':
                stop_vault_services(manager)
                manager.lock_vault()
                input("\n[*] Vault locked. Press Enter.")
                manager = None
                active_vault_path = ""

            # 11. NETWORK SYNC, PAIRING & DEVICE MANAGER
            elif choice == '11':
                worker = manager.worker
                daemon = manager.sync_daemon

                while True:
                    clear_screen()
                    daemon_status = "🟢 Running" if daemon.is_running else "⏸️ Paused"
                    print("\n" + "="*40 + "\n 🌐 NETWORK\n" + "="*40)
                    device_name, device_type = worker.get_device_identity()
                    print(f"Device    : {device_name} ({device_type})")
                    print(f"Port      : {worker.port}")
                    print(f"Auto-Sync : {daemon_status}")
                    print(f"Vault ID  : {worker.vault_id.hex()[:16]}")
                    print("-" * 40)
                    print("1. Pairing Mode (let a device pair / clone)")
                    print("2. Pair with a Device")
                    print("3. Trusted Devices")
                    print("4. Pause / Resume Auto-Sync")
                    print("5. Sync Now")
                    print("0. Back")

                    net_choice = input("\nSelect option: ").strip()

                    if net_choice == '0':
                        break
                    elif net_choice == '1':
                        worker.enable_pairing_mode()
                        print("[*] Pairing mode on for 10 minutes (Ctrl+C to stop).")
                        start_t = time.time()
                        try:
                            while time.time() - start_t < 600:
                                time.sleep(1)
                            print("\n[*] 10-minute Pairing Mode window expired.")
                        except KeyboardInterrupt:
                            print("\n[*] Exited Pairing Mode.")
                        finally:
                            worker.disable_pairing_mode()
                            input("Press Enter to continue.")
                    elif net_choice == '2':
                        scan_and_connect_peer(worker, is_pair_mode=True)
                        input("\nPress Enter to continue.")
                    elif net_choice == '3':
                        manage_trusted_devices_menu(worker)
                    elif net_choice == '4':
                        if daemon.is_running:
                            daemon.stop()
                            input("\n[⏸️] Auto-Sync paused. Press Enter.")
                        else:
                            daemon.start()
                            input("\n[🟢] Auto-Sync running. Press Enter.")
                    elif net_choice == '5':
                        t0 = time.perf_counter()
                        if scan_and_connect_peer(worker, is_pair_mode=False):
                            input(f"\n[*] Sync finished in {time.perf_counter() - t0:.2f} s. Press Enter.")

            # 12. SYNC POLICY
            elif choice == '12':
                try:
                    sync_policy_menu(manager)
                except Exception as e:
                    input(f"\n[!] Error: {e}\n{traceback.format_exc()}\nPress Enter.")


if __name__ == "__main__":
    run_cli()