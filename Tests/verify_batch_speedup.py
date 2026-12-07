"""Independent verification of the Phase 1-3 batch-ingest speedup.

Each check below targets exactly one change and prints PASS/FAIL with the
evidence it used, so every claim can be confirmed in isolation rather than
inferred from an end-to-end benchmark.

Run from the project root:   venv\Scripts\python.exe Tests\verify_batch_speedup.py
"""
import concurrent.futures
import hashlib
import os
import queue
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from modules.orchestrator import VaultManager
from modules.orchestrator.surgeon import VaultDynamicManager
from modules.system import VaultIO, LocalOpcodes, Opcodes
from modules.daemons import SyncLedger, TaSkewer

MP, WP = "masterpass123", "weak99"
RESULTS = []


def check(name, condition, evidence=""):
    RESULTS.append((name, bool(condition), evidence))
    print(f"  [{'PASS' if condition else 'FAIL'}] {name}" + (f"  -- {evidence}" if evidence else ""))


def sha(b):
    return hashlib.sha256(b).hexdigest()


def new_vault(work, name):
    m = VaultManager(os.path.join(work, name))
    m.create_new_vault(MP, WP)
    return m


def reopen(path):
    m = VaultManager(path)
    m.unlock_hash(MP, WP)
    m.boot_vault()
    return m


def paths_of(m):
    return sorted(m.vaultdb.get_meta(u, t)["virtual_path"] for u, t in m.vaultdb.get_active_files())


def read_vpath(m, vpath):
    for u, t in m.vaultdb.get_active_files():
        meta = m.vaultdb.get_meta(u, t)
        if meta and meta["virtual_path"] == vpath:
            return b"".join(m.stream_file(u, t)), (u, t)
    return None, None


# =====================================================================
# C1-C4: VaultIO primitives, verified against the raw bytes on disk
# =====================================================================
def verify_vaultio(work):
    print("\n[C1-C4] VaultIO append primitives")
    p = os.path.join(work, "raw.bin")
    with open(p, "wb") as f:
        f.write(b"\x00" * 127)          # stand in for Zones 0-2
    io = VaultIO(p)

    a, b = os.urandom(5000), os.urandom(3000)
    (s1, e1) = io.append_cargo(a)                  # legacy call style, fsync default
    (s2, e2) = io.append_cargo(b, fsync=False)     # deferred flush

    check("C1 append_cargo returns the true file offsets",
          (s1, e1, s2, e2) == (127, 127 + 5000, 127 + 5000, 127 + 8000),
          f"got {(s1, e1, s2, e2)}")
    check("C1 bytes land exactly at the returned coordinates",
          io.read_cargo(s1, e1) == a and io.read_cargo(s2, e2) == b)
    check("C1 Zone 0-2 region is untouched by appends",
          open(p, "rb").read(127) == b"\x00" * 127)

    src = os.path.join(work, "external.bin")
    payload = os.urandom(3 * 1024 * 1024 + 123)          # spans several 1 MB copy blocks
    with open(src, "wb") as f:
        f.write(payload + b"TRAILING-BYTES-NOT-PART-OF-THE-CHECKPOINT")
    before = io.get_eof()
    base = io.append_external(src, len(payload))
    check("C3 append_external returns the vault offset the copy starts at",
          base == before, f"base={base} eof_before={before}")
    check("C3 append_external copies exactly `length` bytes, not the whole source",
          io.get_eof() == before + len(payload), f"grew by {io.get_eof() - before}")
    check("C3 bytes land intact across copy-block boundaries",
          io.read_cargo(base, base + len(payload)) == payload)
    try:
        io.append_external(src, len(payload) + 10 ** 6)
        refused = False
    except EOFError:
        refused = True
    check("C3 append_external refuses a source shorter than `length`", refused)

    size_before = io.get_eof()
    io.fsync_vault()
    check("C4 fsync_vault does not alter length or content",
          io.get_eof() == size_before and io.read_cargo(s1, e1) == a)

    # fsync=False must still produce byte-identical output to fsync=True
    outputs = []
    for name, deferred in (("raw_sync.bin", False), ("raw_defer.bin", True)):
        path = os.path.join(work, name)
        with open(path, "wb") as f:
            f.write(b"\x00" * 127)
        vio = VaultIO(path)
        for blob in (a, b, payload):
            vio.append_cargo(blob, fsync=not deferred)
        vio.fsync_vault()
        outputs.append(open(path, "rb").read())
    check("C2 fsync=False yields byte-identical output to fsync=True",
          outputs[0] == outputs[1])


# =====================================================================
# C5: the crash-safety machinery was genuinely left alone
# =====================================================================
def verify_untouched(work):
    print("\n[C5] Crash-safety code left untouched")
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    for fn in ("atomic_map_swap", "atomic_lockbox_swap", "atomic_header_swap", "rescue_vault"):
        old = subprocess.run(["git", "show", f"HEAD:modules/system/vaultio.py"],
                             cwd=root, capture_output=True, text=True).stdout
        new = open(os.path.join(root, "modules/system/vaultio.py"), encoding="utf-8").read()

        def body(src, name):
            i = src.index(f"def {name}(")
            rest = src[i:]
            # cut at the next method definition at the same indent
            nxt = rest.find("\n    def ", 1)
            return rest[:nxt if nxt > 0 else len(rest)].strip()

        check(f"C5 {fn}() is byte-identical to HEAD", body(old, fn) == body(new, fn))


# =====================================================================
# C6-C8: SyncLedger batching
# =====================================================================
def verify_ledger(work):
    print("\n[C6-C8] SyncLedger batch commit")
    lp = os.path.join(work, "led.enc")
    dek = bytearray(os.urandom(32))
    led = SyncLedger(lp, dek)

    u1, u2, u3 = os.urandom(16), os.urandom(16), os.urandom(16)
    led.append_event(u1, 1000, SyncLedger.ACTION_INGEST)          # flush=True
    check("C6 flush=True writes the .enc ledger file", os.path.exists(lp))

    before = os.path.getsize(lp), os.path.getmtime(lp)
    time.sleep(0.05)
    led.begin_batch()
    led.append_event(u2, 2000, SyncLedger.ACTION_INGEST, flush=False)
    led.append_event(u3, 2000, SyncLedger.ACTION_INGEST, flush=False)
    after = os.path.getsize(lp), os.path.getmtime(lp)
    check("C6 flush=False performs no disk write at all", before == after,
          f"{before} vs {after}")

    led.commit_batch()
    check("C6 commit_batch flushes once and persists every row",
          os.path.getmtime(lp) != before[1] and
          set(SyncLedger(lp, dek).get_unsynced_payload()) == {u1, u2, u3})

    # Granular rollback. The concurrent write must happen on a *different*
    # thread, because that is what distinguishes it from the batch's own work.
    led.begin_batch()
    led.append_event(u1, 9999, SyncLedger.ACTION_EDIT, flush=False)   # batch touches u1
    led.mark_synced(u2, 7777, 7777, flush=False)                      # batch touches u2

    concurrent_uuid = os.urandom(16)
    other = threading.Thread(target=led.append_event,
                             args=(concurrent_uuid, 5555, SyncLedger.ACTION_INGEST))
    other.start()
    other.join()
    check("C7 the undo log records only the batch owner's writes",
          set(led._batch_undo) == {u1, u2},
          f"{len(led._batch_undo)} rows recorded, concurrent row captured="
          f"{concurrent_uuid in led._batch_undo}")
    led.rollback_batch()

    state = led.get_unsynced_payload()
    check("C7 rollback restores only the rows the batch touched",
          state[u1] == [1000, 1000, False] and state[u2] == [2000, 2000, False],
          f"u1={state[u1]} u2={state[u2]}")
    check("C7 rollback preserves a concurrent writer's row",
          concurrent_uuid in state and state[concurrent_uuid] == [5555, 5555, False],
          f"present={concurrent_uuid in state}")
    fresh = os.urandom(16)
    led.begin_batch()
    led.append_event(fresh, 4242, SyncLedger.ACTION_INGEST, flush=False)
    led.rollback_batch()
    check("C7 rollback deletes a row that did not exist before the batch",
          fresh not in led.get_unsynced_payload())

    try:
        led.begin_batch(); led.begin_batch()
        nested_guard = False
    except RuntimeError:
        nested_guard = True
    finally:
        led.rollback_batch()
    check("C8 nested begin_batch is refused", nested_guard)

    led.rollback_batch()  # no batch open
    check("C8 rollback_batch with no open batch is a safe no-op", True)
    led.close()


# =====================================================================
# C9-C10: bounded encryption window
# =====================================================================
def verify_window(work):
    print("\n[C9-C10] Bounded encryption window")
    m = new_vault(work, "win.scaf")
    try:
        inflight = {"now": 0, "max": 0}
        lock = threading.Lock()
        real = m._worker_encrypt

        def traced(coords):
            with lock:
                inflight["now"] += 1
                inflight["max"] = max(inflight["max"], inflight["now"])
            try:
                time.sleep(0.002)
                return real(coords)
            finally:
                with lock:
                    inflight["now"] -= 1

        m._worker_encrypt = traced
        big = os.path.join(work, "w.bin")
        payload = os.urandom(40 * 1024 * 1024)       # 20 chunks of 2 MB
        with open(big, "wb") as f:
            f.write(payload)

        with concurrent.futures.ThreadPoolExecutor() as ex:
            out = list(m._encrypt_window(ex, m._chunked_coordinates(big), 2 * 1024 * 1024))

        expected_window = (32 * 1024 * 1024) // (2 * 2 * 1024 * 1024)
        check("C9 in-flight chunks never exceed the computed window",
              inflight["max"] <= expected_window,
              f"peak {inflight['max']} in flight, window {expected_window}")
        check("C9 window yields one result per chunk", len(out) == 20, f"got {len(out)}")

        m._worker_encrypt = real
        # Order preservation is the critical property: a reordered yield would
        # pair each IV with the wrong ciphertext and corrupt files silently.
        with concurrent.futures.ThreadPoolExecutor() as ex:
            pairs = list(m._encrypt_window(ex, m._chunked_coordinates(big), 2 * 1024 * 1024))
        from modules.crypto_core import AesGcm
        dec = AesGcm(m.dek)
        rebuilt = b"".join(dec.decrypt_cipherstream(iv, ct) for iv, ct in pairs)
        check("C9 window preserves submission order (IV/ciphertext pairing)",
              sha(rebuilt) == sha(payload))

        tracemalloc.start()
        m.ingest_file(big, virtual_filepath="/w.bin")
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        got, _ = read_vpath(m, "/w.bin")
        check("C10 40 MB multi-chunk file round-trips byte-identically",
              got is not None and sha(got) == sha(payload))
        check("C10 peak allocation stays well under the file size",
              peak < 40 * 1024 * 1024, f"peak {peak/1048576:.1f} MB for a 40 MB file")
    finally:
        m.lock_vault()


# =====================================================================
# C11: _load_state_from_disc matches the old boot_vault behaviour
# =====================================================================
def verify_reload(work):
    print("\n[C11] _load_state_from_disc")
    folder = os.path.join(work, "r"); os.makedirs(folder)
    for i in range(6):
        with open(os.path.join(folder, f"q{i}.bin"), "wb") as f:
            f.write(os.urandom(700))
    vp = os.path.join(work, "rl.scaf")
    m = new_vault(work, "rl.scaf")
    m.batch_ingest(folder, show_progress=False)
    expect_paths = paths_of(m)
    expect_keys = sorted(m.hashmap.get_all_file_ids())
    m.lock_vault()

    m2 = reopen(vp)
    check("C11 empty-vault and populated-vault boot both work",
          paths_of(m2) == expect_paths, f"{len(paths_of(m2))} files")
    check("C11 hashmap keys survive the reload",
          sorted(m2.hashmap.get_all_file_ids()) == expect_keys)

    # calling it a second time must be idempotent (it closes the old db first)
    m2._load_state_from_disc()
    check("C11 reload is idempotent and leaks no sqlite connection",
          paths_of(m2) == expect_paths and sorted(m2.hashmap.get_all_file_ids()) == expect_keys)
    m2.lock_vault()

    v_empty = os.path.join(work, "empty.scaf")
    me = new_vault(work, "empty.scaf")
    me.lock_vault()
    me2 = reopen(v_empty)
    check("C11 a vault with L==0 (never written) still boots",
          me2.vaultdb.get_active_files() == [])
    me2.lock_vault()


# =====================================================================
# C12-C15: batch_ingest behaviour
# =====================================================================
def verify_batch(work):
    print("\n[C12-C15] batch_ingest")
    src = os.path.join(work, "b"); os.makedirs(os.path.join(src, "nested", "deep"))
    truth = {}
    spec = [("a.bin", 1024), ("empty.bin", 0), ("exact.bin", 2 * 1024 * 1024),
            ("multi.bin", 5 * 1024 * 1024), ("nested/n.bin", 2048),
            ("nested/deep/d.bin", 4096)]
    for rel, size in spec:
        data = os.urandom(size)
        with open(os.path.join(src, rel.replace("/", os.sep)), "wb") as f:
            f.write(data)
        truth["/" + rel] = data

    vp = os.path.join(work, "bi.scaf")
    m = new_vault(work, "bi.scaf")
    s = m.batch_ingest(src, show_progress=False)
    check("C12 every file in the tree is staged and ingested",
          s["files"] == len(truth) and s["ingested"] == len(truth) and s["edited"] == 0,
          f"files={s['files']} ingested={s['ingested']} skipped={len(s['skipped'])}")
    check("C12 reported byte total matches the source tree",
          s["bytes"] == sum(len(v) for v in truth.values()))
    m.lock_vault()

    m = reopen(vp)
    mismatches = [p for p, d in truth.items()
                  if (lambda g: g is None or sha(g) != sha(d))(read_vpath(m, p)[0])]
    check("C12 all files survive lock -> reopen -> stream byte-identically",
          not mismatches, f"{len(truth) - len(mismatches)}/{len(truth)} exact; bad={mismatches}")
    check("C12 nested directories map to nested virtual paths",
          "/nested/deep/d.bin" in paths_of(m), str(paths_of(m)))
    check("C12 a 0-byte file is ingested and streams back empty",
          read_vpath(m, "/empty.bin")[0] == b"")

    # C13: EDIT path parity with ingest_file
    time.sleep(1.1)
    new_data = os.urandom(9000)
    with open(os.path.join(src, "a.bin"), "wb") as f:
        f.write(new_data)
    _, before = read_vpath(m, "/a.bin")
    s2 = m.batch_ingest(src, show_progress=False)
    got, after = read_vpath(m, "/a.bin")
    check("C13 an existing virtual path becomes an EDIT, not a duplicate",
          s2["edited"] == len(truth) and s2["ingested"] == 0 and len(paths_of(m)) == len(truth),
          f"edited={s2['edited']} ingested={s2['ingested']} live={len(paths_of(m))}")
    check("C13 the edited file reads back as the new content",
          got is not None and sha(got) == sha(new_data))
    check("C13 the edit reuses the same uuid with a newer v_ts",
          before[0] == after[0] and after[1] > before[1], f"{before[1]} -> {after[1]}")
    check("C13 untouched files keep their content across the re-ingest",
          sha(read_vpath(m, "/multi.bin")[0]) == sha(truth["/multi.bin"]))

    # C15: naming
    check("C15 _virtual_join normalises separators and prefixes",
          m._virtual_join("", "a\\b.bin") == "/a/b.bin" and
          m._virtual_join("docs/2026", "a.bin") == "/docs/2026/a.bin" and
          m._virtual_join("/x/", "n/f.bin") == "/x/n/f.bin")
    s3 = m.batch_ingest(src, overwrite_existing=False, show_progress=False)
    live = paths_of(m)
    check("C15 overwrite_existing=False creates non-colliding copies instead",
          s3["ingested"] == len(truth) and "/a (1).bin" in live and len(live) == 2 * len(truth),
          f"ingested={s3['ingested']} live={len(live)}")
    reserved = set()
    r1 = m._reserve_path("/zz.bin", reserved)
    r2 = m._reserve_path("/zz.bin", reserved)
    check("C15 _reserve_path refuses to hand out the same name twice in one batch",
          r1 == "/zz.bin" and r2 == "/zz (1).bin", f"{r1} / {r2}")
    m.lock_vault()

    # C14: failed commit must leave the vault exactly as it was
    print("\n[C14] Failed-commit rollback")
    vp2 = os.path.join(work, "rb.scaf")
    m = new_vault(work, "rb.scaf")
    good = os.path.join(work, "g"); os.makedirs(good)
    for i in range(4):
        with open(os.path.join(good, f"g{i}.bin"), "wb") as f:
            f.write(os.urandom(600))
    m.batch_ingest(good, show_progress=False)
    pre_paths, pre_ledger = paths_of(m), dict(m.ledger.get_unsynced_payload())
    pre_pointer = m.vaultio.read_pointer()
    pre_eof = m.vaultio.get_eof()

    bad = os.path.join(work, "bd"); os.makedirs(bad)
    for i in range(4):
        with open(os.path.join(bad, f"b{i}.bin"), "wb") as f:
            f.write(os.urandom(600))
    real_sync = m.sync_map_to_disc
    m.sync_map_to_disc = lambda: (_ for _ in ()).throw(OSError("simulated disk full"))
    raised = False
    try:
        m.batch_ingest(bad, show_progress=False)
    except OSError:
        raised = True
    m.sync_map_to_disc = real_sync

    check("C14 a failing commit propagates the exception", raised)
    check("C14 the ledger is restored to its pre-batch state",
          dict(m.ledger.get_unsynced_payload()) == pre_ledger)
    check("C14 in-memory state is reloaded, so the failed batch is not visible",
          paths_of(m) == pre_paths, f"{len(paths_of(m))} files, expected {len(pre_paths)}")
    check("C14 the Zone 2 pointer was never swapped",
          m.vaultio.read_pointer() == pre_pointer)
    check("C14 orphaned cargo remains past the old EOF (for VACUUM, not truncation)",
          m.vaultio.get_eof() > pre_eof, f"{pre_eof} -> {m.vaultio.get_eof()}")
    m.lock_vault()

    m = reopen(vp2)
    check("C14 after reboot the vault shows only the pre-batch files",
          paths_of(m) == pre_paths and not any(p.startswith("/b") for p in paths_of(m)),
          str(paths_of(m)))
    surgeon = VaultDynamicManager(m)
    before_size = os.path.getsize(vp2)
    surgeon.run_vacuum()
    check("C14 VACUUM reclaims the orphaned bytes",
          os.path.getsize(vp2) < before_size,
          f"{before_size} -> {os.path.getsize(vp2)} bytes")
    check("C14 every file is still readable after VACUUM",
          all(read_vpath(m, p)[0] is not None for p in paths_of(m)))
    m.lock_vault()


# =====================================================================
# C16: skewer routing
# =====================================================================
def verify_skewer(work):
    print("\n[C16] TaSkewer LOCAL_BATCH routing")
    folder = os.path.join(work, "sk"); os.makedirs(folder)
    for i in range(5):
        with open(os.path.join(folder, f"s{i}.bin"), "wb") as f:
            f.write(os.urandom(800))
    m = new_vault(work, "sk.scaf")
    try:
        m.skewer = TaSkewer(m)
        m.skewer.push(LocalOpcodes.LOCAL_BATCH, folder_path=folder, show_progress=False)
        m.skewer.task_queue.join()
        check("C16 LOCAL_BATCH dispatches batch_ingest on the skewer thread",
              len(m.vaultdb.get_active_files()) == 5,
              f"{len(m.vaultdb.get_active_files())} files ingested via queue")
        check("C16 opcode is distinct from every other LocalOpcode",
              LocalOpcodes.LOCAL_BATCH == b"Q1007" and
              len({v for k, v in vars(LocalOpcodes).items() if not k.startswith('_')}) ==
              len([v for k, v in vars(LocalOpcodes).items() if not k.startswith('_')]))
        m.skewer.stop()
    finally:
        m.lock_vault()


# =====================================================================
# C17: the speedup itself
# =====================================================================
def verify_speedup(work, n=1000, kb=1):
    print(f"\n[C17] Speedup and storage inflation ({n} x {kb} KB)")
    folder = os.path.join(work, "bench"); os.makedirs(folder)
    for i in range(n):
        with open(os.path.join(folder, f"f{i:05d}.bin"), "wb") as f:
            f.write(os.urandom(kb * 1024))
    raw = n * kb * 1024

    vb = os.path.join(work, "bench_batch.scaf")
    m = new_vault(work, "bench_batch.scaf")
    t0 = time.perf_counter()
    m.batch_ingest(folder, show_progress=False)
    bt = time.perf_counter() - t0
    bs = os.path.getsize(vb)
    m.lock_vault()

    vs = os.path.join(work, "bench_single.scaf")
    m2 = new_vault(work, "bench_single.scaf")
    t0 = time.perf_counter()
    for i in range(n):
        m2.ingest_file(os.path.join(folder, f"f{i:05d}.bin"), virtual_filepath=f"/f{i:05d}.bin")
    st = time.perf_counter() - t0
    ss = os.path.getsize(vs)
    m2.lock_vault()

    print(f"    batch_ingest : {bt:7.3f}s  {bt*1000/n:7.3f} ms/file  "
          f"{bs/1048576:8.3f} MB  inflation +{(bs-raw)/raw*100:9.2f}%")
    print(f"    ingest_file  : {st:7.3f}s  {st*1000/n:7.3f} ms/file  "
          f"{ss/1048576:8.3f} MB  inflation +{(ss-raw)/raw*100:9.2f}%")
    check("C17 batch_ingest is substantially faster than per-file ingest",
          bt < st / 3, f"{st/bt:.1f}x faster")
    check("C17 batch_ingest produces a dramatically smaller vault",
          bs < ss / 3, f"{ss/bs:.0f}x smaller")
    # both vaults must hold identical content despite the different write paths
    m, m2 = reopen(vb), reopen(vs)
    same = all(sha(read_vpath(m, p)[0]) == sha(read_vpath(m2, p)[0]) for p in paths_of(m)[:50])
    check("C17 both write paths yield identical file content", same, "sampled 50 files")
    m.lock_vault(); m2.lock_vault()


# =====================================================================
# C18: 4a -- an empty file must survive both write paths
# =====================================================================
def verify_empty(work):
    print()
    print("[C18] Zero-byte files (4a)")
    src = os.path.join(work, "empty_src")
    os.makedirs(src, exist_ok=True)
    open(os.path.join(src, "zero.bin"), "wb").close()
    with open(os.path.join(src, "normal.bin"), "wb") as f:
        f.write(b"x" * 500)

    # --- per-file path ---
    m = new_vault(work, "c18_single.scaf")
    m.ingest_file(os.path.join(src, "zero.bin"), "/zero.bin")
    blob, ids = read_vpath(m, "/zero.bin")
    check("C18 ingest_file stores a 0-byte file and streams it back empty",
          blob == b"", f"got {blob!r}")
    check("C18 ingest_file gives the empty file exactly one chunk",
          ids and len(m.hashmap.get_meta(*ids)) == 1,
          f"{len(m.hashmap.get_meta(*ids)) if ids else 'no row'} chunk(s)")
    path_single = m.filepath
    m.lock_vault()
    m2 = reopen(path_single)
    blob2, _ = read_vpath(m2, "/zero.bin")
    check("C18 the empty file is still empty after a reboot", blob2 == b"", f"got {blob2!r}")
    m2.lock_vault()

    # --- batch path ---
    mb = new_vault(work, "c18_batch.scaf")
    mb.batch_ingest(src, show_progress=False)
    bz, bids = read_vpath(mb, "/zero.bin")
    bn, _ = read_vpath(mb, "/normal.bin")
    check("C18 batch_ingest stores a 0-byte file and streams it back empty",
          bz == b"", f"got {bz!r}")
    check("C18 batch_ingest gives the empty file exactly one chunk",
          bids and len(mb.hashmap.get_meta(*bids)) == 1,
          f"{len(mb.hashmap.get_meta(*bids)) if bids else 'no row'} chunk(s)")
    check("C18 a normal file in the same batch is unaffected", bn == b"x" * 500, f"{len(bn or b'')} bytes")
    mb.lock_vault()


# =====================================================================
# C19: 4b -- commit-time re-validation of stale staging decisions
# =====================================================================
def _stage_then_interfere(m, interference):
    """Fires `interference` after _stage_folder returns, which is exactly the
    window batch_ingest spends encrypting."""
    original = m._stage_folder

    def wrapper(*a, **kw):
        staged, skipped = original(*a, **kw)
        interference()
        return staged, skipped

    m._stage_folder = wrapper


def _active_rows(m, uuid):
    return [t for u, t in m.vaultdb.get_active_files() if u == uuid]


def verify_revalidate(work):
    print()
    print("[C19] Commit-time re-validation (4b)")
    src = os.path.join(work, "reval_src")
    os.makedirs(src, exist_ok=True)
    with open(os.path.join(src, "a.txt"), "wb") as f:
        f.write(b"BATCH-CONTENT")

    # ---- control: nothing interferes, so nothing is reconciled ----
    m = new_vault(work, "c19_control.scaf")
    s = m.batch_ingest(src, show_progress=False)
    check("C19 a quiet batch reconciles nothing", s["reconciled"] == 0, f"reconciled={s['reconciled']}")
    m.lock_vault()

    # ---- scenario A: the path is EDITED during the window ----
    m = new_vault(work, "c19_edit.scaf")
    other = os.path.join(work, "interfere_a.txt")
    with open(other, "wb") as f:
        f.write(b"INTERFERING-EDIT")
    m.ingest_file(os.path.join(src, "a.txt"), "/a.txt")
    uuid, first_v_ts = read_vpath(m, "/a.txt")[1]

    def edit_meanwhile():
        m.ingest_file(other, "/a.txt", existing_uuid=uuid,
                      existing_v_ts=first_v_ts, override_v_ts=first_v_ts + 50)

    _stage_then_interfere(m, edit_meanwhile)
    s = m.batch_ingest(src, show_progress=False)
    rows = _active_rows(m, uuid)
    check("C19-A an edit during the window is detected", s["reconciled"] == 1, f"reconciled={s['reconciled']}")
    check("C19-A the uuid still has exactly one active version", len(rows) == 1, f"v_ts rows: {rows}")
    check("C19-A the new v_ts is ahead of the version written during the window",
          rows and rows[0] > first_v_ts + 50, f"{rows} vs interfering {first_v_ts + 50}")
    blob, _ = read_vpath(m, "/a.txt")
    check("C19-A the batch content wins and is readable", blob == b"BATCH-CONTENT", f"got {blob!r}")
    path_a = m.filepath
    m.lock_vault()
    mr = reopen(path_a)
    check("C19-A still exactly one active version after a reboot",
          len(_active_rows(mr, uuid)) == 1, f"{_active_rows(mr, uuid)}")
    mr.lock_vault()

    # ---- scenario B: the path is DELETED during the window ----
    m = new_vault(work, "c19_del.scaf")
    m.ingest_file(os.path.join(src, "a.txt"), "/a.txt")
    uuid_b, v_b = read_vpath(m, "/a.txt")[1]
    _stage_then_interfere(m, lambda: m.delete_file(uuid_b, v_b))
    s = m.batch_ingest(src, show_progress=False)
    rows = _active_rows(m, uuid_b)
    check("C19-B a delete during the window is detected", s["reconciled"] == 1, f"reconciled={s['reconciled']}")
    check("C19-B the uuid has exactly one active version, not two", len(rows) == 1, f"v_ts rows: {rows}")
    blob, _ = read_vpath(m, "/a.txt")
    check("C19-B the re-ingested file is readable", blob == b"BATCH-CONTENT", f"got {blob!r}")
    m.lock_vault()

    # ---- scenario C: an INGEST's path is CLAIMED during the window ----
    m = new_vault(work, "c19_claim.scaf")
    squatter = os.path.join(work, "squatter.txt")
    with open(squatter, "wb") as f:
        f.write(b"SQUATTER")
    _stage_then_interfere(m, lambda: m.ingest_file(squatter, "/a.txt"))
    s = m.batch_ingest(src, show_progress=False)
    live = paths_of(m)
    check("C19-C a path claimed during the window is detected",
          s["reconciled"] == 1, f"reconciled={s['reconciled']}")
    check("C19-C no two active rows share one virtual path",
          len(live) == len(set(live)) == 2, f"{live}")
    check("C19-C both files survive with their own content",
          sorted([read_vpath(m, p)[0] for p in live]) == sorted([b"SQUATTER", b"BATCH-CONTENT"]),
          f"{[read_vpath(m, p)[0] for p in live]}")
    path_c = m.filepath
    m.lock_vault()
    mr = reopen(path_c)
    live2 = paths_of(mr)
    check("C19-C the two distinct paths survive a reboot",
          len(live2) == len(set(live2)) == 2, f"{live2}")
    mr.lock_vault()


# =====================================================================
# C20: one network checkpoint = one temp file = one commit
# =====================================================================
class _QuietProgress:
    active = False

    def start_transfer(self, *a, **k):
        pass

    def add_bytes(self, *a, **k):
        pass

    def end_transfer(self):
        pass


def _clone_vault(work, src_manager, name):
    """A paired peer is the same vault, so it shares the DEK. Cloning the .scaf
    before anything is ingested gives two empty vaults with one identity."""
    dst = os.path.join(work, name)
    shutil.copy2(src_manager.filepath, dst)
    return dst


def _checkpoint_from(sender, work, tag, live=None, garbage_prefix=0):
    """What _fetcher hands the skewer: every file's chunks back to back in ONE
    temp file, with offsets measured by the receiver. `live` maps uuid to the
    local version the auditor saw."""
    live = live or {}
    temp = os.path.join(work, f"ckpt_{tag}.bin")
    specs = []
    with open(temp, "wb") as f:
        f.write(os.urandom(garbage_prefix))
        for uuid, v_ts in sender.vaultdb.get_active_files():
            meta = sender.vaultdb.get_meta(uuid, v_ts)
            chunks = []
            for c in sender.hashmap.get_meta(uuid, v_ts):
                blob = sender.vaultio.read_cargo(c["start"], c["end"])
                start = f.tell()
                f.write(blob)
                chunks.append({"iv": c["iv"], "start": start, "end": start + len(blob)})
            specs.append({
                "uuid": uuid, "remote_v_ts": v_ts, "l_live_v_ts": live.get(uuid),
                "virtual_path": meta["virtual_path"], "created_at": meta["created_at"],
                "chunks": chunks, "synced": (v_ts, v_ts, False),
            })
        length = f.tell()
    return temp, specs, length


def _count_calls(obj, name):
    calls = []
    original = getattr(obj, name)

    def wrapper(*a, **k):
        calls.append(1)
        return original(*a, **k)

    setattr(obj, name, wrapper)
    return calls


def verify_network_batch(work):
    print()
    print("[C20] One network checkpoint, one temp file, one commit")
    src = os.path.join(work, "net_src")
    os.makedirs(src, exist_ok=True)
    open(os.path.join(src, "empty.bin"), "wb").close()
    for i in range(4):
        with open(os.path.join(src, f"f{i}.bin"), "wb") as f:
            f.write(os.urandom(700 + i))
    with open(os.path.join(src, "big.bin"), "wb") as f:
        f.write(os.urandom(5 * 1024 * 1024))          # 3 chunks

    sender = new_vault(work, "c20_sender.scaf")
    peer_path = _clone_vault(work, sender, "c20_peer.scaf")
    sender.batch_ingest(src, show_progress=False)
    expect = {p: read_vpath(sender, p)[0] for p in paths_of(sender)}

    peer = reopen(peer_path)
    temp, specs, length = _checkpoint_from(sender, work, "a", garbage_prefix=777)
    maps = _count_calls(peer, "sync_map_to_disc")
    s = peer.ingest_network_batch(temp, specs, length)

    check("C20 a whole checkpoint writes the metadata map exactly once",
          len(maps) == 1, f"sync_map_to_disc calls={len(maps)} for {s['files']} files")
    check("C20 every file in the checkpoint committed",
          s["files"] == 6 and s["ingested"] == 6, f"{s}")
    got = {p: read_vpath(peer, p)[0] for p in paths_of(peer)}
    check("C20 every file matches the sender byte for byte (offsets = base + temp offset)",
          got == expect, f"mismatch={[p for p in expect if got.get(p) != expect[p]]}")
    check("C20 the 0-byte and the 3-chunk file both survive",
          got.get("/empty.bin") == b"" and
          len(peer.hashmap.get_meta(*read_vpath(peer, "/big.bin")[1])) == 3)
    check("C20 the checkpoint temp file is removed", not os.path.exists(temp))
    agreed = [sp for sp in specs
              if peer.ledger.ledger.get(sp["uuid"]) == [sp["remote_v_ts"], sp["remote_v_ts"], False]]
    check("C20 every row is recorded at the peer's timestamps, so the next diff is empty",
          len(agreed) == len(specs), f"{len(agreed)}/{len(specs)} rows agree")

    # ---- the same checkpoint again: the auditor saw "absent", but every file is
    # now live, so each one changed under the download and must be deferred.
    temp, specs2, length = _checkpoint_from(sender, work, "b")
    s2 = peer.ingest_network_batch(temp, specs2, length)
    live_paths = paths_of(peer)
    check("C20 a file that changed under the download is deferred, not applied",
          s2["deferred"] == 6 and s2["files"] == 0, f"{s2}")
    check("C20 deferring leaves the vault exactly as it was",
          len(live_paths) == 6 and {p: read_vpath(peer, p)[0] for p in live_paths} == expect,
          f"{len(live_paths)} live paths")

    # ---- a genuine edit: the auditor saw the peer's current version
    target = "/f0.bin"
    f0_uuid, f0_v = read_vpath(sender, target)[1]
    edit_src = os.path.join(work, "f0_edit.bin")
    with open(edit_src, "wb") as f:
        f.write(b"EDITED-ON-THE-SENDER")
    sender.ingest_file(edit_src, target, existing_uuid=f0_uuid, existing_v_ts=f0_v,
                       override_v_ts=f0_v + 10)
    peer_live = dict(peer.vaultdb.get_active_files())
    temp, specs3, length = _checkpoint_from(sender, work, "c", live=peer_live)
    specs3 = [sp for sp in specs3 if sp["uuid"] == f0_uuid]
    s3 = peer.ingest_network_batch(temp, specs3, max(c["end"] for c in specs3[0]["chunks"]))
    check("C20 an edit whose base version is unchanged is applied in place",
          s3["edited"] == 1 and read_vpath(peer, target)[0] == b"EDITED-ON-THE-SENDER", f"{s3}")
    check("C20 the edited file still has exactly one active version",
          [t for u, t in peer.vaultdb.get_active_files() if u == f0_uuid] == [f0_v + 10])

    # ---- a file the user marked local only is refused at commit time
    f1_uuid = read_vpath(peer, "/f1.bin")[1][0]
    peer.set_sync_policy(f1_uuid, local_only=True)
    before = read_vpath(peer, "/f1.bin")[0]
    temp, specs4, length = _checkpoint_from(sender, work, "d", live=dict(peer.vaultdb.get_active_files()))
    specs4 = [sp for sp in specs4 if sp["uuid"] == f1_uuid]
    s4 = peer.ingest_network_batch(temp, specs4, max(c["end"] for c in specs4[0]["chunks"]))
    check("C20 a local-only file is refused even if it reaches the commit",
          s4["refused"] == 1 and read_vpath(peer, "/f1.bin")[0] == before, f"{s4}")

    path = peer.filepath
    peer.lock_vault()
    peer = reopen(path)
    got2 = {p: read_vpath(peer, p)[0] for p in paths_of(peer)}
    check("C20 everything survives a reboot",
          got2.get(target) == b"EDITED-ON-THE-SENDER" and len(got2) == 6, f"{len(got2)} paths")
    peer.lock_vault()
    sender.lock_vault()


# =====================================================================
# C21: sync policy 3, 2, 1, 0, -1
# =====================================================================
class _Pipe:
    """One end of an in-process transport with SecureNetworkTransport's API."""

    def __init__(self):
        self.inbox = queue.Queue()
        self.peer = None

    def send_message(self, opcode, data=b""):
        self.peer.inbox.put((opcode, data))

    def receive_message(self, timeout=5.0):
        try:
            return self.inbox.get(timeout=timeout or 60)
        except queue.Empty:
            raise TimeoutError("no message from peer")


def _pipe_pair():
    a, b = _Pipe(), _Pipe()
    a.peer, b.peer = b, a
    return a, b


def _worker(manager, skewer, storage_dir):
    from modules.network.network_worker import NetworkWorker
    w = NetworkWorker.__new__(NetworkWorker)
    w.vault_manager = manager
    w.ledger = manager.ledger
    w.skewer = skewer
    w.dir = storage_dir
    w.is_running = True
    return w


def verify_sync_policy(work):
    print()
    print("[C21] Sync policy: 3, 2, 1, 0, -1")
    src = os.path.join(work, "pol_src")
    os.makedirs(src, exist_ok=True)
    for name in ("a.txt", "b.txt"):
        with open(os.path.join(src, name), "wb") as f:
            f.write(name.encode() * 50)

    m = new_vault(work, "c21.scaf")
    m.batch_ingest(src, show_progress=False)
    ua, ta = read_vpath(m, "/a.txt")[1]
    ub, tb = read_vpath(m, "/b.txt")[1]
    check("C21 every new file starts fully synced (3)",
          m.vaultdb.get_sync_state(ua) == 3 and m.vaultdb.get_sync_state(ub) == 3)

    m.set_sync_policy(ua, local_only=True)
    check("C21 set_sync_policy marks a file local only (-1)", m.vaultdb.get_sync_state(ua) == -1)

    edit = os.path.join(work, "pol_edit.txt")
    with open(edit, "wb") as f:
        f.write(b"edited a")
    m.ingest_file(edit, "/a.txt", existing_uuid=ua, existing_v_ts=ta, override_v_ts=ta + 10)
    check("C21 a local edit carries local only onto the new version",
          read_vpath(m, "/a.txt")[1] == (ua, ta + 10) and m.vaultdb.get_sync_state(ua) == -1)

    m.vaultdb.set_sync_state(ub, 0)
    m.ingest_file(edit, "/b.txt", existing_uuid=ub, existing_v_ts=tb, override_v_ts=tb + 10)
    check("C21 a local edit resets an auto-disabled file (0) back to 3",
          m.vaultdb.get_sync_state(ub) == 3)

    with open(os.path.join(src, "a.txt"), "wb") as f:
        f.write(b"edited again by a folder ingest")
    m.batch_ingest(src, show_progress=False)
    check("C21 a batch_ingest edit also keeps local only", m.vaultdb.get_sync_state(ua) == -1)

    path = m.filepath
    m.lock_vault()
    m = reopen(path)
    check("C21 local only survives a reboot (it is in the diskmap)", m.vaultdb.get_sync_state(ua) == -1)
    VaultDynamicManager(m).run_vacuum()
    m.lock_vault()
    m = reopen(path)
    check("C21 local only survives VACUUM + reboot", m.vaultdb.get_sync_state(ua) == -1)
    report = m.vaultdb.get_sync_report()
    check("C21 get_sync_report lists the file for the CLI",
          [(r["virtual_path"], r["sync_state"]) for r in report] == [("/a.txt", -1)], f"{report}")

    old_ua = ua
    ua = m.set_sync_policy(ua, local_only=False)
    check("C21 re-enabling a local-only file puts it back to 3 under a new uuid",
          ua != old_ua and m.vaultdb.get_sync_state(ua) == 3 and
          m.vaultdb.get_sync_state(old_ua) is None)
    try:
        m.set_sync_policy(b"\x00" * 16, local_only=True)
        raised = False
    except FileNotFoundError:
        raised = True
    check("C21 set_sync_policy refuses a uuid the vault does not hold", raised)

    # ---- countdown, keyed on last_seen instead of a stored failure timestamp
    now = int(time.time())
    peer_version = now + 100
    seen_before, seen_after = now, peer_version + 1
    seq = []
    m._apply_sync_failure(ub, peer_version, seen_before)
    seq.append(m.vaultdb.get_sync_state(ub))
    for _ in range(3):
        m._apply_sync_failure(ub, peer_version, seen_after)
        seq.append(m.vaultdb.get_sync_state(ub))
    check("C21 same peer version keeps failing: 3 -> 2 -> 1 -> 0, and stays at 0",
          seq == [2, 1, 0, 0], f"{seq}")
    m._apply_sync_failure(ub, seen_after + 50, seen_after)
    check("C21 a newer peer version restarts the countdown at 2",
          m.vaultdb.get_sync_state(ub) == 2)

    m.set_sync_policy(ua, local_only=True)
    m._apply_sync_failure(ua, peer_version, seen_before)
    check("C21 a failure never touches a local-only file", m.vaultdb.get_sync_state(ua) == -1)

    ghost = b"G" * 16
    m._apply_sync_failure(ghost, peer_version, seen_before)
    check("C21 a peer file we have no row for is counted in memory only",
          m.get_sync_states().get(ghost) == 2 and m.vaultdb.get_sync_state(ghost) is None)

    m.vaultdb.set_sync_state(ub, 3)
    m.ingest_network_batch(None, [], 0, failures=[(ub, peer_version)], last_seen=seen_before)
    m.lock_vault()
    m = reopen(path)
    check("C21 a failure recorded by a checkpoint survives a reboot",
          m.vaultdb.get_sync_state(ub) == 2)

    # ---- the three enforcement points in network_worker
    w = _worker(m, None, work)
    payload = w._outgoing_ledger_payload()
    check("C21 a local-only file is left out of the ledger payload sent to the peer",
          ua not in payload and ub in payload, f"{len(payload)} rows sent")

    plan = w._auditor({ua: [now + 500, now + 500, False]}, now, True)
    check("C21 the auditor never pulls a local-only file", ua not in plan)

    m.vaultdb.set_sync_state(ub, 0)
    lb = m.ledger.ledger[ub][0]
    p = lb + 10
    plan_same = w._auditor({ub: [p, p, False]}, p + 5, True)
    plan_newer = w._auditor({ub: [p, p, False]}, p - 5, True)
    check("C21 the auditor skips an auto-disabled file while the peer's version is unchanged",
          ub not in plan_same)
    check("C21 ... and pulls it again once the peer has a newer version",
          ub in plan_newer)

    c_t, s_t = _pipe_pair()
    server = threading.Thread(target=w._serve_peer_requests, args=(s_t,), daemon=True)
    server.start()
    c_t.send_message(Opcodes.FORCE_FULL, ua)
    reply = c_t.receive_message(5.0)[0]
    c_t.send_message(Opcodes.SYNC_NUL)
    server.join(timeout=5)
    check("C21 the server refuses a request for a local-only file",
          reply == Opcodes.SYNC_ERR, f"reply={reply}")
    m.lock_vault()


# =====================================================================
# C22: end-to-end pull through the real auditor, fetcher and server
# =====================================================================
def _pull(client_w, server_w, last_seen):
    c_t, s_t = _pipe_pair()
    server = threading.Thread(target=server_w._serve_peer_requests, args=(s_t,), daemon=True)
    server.start()
    plan = client_w._auditor(server_w._outgoing_ledger_payload(), last_seen, True)
    client_w._fetcher(c_t, plan, last_seen)
    server.join(timeout=30)
    return plan


def _client(path, store, budget):
    m = reopen(path)
    m.progress = _QuietProgress()
    m.network_checkpoint_budget = lambda: budget
    sk = TaSkewer(m)
    return m, sk, _worker(m, sk, store)


def verify_loopback_sync(work):
    print()
    print("[C22] End-to-end pull: real _auditor, _fetcher and _serve_peer_requests")
    src = os.path.join(work, "loop_src")
    os.makedirs(src, exist_ok=True)
    open(os.path.join(src, "empty.bin"), "wb").close()
    for i in range(40):
        with open(os.path.join(src, f"f{i:02d}.bin"), "wb") as f:
            f.write(os.urandom(4096))
    with open(os.path.join(src, "m_big.bin"), "wb") as f:
        f.write(os.urandom(5 * 1024 * 1024))          # larger than the checkpoint budget

    store = os.path.join(work, "c22_store")
    os.makedirs(store, exist_ok=True)
    sender = new_vault(work, "c22_sender.scaf")
    client_path = _clone_vault(work, sender, "c22_client.scaf")
    sender.batch_ingest(src, show_progress=False)
    sender.progress = _QuietProgress()
    srv = _worker(sender, None, store)
    expect = {p: read_vpath(sender, p)[0] for p in paths_of(sender)}

    budget = 64 * 1024
    client, sk, cli = _client(client_path, store, budget)
    batches = []
    real_batch = client.ingest_network_batch

    def recording_batch(**kw):
        batches.append([s["virtual_path"] for s in kw["specs"]])
        return real_batch(**kw)

    client.ingest_network_batch = recording_batch
    maps = _count_calls(client, "sync_map_to_disc")

    plan = _pull(cli, srv, 0.0)
    got = {p: read_vpath(client, p)[0] for p in paths_of(client)}
    data_batches = [b for b in batches if b]
    check("C22 every file arrives byte for byte through the real protocol",
          got == expect, f"{len(got)}/{len(expect)} files, plan={len(plan)}")
    check("C22 42 files commit in a handful of checkpoints, one map write each",
          len(data_batches) >= 3 and len(maps) == len(data_batches) and
          sum(len(b) for b in data_batches) == 42,
          f"{len(data_batches)} checkpoints {[len(b) for b in data_batches]}, {len(maps)} map writes")
    check("C22 the oversized file is committed in a checkpoint of its own",
          ["/m_big.bin"] in data_batches, f"{[len(b) for b in data_batches]}")
    big_at = data_batches.index(["/m_big.bin"]) if ["/m_big.bin"] in data_batches else -1
    check("C22 small files waiting before it were committed first, not held hostage",
          big_at > 0 and 0 < len(data_batches[big_at - 1]) < 16,
          f"checkpoint before the big file held {len(data_batches[big_at - 1]) if big_at > 0 else '?'} files")
    check("C22 no checkpoint temp file is left behind",
          not [f for f in os.listdir(store) if f.endswith(".ckpt")])
    replan = cli._auditor(srv._outgoing_ledger_payload(), 0.0, True)
    check("C22 the two vaults converge: a second audit finds nothing to pull",
          replan == {}, f"{len(replan)} still differ")

    # ---- failures: one edited file and one brand-new file the sender cannot serve
    f_uuid, f_v0 = read_vpath(sender, "/f00.bin")[1]
    f_v1 = f_v0 + 100
    edit = os.path.join(work, "c22_edit.bin")
    with open(edit, "wb") as f:
        f.write(b"VERSION-ONE")
    sender.ingest_file(edit, "/f00.bin", existing_uuid=f_uuid, existing_v_ts=f_v0, override_v_ts=f_v1)
    sender.ingest_file(edit, "/g_new.bin")
    g_uuid, g_v = read_vpath(sender, "/g_new.bin")[1]
    del sender.hashmap.map[sender.hashmap.fileid(f_uuid, f_v1)]
    del sender.hashmap.map[sender.hashmap.fileid(g_uuid, g_v)]

    seen = [f_v1 - 1, f_v1 + 1, f_v1 + 1]          # last_seen at each session
    states = []
    for last_seen in seen:
        _pull(cli, srv, last_seen)
        states.append((client.vaultdb.get_sync_state(f_uuid), client.get_sync_states().get(g_uuid)))
    check("C22 an unservable file counts down 2 -> 1 -> 0 across sessions",
          [s[0] for s in states] == [2, 1, 0], f"{states}")
    check("C22 an unservable NEW file (no local row) counts down too",
          [s[1] for s in states] == [2, 1, 0], f"{states}")
    plan4 = cli._auditor(srv._outgoing_ledger_payload(), f_v1 + 1, True)
    check("C22 at 0 the auditor stops requesting both",
          f_uuid not in plan4 and g_uuid not in plan4, f"plan={len(plan4)}")
    check("C22 a failing file never blocks the rest: the old version is still readable",
          read_vpath(client, "/f00.bin")[0] == expect["/f00.bin"])

    sk.stop()
    client.lock_vault()
    client, sk, cli = _client(client_path, store, budget)
    check("C22 the countdown survives a reboot (row-backed files)",
          client.vaultdb.get_sync_state(f_uuid) == 0)

    # ---- the peer edits again: a fresh version deserves a fresh try
    f_v2 = f_v1 + 100
    with open(edit, "wb") as f:
        f.write(b"VERSION-TWO")
    sender.ingest_file(edit, "/f00.bin", existing_uuid=f_uuid, existing_v_ts=f_v1, override_v_ts=f_v2)
    _pull(cli, srv, f_v1 + 1)
    check("C22 a newer peer version is pulled despite the earlier auto-disable",
          read_vpath(client, "/f00.bin")[0] == b"VERSION-TWO")
    check("C22 a successful pull resets the file to 3",
          client.vaultdb.get_sync_state(f_uuid) == 3)
    sk.stop()
    client.lock_vault()
    sender.lock_vault()


# =====================================================================
# C23: re-enabling a local-only file -- new uuid, conflicted copy
# =====================================================================
def _session(w1, w2, last_seen):
    """One sync session: each side pulls from the other."""
    _pull(w1, w2, last_seen)
    _pull(w2, w1, last_seen)


def _contents(m):
    return {p: read_vpath(m, p)[0] for p in paths_of(m)}


def _rows(m, uuid):
    return m.vaultdb.db.execute("SELECT v_ts FROM files WHERE uuid = ?", (uuid,)).fetchall()


def verify_rejoin(work):
    print()
    print("[C23] Re-enabling a local-only file: new uuid, conflicted copy")
    src = os.path.join(work, "rejoin_src")
    os.makedirs(src, exist_ok=True)
    for name in ("x.txt", "y.txt", "z.txt"):
        with open(os.path.join(src, name), "wb") as f:
            f.write(f"original {name}".encode())
    store_a = os.path.join(work, "c23_store_a")
    store_b = os.path.join(work, "c23_store_b")
    os.makedirs(store_a, exist_ok=True)
    os.makedirs(store_b, exist_ok=True)

    a0 = new_vault(work, "c23_a.scaf")
    b_path = _clone_vault(work, a0, "c23_b.scaf")
    a0.batch_ingest(src, show_progress=False)
    a_path = a0.filepath
    a0.lock_vault()
    A, ska, wa = _client(a_path, store_a, 64 * 1024)
    B, skb, wb = _client(b_path, store_b, 64 * 1024)
    _pull(wb, wa, 0.0)

    ux, tx = read_vpath(A, "/x.txt")[1]
    uy, ty = read_vpath(A, "/y.txt")[1]
    uz, tz = read_vpath(A, "/z.txt")[1]
    check("C23 setup: both devices hold x, y, z under the same uuids",
          _contents(A) == _contents(B) and read_vpath(B, "/x.txt")[1][0] == ux)

    # x: local only on A (scenario 1).  z: local only on both (scenario 2).
    for sk, uuid in ((ska, ux), (ska, uz), (skb, uz)):
        sk.push(LocalOpcodes.LOCAL_SYNC_POLICY, uuid=uuid, local_only=True)
        sk.task_queue.join()

    t0 = max(tx, ty, tz)
    edit = os.path.join(work, "c23_edit.txt")

    def edit_file(m, vpath, uuid, v_old, v_new, body):
        with open(edit, "wb") as f:
            f.write(body)
        m.ingest_file(edit, vpath, existing_uuid=uuid, existing_v_ts=v_old, override_v_ts=v_new)

    edit_file(A, "/x.txt", ux, tx, t0 + 10, b"A edits x")
    edit_file(B, "/x.txt", ux, tx, t0 + 20, b"B edits x")
    edit_file(A, "/z.txt", uz, tz, t0 + 10, b"A edits z")
    edit_file(B, "/z.txt", uz, tz, t0 + 20, b"B edits z")

    _session(wa, wb, t0 + 5)
    check("C23 while local only, neither side's edit crosses over",
          read_vpath(A, "/x.txt")[0] == b"A edits x" and read_vpath(B, "/x.txt")[0] == b"B edits x" and
          read_vpath(A, "/z.txt")[0] == b"A edits z" and read_vpath(B, "/z.txt")[0] == b"B edits z")

    # ---- an auto-disabled file is not re-keyed: it never left the payload
    A.vaultdb.set_sync_state(uy, 0)
    check("C23 re-enabling an auto-disabled file (0) keeps its uuid and resets it to 3",
          A.set_sync_policy(uy, local_only=False) == uy and A.vaultdb.get_sync_state(uy) == 3)

    # ---- a failed re-key leaves no trace
    real_map_write = A.sync_map_to_disc

    def failing_map_write():
        raise OSError("simulated disk failure")

    A.sync_map_to_disc = failing_map_write
    try:
        A.set_sync_policy(uz, local_only=False)
        raised = False
    except OSError:
        raised = True
    A.sync_map_to_disc = real_map_write
    check("C23 a re-key that fails before its map write is rolled back completely",
          raised and A.vaultdb.get_sync_state(uz) == -1 and uz in A.ledger.ledger and
          read_vpath(A, "/z.txt") == (b"A edits z", (uz, t0 + 10)) and
          len(A.vaultdb.get_active_files()) == 3)

    # ---- scenario 1 + first half of scenario 2: A re-enables x and z
    rows_before = len(_rows(A, ux))
    eof_before = os.path.getsize(a_path)
    ska.push(LocalOpcodes.LOCAL_SYNC_POLICY, uuid=ux, local_only=False)
    ska.task_queue.join()
    eof_growth = os.path.getsize(a_path) - eof_before
    nx, nx_ts = read_vpath(A, "/x (Conflicted Copy).txt")[1] or (None, None)
    check("C23 A's copy of x moves to a new uuid, renamed as a conflicted copy, state 3",
          nx not in (None, ux) and nx_ts == t0 + 10 and A.vaultdb.get_sync_state(nx) == 3 and
          read_vpath(A, "/x (Conflicted Copy).txt")[0] == b"A edits x" and
          read_vpath(A, "/x.txt") == (None, None))
    check("C23 every version row moves with it, none stay on the old uuid",
          rows_before >= 1 and len(_rows(A, nx)) == rows_before and len(_rows(A, ux)) == 0,
          f"{len(_rows(A, nx))}/{rows_before} rows moved")
    check("C23 the ledger forgets the old uuid (no tombstone) and announces the new one as an INGEST",
          ux not in A.ledger.ledger and A.ledger.ledger.get(nx) == [t0 + 10, t0 + 10, False])
    check("C23 the re-key copies no ciphertext: the vault grows by one map write only",
          eof_growth == A._last_map_len, f"grew {eof_growth} B, map {A._last_map_len} B")

    nz = A.set_sync_policy(uz, local_only=False)
    _session(wa, wb, t0 + 30)       # last_seen past BOTH edits: the old silent-overwrite case
    expect_1 = {
        "/x.txt": b"B edits x",
        "/x (Conflicted Copy).txt": b"A edits x",
        "/y.txt": b"original y.txt",
        "/z (Conflicted Copy).txt": b"A edits z",
    }
    got_a = _contents(A)
    check("C23 scenario 1: A gets B's x back at the original name; B gets A's x as a conflicted copy",
          _contents(B).get("/x (Conflicted Copy).txt") == b"A edits x" and
          got_a.get("/x.txt") == b"B edits x" and read_vpath(A, "/x.txt")[1][0] == ux)
    check("C23 scenario 2, step 1: B receives A's z as a conflicted copy, keeps its own z local",
          _contents(B).get("/z (Conflicted Copy).txt") == b"A edits z" and
          read_vpath(B, "/z.txt") == (b"B edits z", (uz, t0 + 20)) and
          B.vaultdb.get_sync_state(uz) == -1 and "/z.txt" not in got_a)
    check("C23 after step 1 A holds exactly x, x conflicted, y, z conflicted", got_a == expect_1,
          f"{sorted(got_a)}")

    # ---- scenario 2, step 2: B re-enables z
    nz_b = B.set_sync_policy(uz, local_only=False)
    check("C23 B's z takes the next free conflicted name",
          read_vpath(B, "/z (Conflicted Copy) (1).txt") == (b"B edits z", (nz_b, t0 + 20)))
    _session(wa, wb, t0 + 30)
    expect_2 = dict(expect_1, **{"/z (Conflicted Copy) (1).txt": b"B edits z"})
    check("C23 scenario 2: both devices end with both copies of z, under the same names",
          _contents(A) == expect_2 and _contents(B) == expect_2, f"A={sorted(_contents(A))}")
    check("C23 no device still holds the old uuid of z",
          len(_rows(A, uz)) == 0 and len(_rows(B, uz)) == 0 and
          uz not in A.ledger.ledger and uz not in B.ledger.ledger)
    check("C23 the two vaults converge: neither side has anything left to pull",
          wa._auditor(wb._outgoing_ledger_payload(), t0 + 30, True) == {} and
          wb._auditor(wa._outgoing_ledger_payload(), t0 + 30, True) == {})

    ska.stop()
    A.lock_vault()
    A, ska, wa = _client(a_path, store_a, 64 * 1024)
    check("C23 the re-key survives a reboot",
          _contents(A) == expect_2 and A.vaultdb.get_sync_state(nx) == 3 and
          A.vaultdb.get_sync_state(ux) == 3 and A.get_sync_states() == {})
    ska.stop()
    skb.stop()
    A.lock_vault()
    B.lock_vault()


def main():
    work = tempfile.mkdtemp(prefix="sv_verify_")
    try:
        verify_vaultio(work)
        verify_untouched(work)
        verify_ledger(work)
        verify_window(work)
        verify_reload(work)
        verify_batch(work)
        verify_skewer(work)
        verify_empty(work)
        verify_revalidate(work)
        verify_network_batch(work)
        verify_sync_policy(work)
        verify_loopback_sync(work)
        verify_rejoin(work)
        verify_speedup(work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
        passed = sum(1 for _, ok, _ in RESULTS if ok)
        print("\n" + "=" * 70)
        print(f"  {passed}/{len(RESULTS)} checks passed")
        for name, ok, ev in RESULTS:
            if not ok:
                print(f"  FAILED: {name}  -- {ev}")
        print("=" * 70)
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
