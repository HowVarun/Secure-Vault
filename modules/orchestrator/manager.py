import os
import time
import struct
import concurrent.futures
import threading
import portalocker
import tempfile
from collections import deque

from modules.crypto_core import MfaKdf, AesGcm, hashing
from modules.vaultmap import VaultMap, VaultDatabase
from modules.system import VaultIO, GhostFileIO, IDGenerator, TransferProgress
from modules.daemons import SyncLedger

class VaultManager:
    def __init__(self, filepath):
        self.filepath = filepath
        self.ledgerpath = os.path.splitext(self.filepath)[0] + ".enc"
        self.vaultio = VaultIO(self.filepath)
        #==================================
        self.io_lock = threading.RLock()
        #==================================
        self.progress = TransferProgress()
        # Failure countdown for peer files this vault has no row for yet.
        self._absent_sync_state = {}
        # Size of the last metadata map written, for sizing network checkpoints.
        self._last_map_len = 0
        self.lock_filepath = self.filepath + ".lock"
        self.os_lock_handle = open(self.lock_filepath, 'w')
        try:
            if os.path.exists(self.lock_filepath):
                os.remove(self.lock_filepath)
        except OSError:
            pass
        try:
            portalocker.lock(self.os_lock_handle, portalocker.LOCK_EX | portalocker.LOCK_NB)
            
            self.os_lock_handle.write("Your Vault is locked by Secure Vault")
            self.os_lock_handle.flush()

        except portalocker.exceptions.LockException:
            self.os_lock_handle.close()
            raise PermissionError("This vault is already open in another process")

    # Category 1 : Lifecycle and Authentication

    def create_new_vault(self, master_pass, weak_pass):
        if os.path.exists(self.filepath):
            raise FileExistsError("File already exists!")
        #==================================   
        salt = os.urandom(16)
        kdf = MfaKdf(existing_salt = salt)
        self.kek_hash = bytearray(kdf.derive(master_pass, weak_pass))
        #==================================
        self.dek = bytearray(os.urandom(32))
        dek_aesgcm = AesGcm(self.kek_hash)
        dek_iv, encrypted_dek = dek_aesgcm.encrypt_cipherstream(self.dek)
        #==================================
        local_aesgcm = AesGcm(self.dek)
        map_identifier_iv = os.urandom(12)
        P, L = 127, 0
        map_identifier_pt = struct.pack('>QQ', P, L)
        _, map_identifier_ct = local_aesgcm.encrypt_cipherstream(map_identifier_pt, map_identifier_iv)
        #==================================
        self.vaultio.initialize_new_vault("1.0.0", salt, dek_iv, encrypted_dek, map_identifier_iv, map_identifier_ct)
        salt, map_identifier_iv, map_identifier_ct = b"", b"", b""
        self.hashmap = VaultMap()
        self.vaultdb = VaultDatabase()
        #==================================
        self.ledger = SyncLedger(self.ledgerpath, self.dek)


    def unlock_hash(self, master_password, weak_password):
        self.check, self.major, self.minor, self.patch, self.salt = self.vaultio.read_header()
        #==================================
        kdf = MfaKdf(existing_salt = self.salt)
        self.kek_hash = bytearray(kdf.derive(master_password, weak_password))
        #==================================
        dek_iv, encrypted_dek = self.vaultio.read_lockbox()
        dek_aesgcm = AesGcm(self.kek_hash)
        self.dek = bytearray(dek_aesgcm.decrypt_cipherstream(dek_iv, encrypted_dek))


    def boot_vault(self):
        if not os.path.exists(self.filepath):
            raise FileNotFoundError("Vault does not exist!")

        #CHECK 1 :
        if self.vaultio.read_header()[0] != b'SCAF':
            raise ValueError("Not a valid SCAF File")
        else:
            None
        
        self._load_state_from_disc()
        self.ledger = SyncLedger(self.ledgerpath, self.dek)

    def _load_state_from_disc(self):
        """Rebuilds hashmap + vaultdb from the live Zone 2 map on disk.

        Used by boot_vault(), and as the rollback path for a batch commit that
        failed after mutating in-memory state: the on-disk vault still holds
        the last consistent map, and every committed mutation ends in a
        sync_map_to_disc(), so re-reading it discards exactly the uncommitted
        work and nothing else.
        """
        local_aesgcm = AesGcm(self.dek)
        iv_identifier, identifier_ct = self.vaultio.read_pointer()
        identifier_pt = local_aesgcm.decrypt_cipherstream(iv_identifier, identifier_ct)
        P, L = struct.unpack(">QQ", identifier_pt)
        self._last_map_len = L

        if getattr(self, 'vaultdb', None) is not None:
            try:
                self.vaultdb.close_connection()
            except Exception:
                pass
        if getattr(self, 'hashmap', None) is not None:
            self.hashmap.destroy()

        self.hashmap = VaultMap()
        self.vaultdb = VaultDatabase()
        if L != 0:
            map_cipher = self.vaultio.read_map(P, L)
            map_iv, map_cipher = map_cipher[:12], map_cipher[12:]
            map_pt = local_aesgcm.decrypt_cipherstream(map_iv, map_cipher)
            self.vaultdb.db_map_sync(self.hashmap.stitch(map_pt))
            del map_pt

    def lock_vault(self):
        with self.io_lock:  
            if hasattr(self, 'hashmap') and self.hashmap is not None:
                self.sync_map_to_disc()
                self.hashmap.destroy()
                del self.hashmap
            
            if hasattr(self, 'vaultdb') and self.vaultdb is not None: 
                self.vaultdb.close_connection()
                del self.vaultdb
        
            if hasattr(self, 'os_lock_handle'):  
                portalocker.unlock(self.os_lock_handle)
                self.os_lock_handle.close()
                if os.path.exists(self.lock_filepath):
                    try:
                        os.remove(self.lock_filepath)
                    except OSError:
                        pass
            if hasattr(self, 'kek_hash') and self.kek_hash:
                self.kek_hash[:] = b'\x00' * len(self.kek_hash)
                del self.kek_hash
                
            if hasattr(self, 'ledger') and self.ledger is not None:
                self.ledger.close()
                del self.ledger
                
            if hasattr(self, 'dek') and self.dek:
                self.dek[:] = b'\x00' * len(self.dek)
                del self.dek

    # Category 2 : Data Modification (Ingest, Rename, Delete)

    def _chunked_coordinates(self, filepath :str, chunk_io : int = 2*1024*1024):
        filesize = os.path.getsize(filepath)
        if filesize == 0:
            # An empty file still needs exactly one chunk. range(0, 0, chunk_io)
            # yields nothing, which stores the file with zero chunks -- and
            # stream_file() then raises FileNotFoundError, so the vault could not
            # hold an empty file at all. AES-GCM of b"" is a valid 16 byte tag
            # that decrypts back to b"", so one zero length coordinate round
            # trips correctly.
            yield (filepath, 0, 0)
            return
        for offset in range(0, filesize, chunk_io):  
            size = min(chunk_io, filesize - offset)
            yield (filepath, offset, size)
    
    def _worker_encrypt(self, chunked_coordinates : tuple):
        chunk_io = 2*1024*1024
        filepath, offset, size = chunked_coordinates
        local_aesgcm = AesGcm(self.dek)
        with open(filepath, 'rb') as f:
            f.seek(offset)
            pt_chunk = f.read(size)
        iv, ciphertext = local_aesgcm.encrypt_cipherstream(pt_chunk)
        return iv, ciphertext

    def _encrypt_window(self, executor, coordinate_iter, chunk_io: int = 2 * 1024 * 1024,
                        budget_bytes: int = 32 * 1024 * 1024):
        """Yields (iv, ciphertext) with a bounded number of chunks in flight.

        concurrent.futures.Executor.map() submits every task up front, so it
        would hold the entire encrypted file -- or, across a folder walk, the
        entire folder -- in RAM before the consumer appends the first chunk.

        The bound is on bytes, not tasks: each in-flight chunk costs roughly
        its plaintext plus its ciphertext, so the window is budget / 2x chunk.
        """
        window = max(2, budget_bytes // max(1, 2 * chunk_io))

        pending = deque()
        for coordinates in coordinate_iter:
            pending.append(executor.submit(self._worker_encrypt, coordinates))
            if len(pending) >= window:
                yield pending.popleft().result()
        while pending:
            yield pending.popleft().result()

    def sync_map_to_disc(self):
        with self.io_lock:
            local_aesgcm = AesGcm(self.dek)
            nmap = self.vaultdb.get_complete_meta()
            
            # Patch structural mismatch between DB ('uuid') and HashMap ('file_id')
            for row in nmap:
                if 'uuid' in row and 'file_id' not in row:
                    row['file_id'] = row['uuid']
                    
            nmap_pt = self.hashmap.restitch(nmap)
            nmap_iv, nmap_ciphertext = local_aesgcm.encrypt_cipherstream(nmap_pt)
            nmap_P = self.vaultio.get_eof()
            nmap_L =  len(nmap_iv) + len(nmap_ciphertext)
            self._last_map_len = nmap_L
            identifier_pt = struct.pack('>QQ', nmap_P, nmap_L)
            iv_identifier, identifier_ct = local_aesgcm.encrypt_cipherstream(identifier_pt)
            map_pointer_iv, map_pointer_cipher = self.vaultio.read_pointer()
            map_pointer_pt = local_aesgcm.decrypt_cipherstream(map_pointer_iv, map_pointer_cipher)
            map_P, map_L = struct.unpack('>QQ', map_pointer_pt)
            self.vaultio.atomic_map_swap(iv_identifier, identifier_ct, nmap_P, nmap_iv, nmap_ciphertext)

    def ingest_file(self, os_filepath, virtual_filepath = None, existing_uuid: bytes = None, existing_v_ts: int = None, override_v_ts : int = None):
        if not os.path.exists(os_filepath):
            raise FileNotFoundError(f"Cannot ingest missing file: {os_filepath}")
        if virtual_filepath:
            VaultDatabase.check_path_length(virtual_filepath)
        filesize = os.path.getsize(os_filepath)
        new_v_ts = override_v_ts if override_v_ts else int(time.time())
        chunk_metadata = []
        
        
            
        
        chunk_io = 2 * 1024 * 1024
        chunk_generator = self._chunked_coordinates(os_filepath, chunk_io)
        with concurrent.futures.ThreadPoolExecutor() as executor:
            mapper = self._encrypt_window(executor, chunk_generator, chunk_io)
            with self.io_lock:
                ##########################################
                if existing_uuid and existing_v_ts:  
                    uuid = existing_uuid
                    action = self.ledger.ACTION_EDIT
                    
                    old_meta = self.vaultdb.get_meta(uuid, existing_v_ts)
                    if not old_meta:
                        raise FileNotFoundError("Active file metadata not found for edit")
                    original_created_at = old_meta["created_at"]
                    if not virtual_filepath:
                        virtual_filepath = old_meta["virtual_path"]
                    self.vaultdb.delete_file(uuid, existing_v_ts, new_v_ts)
                else:
                    uuid = IDGenerator.generate_file_id()
                    action = self.ledger.ACTION_INGEST
                    original_created_at = new_v_ts
                ##########################################
                for iv, ciphertext in mapper:
                    start_byte, end_byte = self.vaultio.append_cargo(ciphertext)
                    chunk_metadata.append({
                        "iv" : iv,
                        "start" : start_byte,
                        "end" : end_byte        
                    })
                
                self.hashmap.add_file(uuid, new_v_ts, chunk_metadata)
                
                meta_dict = {
                    "size_bytes" : filesize,
                    "created_at" : original_created_at, 
                    "is_active" : True
                }
                self.vaultdb.inmo_file(uuid, new_v_ts, virtual_filepath, meta_dict)
                self.ledger.append_event(uuid, new_v_ts, action)

                self.sync_map_to_disc()

    # ----- Batch folder ingestion ---------------------------------------

    def _index_active_paths(self) -> dict:
        """{ virtual_path : (uuid, v_ts) } for every live file in the vault."""
        index = {}
        for uuid, v_ts in self.vaultdb.get_active_files():
            meta = self.vaultdb.get_meta(uuid, v_ts)
            if meta:
                index[meta["virtual_path"]] = (uuid, v_ts)
        return index

    @staticmethod
    def _virtual_join(vault_prefix: str, relative_path: str) -> str:
        rel = relative_path.replace("\\", "/").lstrip("/")
        prefix = (vault_prefix or "").replace("\\", "/").strip("/")
        return "/" + (f"{prefix}/{rel}" if prefix else rel)

    def _reserve_path(self, virtual_path: str, reserved: set) -> str:
        """assign_name() that also respects paths claimed earlier in this batch.

        vaultdb.assign_name() only consults committed rows, so two new files
        landing on the same virtual path inside one uncommitted batch would
        both be told the name is free.
        """
        base_dir = os.path.dirname(virtual_path)
        name, ext = os.path.splitext(os.path.basename(virtual_path))

        candidate = self.vaultdb.assign_name(virtual_path)
        counter = 1
        while candidate in reserved:
            probe = f"{name} ({counter}){ext}"
            candidate = self.vaultdb.assign_name(f"{base_dir}/{probe}" if base_dir else probe)
            counter += 1

        reserved.add(candidate)
        return candidate

    def _stage_folder(self, folder_path: str, vault_prefix: str, overwrite_existing: bool, batch_ts: int):
        """Walks the folder and resolves every file to an INGEST or EDIT spec.

        Every fallible lookup happens here, so the later commit pass is pure
        in-memory writes and cannot fail half way through.
        """
        active_index = self._index_active_paths()
        reserved = set()
        staged, skipped = [], []

        for root, _dirs, filenames in os.walk(folder_path):
            for filename in sorted(filenames):
                os_path = os.path.join(root, filename)
                try:
                    filesize = os.path.getsize(os_path)
                except OSError as exc:
                    skipped.append((os_path, f"unreadable: {exc}"))
                    continue

                relative = os.path.relpath(os_path, folder_path)
                virtual_path = self._virtual_join(vault_prefix, relative)
                try:
                    VaultDatabase.check_path_length(virtual_path + " (999)")
                except ValueError:
                    skipped.append((os_path, f"vault path longer than {VaultDatabase.MAX_PATH_BYTES} bytes"))
                    continue
                existing = active_index.get(virtual_path)

                if existing and overwrite_existing:
                    uuid, existing_v_ts = existing
                    old_meta = self.vaultdb.get_meta(uuid, existing_v_ts)
                    if not old_meta:
                        skipped.append((os_path, "active metadata missing"))
                        continue

                    # Keep v_ts monotonic even if the stored version carries a
                    # timestamp at or ahead of now (clock skew, override_v_ts),
                    # which would otherwise archive the old row backwards.
                    #
                    # NOTE: this does not preserve version history, and neither
                    # does ingest_file(). vaultdb.delete_file() moves the old
                    # row onto v_ts = new_v_ts, so inmo_file()'s INSERT OR
                    # REPLACE on (uuid, v_ts) always overwrites the archive it
                    # just created. batch_ingest() reproduces that behaviour
                    # deliberately rather than change it inside a performance
                    # change -- see the edit-archive issue tracked separately.
                    staged.append({
                        "os_path": os_path,
                        "size": filesize,
                        "uuid": uuid,
                        "v_ts": max(batch_ts, existing_v_ts + 1),
                        "existing_v_ts": existing_v_ts,
                        "virtual_path": old_meta["virtual_path"],
                        "created_at": old_meta["created_at"],
                        "action": self.ledger.ACTION_EDIT,
                        "chunks": [],
                    })
                else:
                    staged.append({
                        "os_path": os_path,
                        "size": filesize,
                        "uuid": IDGenerator.generate_file_id(),
                        "v_ts": batch_ts,
                        "existing_v_ts": None,
                        "virtual_path": self._reserve_path(virtual_path, reserved),
                        "created_at": batch_ts,
                        "action": self.ledger.ACTION_INGEST,
                        "chunks": [],
                    })

        return staged, skipped

    def _encrypt_and_append(self, spec: dict, executor, chunk_io: int, show_progress: bool):
        """Encrypts one staged file straight to .scaf EOF with fsync deferred."""
        local_aesgcm = AesGcm(self.dek)

        if spec["size"] <= chunk_io:
            # Single-chunk file: dispatching to a worker thread costs more
            # than the encryption itself.
            with open(spec["os_path"], 'rb') as f:
                plaintext = f.read()
            pairs = [local_aesgcm.encrypt_cipherstream(plaintext)]
        else:
            pairs = self._encrypt_window(executor, self._chunked_coordinates(spec["os_path"], chunk_io), chunk_io)

        for iv, ciphertext in pairs:
            with self.io_lock:
                start_byte, end_byte = self.vaultio.append_cargo(ciphertext, fsync=False)
            spec["chunks"].append({"iv": iv, "start": start_byte, "end": end_byte})
            if show_progress and self.progress.active:
                self.progress.add_bytes(len(ciphertext))

    def batch_ingest(self, folder_path: str, vault_prefix: str = "", overwrite_existing: bool = True,
                     chunk_io: int = 2 * 1024 * 1024, show_progress: bool = True) -> dict:
        """Ingests a whole local folder as one committed batch.

        One ThreadPoolExecutor is reused across the entire walk, chunks are
        appended with fsync deferred, and the hashmap, vaultdb and ledger are
        updated in a single locked pass that ends in one fsync_vault(), one
        sync_map_to_disc() and one ledger flush -- instead of the per-file
        fsync storm and the per-file full-map rewrite that ingest_file() does.

        On failure the ledger is rolled back and the Zone 2 pointer is left
        untouched, so the vault still describes its pre-batch state. The cargo
        already appended becomes orphaned bytes for VACUUM to reclaim; the
        .scaf is deliberately never truncated, because a concurrent local
        commit may have written into the same tail region.
        """
        if not os.path.isdir(folder_path):
            raise NotADirectoryError(f"Cannot batch ingest, not a folder: {folder_path}")

        batch_ts = int(time.time())
        staged, skipped = self._stage_folder(folder_path, vault_prefix, overwrite_existing, batch_ts)

        summary = {
            "ingested": 0,
            "edited": 0,
            "bytes": 0,
            "files": len(staged),
            "skipped": skipped,
            "reconciled": 0,
        }
        if not staged:
            return summary

        total_bytes = sum(spec["size"] for spec in staged)
        if show_progress:
            self.progress.start_transfer(os.path.basename(folder_path.rstrip("/\\")) or folder_path,
                                         total_bytes, "Encrypting")

        try:
            with concurrent.futures.ThreadPoolExecutor() as executor:
                for spec in staged:
                    self._encrypt_and_append(spec, executor, chunk_io, show_progress)
        finally:
            if show_progress:
                self.progress.end_transfer()

        # ----- Single locked commit pass -----
        with self.io_lock:
            # _stage_folder() ran before the encryption pass, which for a large
            # folder is minutes of wall clock. Its INGEST/EDIT decision is a hint,
            # not a fact: another commit on the skewer could have edited, deleted
            # or created any of these paths meanwhile, and acting on the stale
            # answer hits vaultdb.delete_file()'s silent "if not current_meta:
            # return", leaving two active rows for one uuid or one virtual path.
            #
            # Only the metadata decision is time sensitive. The cargo is already
            # appended to Zone 3 (append only, so nothing can invalidate it) and a
            # minted uuid is random, so re-asking the question costs one dict
            # lookup per file and never re-encrypts anything.
            live_paths = self._index_active_paths()
            live_uuids = dict(self.vaultdb.get_active_files())
            claimed = {spec["virtual_path"] for spec in staged}

            self.ledger.begin_batch()
            try:
                for spec in staged:
                    uuid, new_v_ts = spec["uuid"], spec["v_ts"]

                    if spec["existing_v_ts"] is not None:
                        live_v_ts = live_uuids.get(uuid)

                        if live_v_ts is None:
                            # Deleted during the encryption window: there is no
                            # active row left to archive. Archiving the staged
                            # v_ts would no-op silently and then insert a second
                            # active row for this uuid.
                            summary["reconciled"] += 1
                            summary["ingested"] += 1
                        else:
                            if live_v_ts != spec["existing_v_ts"]:
                                # Edited during the window: archive the version
                                # that is actually live, not the one staging saw.
                                summary["reconciled"] += 1
                            new_v_ts = max(new_v_ts, live_v_ts + 1)
                            self.vaultdb.delete_file(uuid, live_v_ts, new_v_ts)
                            summary["edited"] += 1
                    else:
                        if spec["virtual_path"] in live_paths:
                            # The path was claimed during the window, so
                            # assign_name()'s answer from staging has expired.
                            # claimed still holds the paths the remaining specs
                            # intend to use, so the replacement cannot collide
                            # with one of them either.
                            claimed.discard(spec["virtual_path"])
                            spec["virtual_path"] = self._reserve_path(spec["virtual_path"], claimed)
                            summary["reconciled"] += 1
                        summary["ingested"] += 1

                    spec["v_ts"] = new_v_ts
                    self.hashmap.add_file(uuid, new_v_ts, spec["chunks"])
                    self.vaultdb.inmo_file(uuid, new_v_ts, spec["virtual_path"], {
                        "size_bytes": spec["size"],
                        "created_at": spec["created_at"],
                        "is_active": True,
                    })
                    self.ledger.append_event(uuid, new_v_ts, spec["action"], flush=False)
                    summary["bytes"] += spec["size"]

                self.vaultio.fsync_vault()
                self.sync_map_to_disc()
                self.ledger.commit_batch()
            except Exception:
                # The on-disk pointer was never swapped, so the vault itself is
                # still consistent -- but hashmap/vaultdb are now dirty, and the
                # next sync_map_to_disc() from any other operation would persist
                # this half-finished batch. Discard the in-memory state and
                # reload the last committed map instead.
                self.ledger.rollback_batch()
                self._load_state_from_disc()
                raise

        return summary

    def delete_file(self, uuid: bytes, v_ts: int, override_v_ts: int = None):
        with self.io_lock:
            delete_ts = override_v_ts if override_v_ts else int(time.time())

            chunks = self.hashmap.get_meta(uuid, v_ts)
            self.hashmap.add_file(uuid, delete_ts, chunks)
            
            self.vaultdb.delete_file(uuid, v_ts, delete_ts)
            self.ledger.append_event(uuid, delete_ts, self.ledger.ACTION_DELETE,)   
            self.sync_map_to_disc()
            
    def rename_file(self, uuid: bytes, v_ts: int, new_virtual_path: str, override_v_ts: int = None):
        with self.io_lock:
            new_v_ts = override_v_ts if override_v_ts else int(time.time())
            
            old_meta = self.vaultdb.get_meta(uuid, v_ts)
            if not old_meta:
                raise FileNotFoundError("Original file metadata not found")
                
            safe_path = self.vaultdb.assign_name(new_virtual_path)
            VaultDatabase.check_path_length(safe_path)

            self.vaultdb.delete_file(uuid, v_ts, new_v_ts)
            
            meta_dict = {
                "size_bytes": old_meta["size_bytes"],
                "created_at": old_meta["created_at"],
                "is_active": True
            }
            self.vaultdb.inmo_file(uuid, new_v_ts, safe_path, meta_dict)
            
            chunks = self.hashmap.get_meta(uuid, v_ts)
            self.hashmap.add_file(uuid, new_v_ts, chunks)
            
            self.ledger.append_event(uuid, new_v_ts, self.ledger.ACTION_RENAME)              
            self.sync_map_to_disc()

    def ingest_network_payload(self, tmp_filepath: str, virtual_filepath: str, uuid: bytes, remote_v_ts: int, local_v_ts: int, incoming_hashmap: list, created_at: int = None):
        try:
            with self.io_lock:
                filesize = os.path.getsize(tmp_filepath)
                chunk_metadata = []
                
                # 1. Read already-encrypted chunks via VaultIO and append to vault cargo
                for chunk in incoming_hashmap:
                    ciphertext = self.vaultio.read_external_chunk(tmp_filepath, chunk["start"], chunk["end"])
                    
                    start_byte = self.vaultio.get_eof()
                    end_byte = start_byte + len(ciphertext)
                    self.vaultio.append_cargo(ciphertext)
                    
                    chunk_metadata.append({
                        "iv": chunk["iv"],
                        "start": start_byte,
                        "end": end_byte
                    })
                
                # 2. Update DB & Hashmap
                if local_v_ts > 0:
                    action = self.ledger.ACTION_EDIT
                    old_meta = self.vaultdb.get_meta(uuid, local_v_ts)
                    original_created_at = old_meta["created_at"] if old_meta else (created_at or remote_v_ts)
                    self.vaultdb.delete_file(uuid, local_v_ts, remote_v_ts)
                    safe_path = virtual_filepath if (old_meta and old_meta["virtual_path"] == virtual_filepath) else self.vaultdb.assign_name(virtual_filepath)
                else:
                    action = self.ledger.ACTION_INGEST
                    original_created_at = created_at or remote_v_ts
                    safe_path = self.vaultdb.assign_name(virtual_filepath)

                self.hashmap.add_file(uuid, remote_v_ts, chunk_metadata)
                
                meta_dict = {
                    "size_bytes": filesize,
                    "created_at": original_created_at,
                    "is_active": True
                }
                
                self.vaultdb.inmo_file(uuid, remote_v_ts, safe_path, meta_dict)
                self.ledger.append_event(uuid, remote_v_ts, action)               
                self.sync_map_to_disc()

        finally:
            if os.path.exists(tmp_filepath):
                try:
                    os.remove(tmp_filepath)
                except OSError:
                    pass
    
    # ----- Batched network ingestion -----------------------------------

    def network_checkpoint_budget(self, floor: int = 64 * 1024 * 1024, ratio: int = 20) -> int:
        """Bytes to receive before committing a network checkpoint.

        Every checkpoint ends in sync_map_to_disc(), which writes a full copy of
        the metadata map. Scaling the checkpoint with the map keeps that copy at
        or below 1/ratio of the bytes transferred, however large the vault grows.
        """
        return max(floor, ratio * self._last_map_len)

    # ----- Sync policy -------------------------------------------------

    def get_sync_states(self) -> dict:
        """{uuid: sync_state} for every file that is not fully synced.

        A peer's new file that keeps failing to arrive has no row here, so its
        retries are counted in memory only and restart with the process.
        """
        states = dict(self._absent_sync_state)
        states.update(self.vaultdb.get_sync_overrides())
        return states

    def local_only_uuids(self) -> set:
        return {u for u, s in self.vaultdb.get_sync_overrides().items()
                if s == VaultDatabase.SYNC_LOCAL}

    def is_local_only(self, uuid: bytes) -> bool:
        return self.vaultdb.get_sync_state(uuid) == VaultDatabase.SYNC_LOCAL

    def set_sync_policy(self, uuid: bytes, local_only: bool) -> bytes:
        """Marks a file local only (-1), or puts it back into sync (3).

        Reached through the skewer as LOCAL_SYNC_POLICY. Returns the file's
        uuid afterwards, which is a NEW uuid when a local-only file rejoins
        sync (see _rejoin_sync). Re-enabling an auto-disabled file (0, 1, 2)
        only resets it to 3: it never left the ledger payload, so peers have
        followed every version of it and there is nothing to fork.
        """
        with self.io_lock:
            current = self.vaultdb.get_sync_state(uuid)
            if current is None:
                raise FileNotFoundError(f"No file {uuid.hex()} in this vault")
            if not local_only and current == VaultDatabase.SYNC_LOCAL:
                return self._rejoin_sync(uuid)
            state = VaultDatabase.SYNC_LOCAL if local_only else VaultDatabase.SYNC_FULL
            self.vaultdb.set_sync_state(uuid, state)
            self._absent_sync_state.pop(uuid, None)
            self.sync_map_to_disc()
            return uuid

    def _rejoin_sync(self, uuid: bytes) -> bytes:
        """Brings a local-only file back into sync as a conflicted copy under a new uuid.

        While the file was local only, peers kept the old uuid and may have
        edited it, and this device may have edited it too -- with neither
        side seeing the other. Handing the same uuid back to the auditor
        could pick a winner silently: once later sessions (for other files)
        move last_seen past both edits, the fork check no longer fires and
        the newer timestamp overwrites the other copy.

        A new uuid makes the two histories two different files:
          * every version row and hashmap entry moves to the new uuid (keys
            only, no ciphertext is copied), with sync_state 3;
          * the active version is renamed "<name> (Conflicted Copy)<ext>"
            and announced as an INGEST, so peers pull it as a new file;
          * the old uuid is forgotten by the ledger (no tombstone), so a
            peer that still holds it sends it back as a new file at the
            original name.

        One locked pass, one map write, one ledger flush. On any error the
        ledger batch is rolled back and the maps are reloaded from disk.
        """
        new_uuid = IDGenerator.generate_file_id()
        live_v_ts = dict(self.vaultdb.get_active_files()).get(uuid)

        self.ledger.begin_batch()
        try:
            self.vaultdb.rekey_file(uuid, new_uuid, VaultDatabase.SYNC_FULL)
            self.hashmap.rekey_file(uuid, new_uuid)
            if live_v_ts is not None:
                meta = self.vaultdb.get_meta(new_uuid, live_v_ts)
                stem, ext = os.path.splitext(meta["virtual_path"])
                conflict_path = self.vaultdb.assign_name(f"{stem} (Conflicted Copy){ext}")
                self.vaultdb.relocate(new_uuid, live_v_ts, conflict_path)
                self.ledger.append_event(new_uuid, live_v_ts, self.ledger.ACTION_INGEST, flush=False)
            self.ledger.forget(uuid, flush=False)
            self._absent_sync_state.pop(uuid, None)
            self.sync_map_to_disc()
            self.ledger.commit_batch()
        except Exception:
            self.ledger.rollback_batch()
            self._load_state_from_disc()
            raise
        return new_uuid

    def _apply_sync_failure(self, uuid: bytes, remote_meta_ts: int, last_seen: float) -> bool:
        """Records one failed attempt to pull the peer's version of a file.

        If the peer's version is newer than the last completed session, this
        is its first failure (so a peer edit starts a fresh countdown): 3 -> 2.
        Otherwise the same version already failed in an earlier session:
        2 -> 1 -> 0, and at 0 the auditor stops asking for it.

        Returns True if a vault row changed and so needs a map write.
        """
        current = self.vaultdb.get_sync_state(uuid)
        absent = current is None
        if absent:
            current = self._absent_sync_state.get(uuid, VaultDatabase.SYNC_FULL)
        if current == VaultDatabase.SYNC_LOCAL:
            return False
        if remote_meta_ts > last_seen:
            new_state = VaultDatabase.SYNC_FULL - 1
        else:
            new_state = max(VaultDatabase.SYNC_OFF, current - 1)
        if absent:
            self._absent_sync_state[uuid] = new_state
            return False
        self.vaultdb.set_sync_state(uuid, new_state)
        return True

    def ingest_network_batch(self, temp_path: str, specs: list, length: int,
                             failures: list = (), last_seen: float = 0.0) -> dict:
        """Commits one network checkpoint: many files received into ONE temp file.

        The network thread wrote every chunk of the checkpoint back to back into
        temp_path and recorded each chunk's (iv, start, end) inside that file.
        Here the first `length` bytes are copied onto the vault in one
        sequential pass and every offset is shifted by where the copy landed.
        Then one locked commit pass, one fsync, one map write and one ledger
        flush cover the whole checkpoint.

        Each spec:
            {
              "uuid":         bytes,
              "remote_v_ts":  int,          # version row to create
              "l_live_v_ts":  int or None,  # active local version the auditor saw
              "virtual_path": str,
              "created_at":   int or None,
              "chunks":       [{iv, start, end}, ...],   # offsets inside temp_path
              "synced":       (data_ts, meta_ts, is_del),
            }

        failures is [(uuid, remote_meta_ts), ...] for pulls that failed during
        this checkpoint. They are recorded in the same commit, so the countdown
        costs no extra map write.

        If a file's local state changed between the audit and this commit, it
        is deferred rather than applied: its bytes are orphaned for VACUUM, its
        ledger row stays unsynced, and the next session's auditor -- the one
        place that resolves conflicts -- decides again from the real state.
        """
        summary = {"files": 0, "ingested": 0, "edited": 0, "bytes": 0,
                   "deferred": 0, "refused": 0, "failed": len(failures)}
        try:
            with self.io_lock:
                base = self.vaultio.append_external(temp_path, length) if (specs and length) else 0
                live_uuids = dict(self.vaultdb.get_active_files())
                claimed = set()

                self.ledger.begin_batch()
                try:
                    for spec in specs:
                        uuid = spec["uuid"]
                        remote_v_ts = spec["remote_v_ts"]
                        live_v_ts = live_uuids.get(uuid)

                        if self.vaultdb.get_sync_state(uuid) == VaultDatabase.SYNC_LOCAL:
                            summary["refused"] += 1
                            continue
                        if live_v_ts != spec.get("l_live_v_ts"):
                            summary["deferred"] += 1
                            continue
                        try:
                            VaultDatabase.check_path_length(spec["virtual_path"] + " (999)")
                        except ValueError:
                            summary["refused"] += 1
                            continue

                        chunks = [{"iv": c["iv"], "start": base + c["start"], "end": base + c["end"]}
                                  for c in spec["chunks"]]
                        size_bytes = sum(c["end"] - c["start"] for c in spec["chunks"])

                        if live_v_ts is not None:
                            old_meta = self.vaultdb.get_meta(uuid, live_v_ts)
                            created_at = ((old_meta or {}).get("created_at")
                                          or spec.get("created_at") or remote_v_ts)
                            self.vaultdb.delete_file(uuid, live_v_ts, remote_v_ts)
                            if old_meta and old_meta["virtual_path"] == spec["virtual_path"]:
                                target_path = spec["virtual_path"]
                            else:
                                target_path = self._reserve_path(spec["virtual_path"], claimed)
                            action = self.ledger.ACTION_EDIT
                            summary["edited"] += 1
                        else:
                            created_at = spec.get("created_at") or remote_v_ts
                            target_path = self._reserve_path(spec["virtual_path"], claimed)
                            action = self.ledger.ACTION_INGEST
                            summary["ingested"] += 1

                        self.hashmap.add_file(uuid, remote_v_ts, chunks)
                        self.vaultdb.inmo_file(uuid, remote_v_ts, target_path, {
                            "size_bytes": size_bytes,
                            "created_at": created_at,
                            "is_active": True,
                        })
                        self.ledger.append_event(uuid, remote_v_ts, action, flush=False)
                        data_ts, meta_ts, is_del = spec["synced"]
                        self.ledger.mark_synced(uuid, data_ts, meta_ts, is_del=is_del, flush=False)
                        self._absent_sync_state.pop(uuid, None)

                        summary["files"] += 1
                        summary["bytes"] += size_bytes

                    rows_changed = False
                    for uuid, remote_meta_ts in failures:
                        rows_changed |= self._apply_sync_failure(uuid, remote_meta_ts, last_seen)

                    if summary["files"] or rows_changed:
                        self.vaultio.fsync_vault()
                        self.sync_map_to_disc()
                    self.ledger.commit_batch()
                except Exception:
                    self.ledger.rollback_batch()
                    self._load_state_from_disc()
                    raise
        finally:
            if temp_path and os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except OSError:
                    pass
        return summary

    # Category 3 : Extraction (Stream, Preview, Restore)
    
    def _worker_decrypt(self, chunk_dict : dict):
        local_aesgcm = AesGcm(self.dek)
        iv = chunk_dict.get('iv') 
        start = chunk_dict.get('start')
        end = chunk_dict.get('end')
        ciphertext = self.vaultio.read_cargo(start, end)
        plaintext = local_aesgcm.decrypt_cipherstream(iv, ciphertext)
        return plaintext

    def stream_file(self, uuid: bytes, v_ts: int):
        chunk_array = self.hashmap.get_meta(uuid, v_ts)
        if not chunk_array:
            raise FileNotFoundError(f"File ID {uuid.hex()} at {v_ts} not found in your hashmap")
            
        with concurrent.futures.ThreadPoolExecutor() as executor:
            for plaintext_chunk in executor.map(self._worker_decrypt, chunk_array):
                yield plaintext_chunk

    def preview_file(self, uuid: bytes, v_ts: int):
        meta = self.vaultdb.get_meta(uuid, v_ts)
        if not meta:
            raise FileNotFoundError("Metadata missing for requested preview")
        
        virtual_path = meta['virtual_path']
        self.ghostfile = GhostFileIO()
        ghost_path = self.ghostfile.create_ghost_path(virtual_path)
        
        for plaintext_chunk in self.stream_file(uuid, v_ts):
            self.ghostfile.write_decrypted_chunk(ghost_path, plaintext_chunk)
        self.ghostfile.launch_file(ghost_path)

    def restore_version(self, uuid: bytes, active_v_ts: int, archived_v_ts: int):
        with self.io_lock:
            archived_meta = self.vaultdb.get_meta(uuid, archived_v_ts)
            archived_chunks = self.hashmap.get_meta(uuid, archived_v_ts)
            
            if not archived_meta or not archived_chunks:
                raise FileNotFoundError(f"Archived data missing for UUID {uuid.hex()[:8]}")

            
            if active_v_ts > 0:
                self.vaultdb.delete_file(uuid, active_v_ts, delete_ts=int(time.time()))

            # 2. Duplicate chunks directly (No decryption needed, identical DEK!)
            new_v_ts = int(time.time()) + 1 # +1 ensures strictly newer than delete_ts
            new_chunks = []
            
            for chunk in archived_chunks:
                raw_ct = self.vaultio.read_cargo(chunk['start'], chunk['end'])
                start_byte = self.vaultio.get_eof()
                end_byte = start_byte + len(raw_ct)
                
                self.vaultio.append_cargo(raw_ct)
                new_chunks.append({
                    "iv": chunk['iv'],
                    "start": start_byte,
                    "end": end_byte
                })

            # 3. Save to DB and Hashmap
            self.hashmap.add_file(uuid, new_v_ts, new_chunks)
            
            meta_dict = {
                "size_bytes": archived_meta['size_bytes'],
                "created_at": archived_meta['created_at'],
                "is_active": True
            }
            
            # Strip '.del_' suffix if present, and assign safe name to avoid overwrites
            base_name = archived_meta['virtual_path'].split('.del_')[0]
            safe_path = self.vaultdb.assign_name(base_name)
            
            self.vaultdb.inmo_file(uuid, new_v_ts, safe_path, meta_dict)
            self.ledger.append_event(uuid, new_v_ts, self.ledger.ACTION_EDIT)
            self.sync_map_to_disc()
            return new_v_ts

    def reingest_edit(self, ghost_filepath: str, original_hash: bytes, original_mtime: float, original_size: int, uuid: bytes, active_v_ts: int, ghost_io):
        try:
            if not os.path.exists(ghost_filepath):
                print(f"\n[-] Ghost Edit Failed: Temp file not found at {ghost_filepath}")
                return False

            current_size = os.path.getsize(ghost_filepath)
            current_mtime = os.path.getmtime(ghost_filepath)
            
            with open(ghost_filepath, 'rb') as f:
                current_hash = hashing.hash_key(f.read())

            is_changed = hashing.hash_verify(current_hash, original_hash) or (current_size != original_size) or (current_mtime > original_mtime)

            if is_changed:
                old_meta = self.vaultdb.get_meta(uuid, active_v_ts)
                v_path = old_meta["virtual_path"] if old_meta else "/edited_file"
                print(f"\n[*] Changes detected in [{v_path}]! (Hash/Size/Time modified)")
                print("[*] Re-ingesting into Vault...")
                self.ingest_file(
                    os_filepath=ghost_filepath,
                    virtual_filepath=v_path,
                    existing_uuid=uuid,
                    existing_v_ts=active_v_ts
                )
                print("[+] File updated successfully!")
                return True
            else:
                print("\n[*] No changes detected in Ghost File (Hash, Size, and Time are identical).")
                return False
        finally:
            ghost_io.secure_shred(ghost_filepath)

    def download_temp_file(self, chunk_generator, storage_dir: str) -> str:
            
        fd, tmp_path = tempfile.mkstemp(dir=storage_dir)
        os.close(fd) # Close OS descriptor so VaultIO can open it safely
        VaultIO.write_cargo(tmp_path, chunk_generator)
        return tmp_path

    def fork_conflicted_copy(self, uuid: bytes, active_v_ts: int):
        with self.io_lock:
            old_meta = self.vaultdb.get_meta(uuid, active_v_ts)
            old_chunks = self.hashmap.get_meta(uuid, active_v_ts)
            if not old_meta or not old_chunks:
                return

            stem, ext = os.path.splitext(old_meta['virtual_path'])
            conflict_path = self.vaultdb.assign_name(f"{stem} (Conflicted Copy){ext}")
            VaultDatabase.check_path_length(conflict_path)

            new_uuid = IDGenerator.generate_file_id()
            fork_ts = int(time.time())
            new_chunks = []

            # Copy raw encrypted chunks to EOF under the new UUID
            for chunk in old_chunks:
                raw_ct = self.vaultio.read_cargo(chunk['start'], chunk['end'])
                start_byte = self.vaultio.get_eof()
                end_byte = start_byte + len(raw_ct)
                self.vaultio.append_cargo(raw_ct)
                new_chunks.append({
                    "iv": chunk['iv'],
                    "start": start_byte,
                    "end": end_byte
                })

            meta_dict = {
                "size_bytes": old_meta['size_bytes'],
                "created_at": old_meta['created_at'],
                "is_active": True
            }
            self.hashmap.add_file(new_uuid, fork_ts, new_chunks)
            self.vaultdb.inmo_file(new_uuid, fork_ts, conflict_path, meta_dict)
            self.ledger.append_event(new_uuid, fork_ts, self.ledger.ACTION_INGEST)
            self.sync_map_to_disc()