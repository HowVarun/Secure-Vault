import sqlite3
import os
import struct
import time

class PathTooLongError(ValueError):
    pass


class VaultDatabase:
    # Longest virtual path the vault accepts, in UTF-8 bytes (Linux PATH_MAX).
    MAX_PATH_BYTES = 4096

    def __init__(self):
        self.db = sqlite3.connect(':memory:', check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.cursor = self.db.cursor()
        self._create_schema()
        
    @staticmethod
    def uuid_time(fileid: bytes) -> tuple:
        """Unpacks the 24-byte key into (uuid_bytes, v_ts_int)."""
        return struct.unpack('>16sQ', fileid)

    @staticmethod
    def _normalize_paths(virtual_path: str) -> tuple:
        virtual_path = "/" + virtual_path.replace("\\", "/").lstrip("/")
        file_name = os.path.basename(virtual_path)
        dir_name = os.path.dirname(virtual_path)
        parent_folder = "/" if dir_name == "/" else dir_name + "/"
        return virtual_path, file_name, parent_folder

    @classmethod
    def check_path_length(cls, virtual_path: str) -> str:
        """Returns the normalised path, or raises PathTooLongError.

        Callers check BEFORE they mutate anything: inmo_file() and relocate()
        check again only as a last line of defence.
        """
        normalized = cls._normalize_paths(virtual_path)[0]
        size = len(normalized.encode("utf-8"))
        if size > cls.MAX_PATH_BYTES:
            raise PathTooLongError(
                f"Vault path is {size} bytes; the limit is {cls.MAX_PATH_BYTES}: {normalized[:80]}...")
        return normalized

    def db_map_sync(self, vault_map_dict: dict):
        info = []
        for _fileid, meta_data in vault_map_dict.items():
            uuid, v_ts = self.uuid_time(_fileid)
            
            raw_path = meta_data.get("virtual_path", "")
            virtual_path, file_name, parent_folder = self._normalize_paths(raw_path)
            info.append((
                uuid, 
                v_ts, 
                file_name, 
                parent_folder, 
                virtual_path, 
                meta_data.get("size_bytes"), 
                meta_data.get("created_at"), 
                meta_data.get("is_active"),
                meta_data.get("sync_state", self.SYNC_FULL)
            ))
            
        query = '''
            INSERT OR REPLACE INTO files 
            (uuid, v_ts, filename, parent_folder, virtual_path, size_bytes, created_at, is_active, sync_state)
            VALUES (?,?,?,?,?,?,?,?,?)
        '''
        
        self.cursor.executemany(query, info)
        self.db.commit()

    def _create_schema(self):
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS files (
                uuid BLOB,
                v_ts INTEGER NOT NULL,
                filename TEXT NOT NULL,
                parent_folder TEXT NOT NULL,
                virtual_path TEXT NOT NULL,
                size_bytes INTEGER,
                created_at INTEGER,
                is_active BOOLEAN,
                sync_state INTEGER NOT NULL DEFAULT 3,
                PRIMARY KEY (uuid, v_ts)
            )
        ''')
        
        self.cursor.execute('CREATE INDEX idx_folder ON files(parent_folder)')
        self.cursor.execute('CREATE INDEX idx_path ON files(virtual_path)')
        self.db.commit()

    def assign_name(self, virtual_filepath: str) -> str:
        # Every candidate is normalised before it is queried or returned.
        # Without this, a root-level path gives base_dir == "/" and builds
        # "//a (1).bin", which inmo_file() then stores normalised as
        # "/a (1).bin" -- so the next lookup for "//a (1).bin" misses and this
        # method hands out a name that is already taken, leaving two active
        # rows on one virtual path.
        virtual_filepath = self._normalize_paths(virtual_filepath)[0]
        base_dir = os.path.dirname(virtual_filepath)
        original_filename = os.path.basename(virtual_filepath)
        name, ext = os.path.splitext(original_filename)

        new_filepath = virtual_filepath
        counter = 1

        while True:
            self.cursor.execute("SELECT 1 FROM files WHERE virtual_path = ? AND is_active = 1", (new_filepath,))
            if not self.cursor.fetchone():
                return new_filepath

            new_filename = f"{name} ({counter}){ext}"
            raw_candidate = f"{base_dir}/{new_filename}" if base_dir else new_filename
            new_filepath = self._normalize_paths(raw_candidate)[0]
            counter += 1

    def inmo_file(self, uuid: bytes, v_ts: int, virtual_path: str, meta_data: dict):
        '''Insert or Modify file metadata'''
        self.check_path_length(virtual_path)
        virtual_path, file_name, relative_dir = self._normalize_paths(virtual_path)

        # A new version inherits the file's sync policy unless the caller sets
        # it. This must be read BEFORE the write: in an edit, delete_file() has
        # just moved the previous version onto this same (uuid, v_ts) key, and
        # the INSERT OR REPLACE below overwrites it.
        sync_state = meta_data.get("sync_state")
        if sync_state is None:
            sync_state = self._inherited_sync_state(uuid)

        params = (uuid, v_ts, file_name, relative_dir, virtual_path, meta_data.get("size_bytes"), meta_data.get("created_at"), meta_data.get("is_active"), sync_state)

        query = '''
            INSERT OR REPLACE INTO files
            (uuid, v_ts, filename, parent_folder, virtual_path, size_bytes, created_at, is_active, sync_state)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        '''
        self.cursor.execute(query, params)
        self.db.commit()

    # ----- Sync policy ------------------------------------------------
    # sync_state belongs to the FILE (uuid) and inmo_file() carries it onto
    # every new version:
    #    3, 2, 1   sync enabled; the number is the retries left for a peer
    #              version that keeps failing to arrive
    #    0         sync disabled automatically after repeated failures
    #   -1         local only: the user excluded this file from sync
    # These reads use their own cursor, because the network thread calls them
    # while the skewer may be using self.cursor.
    SYNC_FULL = 3
    SYNC_OFF = 0
    SYNC_LOCAL = -1

    def _inherited_sync_state(self, uuid: bytes) -> int:
        """Local only survives a new version; any other state resets to full,
        because a new version is a fresh chance to sync."""
        if self.get_sync_state(uuid) == self.SYNC_LOCAL:
            return self.SYNC_LOCAL
        return self.SYNC_FULL

    def get_sync_state(self, uuid: bytes):
        """The file's state from its newest version, or None if there is no row."""
        row = self.db.execute(
            "SELECT sync_state FROM files WHERE uuid = ? ORDER BY v_ts DESC LIMIT 1", (uuid,)
        ).fetchone()
        return row[0] if row is not None else None

    def set_sync_state(self, uuid: bytes, state: int):
        # Every row of the uuid, so whichever version is newest carries it.
        self.db.execute("UPDATE files SET sync_state = ? WHERE uuid = ?", (state, uuid))
        self.db.commit()

    def rekey_file(self, old_uuid: bytes, new_uuid: bytes, sync_state: int):
        """Moves every version row of a file onto a new uuid, in place."""
        self.db.execute("UPDATE files SET uuid = ?, sync_state = ? WHERE uuid = ?",
                        (new_uuid, sync_state, old_uuid))
        self.db.commit()

    def relocate(self, uuid: bytes, v_ts: int, virtual_path: str):
        """Points one version row at a new path, keeping its (uuid, v_ts) key."""
        self.check_path_length(virtual_path)
        virtual_path, file_name, parent_folder = self._normalize_paths(virtual_path)
        self.db.execute(
            "UPDATE files SET virtual_path = ?, filename = ?, parent_folder = ? WHERE uuid = ? AND v_ts = ?",
            (virtual_path, file_name, parent_folder, uuid, v_ts))
        self.db.commit()

    def get_sync_overrides(self) -> dict:
        """{uuid: state} for every file whose newest version is not fully synced."""
        rows = self.db.execute('''
            SELECT f.uuid, f.sync_state FROM files f
            JOIN (SELECT uuid, MAX(v_ts) AS v FROM files GROUP BY uuid) newest
              ON f.uuid = newest.uuid AND f.v_ts = newest.v
            WHERE f.sync_state != ?
        ''', (self.SYNC_FULL,)).fetchall()
        return {row[0]: row[1] for row in rows}

    def get_sync_report(self) -> list:
        """Active files that are not fully synced, for the CLI."""
        rows = self.db.execute('''
            SELECT uuid, v_ts, virtual_path, sync_state FROM files
            WHERE is_active = 1 AND sync_state != ?
            ORDER BY virtual_path
        ''', (self.SYNC_FULL,)).fetchall()
        return [dict(row) for row in rows]

    def get_files_in_folder(self, folder_path: str):
        if not folder_path.endswith('/'):
            folder_path += '/'
        query = 'SELECT uuid, v_ts, filename, size_bytes, created_at FROM files WHERE parent_folder = ? AND is_active = 1'
        self.cursor.execute(query, (folder_path,))
        return [dict(row) for row in self.cursor.fetchall()]
    
    def delete_file(self, uuid: bytes, v_ts: int, delete_timestamp: int):
        current_meta = self.get_meta(uuid, v_ts)
        if not current_meta: return
        
        virtual_path = current_meta['virtual_path']
        new_path = f"{virtual_path}.del_{delete_timestamp}"
        new_filename = f"{os.path.basename(virtual_path)}.del_{delete_timestamp}"
        
        query = '''UPDATE files 
                   SET is_active = 0, virtual_path = ?, filename = ?, v_ts = ? 
                   WHERE uuid = ? AND v_ts = ?'''
        params =  (new_path, new_filename, delete_timestamp, uuid, v_ts)
        self.cursor.execute(query, params)
        self.db.commit()

    
    def get_active_files(self):
        query = '''
            SELECT uuid, MAX(v_ts) as v_ts 
            FROM files 
            WHERE is_active = 1 
            GROUP BY uuid
        '''
        self.cursor.execute(query)
        
        return [(row['uuid'], row['v_ts']) for row in self.cursor.fetchall()]
    
    def restore_file(self, uuid: bytes, v_ts: int, timestamp_search: int): 
        current_meta = self.get_meta(uuid, v_ts)
        if not current_meta: return
        
        delete_path = current_meta['virtual_path']
        suffix = f".del_{timestamp_search}"
        
        if delete_path.endswith(suffix):
            base_virtual_path = delete_path[:-len(suffix)]
            safe_virtual_path = self.assign_name(base_virtual_path)
            safe_filename = os.path.basename(safe_virtual_path)
            
            new_v_ts = int(time.time())
            
            query = '''UPDATE files 
                       SET virtual_path = ?, filename = ?, is_active = 1, v_ts = ? 
                       WHERE uuid = ? AND v_ts = ?'''
            self.cursor.execute(query, (safe_virtual_path, safe_filename, new_v_ts, uuid, v_ts))
            self.db.commit()
        
    def get_meta(self, uuid: bytes, v_ts: int) -> dict:
        query = 'SELECT * from files where uuid = ? AND v_ts = ?'
        self.cursor.execute(query, (uuid, v_ts))
        row = self.cursor.fetchone()
        return dict(row) if row else None

    def get_complete_meta(self):
        query = 'SELECT * FROM files'
        self.cursor.execute(query)
        return [dict(row) for row in self.cursor.fetchall()]

    def close_connection(self):
        if hasattr(self, 'cursor'):
            self.cursor.close()
        if hasattr(self, 'db'):
            self.db.commit() 
            self.db.close()

    def purge_inactive_files(self):
        query = 'DELETE FROM files WHERE is_active = 0'
        self.cursor.execute(query)
        self.db.commit()

    def generate_sync_ledger(self) -> dict:
        self.cursor.execute("SELECT uuid, v_ts, is_active FROM files")
        ledger = {}
        for row in self.cursor.fetchall():
            action_state = "EDIT" if row['is_active'] else "DELETE"
            
            ledger[row['uuid']] = {
                "v_ts": row['v_ts'],
                "action": action_state
            }
        return ledger

    