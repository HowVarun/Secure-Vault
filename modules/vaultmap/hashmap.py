import msgpack
import struct

class VaultMap:
    def __init__(self):
        self.map = {}
    
    @staticmethod
    def fileid(uuid: bytes, v_ts: int) -> bytes:
        return struct.pack('>16sQ', uuid, v_ts)
        
    @staticmethod
    def uuid_time(fileid: bytes) -> tuple:
        return struct.unpack('>16sQ', fileid)
    
    def add_file(self, uuid: bytes, v_ts: int, chunk_data: list):
        _fileid = self.fileid(uuid, v_ts)
        self.map[_fileid] = chunk_data

    def restitch(self, db_metadata: list):
        fullmap = {}
        for data in db_metadata:
            _fileid = self.fileid(data["uuid"], data["v_ts"])
            
           
            fullmap[_fileid] = {
                "virtual_path": data["virtual_path"],
                "size_bytes": data["size_bytes"],
                "created_at": data["created_at"],
                "is_active":  data["is_active"],
                "meta_data": self.map.get(_fileid, [])
            }
            # Only non-default sync states are stored: an absent key reads
            # back as 3 (fully synced), so the common case costs no bytes in
            # a map that is rewritten on every commit.
            sync_state = data.get("sync_state", 3)
            if sync_state != 3:
                fullmap[_fileid]["sync_state"] = sync_state
        return msgpack.packb(fullmap, use_bin_type=True)

    #Stitching process : Creating the in-memory file locator in the .scaf file
    def stitch(self, map_pt: bytes):
        full_map_dict = msgpack.unpackb(map_pt, raw=False, strict_map_key=False)
        self.map = {}
        for _fileid, data in full_map_dict.items():
            self.map[_fileid] = data.get("meta_data", [])
        return full_map_dict

    def get_meta(self, uuid: bytes, v_ts: int):
        _fileid = self.fileid(uuid, v_ts)
        if _fileid in self.map:
            return self.map.get(_fileid)
        else:
            raise KeyError(f"File ID for UUID {uuid.hex()} at Timestamp {v_ts} does not exist in the map")

    def rekey_file(self, old_uuid: bytes, new_uuid: bytes) -> int:
        """Moves every version of a file onto a new uuid.

        Only the keys change: each version keeps its v_ts and its chunk list,
        and the chunks keep pointing at the same ciphertext (the uuid is not
        part of the AES-GCM input), so no byte of Zone 3 is copied.
        """
        old_keys = [k for k in self.map if k[:16] == old_uuid]
        for key in old_keys:
            _, v_ts = self.uuid_time(key)
            self.map[self.fileid(new_uuid, v_ts)] = self.map.pop(key)
        return len(old_keys)

    def get_all_file_ids(self) -> list:
        return list(self.map.keys())
        
    def destroy(self):
        if hasattr(self, 'map'):
            self.map.clear()
            self.map = {}