import struct
import os 

class VaultIO:
    def __init__(self, filepath: str):
        self.filepath = filepath
        
    @staticmethod
    def conditional_format(input_str, format_char):
        return [int(part) for part in input_str.split(format_char)]

    @staticmethod
    def write_cargo(filepath: str, chunk_generator):
        """Pure I/O tool: Writes a stream of data directly to a file."""
        with open(filepath, 'wb') as f:
            for chunk in chunk_generator:
                f.write(chunk)

    @staticmethod
    def yield_cargo(filepath: str, chunk_size=2*1024*1024):
        """Pure I/O tool : Streams the entire file sequentially in chunks (Default 2MB)."""
        with open(filepath, 'rb') as rfile:
            while True:
                chunk = rfile.read(chunk_size)
                if not chunk:
                    break
                yield chunk

    @staticmethod
    def read_external_chunk(filepath, start_byte, end_byte):
        with open(filepath, 'rb') as rfile:
            rfile.seek(start_byte)
            data = rfile.read(end_byte - start_byte)
            return data
    
    #ZONE 0 : HEADER (Bytes 0 - 23)
    
    def initialize_new_vault(self, version, salt, dek_iv, encrypted_dek, pointer_iv, pointer_ciphertext):
        major, minor, patch = self.conditional_format(version, ".")
        header_format = '>4sBBB16s12s48s12s32s'
        cipher_stream = struct.pack(
            header_format,
            b"SCAF",
            major,
            minor,
            patch,
            salt,
            dek_iv,
            encrypted_dek,
            pointer_iv,
            pointer_ciphertext
        )

        with open(self.filepath, 'wb') as nfile:
            nfile.write(cipher_stream)

    def read_header(self) -> tuple:
        # Reads only the first 23 static bytes
        header_format = '>4sBBB16s'
        with open(self.filepath, 'rb') as rfile:
            header = rfile.read(23)  
            output = struct.unpack(header_format, header)
        return output  
    
    def atomic_header_swap(self, magic_num : bytes, version : str , salt : bytes, cvp : bool = False):
        #cvp = explicitly being called in Change Vault Password, will not delete password 
        backup_path = self.filepath + ".ahs" 
        with open(self.filepath, 'rb') as rfile, open(backup_path, 'wb') as wfile:
            rfile.seek(0)
            wfile.write(rfile.read(23))
            os.fsync(wfile.fileno())
        major, minor, patch = self.conditional_format(version, ".")
        header = struct.pack('>4sBBB16s', magic_num, major, minor, patch, salt)
        with open(self.filepath, 'r+b') as f:
            f.seek(0)
            f.write(header)
            os.fsync(f.fileno())
        if not cvp:
            if os.path.exists(backup_path):
                try:
                    os.remove(backup_path)
                except OSError:
                    pass

        return True
        
    # ZONE1: DEK LOCKBOX METHODS (Bytes 23-82)
    
    def read_lockbox(self) -> tuple:
        lockbox_format = '>12s48s'
        with open(self.filepath, 'rb') as rfile:
            rfile.seek(23)
            lockbox = rfile.read(60)
            output = struct.unpack(lockbox_format, lockbox)
        return output

    def write_lockbox(self, dek_iv: bytes, encrypted_dek: bytes):
        lockbox_format = '>12s48s'
        byte = struct.pack(lockbox_format, dek_iv, encrypted_dek)
        with open(self.filepath, 'r+b') as f:
            f.seek(23)
            f.write(byte)
            os.fsync(f.fileno())
    
    def atomic_lockbox_swap(self, dek_iv : bytes, encrypted_dek : bytes, cvp : bool = False):
        #cvp = explicitly being called in Change Vault Password, will not delete backup
        backup_path = self.filepath + ".als"
        old_iv, old_ct = self.read_lockbox()
        with open(backup_path, 'wb') as wfile:
            wfile.write(old_iv + old_ct)
            os.fsync(wfile.fileno())
        
        self.write_lockbox(dek_iv, encrypted_dek)
        if not cvp:
            if os.path.exists(backup_path):
                try:
                    os.remove(backup_path)
                except OSError:
                    pass
    
    # ZONE2: POINTER METHODS (Bytes 83-126)
    
    def read_pointer(self) -> tuple:
        header_format = '>12s32s'
        with open(self.filepath, 'rb') as rfile:
            rfile.seek(83) # Shifted down by 60 bytes
            pointer = rfile.read(44)
            output = struct.unpack(header_format, pointer)
        return output  
    
    def write_pointer(self, iv_identifier, identifier_ct):
        header_format = '>12s32s'
        byte = struct.pack(header_format, iv_identifier, identifier_ct)
        with open(self.filepath, 'r+b') as f:
            f.seek(83) # Shifted down by 60 bytes
            f.write(byte)
            os.fsync(f.fileno())

    
    # ZONE 3: STREAM SPACE
    def append_cargo(self, encrypted_chunk: bytes, fsync: bool = True) -> tuple:
        """Appends one encrypted chunk and returns its (start_byte, end_byte).

        fsync=False defers the physical flush to fsync_vault(), which is what
        batch ingestion and network streaming use to avoid stalling per chunk.
        A deferred write is still safe against a process crash (close() hands
        the bytes to the OS); only power loss can lose the tail, and that
        leaves orphaned cargo plus a still-valid older map.
        """
        with open(self.filepath, 'ab') as afile:
            afile.seek(0, 2)
            start_byte = afile.tell()
            afile.write(encrypted_chunk)
            end_byte = start_byte + len(encrypted_chunk)
            if fsync:
                afile.flush()
                os.fsync(afile.fileno())
        return start_byte, end_byte

    def append_external(self, source_path: str, length: int, block_size: int = 1024 * 1024) -> int:
        """Copies the first `length` bytes of another file onto .scaf EOF.

        Returns the vault offset the copy starts at, so a chunk that sat at
        offset X in the source now sits at base + X. This lands a whole network
        checkpoint -- many files' ciphertext, already encrypted under this
        vault's DEK -- in one sequential copy, instead of one read and one
        append per chunk. fsync is left to the caller's fsync_vault().
        """
        with open(self.filepath, 'ab') as afile, open(source_path, 'rb') as sfile:
            afile.seek(0, 2)
            base = afile.tell()
            remaining = length
            while remaining > 0:
                block = sfile.read(min(block_size, remaining))
                if not block:
                    raise EOFError(f"{source_path} ended {remaining} bytes early")
                afile.write(block)
                remaining -= len(block)
        return base

    def fsync_vault(self):
        """Forces every buffered .scaf write to physical disk.

        Called once before sync_map_to_disc() so the Zone 2 pointer can never
        go live while the cargo it points at is still sitting in the OS cache.
        """
        with open(self.filepath, 'r+b') as f:
            f.flush()
            os.fsync(f.fileno())
    
    def append_map(self, iv: bytes, encrypted_chunk: bytes):
        with open(self.filepath, 'ab') as afile:
            afile.write(iv)
            afile.write(encrypted_chunk) 
            os.fsync(afile.fileno())

    def read_cargo(self, start_byte, end_byte):
        byte_len = end_byte - start_byte
        with open(self.filepath, 'rb') as rfile:
            rfile.seek(start_byte)
            stream = rfile.read(byte_len)
        return stream

    
    
    def read_map(self, pointer_offset, pointer_length):
        with open(self.filepath, 'rb') as rfile:
            rfile.seek(pointer_offset)
            if pointer_length is None:
                stream = rfile.read()
            elif pointer_length < 0:
                raise ValueError("pointer_length must be non-negative or None")
            else:
                stream = rfile.read(pointer_length)
        return stream
    
    def get_eof(self):
        with open(self.filepath, 'rb') as rfile:
            rfile.seek(0, 2)
            eof = rfile.tell()
        return eof
                
    def atomic_map_swap(self, nmap_pointer_iv, nmap_pointer_cipher, nmap_pointer, nmap_iv, nmap_cipher):
        backup_path = self.filepath + ".ams"
        with open(self.filepath, 'r+b') as f:
            f.seek(83) # Shifted down by 60 bytes
            map_pointer_iv = f.read(12)
            map_pointer_cipher = f.read(32)
        
        backup_format = '>12s32s'
        backup_stream = struct.pack(backup_format, map_pointer_iv, map_pointer_cipher)

        with open(backup_path, 'wb') as bak:
            bak.write(backup_stream)
            os.fsync(bak.fileno())
    
        with open(self.filepath, 'r+b') as f:
            f.seek(nmap_pointer)
            f.write(nmap_iv)
            f.write(nmap_cipher)
            f.seek(83) # Shifted down by 60 bytes
            f.write(nmap_pointer_iv)
            f.write(nmap_pointer_cipher)
            os.fsync(f.fileno())
            
        if os.path.exists(backup_path):
            try:
                os.remove(backup_path)
            except OSError:
                pass

    def rescue_vault(self):
        ams_path = self.filepath + ".ams"
        als_path = self.filepath + ".als"
        ahs_path = self.filepath + ".ahs"
        rescued = False
        
        if not os.path.exists(self.filepath):
            raise FileNotFoundError(f"Main vault {self.filepath} not found.")
        
        # 1. Rescue Map Pointer
        if os.path.exists(ams_path):
            with open(ams_path, 'rb') as ams_file:
                ams_data = ams_file.read()
                
            # Verify data stored in ams is exactly 44 bytes for pointer
            if len(ams_data) == 44:
                with open(self.filepath, 'r+b') as vault_file:
                    vault_file.seek(83)
                    vault_file.write(ams_data)
                    os.fsync(vault_file.fileno())
                print("[+] Rescued Zone 2 Pointer from .ams backup.")
                rescued = True

        
        # 2. Rescue DEK Lockbox 
        if os.path.exists(als_path):
            with open(als_path, 'rb') as als_file:
                als_data = als_file.read()
                
            # Verify data stored in ams is exactly 60 bytes for lockbox
            if len(als_data) == 60:
                with open(self.filepath, 'r+b') as vault_file:
                    vault_file.seek(23)
                    vault_file.write(als_data)
                    os.fsync(vault_file.fileno())
                print("[+] Rescued Zone 1.5 Lockbox from .als backup.")
                rescued = True

        #3. Rescue Header 
        if os.path.exists(ahs_path):
            with open(ahs_path, 'rb') as ahs_file:
                ahs_data = ahs_file.read()
            
            if len(ahs_data) == 23:
                with open(self.filepath, 'r+b') as vault_file:
                    vault_file.seek(0)
                    vault_file.write(ahs_data)
                    os.fsync(vault_file.fileno())
                print("[+] Rescued Zone 1 Pointer from .ams backup.")
                rescued = True

        if not rescued:
            raise FileNotFoundError("No valid .ams, .als or .ahs backup files found to rescue.")
        return True