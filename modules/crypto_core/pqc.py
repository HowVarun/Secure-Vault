from oqs.oqs import Signature, KeyEncapsulation

class MLDSA:
    def __init__(self, secret_key: bytes = None, public_key: bytes = None):
        self.algorithm = 'ML-DSA-65'
        self.has_key = False
        self._cached_pub = public_key
        
        if not secret_key:
            self.signature = Signature(self.algorithm)
        else:
            self.signature = Signature(self.algorithm, secret_key)
            self.has_key = True
    
    def generate_key(self, key_type : str):
        if not self.has_key:
            self._cached_pub = bytes(self.signature.generate_keypair())
            self.has_key = True

        if key_type == "pub":
            if not self._cached_pub:
                raise ValueError("Public key was not loaded")
            return self._cached_pub

        elif key_type == "pvt":
            return bytes(self.signature.export_secret_key())
    
    def sign(self, message: bytes):
        if not self.has_key:
            raise ValueError("No secret key loaded. Generate or pass a key first.")

        m_message = bytes(message)
        return self.signature.sign(m_message)
    
    def verify(self, message: bytes, signature: bytes, public_key: bytes):
        with Signature('ML-DSA-65') as local_sign:
            m_message = bytes(message)
            m_signature = bytes(signature)
            m_public_key = bytes(public_key)
            try:
                return(local_sign.verify(m_message, m_signature, m_public_key))
            except Exception:
                return False
                
    def close(self):
        
        if hasattr(self, 'signature') and hasattr(self.signature, 'free'):
            self.signature.free()

    def __del__(self):
        self.close()

class MLKEM:
    def __init__(self, secret_key: bytes = None):
        self.algorithm = 'ML-KEM-1024'
        self.has_key = False
        self.pub_key = None
        self.pvt_key = None
        
        if secret_key:
            self.keyencapsulation = KeyEncapsulation(self.algorithm, secret_key)
            self.has_key = True
        else:
            self.keyencapsulation = KeyEncapsulation(self.algorithm)
        
    def generate_key(self, type : str = None):
        """
        MANDATORY FIRST STEP:
        Populates self.pvt_key and self.pub_key whether starting fresh or from an existing key.
        """
        if not self.has_key:
            self.pub_key = self.keyencapsulation.generate_keypair()
            self.pvt_key = self.keyencapsulation.export_secret_key()
            self.has_key = True
        else:
            self.pvt_key = self.keyencapsulation.export_secret_key()
            self.pub_key = self.pvt_key[-1568:]
        
        if type == "pub":
            return self.pub_key
        elif type == "pvt":
            return self.pvt_key
        else:
            return

    def encapsulate(self, peer_public_key: bytes):
        try:
            kem_cipher, shared_secret = self.keyencapsulation.encap_secret(peer_public_key)
            return kem_cipher, bytearray(shared_secret)
        except Exception:
            return False
    
    def decapsulate(self, kem_cipher: bytes):
        m_kem_cipher = bytes(kem_cipher)
        if not self.pvt_key:
            raise ValueError("State uninitialized. You must call generate_key() before decapsulating.")
            
        try:
            with KeyEncapsulation(self.algorithm, self.pvt_key) as decap:
                shared_secret = decap.decap_secret(m_kem_cipher)
                return bytearray(shared_secret)
        except Exception:
            return False

    def close(self):
        if hasattr(self, 'keyencapsulation') and hasattr(self.keyencapsulation, 'free'):
            self.keyencapsulation.free()
        self.pub_key = None
        self.pvt_key = None
    
    def __del__(self):
        self.close()