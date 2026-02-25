import os
import hashlib
from ecdsa import SigningKey, SECP256k1

class CryptoUtils:
    @staticmethod
    def gen_private_key():
        random_bytes = os.urandom(32)
        sk_hash = hashlib.sha256(random_bytes).digest()
        private_key = SigningKey.from_string(sk_hash,curve=SECP256k1)
        return private_key
    
    @staticmethod
    def gen_public_key(private_key):
        return private_key.get_verifying_key()
    
    @staticmethod
    def gen_wallet_add(public_key):
        pk_bytes = public_key.to_string()
        pk_hash = hashlib.sha256(pk_bytes).hexdigest()
        
        wallet_add = "0x" + pk_hash[-4:]
        return wallet_add
    
    @staticmethod
    def sign_mes(private_key,message):
        message_hash = hashlib.sha256(message.encode()).digest()
        signature = private_key.sign(message_hash)
        return signature
    
    @staticmethod
    def verify_signature(public_key,message,signature):
        message_hash = hashlib.sha256(message.encode()).digest()
        try:
            return public_key.verify(signature,message_hash)
        except:
            return False
        
        
if __name__ == "__main__":

    print("=== Generating Identity ===")

    private_key = CryptoUtils.gen_private_key()
    public_key = CryptoUtils.gen_public_key(private_key)
    wallet = CryptoUtils.gen_wallet_add(public_key)

    print("Private Key:", private_key.to_string().hex())
    print("Public Key :", public_key.to_string().hex())
    print("Wallet Addr:", wallet)

    print("\n=== Testing Signature ===")

    message = "Producer delivers 100 barrels"
    signature = CryptoUtils.sign_mes(private_key, message)

    valid = CryptoUtils.verify_signature(public_key, message, signature)

    print("Signature valid?", valid)
    