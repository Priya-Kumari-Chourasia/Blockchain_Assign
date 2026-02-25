# transaction.py

import hashlib
import json
from crypto_utils import CryptoUtils


class Transaction:
    def __init__(self, sender_address, receiver_address, data):
        self.sender = sender_address
        self.receiver = receiver_address
        self.data = data
        self.signature = None
        self.txid = self.compute_txid()

    def compute_txid(self):
        """
        TxID = SHA256(sender || receiver || data)
        """
        content = self.sender + self.receiver + self.data
        return hashlib.sha256(content.encode()).hexdigest()

    def sign_transaction(self, private_key):
        """
        Sign transaction using sender's private key
        """
        message = self.txid
        self.signature = CryptoUtils.sign_mes(private_key, message)

    def verify_transaction(self, public_key):
        """
        Verify signature using sender's public key
        """
        if self.signature is None:
            return False

        message = self.txid
        return CryptoUtils.verify_signature(public_key, message, self.signature)

    def to_dict(self, public_key):
        return {
            "sender": self.sender,
            "receiver": self.receiver,
            "data": self.data,
            "txid": self.txid,
            "signature": self.signature.hex(),
            "public_key": public_key.to_string().hex()
        }
        
    @staticmethod
    def from_dict(data):
        tx = Transaction(
            data["sender"],
            data["receiver"],
            data["data"]
        )
        tx.txid = data["txid"]
        tx.signature = bytes.fromhex(data["signature"])
        tx.public_key = data["public_key"]
        return tx


# -------------------------
# Test the transaction module
# -------------------------

if __name__ == "__main__":

    print("=== Creating Identities ===")

    # Create sender identity
    sender_private = CryptoUtils.gen_private_key()
    sender_public = CryptoUtils.gen_public_key(sender_private)
    sender_wallet = CryptoUtils.gen_wallet_add(sender_public)

    # Create receiver identity
    receiver_private = CryptoUtils.gen_private_key()
    receiver_public = CryptoUtils.gen_public_key(receiver_private)
    receiver_wallet = CryptoUtils.gen_wallet_add(receiver_public)

    print("Sender Wallet  :", sender_wallet)
    print("Receiver Wallet:", receiver_wallet)

    print("\n=== Creating Transaction ===")

    tx = Transaction(
        sender_wallet,
        receiver_wallet,
        "Producer delivers 100 barrels"
    )

    print("TxID:", tx.txid)

    print("\n=== Signing Transaction ===")
    tx.sign_transaction(sender_private)

    print("Signature created.")

    print("\n=== Verifying Transaction ===")
    valid = tx.verify_transaction(sender_public)

    print("Is signature valid?", valid)

    print("\n=== Tampering Test ===")

    tx.data = "Producer delivers 1000 barrels"
    tampered_valid = tx.verify_transaction(sender_public)

    print("After tampering, valid?", tampered_valid)