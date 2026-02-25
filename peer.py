# peer.py

import socket
import threading
import hashlib
import time
import json
import sys
from transaction import Transaction
from crypto_utils import CryptoUtils
from ecdsa import VerifyingKey, SECP256k1

class Peer:

    def __init__(self, host, port,seeds):
        self.host = host
        self.port = port
        self.seeds = seeds
        self.peers = set()         # Connected peers
        self.message_list = set()  # Message hashes (ML)
        self.msg_counter = 0
        self.liveness = {}         # Track failed liveness count
        # 🔐 Generate permanent identity
        self.private_key = CryptoUtils.gen_private_key()
        self.public_key = CryptoUtils.gen_public_key(self.private_key)
        self.wallet = CryptoUtils.gen_wallet_add(self.public_key)

        print(f"[IDENTITY CREATED]")
        print(f"Wallet Address: {self.wallet}")

    # ------------------------
    # Start TCP Server
    # ------------------------
    def start_server(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.host, self.port))
        server.listen(10)

        print(f"[STARTED] Peer running at {self.host}:{self.port}")

        while True:
            conn, addr = server.accept()
            threading.Thread(target=self.handle_client, args=(conn, addr),daemon=True).start()

    def register_with_seeds(self):

        all_peers = set()

        for seed_ip, seed_port in self.seeds:

            try:

                s = socket.socket()
                s.connect((seed_ip, seed_port))

                msg = {
                    "type": "register",
                    "ip": self.host,
                    "port": self.port
                }

                s.send(json.dumps(msg).encode())

                response = json.loads(s.recv(4096).decode())

                s.close()

                seed_peers = response["peers"]

                print(f"[REGISTERED WITH SEED] {seed_ip}:{seed_port}")

                for p in seed_peers:
                    all_peers.add(tuple(p))

            except Exception as e:
                print("Seed error:", e)

        return list(all_peers)
    
    def auto_connect(self, peer_list):

        count = 0

        for peer in peer_list:

            if peer != (self.host, self.port):

                self.connect_to_peer(peer[0], peer[1])
                count += 1

            if count >= 4:
                break
            
    def connect_to_peer(self, ip, port):

        peer = (ip, port)

        if peer not in self.peers:

            self.peers.add(peer)

            print(f"[CONNECTED] {ip}:{port}")

            # NEW: notify other peer to connect back
            try:
                s = socket.socket()
                s.connect(peer)

                msg = json.dumps({
                    "type": "connect_back",
                    "ip": self.host,
                    "port": self.port
                })

                s.send(msg.encode())
                s.close()

            except:
                pass
        
    # ------------------------
    # Handle Incoming Messages
    # ------------------------
    def handle_client(self, conn, addr):

        while True:
            try:
                data = conn.recv(4096)

                if not data:
                    break

                message = data.decode()

                # ------------------------
                # Handle Liveness
                # ------------------------
                if message == "Liveness":
                    continue

                # ------------------------
                # Handle connect_back
                # ------------------------
                try:
                    msg_json = json.loads(message)

                    if msg_json.get("type") == "connect_back":

                        peer_ip = msg_json["ip"]
                        peer_port = msg_json["port"]

                        peer_tuple = (peer_ip, peer_port)

                        if peer_tuple not in self.peers:

                            self.peers.add(peer_tuple)

                            print(f"[AUTO CONNECTED BACK] {peer_ip}:{peer_port}")

                        continue

                except:
                    pass

                # ------------------------
                # Handle Gossip
                # ------------------------
                self.process_message(message, addr)

            except Exception as e:
                print("Connection error:", e)
                break

        conn.close()
    # ------------------------
    # Process Gossip Message
    # ------------------------
    def process_message(self, message, sender):
       

        try:
            # Split header and transaction
            parts = message.split(":", 3)
            
            if len(parts) != 4:
                print("[INVALID FORMAT]")
                return

           

            timestamp, sender_ip, msg_num, tx_json = parts
            
            # Create unique message ID using IP and Msg#
            unique_id = f"{sender_ip}:{msg_num}"
            
            # Check Message List (ML)
            if unique_id in self.message_list:
                return
            
            # Add to ML
            self.message_list.add(unique_id)
            
            # Load transaction
            tx_data = json.loads(tx_json)
            tx = Transaction.from_dict(tx_data)

            # Reconstruct public key
            pk_bytes = bytes.fromhex(tx_data["public_key"])
            public_key = VerifyingKey.from_string(pk_bytes, curve=SECP256k1)

            # Verify signature
            valid = CryptoUtils.verify_signature(public_key, tx.txid, tx.signature)
            if valid:

                print("\n[VALID TX RECEIVED]")
                print(f"Timestamp : {timestamp}")
                print(f"From Peer : {sender_ip}")
                print(f"Msg Num   : {msg_num}")
                print(tx_data)

                # Forward to other peers
                self.forward_message(message, sender_ip)

            else:
                print("[INVALID SIGNATURE]")

        except Exception as e:
            print("Invalid message:", e)

    # ------------------------
    # Forward Gossip
    # ------------------------
    def forward_message(self, message, sender_ip):

        for peer in self.peers:

            if peer[0] == sender_ip:
                continue

            try:

                print(f"[FORWARDING] to {peer}")

                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.connect(peer)
                s.send(message.encode())
                s.close()

            except Exception as e:
                print("Forward failed:", e)

    # ------------------------
    # Generate Gossip Message
    # ------------------------
    def send_transaction(self, receiver, data):

        tx = Transaction(self.wallet, receiver, data)

        tx.sign_transaction(self.private_key)

        tx_json = json.dumps(tx.to_dict(self.public_key))

        self.msg_counter += 1
        
        timestamp = str(time.time())

        message = f"{timestamp}:{self.host}:{self.msg_counter}:{tx_json}"

        unique_id = f"{self.host}:{self.msg_counter}"
        self.message_list.add(unique_id)

        print("\n[SENDING TX]")
        print(f"Msg Num: {self.msg_counter}")

        self.forward_message(message, (self.host, self.port))




    # ------------------------
    # Liveness Check
    # ------------------------
    def start_liveness_check(self):
        while True:
            time.sleep(13)

            for peer in list(self.peers):
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(3)
                    s.connect(peer)
                    s.send("Liveness".encode())
                    s.close()
                    self.liveness[peer] = 0

                except:
                    self.liveness[peer] = self.liveness.get(peer, 0) + 1

                    if self.liveness[peer] >= 3:
                        print(f"\n[DEAD NODE DETECTED] {peer}")

                        # Report to seeds
                        self.report_dead_node(peer)

                        # Remove peer
                        self.peers.remove(peer)
    def report_dead_node(self, dead_peer):

        message = f"Dead Node:{dead_peer[0]}:{dead_peer[1]}:{time.time()}:{self.host}"

        for seed in self.seeds:

            try:

                s = socket.socket()

                s.connect(seed)

                s.send(message.encode())

                s.close()

                print(f"[REPORTED TO SEED] {seed}")

            except:
                pass

                        

# ------------------------
# Run Peer
# ------------------------
if __name__ == "__main__":

    import sys

    host = "127.0.0.1"
    port = int(sys.argv[1])
    
    seeds = [
        ("127.0.0.1", 5000),
        ("127.0.0.1", 5005)
    ]

    peer = Peer(host, port,seeds)

    threading.Thread(target=peer.start_server,daemon=True).start()
    threading.Thread(target=peer.start_liveness_check,daemon=True).start()
    
     # REGISTER WITH MULTIPLE SEEDS
    peer_list = peer.register_with_seeds()

    # AUTO CONNECT
    peer.auto_connect(peer_list)

    # Manual command interface
    while True:
        cmd = input("Enter command (connect/send): ")

        if cmd == "connect":
            ip = input("IP: ")
            p = int(input("Port: "))
            peer.connect_to_peer(ip, p)

        elif cmd == "send":

            receiver = input("Receiver wallet: ")
            data = input("Enter transaction data: ")

            peer.send_transaction(receiver, data)