# client.py
import socket, threading, sys, json
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

HOST, PORT = "127.0.0.1", 9000

# ========== CRYPTO SETUP ==========
# Ephemeral key pair
priv = x25519.X25519PrivateKey.generate()
pub = priv.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw
)

# Show public key for manual exchange
print("Your public key (share this with peer):", pub.hex())
peer_pub_hex = input("Enter peer's public key (hex): ").strip()
peer_pub = x25519.X25519PublicKey.from_public_bytes(bytes.fromhex(peer_pub_hex))

# Shared secret → session key
shared = priv.exchange(peer_pub)
key = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=None,
    info=b"demo chat",
).derive(shared)
aead = ChaCha20Poly1305(key)

# Nonce counter
send_counter = 0

def seal(msg: str) -> bytes:
    """Encrypt message with ChaCha20-Poly1305"""
    global send_counter
    nonce = send_counter.to_bytes(12, "big")
    send_counter += 1
    ct = aead.encrypt(nonce, msg.encode(), b"header")
    return json.dumps({"n": send_counter-1, "ct": ct.hex()}).encode()

def open_(packet: bytes) -> str:
    """Decrypt received ciphertext"""
    obj = json.loads(packet.decode())
    nonce = int(obj["n"]).to_bytes(12, "big")
    ct = bytes.fromhex(obj["ct"])
    return aead.decrypt(nonce, ct, b"header").decode()

# ========== CHAT LOGIC ==========
def recv_loop(sock):
    try:
        while True:
            data = sock.recv(4096)
            if not data:
                break
            try:
                msg = open_(data)
                print(f"\n[Peer] {msg}\n> ", end="", flush=True)
            except Exception as e:
                print("\n[Error decrypting message]", e)
    except:
        pass

def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.connect((HOST, PORT))
        threading.Thread(target=recv_loop, args=(sock,), daemon=True).start()
        print("Connected. Type messages. Ctrl+C to exit.")
        for line in sys.stdin:
            packet = seal(line.strip())
            sock.sendall(packet)

if __name__ == "__main__":
    main()
