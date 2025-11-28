import socket
import threading
import json
from flask import Flask, render_template, request, jsonify
from flask_cors import CORS
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

app = Flask(__name__)
CORS(app)

# Relay server
RELAY_HOST, RELAY_PORT = "127.0.0.1", 9000
relay_clients = set()

# Web server client sessions
sessions = {}

def relay_server():
    """Run the relay server in background"""
    def handle(conn):
        try:
            relay_clients.add(conn)
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                for c in list(relay_clients):
                    if c is not conn:
                        try:
                            c.sendall(data)
                        except:
                            relay_clients.discard(c)
        finally:
            relay_clients.discard(conn)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((RELAY_HOST, RELAY_PORT))
        sock.listen(5)
        print(f"Relay listening on {RELAY_HOST}:{RELAY_PORT}")
        while True:
            try:
                conn, _ = sock.accept()
                threading.Thread(target=handle, args=(conn,), daemon=True).start()
            except:
                break

# Start relay in background thread
threading.Thread(target=relay_server, daemon=True).start()

class ChatClient:
    def __init__(self, session_id):
        self.session_id = session_id
        self.sock = None
        self.priv = x25519.X25519PrivateKey.generate()
        self.pub = self.priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        self.aead = None
        self.send_counter = 0
        self.recv_counter = 0
        self.connected = False

    def get_public_key(self):
        return self.pub.hex()

    def set_peer_key(self, peer_key_hex):
        try:
            peer_pub = x25519.X25519PublicKey.from_public_bytes(bytes.fromhex(peer_key_hex))
            shared = self.priv.exchange(peer_pub)
            key = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=None,
                info=b"demo chat",
            ).derive(shared)
            self.aead = ChaCha20Poly1305(key)
            return True
        except Exception as e:
            print(f"Error setting peer key: {e}")
            return False

    def connect(self):
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.connect((RELAY_HOST, RELAY_PORT))
            self.connected = True
            threading.Thread(target=self.recv_loop, daemon=True).start()
            return True
        except Exception as e:
            print(f"Connection error: {e}")
            return False

    def seal(self, msg: str) -> bytes:
        if not self.aead:
            return b""
        nonce = self.send_counter.to_bytes(12, "big")
        self.send_counter += 1
        ct = self.aead.encrypt(nonce, msg.encode(), b"header")
        return json.dumps({"n": self.send_counter-1, "ct": ct.hex()}).encode()

    def open_(self, packet: bytes) -> str:
        if not self.aead:
            return ""
        try:
            obj = json.loads(packet.decode())
            nonce = int(obj["n"]).to_bytes(12, "big")
            ct = bytes.fromhex(obj["ct"])
            return self.aead.decrypt(nonce, ct, b"header").decode()
        except Exception as e:
            return f"[Decryption error: {e}]"

    def send_message(self, msg: str):
        if self.sock and self.connected:
            try:
                packet = self.seal(msg)
                self.sock.sendall(packet)
                return True
            except Exception as e:
                print(f"Send error: {e}")
                return False
        return False

    def recv_loop(self):
        if not sessions.get(self.session_id):
            sessions[self.session_id] = {"messages": []}
        
        while self.connected:
            try:
                data = self.sock.recv(4096)
                if not data:
                    break
                msg = self.open_(data)
                if msg:
                    if self.session_id not in sessions:
                        sessions[self.session_id] = {"messages": []}
                    sessions[self.session_id]["messages"].append({
                        "from": "peer",
                        "text": msg
                    })
            except:
                break

    def disconnect(self):
        self.connected = False
        if self.sock:
            try:
                self.sock.close()
            except:
                pass

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/initialize", methods=["POST"])
def initialize():
    session_id = request.json.get("session_id", "default")
    if session_id not in sessions:
        sessions[session_id] = {
            "client": ChatClient(session_id),
            "messages": []
        }
    client = sessions[session_id]["client"]
    return jsonify({
        "public_key": client.get_public_key(),
        "session_id": session_id
    })

@app.route("/api/set_peer_key", methods=["POST"])
def set_peer_key():
    session_id = request.json.get("session_id", "default")
    peer_key = request.json.get("peer_key")
    
    if session_id not in sessions:
        return jsonify({"success": False, "error": "Session not found"})
    
    client = sessions[session_id]["client"]
    if client.set_peer_key(peer_key):
        if client.connect():
            return jsonify({"success": True})
        else:
            return jsonify({"success": False, "error": "Failed to connect to relay"})
    else:
        return jsonify({"success": False, "error": "Invalid peer key"})

@app.route("/api/send", methods=["POST"])
def send_message():
    session_id = request.json.get("session_id", "default")
    message = request.json.get("message")
    
    if session_id not in sessions:
        return jsonify({"success": False, "error": "Session not found"})
    
    client = sessions[session_id]["client"]
    if client.send_message(message):
        sessions[session_id]["messages"].append({
            "from": "me",
            "text": message
        })
        return jsonify({"success": True})
    else:
        return jsonify({"success": False, "error": "Failed to send message"})

@app.route("/api/messages", methods=["GET"])
def get_messages():
    session_id = request.args.get("session_id", "default")
    if session_id not in sessions:
        return jsonify({"messages": []})
    return jsonify({"messages": sessions[session_id]["messages"]})

@app.route("/api/status", methods=["GET"])
def get_status():
    session_id = request.args.get("session_id", "default")
    if session_id not in sessions:
        return jsonify({"connected": False})
    client = sessions[session_id]["client"]
    return jsonify({"connected": client.connected})

if __name__ == "__main__":
    app.run(debug=True, port=5000)
