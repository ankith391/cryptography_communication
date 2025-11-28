# relay.py
import socket, threading

HOST, PORT = "127.0.0.1", 9000
clients = set()

def handle(conn):
    with conn:
        clients.add(conn)
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                # Broadcast encrypted packet to all others
                for c in list(clients):
                    if c is not conn:
                        try:
                            c.sendall(data)
                        except:
                            clients.discard(c)
        finally:
            clients.discard(conn)

def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((HOST, PORT))
        sock.listen(5)
        print(f"Relay listening on {HOST}:{PORT}")
        while True:
            conn, _ = sock.accept()
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

if __name__ == "__main__":
    main()
