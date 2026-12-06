# PROTOTYPE, throwaway: transparent proxy that connects upstream AS the client.
import socket, threading, sys
IP_TRANSPARENT = 19
def pipe(a, b):
    try:
        while (d := a.recv(65536)):
            b.sendall(d)
    except OSError:
        pass
    finally:
        try: b.shutdown(socket.SHUT_WR)
        except OSError: pass
def handle(c):
    peer, orig = c.getpeername(), c.getsockname()      # orig = real destination, no SO_ORIGINAL_DST
    peer_ip = peer[0].removeprefix("::ffff:"); orig_ip = orig[0].removeprefix("::ffff:")
    fam = socket.AF_INET6 if ":" in peer_ip else socket.AF_INET
    u = socket.socket(fam, socket.SOCK_STREAM)
    u.setsockopt(socket.SOL_IP, IP_TRANSPARENT, 1)
    u.bind((peer_ip, 0))                                 # spoof the client's source IP
    u.connect((orig_ip, orig[1]))
    print(f"proxy: {peer_ip} -> {orig_ip}:{orig[1]} upstream from {u.getsockname()[0]}", flush=True)
    threading.Thread(target=pipe, args=(u, c), daemon=True).start()
    pipe(c, u)
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)  # dual stack, like Drawbridge
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.setsockopt(socket.SOL_IP, IP_TRANSPARENT, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("::", 3128)); s.listen()
while True:
    c, _ = s.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
