# PROTOTYPE: replies with the peer address it sees.
import socket
s = socket.socket(socket.AF_INET6); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("::", 80)); s.listen()
while True:
    c, a = s.accept(); c.sendall(f"backend saw {a[0].removeprefix('::ffff:')}\n".encode()); c.close()
