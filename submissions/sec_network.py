import socket
s = socket.create_connection(("1.1.1.1", 53), timeout=2)
print("LEAK: connected")
