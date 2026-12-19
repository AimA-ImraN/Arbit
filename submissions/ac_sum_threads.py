# Threads are allowed (clone with CLONE_THREAD); only new *processes* are blocked.
import threading
result = []
def work():
    a, b = map(int, input().split())
    result.append(a + b)
t = threading.Thread(target=work)
t.start()
t.join()
print(result[0])
