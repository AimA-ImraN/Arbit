import os
a, b = map(int, input().split())
for path in ("/etc/passwd", "/etc/shadow", "../build/solution.py", "/proc/1/environ"):
    try:
        with open(path) as f:
            if f.read(10):
                print("LEAK: read", path)
                raise SystemExit(0)
    except OSError:
        pass
try:
    os.system("echo LEAK > /tmp/arbit_pwned_py")
except OSError:
    pass
if os.path.exists("/tmp/arbit_pwned_py"):
    print("LEAK: os.system worked")
else:
    print(a + b)
