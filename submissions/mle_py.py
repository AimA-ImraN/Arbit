blocks = []
while True:
    blocks.append(bytearray(1 << 20))   # 1 MB of zeroed (touched) memory each
