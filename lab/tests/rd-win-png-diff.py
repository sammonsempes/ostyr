"""Usage: python3 -I rd-win-png-diff.py <a.png> <b.png> [x0 y0 x1 y1]: prints the number of pixels (inside the optional rectangle) that differ between two 8-bit RGB PNG screenshots."""
import struct
import sys
import zlib

BYTES_PER_PIXEL = 3
MAX_PIXELS = 4_000_000


def paeth(left, up, up_left):
    estimate = left + up - up_left
    distances = (abs(estimate - left), abs(estimate - up), abs(estimate - up_left))
    return (left, up, up_left)[distances.index(min(distances))]


def read_png(path):
    data = open(path, "rb").read()
    position = 8
    header = None
    parts = []
    while position < len(data):
        length, kind = struct.unpack(">I4s", data[position:position + 8])
        body = data[position + 8:position + 8 + length]
        position += 12 + length
        if kind == b"IHDR":
            header = struct.unpack(">IIBBBBB", body)
        elif kind == b"IDAT":
            parts.append(body)
    width, height, depth, color, _, _, interlace = header
    if depth != 8 or color != 2 or interlace != 0 or width * height > MAX_PIXELS:
        raise SystemExit("rd-win-png-diff: unsupported png")
    raw = zlib.decompress(b"".join(parts))
    stride = width * BYTES_PER_PIXEL
    rows = []
    previous = bytearray(stride)
    for row in range(height):
        start = row * (stride + 1)
        filter_type = raw[start]
        line = bytearray(raw[start + 1:start + 1 + stride])
        for i in range(stride):
            left = line[i - BYTES_PER_PIXEL] if i >= BYTES_PER_PIXEL else 0
            up = previous[i]
            up_left = previous[i - BYTES_PER_PIXEL] if i >= BYTES_PER_PIXEL else 0
            if filter_type == 1:
                line[i] = (line[i] + left) & 255
            elif filter_type == 2:
                line[i] = (line[i] + up) & 255
            elif filter_type == 3:
                line[i] = (line[i] + (left + up) // 2) & 255
            elif filter_type == 4:
                line[i] = (line[i] + paeth(left, up, up_left)) & 255
        rows.append(bytes(line))
        previous = line
    return width, height, rows


first = read_png(sys.argv[1])
second = read_png(sys.argv[2])
if first[:2] != second[:2]:
    raise SystemExit("rd-win-png-diff: size differs")
x0, y0, x1, y1 = (int(value) for value in sys.argv[3:7]) if len(sys.argv) == 7 else (0, 0, first[0], first[1])
differing = 0
for y in range(y0, y1):
    row_a, row_b = first[2][y], second[2][y]
    if row_a != row_b:
        for x in range(x0, x1):
            i = x * BYTES_PER_PIXEL
            if row_a[i:i + BYTES_PER_PIXEL] != row_b[i:i + BYTES_PER_PIXEL]:
                differing += 1
print(f"differing_pixels={differing} of {(x1 - x0) * (y1 - y0)} in rectangle {x0},{y0},{x1},{y1}")
