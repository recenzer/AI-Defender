"""Small application mark shared by Tk and the Windows executable builder."""

from struct import pack
from zlib import compress, crc32


def _color(x, y):
    side = abs(x - 16)
    if side > 13 or y < 1 + side * 0.39 or y > 31 - side * 0.57 - max(0, side - 9) * 1.6:
        return b"\0\0\0\0"
    if 8 <= x <= 24 and abs(y - (21 - abs(x - 14))) < 2:
        return b"\xff\xff\xff\xff"
    return b"\x19\x54\xc4\xff"


def _chunk(tag, data):
    return pack(">I", len(data)) + tag + data + pack(">I", crc32(tag + data))


def shield_png(size=32):
    pixels = b"".join(b"\0" + b"".join(_color((x + 0.5) * 32 / size, (y + 0.5) * 32 / size)
                                       for x in range(size)) for y in range(size))
    return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", pack(">2I5B", size, size, 8, 6, 0, 0, 0)) +
            _chunk(b"IDAT", compress(pixels)) + _chunk(b"IEND", b""))


def windows_icon():
    sizes = (16, 24, 32, 48, 64, 128)
    index = pack("<3H", 0, 1, len(sizes))
    payload = b""
    for size in sizes:
        image = shield_png(size)
        index += pack("<4B2H2I", size, size, 0, 0, 1, 32, len(image), 6 + 16 * len(sizes) + len(payload))
        payload += image
    return index + payload
