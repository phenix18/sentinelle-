#!/usr/bin/env python3
"""Génère les icônes PNG de SENTINELLE (bouclier + œil) sans dépendance externe.

Le logo est décrit analytiquement puis rastérisé avec un suréchantillonnage 4x4,
ce qui évite d'embarquer une bibliothèque graphique et garde les sources du
projet auto-suffisantes.

Usage :  python3 icons/generate_icons.py
"""

import struct
import zlib
from pathlib import Path

# Palette (identique au thème du side panel).
ACCENT = (0x00, 0x7B, 0xFF)
INNER = (0x12, 0x12, 0x12)
SS = 4  # facteur de suréchantillonnage


def shield(x, y, pad=0.0):
    """Appartenance au bouclier, dans le repère 32x32 du logo SVG."""
    left, right = 4.0 + pad, 28.0 - pad
    if not (left <= x <= right):
        return False
    t = abs(x - 16.0) / 12.0
    top = 2.0 + t * 5.0 + pad
    bottom = 30.0 - 15.0 * t * t - pad
    return top <= y <= bottom


def ellipse(x, y, rx, ry, cx=16.0, cy=15.0):
    return ((x - cx) / rx) ** 2 + ((y - cy) / ry) ** 2 <= 1.0


def sample(x, y):
    """Couleur RGBA d'un point du logo (repère 32x32)."""
    if not shield(x, y):
        return (0, 0, 0, 0)
    if not shield(x, y, pad=1.9):           # anneau extérieur = trait du bouclier
        return (*ACCENT, 255)
    if ellipse(x, y, 2.2, 2.2):             # pupille
        return (*ACCENT, 255)
    if ellipse(x, y, 7.8, 4.8) and not ellipse(x, y, 6.3, 3.3):
        return (*ACCENT, 255)               # contour de l'œil
    return (*INNER, 255)


def render(size):
    """Rastérise le logo à la taille demandée, en RGBA prémultiplié par alpha."""
    scale = 32.0 / size
    rows = []
    for py in range(size):
        row = bytearray()
        for px in range(size):
            r = g = b = a = 0
            for sy in range(SS):
                for sx in range(SS):
                    x = (px + (sx + 0.5) / SS) * scale
                    y = (py + (sy + 0.5) / SS) * scale
                    cr, cg, cb, ca = sample(x, y)
                    r += cr * ca
                    g += cg * ca
                    b += cb * ca
                    a += ca
            n = SS * SS
            if a == 0:
                row += bytes(4)
            else:
                row += bytes((round(r / a), round(g / a), round(b / a), round(a / n)))
        rows.append(bytes(row))
    return rows


def write_png(path, size):
    rows = render(size)
    raw = b"".join(b"\x00" + row for row in rows)  # filtre 0 (None) par ligne

    def chunk(tag, data):
        payload = tag + data
        return struct.pack(">I", len(data)) + payload + struct.pack(">I", zlib.crc32(payload) & 0xFFFFFFFF)

    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))  # RGBA 8 bits
    png += chunk(b"IDAT", zlib.compress(raw, 9))
    png += chunk(b"IEND", b"")
    path.write_bytes(png)
    return len(png)


if __name__ == "__main__":
    out = Path(__file__).parent
    for size in (16, 32, 48, 128):
        written = write_png(out / f"icon{size}.png", size)
        print(f"icon{size}.png — {written} octets")
