"""QR code for the two-factor setup, without a new dependency (ISO/IEC 18004).

Only what the setup needs: bytes, error correction M, versions 1 to 10 (213 bytes).
"""
from __future__ import annotations

# version -> (error correction bytes per block, data bytes of each block)
_BLOCKS = {1: (10, [16]), 2: (16, [28]), 3: (26, [44]), 4: (18, [32] * 2), 5: (24, [43] * 2), 6: (16, [27] * 4),
           7: (18, [31] * 4), 8: (22, [38, 38, 39, 39]), 9: (22, [36] * 3 + [37] * 2), 10: (26, [43] * 4 + [44])}
_ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
          7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50]}
_MASKS = (lambda r, c: (r + c) % 2, lambda r, c: r % 2, lambda r, c: c % 3, lambda r, c: (r + c) % 3,
          lambda r, c: (r // 2 + c // 3) % 2, lambda r, c: r * c % 2 + r * c % 3,
          lambda r, c: (r * c % 2 + r * c % 3) % 2, lambda r, c: ((r + c) % 2 + r * c % 3) % 2)

_EXP, _LOG = [0] * 512, [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _EXP[_i + 255] = _x
    _LOG[_x] = _i
    _x = _x << 1 ^ (0x11D if _x & 0x80 else 0)


def _ecc(data: list[int], size: int) -> list[int]:
    generator = [1]
    for i in range(size):
        generator = [a ^ (_EXP[_LOG[b] + i] if b else 0) for a, b in zip([*generator, 0], [0, *generator])]
    rest = data + [0] * size
    for i in range(len(data)):
        if rest[i]:
            factor = _LOG[rest[i]]
            for j, g in enumerate(generator):
                rest[i + j] ^= _EXP[_LOG[g] + factor]
    return rest[len(data):]


def _codewords(data: bytes, version: int) -> list[int]:
    ecc_size, sizes = _BLOCKS[version]
    bits = "0100" + format(len(data), "016b" if version > 9 else "08b") + "".join(f"{b:08b}" for b in data)
    total = sum(sizes)
    bits += "0" * min(4, total * 8 - len(bits))
    bits += "0" * (-len(bits) % 8)
    words = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    words += [(0xEC, 0x11)[i % 2] for i in range(total - len(words))]
    blocks, start = [], 0
    for size in sizes:
        blocks.append(words[start:start + size])
        start += size
    checks = [_ecc(block, ecc_size) for block in blocks]
    return [b[i] for i in range(max(sizes)) for b in blocks if i < len(b)] + \
           [c[i] for i in range(ecc_size) for c in checks]


def _bch(value: int, generator: int, size: int) -> int:
    rest = value << size
    while rest.bit_length() > size:
        rest ^= generator << rest.bit_length() - generator.bit_length()
    return value << size | rest


def _penalty(grid: list[list[int]]) -> int:
    n, score = len(grid), 0
    for line in [*grid, *map(list, zip(*grid))]:
        run = 1
        for a, b in zip(line, [*line[1:], None]):
            if a == b:
                run += 1
            else:
                score += run - 2 if run >= 5 else 0
                run = 1
        text = "".join(map(str, line))
        score += 40 * (text.count("10111010000") + text.count("00001011101"))
    score += 3 * sum(grid[r][c] == grid[r][c + 1] == grid[r + 1][c] == grid[r + 1][c + 1]
                     for r in range(n - 1) for c in range(n - 1))
    return score + 10 * int(abs(sum(map(sum, grid)) * 100 / n / n - 50) // 5)


def matrix(text: str) -> list[list[int]]:
    data = text.encode("utf-8")
    version = next((v for v, (_, sizes) in _BLOCKS.items() if len(data) <= sum(sizes) - (3 if v > 9 else 2)), None)
    if version is None:
        raise ValueError("text too long for the QR code")
    n = 17 + 4 * version
    base: list[list[int | None]] = [[None] * n for _ in range(n)]

    def square(row: int, col: int, radius: int, dark) -> None:
        for r in range(max(0, row - radius), min(n, row + radius + 1)):
            for c in range(max(0, col - radius), min(n, col + radius + 1)):
                base[r][c] = int(max(abs(r - row), abs(c - col)) in dark)

    for row, col in ((3, 3), (3, n - 4), (n - 4, 3)):
        square(row, col, 4, (0, 1, 3))
    for i in range(8, n - 8):
        base[6][i] = base[i][6] = 1 - i % 2
    for row in _ALIGN[version]:
        for col in _ALIGN[version]:
            if (row, col) not in ((6, 6), (6, n - 7), (n - 7, 6)):
                square(row, col, 2, (0, 2))
    if version > 6:
        info = _bch(version, 0x1F25, 12)
        for i in range(18):
            base[i // 3][n - 11 + i % 3] = base[n - 11 + i % 3][i // 3] = info >> i & 1
    first = [(8, i) for i in (0, 1, 2, 3, 4, 5, 7, 8)] + [(i, 8) for i in (7, 5, 4, 3, 2, 1, 0)]
    second = [(n - 1 - i, 8) for i in range(7)] + [(8, n - 8 + i) for i in range(8)]
    for r, c in first + second:
        base[r][c] = 0
    base[n - 8][8] = 1

    bits = "".join(f"{w:08b}" for w in _codewords(data, version))
    cells, up = [], True
    for col in (*range(n - 1, 7, -2), 5, 3, 1):
        for r in range(n - 1, -1, -1) if up else range(n):
            cells += [(r, c) for c in (col, col - 1) if base[r][c] is None]
        up = not up
    best = None
    for number, mask in enumerate(_MASKS):
        grid = [row[:] for row in base]
        for i, (r, c) in enumerate(cells):
            grid[r][c] = (int(bits[i]) if i < len(bits) else 0) ^ (mask(r, c) == 0)
        info = _bch(number, 0x537, 10) ^ 0x5412  # level M is 00
        for places in (first, second):
            for i, (r, c) in enumerate(places):
                grid[r][c] = info >> 14 - i & 1
        score = _penalty(grid)
        if best is None or score < best[0]:
            best = (score, grid)
    return best[1]


def svg_path(text: str) -> dict:
    """``size`` of the side and the ``path`` of the dark squares, with the quiet zone."""
    grid = matrix(text)
    path = "".join(f"M{c + 4} {r + 4}h1v1h-1z" for r, row in enumerate(grid) for c, dark in enumerate(row) if dark)
    return {"size": len(grid) + 8, "path": path}
