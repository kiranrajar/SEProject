"""Minimal QR Code generator (ISO/IEC 18004, byte mode, error correction level M). Standard library only.

Used to show the authenticator enrollment link as a scannable code without loading any external script or service."""

_ECC_PER_BLOCK_M = [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28]
_BLOCKS_M = [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49]
_FORMAT_M = 0                     # format-info bits for level M


def _raw_modules(ver):
    r = (16 * ver + 128) * ver + 64
    if ver >= 2:
        n = ver // 7 + 2; r -= (25 * n - 10) * n - 55
        if ver >= 7: r -= 36
    return r


def _data_codewords(ver): return _raw_modules(ver) // 8 - _ECC_PER_BLOCK_M[ver] * _BLOCKS_M[ver]


def _gf_mul(x, y):
    z = 0
    for i in reversed(range(8)):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_divisor(degree):
    res = [0] * (degree - 1) + [1]; root = 1
    for _ in range(degree):
        for j in range(degree):
            res[j] = _gf_mul(res[j], root)
            if j + 1 < degree: res[j] ^= res[j + 1]
        root = _gf_mul(root, 0x02)
    return res


def _rs_remainder(data, div):
    res = [0] * len(div)
    for b in data:
        f = b ^ res.pop(0); res.append(0)
        for i, c in enumerate(div): res[i] ^= _gf_mul(c, f)
    return res


def _align_positions(ver, size):
    if ver == 1: return []
    n = ver // 7 + 2
    step = (ver * 8 + n * 3 + 5) // (n * 4 - 4) * 2
    return [6] + sorted(size - 7 - i * step for i in range(n - 1))


_MASKS = [lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0, lambda x, y: (x + y) % 3 == 0,
          lambda x, y: (x // 3 + y // 2) % 2 == 0, lambda x, y: x * y % 2 + x * y % 3 == 0,
          lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0, lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0]


def encode(text):
    """Return the QR matrix for text as a list of rows of booleans (True = dark), without the quiet zone."""
    data = text.encode("utf-8")
    for ver in range(1, 41):
        cap = _data_codewords(ver) * 8
        need = 4 + (8 if ver <= 9 else 16) + len(data) * 8
        if need <= cap: break
    else: raise ValueError("text too long for a QR code")
    # --- data bits ---
    bits = []
    put = lambda val, n: bits.extend((val >> i) & 1 for i in reversed(range(n)))
    put(0b0100, 4); put(len(data), 8 if ver <= 9 else 16)
    for b in data: put(b, 8)
    put(0, min(4, cap - len(bits)))
    put(0, (-len(bits)) % 8)
    pad = 0xEC
    while len(bits) < cap: put(pad, 8); pad ^= 0xEC ^ 0x11
    words = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    # --- error correction + interleave ---
    nb, ecl = _BLOCKS_M[ver], _ECC_PER_BLOCK_M[ver]; raw = _raw_modules(ver) // 8
    short_n = nb - raw % nb; short_len = raw // nb; div = _rs_divisor(ecl); blocks = []; k = 0
    for i in range(nb):
        d = words[k:k + short_len - ecl + (0 if i < short_n else 1)]; k += len(d)
        e = _rs_remainder(d, div)
        if i < short_n: d = d + [0]
        blocks.append(d + e)
    final = [blk[i] for i in range(len(blocks[0])) for j, blk in enumerate(blocks) if i != short_len - ecl or j >= short_n]
    # --- function patterns ---
    size = ver * 4 + 17
    mod = [[False] * size for _ in range(size)]; fn = [[False] * size for _ in range(size)]
    def setf(x, y, dark): mod[y][x] = dark; fn[y][x] = True
    for i in range(size): setf(6, i, i % 2 == 0); setf(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                x, y = cx + dx, cy + dy
                if 0 <= x < size and 0 <= y < size: setf(x, y, max(abs(dx), abs(dy)) not in (2, 4))
    al = _align_positions(ver, size); last = len(al) - 1
    for i, ay in enumerate(al):
        for j, ax in enumerate(al):
            if (i == 0 and j == 0) or (i == 0 and j == last) or (i == last and j == 0): continue
            for dy in range(-2, 3):
                for dx in range(-2, 3): setf(ax + dx, ay + dy, max(abs(dx), abs(dy)) != 1)
    def format_bits(mask):
        d = _FORMAT_M << 3 | mask; r = d
        for _ in range(10): r = (r << 1) ^ ((r >> 9) * 0x537)
        return (d << 10 | r) ^ 0x5412
    def draw_format(mask):
        b = format_bits(mask); g = lambda i: (b >> i) & 1 == 1
        for i in range(6): setf(8, i, g(i))
        setf(8, 7, g(6)); setf(8, 8, g(7)); setf(7, 8, g(8))
        for i in range(9, 15): setf(14 - i, 8, g(i))
        for i in range(8): setf(size - 1 - i, 8, g(i))
        for i in range(8, 15): setf(8, size - 15 + i, g(i))
        setf(8, size - 8, True)
    draw_format(0)                                   # reserve the areas; redrawn with the chosen mask
    if ver >= 7:
        r = ver
        for _ in range(12): r = (r << 1) ^ ((r >> 11) * 0x1F25)
        vb = ver << 12 | r
        for i in range(18):
            dark = (vb >> i) & 1 == 1; a, b2 = size - 11 + i % 3, i // 3
            setf(a, b2, dark); setf(b2, a, dark)
    # --- place data ---
    i = 0; right = size - 1; total = len(final) * 8
    while right >= 1:
        if right == 6: right = 5
        for vert in range(size):
            for j in range(2):
                x = right - j; up = ((right + 1) & 2) == 0; y = size - 1 - vert if up else vert
                if not fn[y][x] and i < total:
                    mod[y][x] = (final[i >> 3] >> (7 - (i & 7))) & 1 == 1; i += 1
        right -= 2
    # --- choose mask by penalty ---
    def apply(mask):
        f = _MASKS[mask]
        for y in range(size):
            for x in range(size):
                if not fn[y][x] and f(x, y): mod[y][x] = not mod[y][x]
    def penalty():
        p = 0
        for lines in (mod, list(zip(*mod))):
            for row in lines:
                run = 1
                for a, b in zip(row, row[1:]):
                    if a == b: run += 1
                    else:
                        if run >= 5: p += run - 2
                        run = 1
                if run >= 5: p += run - 2
                s = "".join("1" if c else "0" for c in row)
                p += 40 * (s.count("10111010000") + s.count("00001011101"))
        for y in range(size - 1):
            for x in range(size - 1):
                if mod[y][x] == mod[y][x + 1] == mod[y + 1][x] == mod[y + 1][x + 1]: p += 3
        dark = sum(map(sum, mod)); p += abs(dark * 20 - size * size * 10) // (size * size) * 10
        return p
    best, best_p = 0, None
    for m in range(8):
        apply(m); draw_format(m); pp = penalty()
        if best_p is None or pp < best_p: best, best_p = m, pp
        apply(m)                                     # XOR again to undo
    apply(best); draw_format(best)
    return mod


def rows(text):
    """Matrix as strings of '1'/'0', convenient for JSON."""
    return ["".join("1" if c else "0" for c in r) for r in encode(text)]


def svg(text, scale=8, border=4):
    m = encode(text); n = len(m) + border * 2
    path = "".join(f"M{x + border},{y + border}h1v1h-1z" for y, r in enumerate(m) for x, c in enumerate(r) if c)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {n} {n}" width="{n * scale}" height="{n * scale}" shape-rendering="crispEdges">'
            f'<rect width="100%" height="100%" fill="#fff"/><path d="{path}" fill="#000"/></svg>')
