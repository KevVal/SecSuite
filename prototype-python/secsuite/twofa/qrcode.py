"""Encodeur de QR Code en Python pur (aucune dépendance), mode OCTET, versions 1 à 10, niveaux de correction
L et M. Suffisant et fiable pour une URI « otpauth:// » (≤ ~200 octets), à scanner avec une application
d'authentification mobile.

Implémente ISO/IEC 18004 : patterns de repérage/alignement/synchro, Reed-Solomon sur GF(256), 8 masques avec
score de pénalité, information de format (BCH) et de version — ces deux dernières via les tables CONSTANTES du
standard (jamais recalculées à l'exécution). Les briques (GF, générateur RS) sont vérifiées par les tests contre
les valeurs publiées.
"""

from __future__ import annotations

# --------------------------------------------------------------------------- GF(256), primitif 0x11D
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    """Polynôme générateur Reed-Solomon de degré `degree` (coefficients, poids fort d'abord)."""
    poly = [1]
    for i in range(degree):
        new = [0] * (len(poly) + 1)
        for j, c in enumerate(poly):
            new[j] ^= _gf_mul(c, 1)
            new[j + 1] ^= _gf_mul(c, _EXP[i])
        poly = new
    return poly


def _rs_encode(data: list[int], degree: int) -> list[int]:
    """Codewords de correction d'erreur pour `data`."""
    gen = _rs_generator(degree)
    rem = [0] * degree
    for d in data:
        factor = d ^ rem[0]
        rem = rem[1:] + [0]
        for i in range(degree):
            rem[i] ^= _gf_mul(gen[i + 1], factor)
    return rem


# --------------------------------------------------------------------------- tables du standard (v1..10, L & M)
# (codewords EC par bloc, [(nombre de blocs, codewords de données par bloc), ...])
_EC_BLOCKS = {
    "L": {1: (7, [(1, 19)]), 2: (10, [(1, 34)]), 3: (15, [(1, 55)]), 4: (20, [(1, 80)]), 5: (26, [(1, 108)]),
          6: (18, [(2, 68)]), 7: (20, [(2, 78)]), 8: (24, [(2, 97)]), 9: (30, [(2, 116)]),
          10: (18, [(2, 68), (2, 69)])},
    "M": {1: (10, [(1, 16)]), 2: (16, [(1, 28)]), 3: (26, [(1, 44)]), 4: (18, [(2, 32)]), 5: (24, [(2, 43)]),
          6: (16, [(4, 27)]), 7: (18, [(4, 31)]), 8: (22, [(2, 38), (2, 39)]), 9: (22, [(3, 36), (2, 37)]),
          10: (26, [(4, 43), (1, 44)])},
}
_ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42],
          9: [6, 26, 46], 10: [6, 28, 50]}
# Information de version (18 bits) — v7 à v10 seulement.
_VERSION_INFO = {7: 0x07C94, 8: 0x085BC, 9: 0x09A99, 10: 0x0A4D3}
# Information de format (15 bits) par (niveau EC, masque 0..7) — valeurs du standard.
_FORMAT_INFO = {
    "L": [0x77C4, 0x72F3, 0x7DAA, 0x789D, 0x662F, 0x6318, 0x6C41, 0x6976],
    "M": [0x5412, 0x5125, 0x5E7C, 0x5B4B, 0x45F9, 0x40CE, 0x4F97, 0x4AA0],
}


def _data_codewords(version: int, ec: str) -> int:
    return sum(count * cw for count, cw in _EC_BLOCKS[ec][version][1])


def _capacity_bytes(version: int, ec: str) -> int:
    """Octets utiles en mode OCTET pour cette version/niveau."""
    total_bits = _data_codewords(version, ec) * 8
    count_bits = 8 if version < 10 else 16
    return (total_bits - 4 - count_bits) // 8


def _choose_version(nbytes: int, ec: str) -> int:
    for v in range(1, 11):
        if nbytes <= _capacity_bytes(v, ec):
            return v
    raise ValueError("Données trop volumineuses pour un QR (versions 1 à 10).")


# --------------------------------------------------------------------------- flux binaire → codewords
def _encode_data(data: bytes, version: int, ec: str) -> list[int]:
    count_bits = 8 if version < 10 else 16
    bits: list[int] = []

    def put(value: int, length: int):
        for i in range(length - 1, -1, -1):
            bits.append((value >> i) & 1)

    put(0b0100, 4)                 # mode OCTET
    put(len(data), count_bits)     # nombre d'octets
    for byte in data:
        put(byte, 8)
    total_cw = _data_codewords(version, ec)
    cap_bits = total_cw * 8
    put(0, min(4, cap_bits - len(bits)))          # terminateur
    while len(bits) % 8:                           # alignement sur l'octet
        bits.append(0)
    codewords = [int("".join(str(b) for b in bits[i:i + 8]), 2) for i in range(0, len(bits), 8)]
    pad = [0xEC, 0x11]
    i = 0
    while len(codewords) < total_cw:               # octets de remplissage
        codewords.append(pad[i % 2])
        i += 1
    return codewords


def _interleave(codewords: list[int], version: int, ec: str) -> list[int]:
    ec_per_block, groups = _EC_BLOCKS[ec][version]
    blocks: list[list[int]] = []
    ecs: list[list[int]] = []
    pos = 0
    for count, cw in groups:
        for _ in range(count):
            block = codewords[pos:pos + cw]
            pos += cw
            blocks.append(block)
            ecs.append(_rs_encode(block, ec_per_block))
    result: list[int] = []
    max_data = max(len(b) for b in blocks)
    for i in range(max_data):                      # colonnes de données entrelacées
        for b in blocks:
            if i < len(b):
                result.append(b[i])
    for i in range(ec_per_block):                  # colonnes de correction entrelacées
        for e in ecs:
            result.append(e[i])
    return result


# --------------------------------------------------------------------------- matrice
class _Matrix:
    def __init__(self, version: int):
        self.version = version
        self.size = version * 4 + 17
        self.mods = [[0] * self.size for _ in range(self.size)]
        self.func = [[False] * self.size for _ in range(self.size)]

    def _set(self, r: int, c: int, val: int, function: bool = True):
        self.mods[r][c] = val
        if function:
            self.func[r][c] = True

    def _finder(self, r: int, c: int):
        """Repère 7x7 centré en (r, c) + séparateur (anneau blanc) : sombre sauf aux distances 2 et 4."""
        for dr in range(-4, 5):
            for dc in range(-4, 5):
                rr, cc = r + dr, c + dc
                if 0 <= rr < self.size and 0 <= cc < self.size:
                    dist = max(abs(dr), abs(dc))
                    self._set(rr, cc, 0 if dist in (2, 4) else 1)

    def _alignment(self, r: int, c: int):
        for dr in range(-2, 3):
            for dc in range(-2, 3):
                self._set(r + dr, c + dc, 1 if max(abs(dr), abs(dc)) != 1 else 0)

    def draw_function_patterns(self):
        n = self.size
        self._finder(3, 3)
        self._finder(3, n - 4)
        self._finder(n - 4, 3)
        for i in range(n):                         # synchro
            if not self.func[6][i]:
                self._set(6, i, 1 if i % 2 == 0 else 0)
            if not self.func[i][6]:
                self._set(i, 6, 1 if i % 2 == 0 else 0)
        centers = _ALIGN[self.version]
        if centers:
            first, last = centers[0], centers[-1]
            skip = {(first, first), (first, last), (last, first)}   # coins = repères
            for r in centers:
                for c in centers:
                    if (r, c) in skip:
                        continue
                    self._alignment(r, c)
        self._set(n - 8, 8, 1)                     # module sombre
        self._reserve_format()
        if self.version >= 7:
            self._reserve_version()

    def _reserve_format(self):
        n = self.size
        for i in range(9):
            if not self.func[8][i]:
                self._set(8, i, 0)
            if not self.func[i][8]:
                self._set(i, 8, 0)
        for i in range(8):
            self._set(8, n - 1 - i, 0)
            self._set(n - 1 - i, 8, 0)

    def _reserve_version(self):
        n = self.size
        for i in range(6):
            for j in range(3):
                self._set(n - 11 + j, i, 0)
                self._set(i, n - 11 + j, 0)

    def place_data(self, codewords: list[int]):
        bits = []
        for cw in codewords:
            for i in range(7, -1, -1):
                bits.append((cw >> i) & 1)
        n = self.size
        idx = 0
        col = n - 1
        upward = True
        while col > 0:
            if col == 6:                           # on saute la colonne de synchro
                col -= 1
            rows = range(n - 1, -1, -1) if upward else range(n)
            for r in rows:
                for c in (col, col - 1):
                    if not self.func[r][c]:
                        self.mods[r][c] = bits[idx] if idx < len(bits) else 0
                        idx += 1
            upward = not upward
            col -= 2

    def apply_mask(self, mask: int):
        for r in range(self.size):
            for c in range(self.size):
                if self.func[r][c]:
                    continue
                if _mask_cond(mask, r, c):
                    self.mods[r][c] ^= 1

    def draw_format(self, ec: str, mask: int):
        bits = _FORMAT_INFO[ec][mask]
        n = self.size
        for i in range(15):
            bit = (bits >> i) & 1
            # première copie (autour du repère haut-gauche)
            if i < 6:
                self._set(8, i, bit)
            elif i == 6:
                self._set(8, 7, bit)
            elif i == 7:
                self._set(8, 8, bit)
            elif i == 8:
                self._set(7, 8, bit)
            else:
                self._set(14 - i, 8, bit)
            # deuxième copie
            if i < 8:
                self._set(8, n - 1 - i, bit)
            else:
                self._set(n - 15 + i, 8, bit)
        self._set(n - 8, 8, 1)                     # module sombre (ré-affirmé)

    def draw_version(self):
        if self.version < 7:
            return
        bits = _VERSION_INFO[self.version]
        n = self.size
        for i in range(18):
            bit = (bits >> i) & 1
            a, b = i // 3, i % 3
            self._set(n - 11 + b, a, bit)
            self._set(a, n - 11 + b, bit)


def _mask_cond(mask: int, r: int, c: int) -> bool:
    if mask == 0:
        return (r + c) % 2 == 0
    if mask == 1:
        return r % 2 == 0
    if mask == 2:
        return c % 3 == 0
    if mask == 3:
        return (r + c) % 3 == 0
    if mask == 4:
        return (r // 2 + c // 3) % 2 == 0
    if mask == 5:
        return (r * c) % 2 + (r * c) % 3 == 0
    if mask == 6:
        return ((r * c) % 2 + (r * c) % 3) % 2 == 0
    return ((r + c) % 2 + (r * c) % 3) % 2 == 0


def _penalty(m: _Matrix) -> int:
    n = m.size
    mods = m.mods
    score = 0
    # Règle 1 : séries de 5+ modules de même couleur (lignes et colonnes)
    for line in (mods, list(zip(*mods))):
        for row in line:
            run_val, run_len = row[0], 1
            for v in row[1:]:
                if v == run_val:
                    run_len += 1
                else:
                    if run_len >= 5:
                        score += 3 + (run_len - 5)
                    run_val, run_len = v, 1
            if run_len >= 5:
                score += 3 + (run_len - 5)
    # Règle 2 : blocs 2x2
    for r in range(n - 1):
        for c in range(n - 1):
            if mods[r][c] == mods[r][c + 1] == mods[r + 1][c] == mods[r + 1][c + 1]:
                score += 3
    # Règle 3 : motif 1:1:3:1:1 (+ 4 blancs) dans les lignes et colonnes
    patterns = ([1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0], [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1])
    for line in (mods, [list(col) for col in zip(*mods)]):
        for row in line:
            for c in range(n - 10):
                window = row[c:c + 11]
                if window in patterns:
                    score += 40
    # Règle 4 : équilibre clair/sombre
    dark = sum(sum(row) for row in mods)
    ratio = dark * 100 // (n * n)
    score += (abs(ratio - 50) // 5) * 10
    return score


def encode(data: bytes | str, ec: str = "M") -> list[list[int]]:
    """Encode `data` en matrice de modules (1 = sombre, 0 = clair), QUIET ZONE NON comprise."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if ec not in _EC_BLOCKS:
        ec = "M"
    version = _choose_version(len(data), ec)
    codewords = _interleave(_encode_data(data, version, ec), version, ec)
    base = _Matrix(version)
    base.draw_function_patterns()
    base.place_data(codewords)
    best, best_score = None, None
    for mask in range(8):
        m = _Matrix(version)
        m.mods = [row[:] for row in base.mods]
        m.func = [row[:] for row in base.func]
        m.apply_mask(mask)
        m.draw_format(ec, mask)
        m.draw_version()
        s = _penalty(m)
        if best_score is None or s < best_score:
            best, best_score = m, s
    return best.mods


def matrix_with_quiet_zone(data: bytes | str, ec: str = "M", quiet: int = 4) -> list[list[int]]:
    mat = encode(data, ec)
    n = len(mat)
    size = n + 2 * quiet
    out = [[0] * size for _ in range(size)]
    for r in range(n):
        for c in range(n):
            out[r + quiet][c + quiet] = mat[r][c]
    return out
