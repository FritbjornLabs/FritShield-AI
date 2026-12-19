"""
Self-contained QR Code (2D Barcode) Generator for FritShield / MobileMan.

Zero external dependencies: implements ISO/IEC 18004 byte mode QR encoding
(Versions 1 through 10) with Reed-Solomon error correction (EC Level L or M).
Outputs:
  - Terminal half-block string (compact 2-rows-per-line Unicode)
  - Clean SVG markup
  - Data URI (for direct img src in HTML / HUD)
"""

from __future__ import annotations

import re
from typing import List, Tuple, Optional

# GF(256) arithmetic for Reed-Solomon codes with primitive poly 0x11D
GF_EXP = [0] * 512
GF_LOG = [0] * 256

def _init_gf() -> None:
    x = 1
    for i in range(255):
        GF_EXP[i] = x
        GF_EXP[i + 255] = x
        GF_LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    GF_LOG[0] = 0

_init_gf()

def _gf_mul(x: int, y: int) -> int:
    if x == 0 or y == 0:
        return 0
    return GF_EXP[GF_LOG[x] + GF_LOG[y]]

def _rs_poly(n_ec: int) -> List[int]:
    """Generates Reed-Solomon generator polynomial for n_ec error correction words."""
    g = [1]
    for i in range(n_ec):
        factor = [1, GF_EXP[i]]
        # Multiply g by factor
        res = [0] * (len(g) + 1)
        for j, c in enumerate(g):
            res[j] ^= _gf_mul(c, factor[0])
            res[j + 1] ^= _gf_mul(c, factor[1])
        g = res
    return g

def _rs_encode(data: List[int], n_ec: int) -> List[int]:
    """Computes Reed-Solomon EC bytes for data bytes."""
    gen = _rs_poly(n_ec)
    msg = data + [0] * n_ec
    for i in range(len(data)):
        lead = msg[i]
        if lead != 0:
            for j in range(len(gen)):
                msg[i + j] ^= _gf_mul(gen[j], lead)
    return msg[-n_ec:]

# Version capacities (Version 1-10) for EC Level L: (data_bytes, ec_bytes_per_block, num_blocks)
# Total codewords = data_bytes + ec_bytes_per_block * num_blocks
# Table: version -> (total_codewords, data_codewords, ec_per_block, num_blocks_g1, data_g1, num_blocks_g2, data_g2)
VERSION_SPECS_L = {
    1:  (26,  19,  7,  1, 19, 0, 0),
    2:  (44,  34,  10, 1, 34, 0, 0),
    3:  (70,  55,  15, 1, 55, 0, 0),
    4:  (100, 80,  20, 1, 80, 0, 0),
    5:  (134, 108, 26, 1, 108, 0, 0),
    6:  (172, 136, 18, 2, 68, 0, 0),
    7:  (196, 156, 20, 2, 78, 0, 0),
    8:  (242, 194, 24, 2, 97, 0, 0),
    9:  (292, 232, 30, 2, 116, 0, 0),
    10: (346, 274, 18, 2, 68, 2, 69),
}

# Alignment pattern centers for versions 1 to 10
ALIGNMENT_CENTERS = {
    1: [],
    2: [6, 18],
    3: [6, 22],
    4: [6, 26],
    5: [6, 30],
    6: [6, 34],
    7: [6, 22, 38],
    8: [6, 24, 42],
    9: [6, 26, 46],
    10: [6, 28, 50],
}

# Format information BCH(15, 5) strings masked with 0x5412 (Level L, masks 0..7)
FORMAT_INFO_L = [
    0x77C4, 0x72F3, 0x7DAA, 0x789D, 0x662F, 0x6318, 0x6C41, 0x6976
]


class QRCode:
    def __init__(self, data: str | bytes):
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        self.raw_data = raw
        self.version = self._select_version(len(raw))
        self.size = 21 + 4 * (self.version - 1)
        self.modules: List[List[Optional[bool]]] = [[None] * self.size for _ in range(self.size)]
        self.is_function: List[List[bool]] = [[False] * self.size for _ in range(self.size)]
        self._encode()

    def _select_version(self, data_len: int) -> int:
        for v in range(1, 11):
            spec = VERSION_SPECS_L[v]
            cap = spec[1]
            header_bits = 4 + (8 if v < 10 else 16)
            cap_bits = cap * 8
            if data_len * 8 + header_bits <= cap_bits:
                return v
        raise ValueError(f"Payload too large ({data_len} bytes) for QR Code versions 1-10")

    def _encode(self) -> None:
        bitstream = self._build_bitstream()
        blocks = self._interleave(bitstream)
        self._place_function_patterns()
        best_mask = self._evaluate_and_place_data(blocks)
        self._place_format_info(best_mask)

    def _build_bitstream(self) -> List[int]:
        spec = VERSION_SPECS_L[self.version]
        total_data_bytes = spec[1]
        bits: List[int] = [0, 1, 0, 0]  # Byte mode 0100
        count_len = 8 if self.version < 10 else 16
        cnt = len(self.raw_data)
        for i in range(count_len - 1, -1, -1):
            bits.append((cnt >> i) & 1)
        for byte in self.raw_data:
            for i in range(7, -1, -1):
                bits.append((byte >> i) & 1)

        # Terminator
        rem_bits = total_data_bytes * 8 - len(bits)
        pad_term = min(4, rem_bits)
        bits.extend([0] * pad_term)

        # Align to byte
        while len(bits) % 8 != 0:
            bits.append(0)

        # Pad bytes 0xEC, 0x11
        pad_bytes = [0xEC, 0x11]
        p_idx = 0
        while len(bits) < total_data_bytes * 8:
            pb = pad_bytes[p_idx % 2]
            p_idx += 1
            for i in range(7, -1, -1):
                bits.append((pb >> i) & 1)

        # Convert to byte list
        out_bytes = []
        for i in range(0, len(bits), 8):
            b = 0
            for j in range(8):
                b = (b << 1) | bits[i + j]
            out_bytes.append(b)
        return out_bytes

    def _interleave(self, data_bytes: List[int]) -> List[int]:
        spec = VERSION_SPECS_L[self.version]
        _, _, ec_len, n_b1, d_b1, n_b2, d_b2 = spec
        data_blocks: List[List[int]] = []
        ec_blocks: List[List[int]] = []
        offset = 0

        for _ in range(n_b1):
            b = data_bytes[offset:offset + d_b1]
            offset += d_b1
            data_blocks.append(b)
            ec_blocks.append(_rs_encode(b, ec_len))

        for _ in range(n_b2):
            b = data_bytes[offset:offset + d_b2]
            offset += d_b2
            data_blocks.append(b)
            ec_blocks.append(_rs_encode(b, ec_len))

        interleaved: List[int] = []
        max_d = max(len(b) for b in data_blocks)
        for col in range(max_d):
            for b in data_blocks:
                if col < len(b):
                    interleaved.append(b[col])

        for col in range(ec_len):
            for ec in ec_blocks:
                interleaved.append(ec[col])

        return interleaved

    def _set_fn(self, r: int, c: int, val: bool) -> None:
        if 0 <= r < self.size and 0 <= c < self.size:
            self.modules[r][c] = val
            self.is_function[r][c] = True

    def _place_function_patterns(self) -> None:
        # Finder patterns top-left, top-right, bottom-left
        self._place_finder(0, 0)
        self._place_finder(0, self.size - 7)
        self._place_finder(self.size - 7, 0)

        # Timing patterns
        for i in range(8, self.size - 8):
            val = (i % 2 == 0)
            if not self.is_function[6][i]:
                self._set_fn(6, i, val)
            if not self.is_function[i][6]:
                self._set_fn(i, 6, val)

        # Alignment patterns
        centers = ALIGNMENT_CENTERS[self.version]
        for r in centers:
            for c in centers:
                # Do not place on finders
                if (r <= 8 and c <= 8) or (r <= 8 and c >= self.size - 8) or (r >= self.size - 8 and c <= 8):
                    continue
                self._place_alignment(r, c)

        # Dark module
        self._set_fn(4 * self.version + 9, 8, True)

        # Format info reserves
        for i in range(9):
            self.is_function[8][i] = True
            self.is_function[i][8] = True
        for i in range(8):
            self.is_function[8][self.size - 1 - i] = True
            self.is_function[self.size - 1 - i][8] = True

    def _place_finder(self, r: int, c: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                nr, nc = r + dr, c + dc
                if 0 <= nr < self.size and 0 <= nc < self.size:
                    if 0 <= dr <= 6 and 0 <= dc <= 6:
                        val = (dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4))
                        self._set_fn(nr, nc, val)
                    else:
                        self._set_fn(nr, nc, False)

    def _place_alignment(self, r: int, c: int) -> None:
        for dr in range(-2, 3):
            for dc in range(-2, 3):
                val = (abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0))
                self._set_fn(r + dr, c + dc, val)

    def _evaluate_and_place_data(self, blocks: List[int]) -> int:
        # Convert blocks to bits
        bits: List[int] = []
        for b in blocks:
            for i in range(7, -1, -1):
                bits.append((b >> i) & 1)

        # We will use mask pattern 0: (row + col) % 2 == 0 (standard universally supported mask)
        # Place bits in zigzag
        bit_idx = 0
        bit_len = len(bits)
        upward = True
        for right in range(self.size - 1, 0, -2):
            col = right
            if col <= 6:
                col -= 1  # Skip timing column 6
            cols = [col, col - 1]
            rows = list(range(self.size - 1, -1, -1)) if upward else list(range(self.size))
            for r in rows:
                for c in cols:
                    if not self.is_function[r][c]:
                        raw_bit = bits[bit_idx] if bit_idx < bit_len else 0
                        bit_idx += 1
                        # Mask 0: (r + c) % 2 == 0
                        mask_bit = ((r + c) % 2 == 0)
                        self.modules[r][c] = bool(raw_bit ^ mask_bit)
            upward = not upward
        return 0

    def _place_format_info(self, mask_idx: int) -> None:
        fmt = FORMAT_INFO_L[mask_idx]
        bits = [(fmt >> (14 - i)) & 1 for i in range(15)]

        # Top-left and around finders
        # bits 0..5
        for i in range(6):
            self.modules[8][i] = bool(bits[i])
        self.modules[8][7] = bool(bits[6])
        self.modules[8][8] = bool(bits[7])
        self.modules[7][8] = bool(bits[8])
        for i in range(9, 15):
            self.modules[14 - i][8] = bool(bits[i])

        # Bottom-left and top-right
        for i in range(7):
            self.modules[self.size - 1 - i][8] = bool(bits[i])
        for i in range(8):
            self.modules[8][self.size - 8 + i] = bool(bits[7 + i])

    def to_matrix(self) -> List[List[bool]]:
        return [[bool(self.modules[r][c]) for c in range(self.size)] for r in range(self.size)]

    def to_terminal(self, border: int = 2) -> str:
        """
        Renders QR code into ANSI terminal half-block string (2 rows per character).
        Uses '█', '▀', '▄', ' ' with standard black/white modules.
        """
        mat = self.to_matrix()
        w = len(mat)
        # Pad with border (white modules)
        full_w = w + 2 * border
        padded = [[False] * full_w for _ in range(full_w)]
        for r in range(w):
            for c in range(w):
                padded[r + border][c + border] = mat[r][c]

        lines = []
        for r in range(0, full_w, 2):
            row_top = padded[r]
            row_bot = padded[r + 1] if r + 1 < full_w else [False] * full_w
            line_chars = []
            for c in range(full_w):
                top = row_top[c]
                bot = row_bot[c]
                if top and bot:
                    line_chars.append("█")
                elif top and not bot:
                    line_chars.append("▀")
                elif not top and bot:
                    line_chars.append("▄")
                else:
                    line_chars.append(" ")
            lines.append("".join(line_chars))
        return "\n".join(lines)

    def to_svg(self, border: int = 2, scale: int = 8) -> str:
        """Generates clean standalone SVG element."""
        mat = self.to_matrix()
        w = len(mat)
        total_size = (w + 2 * border) * scale
        rects = []
        for r in range(w):
            for c in range(w):
                if mat[r][c]:
                    x = (c + border) * scale
                    y = (r + border) * scale
                    rects.append(f'<rect x="{x}" y="{y}" width="{scale}" height="{scale}" fill="#111827"/>')
        body = "".join(rects)
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total_size} {total_size}" '
            f'width="{total_size}" height="{total_size}">'
            f'<rect width="{total_size}" height="{total_size}" fill="#ffffff"/>'
            f'{body}</svg>'
        )

    def to_data_uri(self, border: int = 2, scale: int = 8) -> str:
        svg = self.to_svg(border=border, scale=scale)
        from urllib.parse import quote
        return f"data:image/svg+xml;utf8,{quote(svg)}"


def render_terminal_qr(data: str | bytes, border: int = 2) -> str:
    """Helper to quickly generate a terminal-printable QR string."""
    return QRCode(data).to_terminal(border=border)


def render_svg_qr(data: str | bytes, border: int = 2, scale: int = 8) -> str:
    """Helper to generate an SVG QR string."""
    return QRCode(data).to_svg(border=border, scale=scale)
