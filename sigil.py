"""
sigil.py - Sigil Maker plugin for IDA Professional 9.5+

Generates and resolves unique Base-86 Zeus Sigils using the exact structural
disassembly, token-stream, mid-function, global-marker, and cross-reference
rules implemented in Zeus (ZeusFunctionManager.cpp).
"""

from __future__ import annotations

import array
import bisect
import collections
import contextlib
import dataclasses
import enum
import functools
import math
import os
import pathlib
import re
import struct
import time
import traceback
import typing

try:
    import idaapi
    import idc

    _HAS_IDA = True
except ImportError:
    idaapi = None  # type: ignore[assignment]
    idc = None  # type: ignore[assignment]
    _HAS_IDA = False


PLUGIN_NAME: str = "Sigil Maker"
PLUGIN_VERSION: str = "2.0"
PLUGIN_AUTHOR: str = "DarthMan"
PLUGIN_HOTKEY: str = "Ctrl-Alt-G"

# Safe 86-character Base-86 alphabet used by Zeus (excludes space, quotes, '.', '/', ';', '?', and '\').
SIGIL_ALPHABET: str = (
    "!#$%&()*+,-0123456789:<=>@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_abcdefghijklmnopqrstuvwxyz{|}~"
)
_SIGIL_DIGIT_MAP: dict[str, int] = {ch: idx for idx, ch in enumerate(SIGIL_ALPHABET)}

# Compiled HLSDK sizeof(enginefuncs_t) in 32-bit GoldSrc binaries (158 function pointers * 4 bytes).
SIZEOF_ENGINEFUNCS_T: int = 632

# Stride between IDA UI cancellation polls during long scans.
_CANCEL_POLL_STRIDE: int = 512


class SigilError(Exception):
    """Raised when a valid or unique Sigil cannot be produced."""


class UserCanceledError(Exception):
    """Raised when the active IDA wait-box operation is canceled."""


class GlobalAccessKind(enum.IntEnum):
    """Global operand access kinds encoded into Tag 10 / Tag 11 markers."""

    NONE = 0
    WRITE_CALL_RET = 1
    WRITE_IMM = 2
    WRITE = 3
    READ = 4
    ADDRESS = 5


def global_access_priority(kind: int) -> int:
    """Return Zeus ranking priority for a global variable access kind."""
    if kind == GlobalAccessKind.WRITE_CALL_RET:
        return 50
    if kind == GlobalAccessKind.WRITE_IMM:
        return 35
    if kind == GlobalAccessKind.WRITE:
        return 30
    if kind == GlobalAccessKind.READ:
        return 20
    if kind == GlobalAccessKind.ADDRESS:
        return 15
    return 0


def describe_access_kind(kind: int) -> str:
    """Format a global variable access kind for IDA Output logs."""
    if kind == GlobalAccessKind.WRITE_CALL_RET:
        return "call->write"
    if kind == GlobalAccessKind.WRITE_IMM:
        return "write imm"
    if kind == GlobalAccessKind.WRITE:
        return "write"
    if kind == GlobalAccessKind.READ:
        return "read"
    if kind == GlobalAccessKind.ADDRESS:
        return "address"
    return "operand"


class CreateMode(enum.IntEnum):
    """Creation modes exposed in the Create Sigil dialog."""

    FUNCTION_START = 0
    USER_SELECTED = 1
    XREF = 2
    BEST_AVAILABLE = 3


# =============================================================================
# Base-86 Codec, Inline Offset Parsing, and Byte Pattern Fallback Helpers
# =============================================================================


def _trim_whitespace(text: str) -> str:
    return text.strip(" \t\r\n")


def _strip_surrounding_quotes(text: str) -> str:
    clean = _trim_whitespace(text)
    if len(clean) >= 2 and clean[0] == clean[-1] and clean[0] in ('"', "'"):
        clean = _trim_whitespace(clean[1:-1])
    return clean


def parse_signed_offset_string(text: str) -> typing.Optional[int]:
    """Parse a signed decimal or 0x-prefixed hexadecimal inline offset."""
    trimmed = _trim_whitespace(text)
    if not trimmed:
        return None

    negative = False
    pos = 0
    if trimmed[pos] in ("+", "-"):
        negative = trimmed[pos] == "-"
        pos += 1

    if pos >= len(trimmed):
        return None

    base = 10
    if trimmed[pos : pos + 2] in ("0x", "0X"):
        base = 16
        pos += 2

    digits = trimmed[pos:]
    if not digits:
        return None

    try:
        val = int(digits, base)
    except ValueError:
        return None

    return -val if negative else val


def split_inline_sigil_offset(raw: str) -> tuple[str, int, bool]:
    """Split '<sigil>/+0x10' or '<sigil>/-0x24' into (clean_sigil, offset, has_offset)."""
    clean = _strip_surrounding_quotes(raw)
    if not clean:
        return "", 0, False

    slash_pos = clean.rfind("/")
    if slash_pos > 0:
        parsed = parse_signed_offset_string(clean[slash_pos + 1 :])
        if parsed is not None:
            return _trim_whitespace(clean[:slash_pos]), parsed, True

    if "\\x" in clean or "\\X" in clean:
        sep_pos = max(clean.rfind("@"), clean.rfind("|"))
        if sep_pos > 0:
            parsed = parse_signed_offset_string(clean[sep_pos + 1 :])
            if parsed is not None:
                return _trim_whitespace(clean[:sep_pos]), parsed, True

    return clean, 0, False


def format_inline_offset(offset: int) -> str:
    """Format a signed byte delta as a canonical Zeus inline Sigil suffix."""
    if offset >= 0:
        return f"/+0x{offset:X}"
    return f"/-0x{-offset:X}"


def is_ida_hex_signature(clean: str) -> bool:
    """Return True if clean matches an IDA hex byte pattern such as '55 8B EC ? ?'."""
    if not clean or clean[0] == "@":
        return False
    if not any(ch in clean for ch in (" ", "\t", "?")):
        return False

    tokens = clean.split()
    if len(tokens) < 2:
        return False

    hex_chars = frozenset("0123456789abcdefABCDEF")
    for tok in tokens:
        if tok in ("?", "??"):
            continue
        if len(tok) == 2 and tok[0] in hex_chars and tok[1] in hex_chars:
            continue
        return False
    return True


def is_byte_signature_string(pattern: str) -> bool:
    """Return True when pattern is a raw '\\x' or IDA hex byte signature."""
    clean, _, _ = split_inline_sigil_offset(pattern)
    if not clean or clean[0] == "@":
        return False
    if "\\x" in clean or "\\X" in clean:
        return True
    return is_ida_hex_signature(clean)


def parse_byte_signature_pattern(pattern: str) -> tuple[bytes, list[bool]]:
    """Parse an IDA or '\\x' byte pattern into raw bytes and wildcard flags."""
    clean, _, _ = split_inline_sigil_offset(pattern)
    if not clean:
        return b"", []

    # Collapse doubled JSON escapes if pasted directly from a JSON string literal.
    if "\\\\x" in clean or "\\\\X" in clean:
        clean = clean.replace("\\\\x", "\\x").replace("\\\\X", "\\X")

    out_bytes = bytearray()
    wildcards: list[bool] = []

    if "\\x" not in clean and "\\X" not in clean and is_ida_hex_signature(clean):
        for tok in clean.split():
            if tok[0] == "?":
                out_bytes.append(0x2A)
                wildcards.append(True)
            else:
                out_bytes.append(int(tok, 16))
                wildcards.append(False)
        return bytes(out_bytes), wildcards

    i = 0
    n = len(clean)
    while i < n:
        if i + 3 < n and clean[i] == "\\" and clean[i + 1] in ("x", "X"):
            try:
                b_val = int(clean[i + 2 : i + 4], 16)
            except ValueError:
                i += 1
                continue
            out_bytes.append(b_val)
            wildcards.append(b_val == 0x2A)
            i += 4
        else:
            ch = ord(clean[i]) & 0xFF
            out_bytes.append(ch)
            wildcards.append(ch == 0x2A)
            i += 1

    return bytes(out_bytes), wildcards


def find_all_pattern_matches(
    buf: bytes | bytearray | memoryview, pattern: str
) -> list[int]:
    """Scan a flat module buffer for all raw byte-signature matches."""
    pat_bytes, wildcards = parse_byte_signature_pattern(pattern)
    pat_len = len(pat_bytes)
    buf_len = len(buf)
    if pat_len == 0 or buf_len < pat_len:
        return []

    raw = bytes(buf) if not isinstance(buf, (bytes, bytearray)) else buf
    # Anchor on the longest literal byte run to avoid O(N*M) Python byte loops.
    best_run_start = -1
    best_run_len = 0
    cur_start = -1
    for idx, is_wild in enumerate(wildcards):
        if not is_wild:
            if cur_start < 0:
                cur_start = idx
            run_len = idx - cur_start + 1
            if run_len > best_run_len:
                best_run_len = run_len
                best_run_start = cur_start
        else:
            cur_start = -1

    results: list[int] = []
    limit = buf_len - pat_len
    if best_run_len == 0:
        return list(range(limit + 1))

    anchor = pat_bytes[best_run_start : best_run_start + best_run_len]
    check_indices = [
        j
        for j in range(pat_len)
        if not wildcards[j]
        and not (best_run_start <= j < best_run_start + best_run_len)
    ]

    search_pos = best_run_start
    while True:
        hit = raw.find(anchor, search_pos)
        if hit < 0:
            break
        cand = hit - best_run_start
        if cand > limit:
            break
        if cand >= 0:
            matched = True
            for j in check_indices:
                if raw[cand + j] != pat_bytes[j]:
                    matched = False
                    break
            if matched:
                results.append(cand)
        search_pos = hit + 1

    return results


def encode_distances(distances: typing.Sequence[int]) -> str:
    """Encode a nibble stream into Zeus Base-86 block notation."""
    if not distances:
        return ""

    parts: list[str] = []
    idx = 0
    total = len(distances)

    while idx < total:
        u_sum = 0
        u_mult = 1
        block_idx = 0

        while block_idx <= 5 and idx < total:
            u_sum += u_mult * (distances[idx] & 0x0F)
            u_mult *= 0x10
            block_idx += 1
            idx += 1

        while u_sum > 0:
            u_sum, rem = divmod(u_sum, 86)
            parts.append(SIGIL_ALPHABET[rem])

        if idx == total:
            parts.append(chr((6 - block_idx) + 49))
        else:
            parts.append(".")

    return "".join(parts)


def decode_sigil_nibbles(sigil: str) -> typing.Optional[list[int]]:
    """Decode a Base-86 Zeus Sigil back into its raw 4-bit nibble array."""
    if not sigil or sigil[-1] < "1" or sigil[-1] > "6":
        return None

    out: list[int] = []
    pos = 0
    length = len(sigil)

    while pos < length:
        u_sum = 0
        u_mult = 1
        count = 6

        while pos < length:
            ch = sigil[pos]
            pos += 1
            if ch == ".":
                break
            if pos == length and "1" <= ch <= "6":
                count = 6 - (ord(ch) - ord("1"))
                break
            digit = _SIGIL_DIGIT_MAP.get(ch, -1)
            if digit < 0:
                return None
            u_sum = (u_sum + digit * u_mult) & 0xFFFFFFFF
            u_mult = (u_mult * 86) & 0xFFFFFFFF

        for _ in range(count):
            out.append(u_sum & 0x0F)
            u_sum >>= 4

    return out if out else None


@dataclasses.dataclass(slots=True)
class DecodedSigil:
    """Unpacked structural descriptor for a Zeus Sigil."""

    valid: bool = False
    extracts_global: bool = False
    is_extended_marker: bool = False
    marker_token_idx: int = 0
    target_access_kind: int = 0
    target_slot_ordinal: int = 0
    ret_slots: int = -1
    tokens: list[int] = dataclasses.field(default_factory=list)
    pure_func_nibbles: list[int] = dataclasses.field(default_factory=list)


def pack_sigil_tokens_to_nibbles(
    tokens: typing.Sequence[int], start_idx: int = 0, end_idx: typing.Optional[int] = None
) -> list[int]:
    """Pack 16-bit Semantic Sigil v2 tokens [start_idx:end_idx] into 4-bit nibbles."""
    stop = len(tokens) if end_idx is None else min(end_idx, len(tokens))
    out: list[int] = []
    for idx in range(start_idx, stop):
        tok = tokens[idx]
        tag = (tok >> 8) & 0x0F
        val = tok & 0xFF
        if tag in (2, 3, 7, 8, 12, 13):
            out.extend((tag, val & 0x0F, (val >> 4) & 0x0F))
        elif tag in (9, 14, 15):
            out.extend((tag, val & 0x0F))
        elif 1 <= tag <= 6:
            out.append(tag)
    return out


def decode_sigil_descriptor(sigil: str) -> typing.Optional[DecodedSigil]:
    """Unpack a Base-86 Sigil v2 into tokens, return-cleanup info, and global markers."""
    nibbles = decode_sigil_nibbles(sigil)
    if not nibbles or nibbles[0] == 0:
        return None

    desc = DecodedSigil()
    i = 0
    n = len(nibbles)

    while i < n:
        tag = nibbles[i]
        i += 1
        if tag in (2, 3, 7, 8, 12, 13):
            if i + 1 >= n:
                break
            lo = nibbles[i]
            hi = nibbles[i + 1]
            i += 2
            desc.pure_func_nibbles.extend((tag, lo, hi))
            desc.tokens.append((tag << 8) | (lo | (hi << 4)))
        elif tag == 9:
            if i >= n:
                break
            desc.ret_slots = nibbles[i]
            i += 1
            desc.pure_func_nibbles.extend((9, desc.ret_slots))
            desc.tokens.append((9 << 8) | desc.ret_slots)
        elif tag in (14, 15):
            if i >= n:
                break
            sub = nibbles[i]
            i += 1
            desc.pure_func_nibbles.extend((tag, sub))
            desc.tokens.append((tag << 8) | sub)
        elif 1 <= tag <= 6:
            desc.pure_func_nibbles.append(tag)
            desc.tokens.append(tag << 8)
        elif tag == 10:
            if i + 1 >= n:
                break
            desc.extracts_global = True
            desc.is_extended_marker = False
            desc.marker_token_idx = len(desc.tokens)
            desc.target_access_kind = nibbles[i]
            desc.target_slot_ordinal = nibbles[i + 1]
            i += 2
        elif tag == 11:
            if i + 3 >= n:
                break
            extra_tokens = nibbles[i + 1] | (nibbles[i + 2] << 4)
            desc.extracts_global = True
            desc.is_extended_marker = True
            desc.marker_token_idx = len(desc.tokens) + extra_tokens
            desc.target_access_kind = nibbles[i]
            desc.target_slot_ordinal = nibbles[i + 3]
            i += 4

    desc.valid = bool(desc.tokens) or desc.extracts_global
    return desc if desc.valid else None


def unpack_sigil_tokens(nibbles: typing.Sequence[int]) -> tuple[list[int], int]:
    """Convert raw Sigil nibbles into packed 16-bit structural tokens and ret_slots."""
    tokens: list[int] = []
    ret_slots = -1
    i = 0
    n = len(nibbles)

    while i < n:
        tag = nibbles[i]
        i += 1
        if tag in (2, 3, 7, 8, 12, 13):
            if i + 1 >= n:
                break
            val = nibbles[i] | (nibbles[i + 1] << 4)
            i += 2
            tokens.append((tag << 8) | val)
        elif tag == 9:
            if i >= n:
                break
            ret_slots = nibbles[i]
            i += 1
            tokens.append((9 << 8) | ret_slots)
        elif tag in (14, 15):
            if i >= n:
                break
            sub = nibbles[i]
            i += 1
            tokens.append((tag << 8) | sub)
        elif 1 <= tag <= 6:
            tokens.append(tag << 8)
        elif tag == 10:
            i += 2
        elif tag == 11:
            i += 4

    return tokens, ret_slots


def get_sigil_token_weight(token: int) -> int:
    """Return structural token weight used in Zeus LCS scoring."""
    tag = token >> 8
    if tag in (2, 7):
        return 4
    if tag in (3, 8, 9, 12, 13):
        return 2
    return 1


def compute_tokens_weight(tokens: typing.Sequence[int]) -> int:
    return sum(get_sigil_token_weight(tok) for tok in tokens)


def get_sigil_anchor_weight(tokens: typing.Sequence[int]) -> int:
    """Sum weights of high-specificity semantic anchor tokens (Tags 2, 3, 7, 8, 12, 13)."""
    anchor_w = 0
    for tok in tokens:
        tag = tok >> 8
        if tag in (2, 7):
            anchor_w += 4
        elif tag in (3, 8, 12, 13):
            anchor_w += 2
    return anchor_w


def get_compatible_sigil_match_weight(tok_a: int, tok_b: int) -> tuple[int, int]:
    """Return (match_weight, anchor_weight) allowing bounded drift across major updates."""
    tag_a = tok_a >> 8
    if tok_a == tok_b:
        w = get_sigil_token_weight(tok_a)
        aw = w if tag_a in (2, 3, 7, 8, 12, 13) else 0
        return w, aw

    tag_b = tok_b >> 8
    if tag_a != tag_b:
        if (tag_a == 4 and tag_b == 15) or (tag_a == 15 and tag_b == 4):
            return 1, 0
        if (tag_a == 1 and tag_b == 12) or (tag_a == 12 and tag_b == 1):
            return 1, 0
        return 0, 0

    val_a = tok_a & 0xFF
    val_b = tok_b & 0xFF
    if tag_a == 3:
        diff = abs(val_a - val_b)
        if diff <= 2:
            return 2, 2
        if diff <= 4:
            return 1, 1
        return 0, 0
    if tag_a == 12:
        return 1, 0
    if tag_a == 13 and (val_a & 0x80) == (val_b & 0x80):
        diff = abs((val_a & 0x7F) - (val_b & 0x7F))
        if diff <= 1:
            return 2, 2
        if diff == 2:
            return 1, 1
        return 0, 0
    if tag_a == 15:
        return (1, 0) if (val_a >> 1) == (val_b >> 1) else (0, 0)
    return 0, 0


def are_sigil_tokens_compatible(tok_a: int, tok_b: int) -> bool:
    """Match tokens identically, allowing bounded drift across game updates."""
    return get_compatible_sigil_match_weight(tok_a, tok_b)[0] > 0


def is_msvc_eh_unwind_stub(
    mem: bytes | bytearray | memoryview, off: int, lib_size: int
) -> bool:
    """Detect compiler-synthesized __ehhandler$ and __unwindfunclet$ stubs."""
    if off + 20 >= lib_size:
        return False
    if (
        mem[off] == 0x8B
        and mem[off + 1] == 0x54
        and mem[off + 2] == 0x24
        and mem[off + 3] == 0x08
        and mem[off + 4] == 0x8D
        and mem[off + 5] == 0x42
        and mem[off + 6] == 0x0C
    ):
        return True
    if mem[off] == 0x8B and mem[off + 1] in (0x45, 0x85):
        pos = off + (3 if mem[off + 1] == 0x45 else 6)
        if (
            pos + 9 < lib_size
            and mem[pos] == 0x83
            and mem[pos + 1] == 0xE0
            and mem[pos + 3] == 0x0F
            and mem[pos + 4] == 0x84
            and mem[pos + 5] == 0x0C
        ):
            return True
    return False


def is_elf_plt_stub(
    mem: bytes | bytearray | memoryview, off: int, lib_size: int
) -> bool:
    """Detect x86 ELF .plt / .plt.sec lazy-binding import stubs and .plt[0] headers."""
    pos = off
    if (
        pos + 4 <= lib_size
        and mem[pos] == 0xF3
        and mem[pos + 1] == 0x0F
        and mem[pos + 2] == 0x1E
        and mem[pos + 3] == 0xFB
    ):
        pos += 4

    if pos + 12 <= lib_size and mem[pos] == 0xFF and mem[pos + 1] in (0xA3, 0x25):
        if pos + 16 <= lib_size and mem[pos + 6] == 0x68 and mem[pos + 11] == 0xE9:
            return True
        if (
            mem[pos + 6] == 0x66
            and mem[pos + 7] == 0x0F
            and mem[pos + 8] == 0x1F
            and mem[pos + 9] == 0x44
            and mem[pos + 10] == 0x00
            and mem[pos + 11] == 0x00
        ):
            return True

    if (
        pos + 12 <= lib_size
        and mem[pos] == 0xFF
        and mem[pos + 1] in (0xB3, 0x35)
        and mem[pos + 6] == 0xFF
        and mem[pos + 7] in (0xA3, 0x25)
    ):
        return True

    return False


# =============================================================================
# Precomputed x86 Length Disassembler & Boundary Analysis (Exact Zeus Port)
# =============================================================================

_PREFIX_BYTES: frozenset[int] = frozenset(
    (0x66, 0x67, 0x2E, 0x3E, 0x26, 0x64, 0x65, 0x36, 0xF0, 0xF2, 0xF3)
)
_IS_PREFIX: tuple[bool, ...] = tuple(b in _PREFIX_BYTES for b in range(256))

_OP1_MODRM_SET: set[int] = set()
for _rng in (
    range(0x88, 0x90),
    range(0xC0, 0xC2),
    range(0xD0, 0xD4),
    range(0xD8, 0xE0),
    range(0xF6, 0xF8),
    (0xFE, 0xFF, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x8A, 0x8B),
    range(0x38, 0x3C),
    range(0x00, 0x04),
    range(0x08, 0x0C),
    range(0x10, 0x14),
    range(0x18, 0x1C),
    range(0x20, 0x24),
    range(0x28, 0x2C),
    range(0x30, 0x34),
    (0x8D, 0x8E, 0x8C, 0x8F, 0x62, 0x63, 0x69, 0x6B, 0xC4, 0xC5, 0xC6, 0xC7),
):
    _OP1_MODRM_SET.update(_rng)
_OP1_HAS_MODRM: tuple[bool, ...] = tuple(b in _OP1_MODRM_SET for b in range(256))

# Imm kind for 1-byte opcodes: 0=none, 1=imm8, 2=imm16, 3=imm24(C8), 4=full(2/4), 5=moffs(2/4)
_OP1_IMM_KIND_LIST: list[int] = [0] * 256
for _b in (
    0x68,
    0x69,
    0x81,
    0xC7,
    0xA9,
    0x05,
    0x0D,
    0x15,
    0x1D,
    0x25,
    0x2D,
    0x35,
    0x3D,
    0xE8,
    0xE9,
    *range(0xB8, 0xC0),
):
    _OP1_IMM_KIND_LIST[_b] = 4
for _b in (
    0x6A,
    0x6B,
    0x80,
    0x82,
    0x83,
    0xC0,
    0xC1,
    0xC6,
    0xCD,
    0xEB,
    *range(0x70, 0x80),
    *range(0xB0, 0xB8),
    *range(0xE0, 0xE8),
    0xA8,
    0x04,
    0x0C,
    0x14,
    0x1C,
    0x24,
    0x2C,
    0x34,
    0x3C,
):
    _OP1_IMM_KIND_LIST[_b] = 1
for _b in (0xC2, 0xCA):
    _OP1_IMM_KIND_LIST[_b] = 2
_OP1_IMM_KIND_LIST[0xC8] = 3
for _b in range(0xA0, 0xA4):
    _OP1_IMM_KIND_LIST[_b] = 5
_OP1_IMM_KIND: tuple[int, ...] = tuple(_OP1_IMM_KIND_LIST)

_OP2_MODRM_SET: set[int] = set()
for _rng in (
    range(0x10, 0x19),
    (0x1F,),
    range(0x20, 0x24),
    range(0x28, 0x30),
    range(0x40, 0x50),
    range(0x51, 0x77),
    (0x7E, 0x7F),
    range(0x90, 0xA0),
    range(0xA3, 0xC0),
    range(0xC0, 0xC8),
    range(0xD0, 0x100),
    range(0x00, 0x04),
):
    _OP2_MODRM_SET.update(_rng)
_OP2_HAS_MODRM: tuple[bool, ...] = tuple(b in _OP2_MODRM_SET for b in range(256))

_OP2_IMM_KIND_LIST: list[int] = [0] * 256
for _b in range(0x80, 0x90):
    _OP2_IMM_KIND_LIST[_b] = 4
for _b in (*range(0x70, 0x74), 0xA4, 0xAC, 0xBA, 0xC2, 0xC4, 0xC5, 0xC6):
    _OP2_IMM_KIND_LIST[_b] = 1
_OP2_IMM_KIND: tuple[int, ...] = tuple(_OP2_IMM_KIND_LIST)

# General ModR/M table for Step 8 in AnalyzeMirrorFunction.
_ANALYZE_MODRM1_SET: set[int] = set()
for _rng in (
    range(0x88, 0x90),
    range(0xC0, 0xC2),
    range(0xD0, 0xD4),
    range(0xF6, 0xF8),
    (0xFE, 0xFF),
    range(0x80, 0x86),
    (0x8A, 0x8B),
    range(0x38, 0x3C),
    range(0x00, 0x04),
    range(0x08, 0x0C),
    range(0x10, 0x14),
    range(0x18, 0x1C),
    range(0x20, 0x24),
    range(0x28, 0x2C),
    range(0x30, 0x34),
    (0x69, 0x6B, 0xC6, 0xC7),
):
    _ANALYZE_MODRM1_SET.update(_rng)
_ANALYZE_MODRM1: tuple[bool, ...] = tuple(b in _ANALYZE_MODRM1_SET for b in range(256))

_ANALYZE_MODRM2_SET: set[int] = set()
for _rng in (range(0x40, 0x50), range(0x90, 0xA0), range(0xAF, 0xC0)):
    _ANALYZE_MODRM2_SET.update(_rng)
_ANALYZE_MODRM2: tuple[bool, ...] = tuple(b in _ANALYZE_MODRM2_SET for b in range(256))

_DEREF_LOOK_OPS: frozenset[int] = frozenset(
    (
        0x88,
        0x89,
        0x8A,
        0x8B,
        0xC6,
        0xC7,
        0x80,
        0x81,
        0x83,
        0x38,
        0x39,
        0x3A,
        0x3B,
        0x84,
        0x85,
        0xF6,
        0xF7,
        0xFF,
    )
)


def _u16(buf: bytes | bytearray | memoryview, off: int) -> int:
    return buf[off] | (buf[off + 1] << 8)


def _u32(buf: bytes | bytearray | memoryview, off: int) -> int:
    return (
        buf[off]
        | (buf[off + 1] << 8)
        | (buf[off + 2] << 16)
        | (buf[off + 3] << 24)
    )


def _i32(buf: bytes | bytearray | memoryview, off: int) -> int:
    val = _u32(buf, off)
    return val - 0x100000000 if val & 0x80000000 else val


def _i8(byte_val: int) -> int:
    return byte_val - 256 if byte_val & 0x80 else byte_val


def get_instruction_length(
    buf: bytes | bytearray | memoryview, base_off: int = 0
) -> int:
    """Exact port of ZeusFunctionManager::GetInstructionLength."""
    buf_len = len(buf)
    if base_off >= buf_len:
        return 1

    i_len = 0
    operand16 = False
    address16 = False

    if base_off + 16 > buf_len:
        # Pad short tail slices with zeros so boundary reads remain safe.
        tail = bytearray(16)
        rem = buf_len - base_off
        tail[:rem] = buf[base_off : base_off + rem]
        buf = tail
        base_off = 0

    op = buf[base_off]
    while i_len < 14 and _IS_PREFIX[op]:
        if op == 0x66:
            operand16 = True
        elif op == 0x67:
            address16 = True
        i_len += 1
        op = buf[base_off + i_len]

    two_byte = False
    three_byte = 0
    if op == 0x0F:
        two_byte = True
        i_len += 1
        op = buf[base_off + i_len]
        if op in (0x38, 0x3A):
            three_byte = op
            i_len += 1
            op = buf[base_off + i_len]

    i_len += 1

    has_modrm = False
    imm_size = 0
    full_imm_size = 2 if operand16 else 4

    if not two_byte:
        has_modrm = _OP1_HAS_MODRM[op]
        kind = _OP1_IMM_KIND[op]
        if kind == 4:
            imm_size = full_imm_size
        elif kind == 1:
            imm_size = 1
        elif kind == 2:
            imm_size = 2
        elif kind == 3:
            imm_size = 3
        elif kind == 5:
            imm_size = 2 if address16 else 4
    elif three_byte != 0:
        has_modrm = True
        imm_size = 1 if three_byte == 0x3A else 0
    else:
        has_modrm = _OP2_HAS_MODRM[op]
        kind = _OP2_IMM_KIND[op]
        if kind == 4:
            imm_size = full_imm_size
        elif kind == 1:
            imm_size = 1

    modrm = 0
    if has_modrm:
        modrm = buf[base_off + i_len]
        i_len += 1
        mod = modrm >> 6
        rm = modrm & 7

        if address16:
            if mod == 1:
                i_len += 1
            elif mod == 2 or (mod == 0 and rm == 6):
                i_len += 2
        else:
            if mod != 3 and rm == 4:
                sib = buf[base_off + i_len]
                i_len += 1
                if mod == 0 and (sib & 7) == 5:
                    i_len += 4
            if mod == 1:
                i_len += 1
            elif mod == 2 or (mod == 0 and rm == 5):
                i_len += 4

    if not two_byte and op in (0xF6, 0xF7):
        reg = (modrm >> 3) & 7
        if reg in (0, 1):
            imm_size = 1 if op == 0xF6 else full_imm_size

    i_len += imm_size
    return 1 if (i_len <= 0 or i_len > 15) else i_len


def get_alignment_nop_length(
    mirror: bytes | bytearray | memoryview, lib_size: int, offset: int
) -> int:
    """Return byte length if offset begins with a 1..15 byte x86/GAS alignment NOP, else 0."""
    if offset < 0 or offset >= lib_size:
        return 0
    b0 = mirror[offset]
    if b0 == 0x90:
        return 1
    if b0 == 0x66 and offset + 2 <= lib_size and mirror[offset + 1] == 0x90:
        return 2
    if b0 == 0x0F and offset + 3 <= lib_size and mirror[offset + 1] == 0x1F:
        return get_instruction_length(mirror, offset)
    if (
        b0 == 0x66
        and offset + 4 <= lib_size
        and mirror[offset + 1] == 0x0F
        and mirror[offset + 2] == 0x1F
    ):
        return get_instruction_length(mirror, offset)
    if b0 == 0x8D:
        if (
            offset + 3 <= lib_size
            and mirror[offset + 1] in (0x76, 0x7F)
            and mirror[offset + 2] == 0x00
        ):
            return 3
        if (
            offset + 4 <= lib_size
            and (
                (mirror[offset + 1] == 0x74 and mirror[offset + 2] == 0x26)
                or (mirror[offset + 1] == 0x7C and mirror[offset + 2] == 0x27)
            )
            and mirror[offset + 3] == 0x00
        ):
            return 4
        if (
            offset + 6 <= lib_size
            and mirror[offset + 1] in (0xB6, 0xBF)
            and mirror[offset + 2] == 0x00
            and mirror[offset + 3] == 0x00
            and mirror[offset + 4] == 0x00
            and mirror[offset + 5] == 0x00
        ):
            return 6
        if (
            offset + 7 <= lib_size
            and (
                (mirror[offset + 1] == 0xB4 and mirror[offset + 2] == 0x26)
                or (mirror[offset + 1] == 0xBC and mirror[offset + 2] == 0x27)
            )
            and mirror[offset + 3] == 0x00
            and mirror[offset + 4] == 0x00
            and mirror[offset + 5] == 0x00
            and mirror[offset + 6] == 0x00
        ):
            return 7
    return 0


def _is_top_frame_prologue(
    mirror: bytes | bytearray | memoryview, lib_size: int, offset: int
) -> bool:
    """Return True for unmistakable function-head prologues (endbr32 or push ebp; mov ebp, esp)."""
    if offset < 0 or offset + 6 >= lib_size:
        return False
    if (
        mirror[offset] == 0xF3
        and mirror[offset + 1] == 0x0F
        and mirror[offset + 2] == 0x1E
        and mirror[offset + 3] == 0xFB
    ):
        return True
    p0 = mirror[offset]
    p1 = mirror[offset + 1]
    p2 = mirror[offset + 2]
    return p0 == 0x55 and ((p1 == 0x8B and p2 == 0xEC) or (p1 == 0x89 and p2 == 0xE5))


def is_function_entry_point(
    mirror: bytes | bytearray | memoryview, lib_size: int, offset: int
) -> bool:
    """Exact port of ZeusFunctionManager::IsFunctionEntryPoint."""
    if offset < 0 or offset + 6 >= lib_size:
        return False

    c0 = mirror[offset]
    if c0 in (0x00, 0xCC, 0x90, 0xE9) or get_alignment_nop_length(mirror, lib_size, offset) > 0:
        return False

    # Advance past optional Intel CET endbr32 (F3 0F 1E FB) when inspecting the prologue opcode.
    prologue_off = offset
    has_endbr32 = False
    if (
        offset + 10 < lib_size
        and c0 == 0xF3
        and mirror[offset + 1] == 0x0F
        and mirror[offset + 2] == 0x1E
        and mirror[offset + 3] == 0xFB
    ):
        has_endbr32 = True
        prologue_off = offset + 4
        if (
            mirror[prologue_off] in (0x00, 0xCC, 0x90, 0xE9)
            or get_alignment_nop_length(mirror, lib_size, prologue_off) > 0
        ):
            return False

    p0 = mirror[prologue_off]
    if p0 == 0xE8:
        if prologue_off + 11 < lib_size and (
            (mirror[prologue_off + 5] == 0x81 and 0xC0 <= mirror[prologue_off + 6] <= 0xC7)
            or mirror[prologue_off + 5] == 0x05
        ):
            rel = _i32(mirror, prologue_off + 1)
            thk = prologue_off + 5 + rel
            if (
                0 <= thk
                and thk + 4 <= lib_size
                and mirror[thk] == 0x8B
                and (mirror[thk + 1] & 0xC7) == 0x04
                and mirror[thk + 2] == 0x24
                and mirror[thk + 3] == 0xC3
            ):
                return True
        return False

    p1 = mirror[prologue_off + 1]
    p2 = mirror[prologue_off + 2]

    # 1. Unmistakable standard frame prologues (MSVC & GCC).
    if p0 == 0x55:
        if (p1 == 0x8B and p2 == 0xEC) or (p1 == 0x89 and p2 == 0xE5):
            return True

    # Linux GCC -fPIC ebx prologue: push ebx; [sub esp, imm8;] call __x86.get_pc_thunk.bx; add ebx, imm32.
    if p0 == 0x53:
        if (
            p1 == 0xE8
            and prologue_off + 12 < lib_size
            and mirror[prologue_off + 6] == 0x81
            and mirror[prologue_off + 7] == 0xC3
        ):
            return True
        if (
            p1 == 0x83
            and p2 == 0xEC
            and mirror[prologue_off + 4] == 0xE8
            and prologue_off + 15 < lib_size
            and mirror[prologue_off + 9] == 0x81
            and mirror[prologue_off + 10] == 0xC3
        ):
            return True

    # 2. Check for preceding function boundary.
    has_boundary = offset == 0
    has_strong_padding = False

    if offset > 0:
        prev1 = mirror[offset - 1]
        if prev1 in (0xCC, 0x90):
            double_pad = offset >= 2 and mirror[offset - 2] == prev1
            if double_pad and offset >= 5:
                imm_op = mirror[offset - 5]
                if (0xB8 <= imm_op <= 0xBF) or imm_op in (0x68, 0xA1, 0xA3):
                    double_pad = False

            single_pad_after_ret = (
                offset >= 2 and mirror[offset - 2] == 0xC3
            ) or (
                offset >= 4
                and mirror[offset - 4] == 0xC2
                and mirror[offset - 2] == 0x00
                and (mirror[offset - 3] % 4) == 0
            )

            if (offset % 16) == 0 or double_pad or single_pad_after_ret:
                has_boundary = True
                has_strong_padding = True
        elif prev1 == 0xC3:
            has_boundary = True
        elif (
            offset >= 3
            and mirror[offset - 3] == 0xC2
            and prev1 == 0x00
            and (mirror[offset - 2] % 4) == 0
        ):
            has_boundary = True
        elif offset >= 2 and (
            (mirror[offset - 2] == 0xCD and prev1 == 0x29)
            or (mirror[offset - 2] == 0x0F and prev1 == 0x0B)
        ):
            has_boundary = True
        elif (offset % 16) == 0 and offset >= 3:
            if (
                (prev1 == 0x00 and (
                    mirror[offset - 2] in (0x26, 0x27, 0x00)
                    or (mirror[offset - 3] == 0x8D and mirror[offset - 2] in (0x76, 0x7F))
                    or (mirror[offset - 3] == 0x0F and mirror[offset - 2] == 0x1F)
                    or (offset >= 4 and mirror[offset - 4] == 0x0F and mirror[offset - 3] == 0x1F)
                ))
                or (mirror[offset - 2] == 0x66 and prev1 == 0x90)
            ):
                has_boundary = True
                has_strong_padding = True

    if not has_boundary:
        return False

    if has_strong_padding or has_endbr32:
        return True

    # FPO and __thiscall prologues after a preceding RET/RETN/trap boundary.
    if (
        (p0 == 0x83 and p1 == 0xEC)
        or (
            p0 == 0x81
            and p1 == 0xEC
            and mirror[prologue_off + 4] == 0x00
            and mirror[prologue_off + 5] == 0x00
        )
        or (0x50 <= p0 <= 0x57)
        or p0 in (0x8A, 0x8B)
        or (p0 == 0x89 and p1 in (0x44, 0x4C, 0x54) and p2 == 0x24)
        or (p0 == 0x0F and p1 in (0xB6, 0xB7, 0xBE, 0xBF))
        or (0xA0 <= p0 <= 0xA3)
        or p0 in (0x6A, 0x68)
        or (p0 in (0xC6, 0xC7) and (p1 & 0x38) == 0x00)
        or (p0 in (0x30, 0x31, 0x32, 0x33) and p1 in (0xC0, 0xD2))
        or (0xB0 <= p0 <= 0xBF)
        or (
            p0 in (0x80, 0x83)
            and (p1 in (0x3D, 0x79) or (p1 == 0x7C and p2 == 0x24))
        )
        or (p0 == 0x85 and p1 in (0xC9, 0xC0))
        or (p0 in (0xF6, 0xF7) and (p1 & 0x38) == 0x00)
        or (p0 == 0x8D and (p1 in (0x41, 0x81) or (p1 == 0x44 and p2 == 0x24)))
        or (
            p0 in (0xD9, 0xDD)
            and (((p1 & 0xC0) != 0xC0 and (p1 & 0x38) == 0x00) or p1 in (0xEE, 0xE8))
        )
        or (
            p0 == 0xFF
            and (
                p1 in (0x15, 0x25, 0x35, 0x31, 0x71, 0x21, 0x61, 0xA1)
                or (p1 == 0x74 and p2 == 0x24)
            )
        )
    ):
        return True

    return False


def is_inside_active_stream(
    mirror: bytes | bytearray | memoryview, func_start_off: int, cand_off: int
) -> bool:
    """
    Return True when cand_off falls inside the active instruction stream of func_start_off
    without crossing an unbranched RET, tail JMP, trap, or INT3 boundary.
    """
    if cand_off <= func_start_off or (cand_off - func_start_off) > 2048:
        return False

    walk = func_start_off
    max_branch = func_start_off
    last_non_nop_op = 0

    while walk < cand_off:
        op = mirror[walk]
        if op == 0xCC:
            return False

        if (
            op == 0x90
            and (walk + 1) == cand_off
            and (cand_off % 16) == 0
            and walk > func_start_off
            and mirror[walk - 1] == 0x90
            and last_non_nop_op == 0xE8
        ):
            return False

        step_len = get_instruction_length(mirror, walk)
        if step_len <= 0:
            return False

        # Candidate lies inside the immediate or displacement bytes of an active instruction.
        if walk + step_len > cand_off:
            return True

        if op != 0x90:
            last_non_nop_op = op

        if 0x70 <= op <= 0x7F and step_len == 2:
            rel8 = _i8(mirror[walk + 1])
            if rel8 > 0:
                max_branch = max(max_branch, walk + 2 + rel8)
        elif op == 0xEB and step_len == 2:
            rel8 = _i8(mirror[walk + 1])
            if rel8 > 0:
                max_branch = max(max_branch, walk + 2 + rel8)
            elif walk >= max_branch:
                return False
        elif op == 0x0F and step_len == 6 and 0x80 <= mirror[walk + 1] <= 0x8F:
            rel32 = _i32(mirror, walk + 2)
            jcc_cap = 1024 if _is_top_frame_prologue(mirror, len(mirror), cand_off) else 2048
            if 0 < rel32 <= jcc_cap:
                max_branch = max(max_branch, walk + 6 + rel32)
        elif op == 0xE9 and step_len == 5:
            rel32 = _i32(mirror, walk + 1)
            dest = walk + 5 + rel32
            if (
                0 < rel32 <= 1024
                and (dest % 16) != 0
                and not _is_top_frame_prologue(mirror, len(mirror), dest)
            ):
                max_branch = max(max_branch, dest)
            elif walk >= max_branch:
                return False
        elif op == 0xFF and step_len >= 2 and ((mirror[walk + 1] >> 3) & 7) == 4:
            if walk >= max_branch:
                return False
        elif (op == 0xCD and step_len == 2 and mirror[walk + 1] == 0x29) or (
            op == 0x0F and step_len == 2 and mirror[walk + 1] == 0x0B
        ):
            if walk >= max_branch:
                return False
        elif op in (0xC3, 0xCB) or (
            op == 0xC2
            and step_len == 3
            and mirror[walk + 2] == 0x00
            and (mirror[walk + 1] % 4) == 0
        ):
            if walk >= max_branch:
                return False

        walk += step_len

    return walk == cand_off


# Fast C-regex candidate pre-filter covering 100% of offsets where IsFunctionEntryPoint can succeed.
_ENTRY_CAND_RE = re.compile(
    b"(?:"
    b"\xf3\x0f\x1e\xfb"
    b"|\x55(?:\x8b\xec|\x89\xe5)"
    b"|\x53(?:\xe8....\x81\xc3|\x83\xec.\xe8....\x81\xc3)"
    b"|\xe8....(?:\x81[\xc0-\xc7]|\x05)"
    b"|[\xcc\x90\xc3]."
    b"|\xc2.\x00."
    b"|\xcd\\x29."
    b"|\x0f\x0b."
    b")",
    re.DOTALL,
)


def iter_candidate_entry_offsets(
    mirror: bytes, start_off: int, end_off: int, is_linux_elf: bool
) -> list[int]:
    """Return sorted candidate offsets in [start_off, end_off - 16) matching Pass 1 order."""
    limit = end_off - 16
    if limit <= start_off:
        return []

    candidates: set[int] = set()
    if start_off == 0:
        candidates.add(0)

    # All 16-byte aligned positions (covers GCC/MSVC aligned padding and ELF 0x26/0x00 boundaries).
    aligned_first = (start_off + 15) & ~15
    if aligned_first < limit:
        candidates.update(range(aligned_first, limit, 16))

    scan_from = max(0, start_off - 4)
    scan_to = min(len(mirror), end_off)
    chunk = memoryview(mirror)[scan_from:scan_to]

    for m in _ENTRY_CAND_RE.finditer(chunk):
        m_abs = scan_from + m.start()
        first_b = mirror[m_abs]
        if first_b in (0xF3, 0x55, 0x53, 0xE8):
            if start_off <= m_abs < limit:
                candidates.add(m_abs)
        if first_b in (0xCC, 0x90, 0xC3):
            nxt = m_abs + 1
            if start_off <= nxt < limit:
                candidates.add(nxt)
            nxt2 = m_abs + 2
            if nxt2 < len(mirror) and mirror[nxt] in (0xCC, 0x90, 0xC3):
                if start_off <= nxt2 < limit:
                    candidates.add(nxt2)
        if first_b == 0xC2:
            nxt = m_abs + 3
            if start_off <= nxt < limit:
                candidates.add(nxt)
        if first_b in (0xCD, 0x0F):
            nxt = m_abs + 2
            if start_off <= nxt < limit:
                candidates.add(nxt)

    # Ensure consecutive or overlapping boundary bytes are never shadowed by regex non-overlap.
    for boundary_byte in (b"\xcc", b"\x90", b"\xc3"):
        pos = mirror.find(boundary_byte, max(0, start_off - 1), limit)
        while pos >= 0:
            nxt = pos + 1
            if start_off <= nxt < limit and mirror[nxt] not in (0x00, 0xCC, 0x90, 0xE9):
                candidates.add(nxt)
            pos = mirror.find(boundary_byte, pos + 1, limit)

    pos = mirror.find(b"\xc2", max(0, start_off - 3), limit)
    while pos >= 0:
        nxt = pos + 3
        if (
            start_off <= nxt < limit
            and mirror[pos + 2] == 0x00
            and (mirror[pos + 1] % 4) == 0
        ):
            candidates.add(nxt)
        pos = mirror.find(b"\xc2", pos + 1, limit)

    for trap_seq in (b"\xcd\x29", b"\x0f\x0b"):
        pos = mirror.find(trap_seq, max(0, start_off - 2), limit)
        while pos >= 0:
            nxt = pos + 2
            if start_off <= nxt < limit and mirror[nxt] not in (0x00, 0xCC, 0x90, 0xE9):
                candidates.add(nxt)
            pos = mirror.find(trap_seq, pos + 1, limit)

    for pro_seq in (b"\xf3\x0f\x1e\xfb", b"\x55\x8b\xec", b"\x55\x89\xe5", b"\x53\xe8", b"\x53\x83\xec"):
        pos = mirror.find(pro_seq, start_off, limit)
        while pos >= 0:
            candidates.add(pos)
            pos = mirror.find(pro_seq, pos + 1, limit)

    pos = mirror.find(b"\xe8", start_off, limit)
    while pos >= 0:
        if pos + 6 < len(mirror) and (
            (mirror[pos + 5] == 0x81 and 0xC0 <= mirror[pos + 6] <= 0xC7)
            or mirror[pos + 5] == 0x05
        ):
            candidates.add(pos)
        pos = mirror.find(b"\xe8", pos + 1, limit)

    _ = is_linux_elf
    return sorted(candidates)


def verify_instruction_stream(
    mirror: bytes | bytearray | memoryview, start_off: int, target_off: int
) -> bool:
    """Exact port of ZeusFunctionManager::VerifyInstructionStream."""
    walk = start_off
    max_branch_dest = start_off

    while walk < target_off:
        op = mirror[walk]
        if op == 0xCC:
            return False

        inst_len = get_instruction_length(mirror, walk)
        if inst_len <= 0:
            return False

        if 0x70 <= op <= 0x7F and inst_len == 2:
            rel8 = _i8(mirror[walk + 1])
            if rel8 > 0:
                max_branch_dest = max(max_branch_dest, walk + 2 + rel8)
        elif op == 0xEB and inst_len == 2:
            rel8 = _i8(mirror[walk + 1])
            if rel8 > 0:
                max_branch_dest = max(max_branch_dest, walk + 2 + rel8)
            elif walk >= max_branch_dest:
                return False
        elif op == 0x0F and inst_len == 6 and 0x80 <= mirror[walk + 1] <= 0x8F:
            rel32 = _i32(mirror, walk + 2)
            if 0 < rel32 <= 16384:
                max_branch_dest = max(max_branch_dest, walk + 6 + rel32)
        elif op == 0xE9 and inst_len == 5:
            rel32 = _i32(mirror, walk + 1)
            if 0 < rel32 <= 16384:
                max_branch_dest = max(max_branch_dest, walk + 5 + rel32)
            elif walk >= max_branch_dest:
                return False
        elif op in (0xC3, 0xCB) or (
            op == 0xC2
            and inst_len == 3
            and mirror[walk + 2] == 0x00
            and (mirror[walk + 1] % 4) == 0
        ):
            if walk >= max_branch_dest:
                return False

        walk += inst_len

    return walk == target_off


# =============================================================================
# Binary Mirror, Static g_engfuncs Locator, and Function Token Analyzer
# =============================================================================


@dataclasses.dataclass(slots=True)
class RawGlobalHit:
    """Global variable access discovered inside a function body."""

    global_addr: int = 0
    inst_offset_in_func: int = 0
    trigger_offset_in_func: int = 0
    nibble_insert_pos: int = 0
    token_idx: int = 0
    access_kind: int = GlobalAccessKind.NONE
    slot_ordinal: int = 0
    within_cap: bool = True


@dataclasses.dataclass(slots=True)
class ZeusBinaryMirror:
    """Flat contiguous binary image mirror matching ZeusFunctionManager's ZeusMirror."""

    base_ea: int
    size: int
    load_bias: int
    memory: bytes
    exec_ranges: list[tuple[int, int]]
    data_ranges: list[tuple[int, int]]
    is_linux_elf: bool = False
    engfuncs_base: int = 0
    export_rvas: list[int] = dataclasses.field(default_factory=list)
    elf_func_offsets: list[int] = dataclasses.field(default_factory=list)
    symbols: dict[str, int] = dataclasses.field(default_factory=dict)
    # Sigil v3 metadata (identical in IDA, standalone files, and the Zeus runtime).
    # code_ranges: executable *sections* (.text/.plt/.init), narrower than PT_LOAD R-X segments.
    code_ranges: list[tuple[int, int]] = dataclasses.field(default_factory=list)
    # Offsets of 32-bit absolute relocations / fixups (exact address-vs-constant classification).
    reloc_offsets: frozenset[int] = dataclasses.field(default_factory=frozenset)
    # Import slot offset (ELF GOT / PE IAT) -> imported symbol name.
    import_slots: dict[int, str] = dataclasses.field(default_factory=dict)
    # Operand offset of a relocation against an undefined symbol (ELF TEXTREL R_386_PC32 / R_386_32) -> name.
    import_refs: dict[int, str] = dataclasses.field(default_factory=dict)
    # Absolute address outside the image -> imported symbol name (IDA 'extern' segment).
    extern_names: dict[int, str] = dataclasses.field(default_factory=dict)
    # Live address of the ELF .got.plt (_GLOBAL_OFFSET_TABLE_) used by PIC PLT stubs.
    got_base: int = 0
    _entry_offsets: typing.Optional[list[int]] = dataclasses.field(
        default=None, init=False, repr=False
    )
    _callee_fp_cache: dict[int, int] = dataclasses.field(
        default_factory=dict, init=False, repr=False
    )

    def is_exec_offset(self, off: int) -> bool:
        for start, end in self.exec_ranges:
            if start <= off < end:
                return True
        return False

    def is_code_offset(self, off: int) -> bool:
        """True when off lies in an executable section (falls back to executable segments)."""
        for start, end in (self.code_ranges or self.exec_ranges):
            if start <= off < end:
                return True
        return False

    def imm_is_address(self, imm: int, imm_off: int) -> bool:
        """
        Classify a 32-bit immediate as an image address or a plain constant.

        Uses relocation/fixup knowledge when available (exact, independent of the load base,
        which matters for IDA databases of ELF objects loaded at base 0), else a range check.
        """
        if self.reloc_offsets:
            return imm_off in self.reloc_offsets
        return imm != 0 and self.base_ea <= imm < self.base_ea + self.size

    def is_exec_indexable_offset(self, off: int) -> bool:
        for start, end in (self.code_ranges or self.exec_ranges):
            if start <= off and (off + 16) < end:
                return True
        return False

    def is_data_offset(self, off: int) -> bool:
        for start, end in self.data_ranges:
            if start <= off < end:
                return True
        return False

    def resolve_thunk_ea(self, ea: int) -> int:
        """Exact port of ZeusFunctionManager::ResolveThunk (up to 8 E9 hops)."""
        cur = ea
        base = self.base_ea
        limit = base + self.size
        mem = self.memory

        for _ in range(8):
            if cur < base or (cur + 5) > limit:
                break
            rel_off = cur - base
            if mem[rel_off] != 0xE9:
                break
            rel = _i32(mem, rel_off + 1)
            nxt = cur + 5 + rel
            if nxt < base or (nxt + 5) > limit or nxt == cur:
                break
            cur = nxt

        return cur

    def resolve_thunk_index_off(self, start_off: int) -> tuple[int, int]:
        """Exact port of FindAllSigils ResolveThunkSafe."""
        cur_off = start_off
        mem = self.memory
        for _ in range(8):
            if not self.is_exec_indexable_offset(cur_off) or mem[cur_off] != 0xE9:
                break
            rel = _i32(mem, cur_off + 1)
            next_off = cur_off + 5 + rel
            if next_off < 0 or next_off == cur_off:
                break
            if not self.is_exec_indexable_offset(next_off):
                break
            cur_off = next_off
        return self.base_ea + cur_off, cur_off

    def _get_entry_offsets(self) -> list[int]:
        if self._entry_offsets is None:
            mem = self.memory
            sz = self.size
            filtered: list[int] = []
            last_acc = -1
            for off in iter_candidate_entry_offsets(mem, 0, sz, self.is_linux_elf):
                if is_function_entry_point(mem, sz, off):
                    if last_acc >= 0 and is_inside_active_stream(mem, last_acc, off):
                        continue
                    last_acc = off
                    filtered.append(off)
            self._entry_offsets = filtered
        return self._entry_offsets

    def backtrack_to_function_start_ea(self, match_off: int) -> int:
        """Exact port of ZeusFunctionManager::BacktrackToFunctionStart."""
        min_off = (match_off - 16384) if match_off > 16384 else 0
        mem = self.memory
        entries = self._get_entry_offsets()
        idx = bisect.bisect_left(entries, match_off) - 1

        while idx >= 0:
            cand = entries[idx]
            if cand < min_off:
                break
            if verify_instruction_stream(mem, cand, match_off):
                return self.resolve_thunk_ea(self.base_ea + cand)
            idx -= 1

        return self.base_ea + match_off

    def resolve_smart_signature(
        self, matched_ea: int, wildcards: typing.Sequence[bool]
    ) -> int:
        """Exact port of ZeusFunctionManager::ResolveSmartSignature."""
        base = self.base_ea
        sz = self.size
        if matched_ea < base or matched_ea >= base + sz:
            return matched_ea

        match_off = matched_ea - base
        mem = self.memory
        sig_len = len(wildcards)

        if is_function_entry_point(mem, sz, match_off):
            return self.resolve_thunk_ea(matched_ea)

        inst_off = 0
        while inst_off < sig_len and (match_off + inst_off) < sz:
            cur_abs = match_off + inst_off
            inst_len = get_instruction_length(mem, cur_abs)
            if inst_len <= 0:
                inst_len = 1

            op = mem[cur_abs]
            if (
                inst_off == 0
                and op in (0xE8, 0xE9)
                and not wildcards[0]
                and (match_off + 5) <= sz
            ):
                rel = _i32(mem, match_off + 1)
                target_off = match_off + 5 + rel
                if 0 <= target_off and target_off + 4 <= sz:
                    is_pc_thunk = (
                        op == 0xE8
                        and mem[target_off] == 0x8B
                        and (mem[target_off + 1] & 0xC7) == 0x04
                        and mem[target_off + 2] == 0x24
                        and mem[target_off + 3] == 0xC3
                    )
                    if not is_pc_thunk:
                        return self.resolve_thunk_ea(base + target_off)

            if (
                inst_off == 0
                and inst_len >= 5
                and (inst_off + inst_len) <= sig_len
            ):
                op_idx = inst_off + inst_len - 4
                if (
                    wildcards[op_idx]
                    and wildcards[op_idx + 1]
                    and wildcards[op_idx + 2]
                    and wildcards[op_idx + 3]
                ):
                    cand_addr = _u32(mem, match_off + op_idx)
                    if base <= cand_addr < base + sz:
                        cand_off = cand_addr - base
                        if self.is_exec_offset(cand_off) and is_function_entry_point(
                            mem, sz, cand_off
                        ):
                            return self.resolve_thunk_ea(cand_addr)
                        is_indirect_cf = (
                            op == 0xFF
                            and inst_len >= 6
                            and ((mem[match_off + 1] >> 3) & 7) in (2, 4)
                        )
                        if is_indirect_cf and cand_off + 4 <= sz:
                            deref = _u32(mem, cand_off)
                            if (
                                base <= deref < base + sz
                                and self.is_exec_offset(deref - base)
                                and is_function_entry_point(mem, sz, deref - base)
                            ):
                                return self.resolve_thunk_ea(deref)

            inst_off += inst_len

        return self.backtrack_to_function_start_ea(match_off)


_FP_MODRM2_OPS: frozenset[int] = frozenset(
    (
        *range(0x88, 0x90),
        0xC0,
        0xC1,
        *range(0xD0, 0xD4),
        0xF6,
        0xF7,
        0xFE,
        0xFF,
        *range(0x80, 0x86),
        0x8A,
        0x8B,
        *range(0x38, 0x3C),
        *range(0x00, 0x04),
        *range(0x08, 0x0C),
        *range(0x20, 0x24),
        *range(0x28, 0x2C),
        0x69,
        0x6B,
        0xC6,
        0xC7,
    )
)


def compute_callee_fingerprint(
    mirror: ZeusBinaryMirror, callee_off: int, depth: int = 2
) -> int:
    """Exact port of ComputeCalleeFingerprint in ZeusFunctionManager.cpp."""
    if not mirror.memory or depth <= 0:
        return 0

    cache_key = (callee_off << 2) | (depth & 3)
    cached = mirror._callee_fp_cache.get(cache_key)
    if cached is not None:
        return cached

    mem = mirror.memory
    lib_size = mirror.size
    live_base = mirror.base_ea
    eng_base = mirror.engfuncs_base
    eng_end = eng_base + SIZEOF_ENGINEFUNCS_T if eng_base else 0

    cur = callee_off
    for _ in range(3):
        if 0 <= cur and cur + 5 <= lib_size and mem[cur] == 0xE9:
            rel = _i32(mem, cur + 1)
            nxt = cur + 5 + rel
            if 0 <= nxt and nxt + 6 < lib_size and nxt != cur:
                cur = nxt
                continue
        break

    if (
        0 <= cur
        and cur + 4 <= lib_size
        and mem[cur] == 0xF3
        and mem[cur + 1] == 0x0F
        and mem[cur + 2] == 0x1E
        and mem[cur + 3] == 0xFB
    ):
        cur += 4

    if cur < 0 or cur + 6 >= lib_size or is_elf_plt_stub(mem, cur, lib_size):
        mirror._callee_fp_cache[cache_key] = 0
        return 0

    mirror._callee_fp_cache[cache_key] = 1  # cycle guard
    u_hash = 2166136261
    features = 0

    def mix_fp(val: int) -> None:
        nonlocal u_hash, features
        u_hash = ((u_hash ^ (val & 0xFFFFFFFF)) * 16777619) & 0xFFFFFFFF
        features += 1

    def classify_fp_addr(addr: int) -> typing.Optional[int]:
        if eng_base and eng_base <= addr < eng_end:
            return 0x200 | ((addr - eng_base) // 4)
        if live_base <= addr < live_base + lib_size:
            str_off = addr - live_base
            s_len = 0
            s_hash = 2166136261
            while str_off + s_len < lib_size and s_len < 64:
                ch = mem[str_off + s_len]
                if ch == 0:
                    break
                if ch < 0x20 or ch > 0x7E:
                    s_len = 0
                    break
                s_hash = ((s_hash ^ ch) * 16777619) & 0xFFFFFFFF
                s_len += 1
            if s_len >= 3:
                return 0x700 | ((s_hash ^ (s_hash >> 8) ^ (s_hash >> 16)) & 0xFF)
            return 0  # Intra-module non-string address: omit relocated VA
        return None

    sub_pic = [0] * 8
    skip_add = -1
    walk = cur
    max_br = cur

    for _ in range(36):
        if walk + 16 >= lib_size:
            break
        if mem[walk] == 0xCC:
            break
        ilen = get_instruction_length(mem, walk)
        if ilen <= 0 or walk + ilen > lib_size:
            break
        if walk == skip_add:
            skip_add = -1
            walk += ilen
            continue

        p = 0
        op16 = False
        seg_fs = False
        while p < ilen and _IS_PREFIX[mem[walk + p]]:
            pfx = mem[walk + p]
            if pfx == 0x66:
                op16 = True
            elif pfx in (0x64, 0x65):
                seg_fs = True
            p += 1

        if seg_fs:
            walk += ilen
            continue

        two = False
        op = mem[walk + p]
        p += 1
        if op == 0x0F and p < ilen:
            two = True
            op = mem[walk + p]
            p += 1

        if not two and op == 0xE8 and ilen == 5:
            rel = _i32(mem, walk + p)
            thk = walk + 5 + rel
            thk_reg = -1
            look = walk + 5
            if (
                rel == 0
                and walk + 6 <= lib_size
                and 0x58 <= mem[walk + 5] <= 0x5F
                and mem[walk + 5] != 0x5C
            ):
                thk_reg = mem[walk + 5] - 0x58
                look = walk + 6
            elif (
                rel != 0
                and 0 <= thk
                and thk + 4 <= lib_size
                and mem[thk] == 0x8B
                and (mem[thk + 1] & 0xC7) == 0x04
                and mem[thk + 2] == 0x24
                and mem[thk + 3] == 0xC3
            ):
                thk_reg = (mem[thk + 1] >> 3) & 7

            if (
                thk_reg >= 0
                and look + 6 <= lib_size
                and mem[look] == 0x81
                and mem[look + 1] == (0xC0 + thk_reg)
            ):
                u_add = _u32(mem, look + 2)
                sub_pic[thk_reg] = (live_base + walk + 5 + u_add) & 0xFFFFFFFF
                skip_add = look
                walk += 5
                continue

        if not two and 0x70 <= op <= 0x7F and ilen == 2:
            r8 = _i8(mem[walk + 1])
            if r8 > 0:
                max_br = max(max_br, walk + 2 + r8)
            mix_fp(0x400 | (op & 0x0F))
        elif two and 0x80 <= op <= 0x8F and ilen == 6:
            r32 = _i32(mem, walk + 2)
            if 0 < r32 <= 8192:
                max_br = max(max_br, walk + 6 + r32)
            mix_fp(0x400 | (op & 0x0F))
        elif not two and op == 0xE8 and ilen == 5:
            rel = _i32(mem, walk + p)
            if rel != 0:
                sub_dest = walk + 5 + rel
                if (
                    0 <= sub_dest
                    and sub_dest + 6 <= lib_size
                    and mem[sub_dest] == 0xFF
                    and mem[sub_dest + 1] == 0xA3
                    and sub_pic[3] != 0
                ):
                    plt_disp = _i32(mem, sub_dest + 2)
                    got_slot = (sub_pic[3] + plt_disp) & 0xFFFFFFFF
                    if got_slot >= live_base and (got_slot - live_base) + 4 <= lib_size:
                        plt_target = _u32(mem, got_slot - live_base)
                        if (
                            plt_target >= live_base
                            and (plt_target - live_base) + 16 < lib_size
                        ):
                            sub_dest = plt_target - live_base
                sub_fp = (
                    compute_callee_fingerprint(mirror, sub_dest, depth - 1)
                    if (depth > 1 and 0 <= sub_dest < lib_size)
                    else 0
                )
                mix_fp(0x1000 | sub_fp)
        elif not two and op == 0xE9 and ilen == 5:
            rel = _i32(mem, walk + p)
            if rel < -512 or rel > 1024:
                sub_dest = walk + 5 + rel
                sub_fp = (
                    compute_callee_fingerprint(mirror, sub_dest, depth - 1)
                    if (depth > 1 and 0 <= sub_dest < lib_size)
                    else 0
                )
                mix_fp(0x1100 | sub_fp)
                if walk >= max_br:
                    break
            elif rel > 0:
                max_br = max(max_br, walk + 5 + rel)
        elif not two and op == 0xEB and ilen == 2:
            r8 = _i8(mem[walk + 1])
            if r8 > 0:
                max_br = max(max_br, walk + 2 + r8)
        elif not two and 0xD8 <= op <= 0xDF and p < ilen:
            mix_fp(0x600 | ((op - 0xD8) << 3) | ((mem[walk + p] >> 3) & 7))
        elif not two and op == 0x6A and ilen == 2:
            mix_fp(0x800 | mem[walk + 1])
        elif (
            not two
            and not op16
            and (op == 0x68 or 0xB8 <= op <= 0xBF or op in (0x3D, 0xA9))
            and ilen >= 5
        ):
            imm = _u32(mem, walk + ilen - 4)
            addr_code = (
                classify_fp_addr(imm)
                if mirror.imm_is_address(imm, walk + ilen - 4)
                else None
            )
            if addr_code is not None:
                if addr_code != 0:
                    mix_fp(addr_code)
            else:
                mix_fp(0x800 | ((imm ^ (imm >> 8) ^ (imm >> 16) ^ (imm >> 24)) & 0xFF))
        elif not two and op in (0xC2, 0xC3, 0xCB):
            ret_s = (_u16(mem, walk + p) // 4) if (op == 0xC2 and ilen == 3) else 0
            mix_fp(0x900 | (ret_s & 0x0F))
            if walk >= max_br:
                break
        elif p < ilen:
            has_mod = (op in _FP_MODRM2_OPS) if not two else _ANALYZE_MODRM2[op]
            if has_mod:
                modrm = mem[walk + p]
                m_val = (modrm >> 6) & 3
                r_val = (modrm >> 3) & 7
                b_val = modrm & 7

                if m_val == 0 and b_val == 5 and (p + 5) <= ilen:
                    addr_code = classify_fp_addr(_u32(mem, walk + p + 1))
                    if addr_code:
                        mix_fp(addr_code)
                elif m_val in (1, 2) and b_val != 4 and sub_pic[b_val] != 0:
                    p_disp = (
                        _i8(mem[walk + p + 1])
                        if m_val == 1
                        else _i32(mem, walk + p + 1)
                    )
                    addr_code = classify_fp_addr((sub_pic[b_val] + p_disp) & 0xFFFFFFFF)
                    if addr_code:
                        mix_fp(addr_code)
                elif (
                    m_val in (1, 2)
                    and b_val not in (4, 5)
                    and not (not two and op == 0xFF and r_val in (2, 4))
                ):
                    disp = (
                        _i8(mem[walk + p + 1])
                        if m_val == 1
                        else _i32(mem, walk + p + 1)
                    )
                    if disp != 0 and -4096 <= disp <= 4096:
                        mix_fp(0x3000 | (disp & 0xFFF))

                if (
                    not two
                    and op == 0xFF
                    and r_val in (2, 4)
                    and m_val in (0, 1, 2)
                    and b_val != 4
                    and not (m_val == 0 and b_val == 5)
                    and sub_pic[b_val] == 0
                ):
                    disp = (
                        0
                        if m_val == 0
                        else (
                            _i8(mem[walk + p + 1])
                            if m_val == 1
                            else _i32(mem, walk + p + 1)
                        )
                    )
                    if 0 <= disp < 1024 and (disp % 4) == 0:
                        mix_fp(0x380 | (disp // 4))
                elif (
                    not two
                    and op in (0x80, 0x82, 0x83, 0xC6)
                    and not (m_val == 3 and b_val == 4)
                    and ilen >= 3
                ):
                    mix_fp(0x880 | (r_val << 8) | mem[walk + ilen - 1])
                elif (
                    not two
                    and op in (0x81, 0xC7)
                    and not (m_val == 3 and b_val == 4)
                    and not op16
                    and ilen >= 6
                ):
                    imm = _u32(mem, walk + ilen - 4)
                    if not mirror.imm_is_address(imm, walk + ilen - 4):
                        mix_fp(
                            0x890
                            | ((imm ^ (imm >> 8) ^ (imm >> 16) ^ (imm >> 24)) & 0xFF)
                        )

        walk += ilen

    folded = 0
    if features > 0:
        folded = (u_hash ^ (u_hash >> 8) ^ (u_hash >> 16) ^ (u_hash >> 24)) & 0xFF
        if folded == 0:
            folded = 1

    mirror._callee_fp_cache[cache_key] = folded
    return folded


def analyze_mirror_function(
    mirror: ZeusBinaryMirror,
    func_start_off: int,
    emit_start_off: int,
    collect_globals: bool = False,
    out_inst_offsets: typing.Optional[list[int]] = None,
) -> tuple[list[int], list[int], int, list[RawGlobalHit]]:
    """
    Exact port of AnalyzeMirrorFunction in ZeusFunctionManager.cpp (Semantic Sigil v2).

    Returns (default_nibbles, full_tokens, capped_token_count, raw_globals).
    """
    out_nibbles: list[int] = []
    full_tokens: list[int] = []
    out_globals: list[RawGlobalHit] = []
    if out_inst_offsets is not None:
        out_inst_offsets.clear()

    mem = mirror.memory
    lib_size = mirror.size
    if not mem or func_start_off + 6 >= lib_size or emit_start_off + 6 >= lib_size:
        return out_nibbles, full_tokens, 0, out_globals

    live_base = mirror.base_ea
    engfuncs_base = mirror.engfuncs_base
    engfuncs_end = engfuncs_base + SIZEOF_ENGINEFUNCS_T if engfuncs_base else 0

    if (
        emit_start_off == func_start_off
        and func_start_off + 5 <= lib_size
        and mem[func_start_off] == 0xE9
    ):
        thunk_rel = _i32(mem, func_start_off + 1)
        thunk_dest = func_start_off + 5 + thunk_rel
        if 0 <= thunk_dest and thunk_dest + 16 < lib_size:
            func_start_off = thunk_dest
            emit_start_off = func_start_off

    if emit_start_off < func_start_off:
        func_start_off = emit_start_off

    if mem[emit_start_off] in (0x90, 0xCC):
        return out_nibbles, full_tokens, 0, out_globals

    exec_ranges = mirror.exec_ranges
    data_ranges = mirror.data_ranges

    def is_exec_off(off: int) -> bool:
        for s_off, e_off in exec_ranges:
            if s_off <= off < e_off:
                return True
        return False

    def is_ascii_string_at(off: int) -> bool:
        u_len = 0
        while off + u_len < lib_size and u_len < 96:
            c = mem[off + u_len]
            if c == 0:
                return u_len >= 3
            if c < 0x20 or c > 0x7E:
                return False
            u_len += 1
        return False

    def is_global_data_address(addr: int) -> bool:
        if addr < live_base or (addr - live_base) + 4 > lib_size:
            return False
        off = addr - live_base
        if is_exec_off(off):
            return False
        if engfuncs_base and engfuncs_base <= addr < engfuncs_end:
            return False
        if data_ranges:
            in_data = False
            for s_off, e_off in data_ranges:
                if s_off <= off < e_off:
                    in_data = True
                    break
            if not in_data:
                return False
        elif off < 0x400:
            return False

        if is_ascii_string_at(off):
            return False

        if off + 12 <= lib_size:
            p0 = _u32(mem, off)
            p1 = _u32(mem, off + 4)
            p2 = _u32(mem, off + 8)
            if (
                live_base <= p0 < live_base + lib_size
                and is_exec_off(p0 - live_base)
                and live_base <= p1 < live_base + lib_size
                and is_exec_off(p1 - live_base)
                and live_base <= p2 < live_base + lib_size
                and is_exec_off(p2 - live_base)
            ):
                return False

        return True

    def detect_pic_thunk_call(
        call_abs_off: int, pic_regs: list[int]
    ) -> typing.Optional[int]:
        if call_abs_off + 5 > lib_size or mem[call_abs_off] != 0xE8:
            return None

        rel = _i32(mem, call_abs_off + 1)
        thunk_reg = -1
        search_start = call_abs_off + 5
        ret_ip = (live_base + call_abs_off + 5) & 0xFFFFFFFF

        if rel == 0:
            if call_abs_off + 6 <= lib_size and 0x58 <= mem[call_abs_off + 5] <= 0x5F:
                pop_reg = mem[call_abs_off + 5] - 0x58
                if pop_reg != 4:
                    thunk_reg = pop_reg
                    search_start = call_abs_off + 6
        else:
            callee = call_abs_off + 5 + rel
            if (
                0 <= callee
                and callee + 4 <= lib_size
                and mem[callee] == 0x8B
                and (mem[callee + 1] & 0xC7) == 0x04
                and mem[callee + 2] == 0x24
                and mem[callee + 3] == 0xC3
            ):
                thunk_reg = (mem[callee + 1] >> 3) & 7

        if thunk_reg < 0:
            return None

        look = search_start
        for _ in range(4):
            if look + 6 > lib_size:
                break
            if mem[look] in (0xCC, 0xC3, 0xC2):
                break
            look_len = get_instruction_length(mem, look)
            if look_len <= 0:
                break
            if (
                look_len == 6
                and mem[look] == 0x81
                and mem[look + 1] == (0xC0 + thunk_reg)
            ):
                got_add = _u32(mem, look + 2)
                pic_regs[thunk_reg] = (ret_ip + got_add) & 0xFFFFFFFF
                return look
            if thunk_reg == 0 and look_len == 5 and mem[look] == 0x05:
                got_add = _u32(mem, look + 1)
                pic_regs[0] = (ret_ip + got_add) & 0xFFFFFFFF
                return look
            look += look_len

        return None

    def is_reg_dereferenced_ahead(
        start_look: int, limit_look: int, target_reg: int
    ) -> bool:
        look = start_look
        for _ in range(32):
            if look >= limit_look or look + 2 > lib_size:
                break
            first = mem[look]
            if first in (0xCC, 0xC3, 0xC2, 0xCB):
                break
            sub_len = get_instruction_length(mem, look)
            if sub_len <= 0:
                break
            if first == 0xE8 and target_reg < 3:
                return False

            pos = 0
            while pos < sub_len and _IS_PREFIX[mem[look + pos]]:
                pos += 1

            two = False
            look_op = mem[look + pos]
            pos += 1
            if look_op == 0x0F and pos < sub_len:
                two = True
                look_op = mem[look + pos]
                pos += 1

            if not two and look_op in _DEREF_LOOK_OPS and pos < sub_len:
                modrm = mem[look + pos]
                m_val = (modrm >> 6) & 3
                r_val = (modrm >> 3) & 7
                b_val = modrm & 7
                if m_val == 0 and b_val == target_reg:
                    return True
                if (
                    m_val == 0
                    and b_val == 4
                    and (pos + 1) < sub_len
                    and (mem[look + pos + 1] & 7) == target_reg
                ):
                    return True
                if look_op == 0xFF and r_val == 2 and target_reg < 3:
                    return False
                if look_op in (0x8A, 0x8B) and r_val == target_reg:
                    return False
            elif not two and (
                (0xB8 <= look_op <= 0xBF and (look_op - 0xB8) == target_reg)
                or (0x58 <= look_op <= 0x5F and (look_op - 0x58) == target_reg)
            ):
                return False

            look += sub_len

        return False

    max_sigil_tokens = 512
    default_cap_nibbles = 42
    capped_token_count = 0
    frozen_nibbles = False

    def emit_token1(tag: int, can_emit: bool, rel_inst_off: int) -> None:
        nonlocal capped_token_count, frozen_nibbles
        if not can_emit or len(full_tokens) >= max_sigil_tokens:
            return
        full_tokens.append(tag << 8)
        if out_inst_offsets is not None:
            out_inst_offsets.append(rel_inst_off)
        if not frozen_nibbles:
            out_nibbles.append(tag)
            capped_token_count += 1
            if len(out_nibbles) >= default_cap_nibbles:
                frozen_nibbles = True

    def emit_token2(tag: int, nib_val: int, can_emit: bool, rel_inst_off: int) -> None:
        nonlocal capped_token_count, frozen_nibbles
        if not can_emit or len(full_tokens) >= max_sigil_tokens:
            return
        full_tokens.append((tag << 8) | (nib_val & 0x0F))
        if out_inst_offsets is not None:
            out_inst_offsets.append(rel_inst_off)
        if not frozen_nibbles:
            out_nibbles.append(tag)
            out_nibbles.append(nib_val & 0x0F)
            capped_token_count += 1
            if len(out_nibbles) >= default_cap_nibbles:
                frozen_nibbles = True

    def emit_token3(tag: int, byte_val: int, can_emit: bool, rel_inst_off: int) -> None:
        nonlocal capped_token_count, frozen_nibbles
        if not can_emit or len(full_tokens) >= max_sigil_tokens:
            return
        b_masked = byte_val & 0xFF
        full_tokens.append((tag << 8) | b_masked)
        if out_inst_offsets is not None:
            out_inst_offsets.append(rel_inst_off)
        if not frozen_nibbles:
            out_nibbles.append(tag)
            out_nibbles.append(b_masked & 0x0F)
            out_nibbles.append((b_masked >> 4) & 0x0F)
            capped_token_count += 1
            if len(out_nibbles) >= default_cap_nibbles:
                frozen_nibbles = True

    def emit_struct_offset(
        disp: int, is_write_or_lea: bool, can_emit: bool, rel_inst_off: int
    ) -> None:
        if disp == 0 or disp < -4096 or disp > 4096:
            return
        enc7 = (
            ((disp >> 2) & 0x7F)
            if (0 < disp < 512 and (disp & 3) == 0)
            else ((disp ^ (disp >> 6)) & 0x7F)
        )
        emit_token3(13, enc7 | (0x80 if is_write_or_lea else 0), can_emit, rel_inst_off)

    def try_push_api_or_string(
        addr: int, allow_float_const: bool, can_emit: bool, rel_inst_off: int
    ) -> bool:
        if addr < live_base or addr >= live_base + lib_size:
            return False
        if engfuncs_base and engfuncs_base <= addr < engfuncs_end:
            emit_token3(2, (addr - engfuncs_base) // 4, can_emit, rel_inst_off)
            return True

        off = addr - live_base
        str_len = 0
        u_hash = 2166136261
        while off + str_len < lib_size and str_len < 96:
            c = mem[off + str_len]
            if c == 0:
                break
            if c < 0x20 or c > 0x7E:
                str_len = 0
                break
            u_hash = ((u_hash ^ c) * 16777619) & 0xFFFFFFFF
            str_len += 1

        if str_len >= 3:
            folded = (u_hash ^ (u_hash >> 8) ^ (u_hash >> 16)) & 0xFF
            emit_token3(7, folded, can_emit, rel_inst_off)
            return True

        if allow_float_const and off + 4 <= lib_size:
            bits = _u32(mem, off)
            exp = (bits >> 23) & 0xFF
            if bits not in (0x00000000, 0x80000000) and 107 <= exp <= 147:
                const_hash = ((bits >> 16) ^ (bits >> 24) ^ bits) & 0xFF
                emit_token3(8, const_hash, can_emit, rel_inst_off)
                return True

        return False

    def push_const32_hash(u_const: int, can_emit: bool, rel_inst_off: int) -> None:
        const_hash = (
            u_const ^ (u_const >> 8) ^ (u_const >> 16) ^ (u_const >> 24)
        ) & 0xFF
        emit_token3(8, const_hash, can_emit, rel_inst_off)

    max_end_off = func_start_off + 16384
    if lib_size <= 16 or max_end_off > (lib_size - 15):
        max_end_off = (lib_size - 15) if lib_size > 15 else 0

    last_hit_token_idx = -1
    cur_slot_ordinal = 0

    def record_global_access(
        addr: int, abs_inst_off: int, abs_trigger_off: int, kind: int, can_emit: bool
    ) -> None:
        nonlocal last_hit_token_idx, cur_slot_ordinal
        if not collect_globals or not can_emit or not is_global_data_address(addr):
            return

        tok_idx = len(full_tokens)
        if tok_idx == last_hit_token_idx:
            cur_slot_ordinal += 1
        else:
            last_hit_token_idx = tok_idx
            cur_slot_ordinal = 0

        out_globals.append(
            RawGlobalHit(
                global_addr=addr,
                inst_offset_in_func=abs_inst_off - func_start_off,
                trigger_offset_in_func=abs_trigger_off - func_start_off,
                nibble_insert_pos=len(out_nibbles),
                token_idx=tok_idx,
                access_kind=kind,
                slot_ordinal=min(cur_slot_ordinal, 15),
                within_cap=not frozen_nibbles,
            )
        )

    pic_regs = [0] * 8
    reg_engfuncs = [0] * 8
    reg_global_ptr = [0] * 8
    skip_pic_add_off = -1

    cur_off = func_start_off
    max_branch_dest = func_start_off
    last_call_abs_off = func_start_off
    eax_holds_call_ret = False
    reg_copy_of_ret = -1
    in_float_block = False

    while cur_off < max_end_off and len(full_tokens) < max_sigil_tokens:
        if mem[cur_off] == 0xCC:
            break

        inst_len = get_instruction_length(mem, cur_off)
        if inst_len <= 0 or cur_off + inst_len > lib_size:
            break

        if cur_off == skip_pic_add_off:
            skip_pic_add_off = -1
            cur_off += inst_len
            continue

        can_emit = cur_off >= emit_start_off
        rel_inst_off = min(cur_off - func_start_off, 0xFFFF)
        op_pos = 0
        op16 = False
        addr16 = False
        seg_fs = False

        while op_pos < inst_len and _IS_PREFIX[mem[cur_off + op_pos]]:
            pfx = mem[cur_off + op_pos]
            if pfx == 0x66:
                op16 = True
            elif pfx == 0x67:
                addr16 = True
            elif pfx in (0x64, 0x65):
                seg_fs = True
            op_pos += 1

        if seg_fs:
            cur_off += inst_len
            continue

        two_byte = False
        three_byte = False
        op = mem[cur_off + op_pos]
        op_pos += 1
        if op == 0x0F and op_pos < inst_len:
            two_byte = True
            op = mem[cur_off + op_pos]
            op_pos += 1
            if op in (0x38, 0x3A) and op_pos < inst_len:
                three_byte = True
                op = mem[cur_off + op_pos]
                op_pos += 1

        # 1. Linux GCC/Clang -fPIC PC-thunk detection.
        if not two_byte and op == 0xE8 and inst_len == 5:
            found_add_off = detect_pic_thunk_call(cur_off, pic_regs)
            if found_add_off is not None:
                if found_add_off == cur_off + 5:
                    add_len = get_instruction_length(mem, found_add_off)
                    cur_off = found_add_off + (add_len if add_len > 0 else 6)
                else:
                    skip_pic_add_off = found_add_off
                    cur_off += 5
                continue

        # 2. Floating-point / SSE block.
        is_float_op = (not two_byte and 0xD8 <= op <= 0xDF) or (
            two_byte
            and not three_byte
            and (
                0x10 <= op <= 0x17
                or 0x28 <= op <= 0x2F
                or 0x51 <= op <= 0x5F
                or op in (0x6E, 0x7E, 0xD6)
            )
        )
        if is_float_op:
            if not in_float_block:
                emit_token1(6, can_emit, rel_inst_off)
                in_float_block = True

            if not addr16 and op_pos < inst_len:
                fp_modrm = mem[cur_off + op_pos]
                fp_mod = (fp_modrm >> 6) & 3
                fp_reg = (fp_modrm >> 3) & 7
                fp_rm = fp_modrm & 7

                if not two_byte:
                    if op in (0xD8, 0xDC):
                        fp_cls = (
                            0
                            if fp_reg == 0
                            else 1
                            if fp_reg in (4, 5)
                            else 2
                            if fp_reg == 1
                            else 3
                            if fp_reg in (6, 7)
                            else 4
                        )
                        emit_token2(14, fp_cls, can_emit, rel_inst_off)
                    elif op == 0xD9 and fp_mod == 3 and fp_modrm >= 0xE0:
                        emit_token2(14, 5, can_emit, rel_inst_off)
                    elif op in (0xDA, 0xDB, 0xDE, 0xDF):
                        emit_token2(14, 6, can_emit, rel_inst_off)
                else:
                    if op == 0x58:
                        emit_token2(14, 0, can_emit, rel_inst_off)
                    elif op == 0x5C:
                        emit_token2(14, 1, can_emit, rel_inst_off)
                    elif op == 0x59:
                        emit_token2(14, 2, can_emit, rel_inst_off)
                    elif op == 0x5E:
                        emit_token2(14, 3, can_emit, rel_inst_off)
                    elif op in (0x2E, 0x2F):
                        emit_token2(14, 4, can_emit, rel_inst_off)
                    elif op in (0x2A, 0x2C, 0x2D, 0x5B, 0x6E, 0x7E, 0xD6):
                        emit_token2(14, 6, can_emit, rel_inst_off)

                is_fp_store = (
                    not two_byte
                    and op in (0xD9, 0xDD, 0xDB, 0xDF)
                    and fp_reg in (2, 3)
                ) or (
                    two_byte
                    and op in (0x11, 0x13, 0x15, 0x17, 0x29, 0x2B, 0x7E, 0xD6)
                )

                fp_addr = 0
                if fp_mod == 0 and fp_rm == 5 and op_pos + 5 <= inst_len:
                    fp_addr = _u32(mem, cur_off + op_pos + 1)
                elif fp_mod in (1, 2) and fp_rm != 4 and pic_regs[fp_rm] != 0:
                    pic_disp = (
                        _i8(mem[cur_off + op_pos + 1])
                        if fp_mod == 1
                        else _i32(mem, cur_off + op_pos + 1)
                    )
                    fp_addr = (pic_regs[fp_rm] + pic_disp) & 0xFFFFFFFF
                elif fp_mod == 0 and fp_rm not in (4, 5) and reg_global_ptr[fp_rm] != 0:
                    fp_addr = reg_global_ptr[fp_rm] & 0xFFFFFFFF

                if fp_addr != 0:
                    if is_global_data_address(fp_addr):
                        record_global_access(
                            fp_addr,
                            cur_off,
                            cur_off,
                            GlobalAccessKind.WRITE
                            if is_fp_store
                            else GlobalAccessKind.READ,
                            can_emit,
                        )
                    else:
                        try_push_api_or_string(fp_addr, True, can_emit, rel_inst_off)
                elif fp_mod in (1, 2):
                    fp_disp: typing.Optional[int] = None
                    if fp_rm not in (4, 5) and pic_regs[fp_rm] == 0:
                        fp_disp = (
                            _i8(mem[cur_off + op_pos + 1])
                            if fp_mod == 1
                            else _i32(mem, cur_off + op_pos + 1)
                        )
                    elif (
                        fp_rm == 4
                        and (op_pos + 2 + (1 if fp_mod == 1 else 4)) <= inst_len
                    ):
                        sib_base = mem[cur_off + op_pos + 1] & 7
                        if sib_base not in (4, 5) and pic_regs[sib_base] == 0:
                            fp_disp = (
                                _i8(mem[cur_off + op_pos + 2])
                                if fp_mod == 1
                                else _i32(mem, cur_off + op_pos + 2)
                            )
                    if fp_disp is not None:
                        emit_struct_offset(fp_disp, is_fp_store, can_emit, rel_inst_off)

            cur_off += inst_len
            continue

        in_float_block = False

        # 3. Direct E8 Call -> 2-hop callee structural fingerprint (Tag 12 or Tag 1).
        if not two_byte and op == 0xE8 and inst_len == 5:
            rel = _i32(mem, cur_off + op_pos)
            if rel != 0:
                callee_off = cur_off + 5 + rel
                if (
                    0 <= callee_off
                    and callee_off + 6 <= lib_size
                    and pic_regs[3] != 0
                ):
                    plt_jmp_off = callee_off
                    if (
                        plt_jmp_off + 10 <= lib_size
                        and mem[plt_jmp_off] == 0xF3
                        and mem[plt_jmp_off + 1] == 0x0F
                        and mem[plt_jmp_off + 2] == 0x1E
                        and mem[plt_jmp_off + 3] == 0xFB
                    ):
                        plt_jmp_off += 4

                    if (
                        plt_jmp_off + 6 <= lib_size
                        and mem[plt_jmp_off] == 0xFF
                        and mem[plt_jmp_off + 1] == 0xA3
                    ):
                        plt_disp = _i32(mem, plt_jmp_off + 2)
                        got_slot = (pic_regs[3] + plt_disp) & 0xFFFFFFFF
                        if (
                            got_slot >= live_base
                            and (got_slot - live_base) + 4 <= lib_size
                        ):
                            plt_target = _u32(mem, got_slot - live_base)
                            if (
                                plt_target >= live_base
                                and (plt_target - live_base) + 16 < lib_size
                            ):
                                target_off = plt_target - live_base
                                if (
                                    target_off != (plt_jmp_off + 6)
                                    and is_exec_off(target_off)
                                    and not is_elf_plt_stub(mem, target_off, lib_size)
                                ):
                                    callee_off = target_off

                callee_fp = (
                    compute_callee_fingerprint(mirror, callee_off, 2)
                    if (can_emit and 0 <= callee_off < lib_size)
                    else 0
                )
                if callee_fp != 0:
                    emit_token3(12, callee_fp, can_emit, rel_inst_off)
                else:
                    emit_token1(1, can_emit, rel_inst_off)

            reg_global_ptr[0] = reg_global_ptr[1] = reg_global_ptr[2] = 0
            reg_engfuncs[0] = reg_engfuncs[1] = reg_engfuncs[2] = 0
            eax_holds_call_ret = True
            reg_copy_of_ret = -1
            last_call_abs_off = cur_off
            cur_off += inst_len
            continue

        # 4. Branches and Jumps.
        if not two_byte and op == 0xE9 and inst_len == 5:
            rel = _i32(mem, cur_off + op_pos)
            eax_holds_call_ret = False
            reg_copy_of_ret = -1

            if rel < -512 or rel > 1024:
                callee_off = cur_off + 5 + rel
                callee_fp = (
                    compute_callee_fingerprint(mirror, callee_off, 2)
                    if (can_emit and 0 <= callee_off < lib_size)
                    else 0
                )
                if callee_fp != 0:
                    emit_token3(12, callee_fp, can_emit, rel_inst_off)
                else:
                    emit_token1(1, can_emit, rel_inst_off)
                if cur_off >= max_branch_dest:
                    frozen_nibbles = True
                    break
            else:
                if rel > 0:
                    max_branch_dest = max(max_branch_dest, cur_off + 5 + rel)
                else:
                    emit_token1(5, can_emit, rel_inst_off)
            cur_off += 5
            continue

        if not two_byte and op == 0xEB and inst_len == 2:
            rel8 = _i8(mem[cur_off + op_pos])
            eax_holds_call_ret = False
            reg_copy_of_ret = -1
            if rel8 > 0:
                max_branch_dest = max(max_branch_dest, cur_off + 2 + rel8)
            else:
                emit_token1(5, can_emit, rel_inst_off)
            cur_off += 2
            continue

        if (not two_byte and 0x70 <= op <= 0x7F) or (
            two_byte and not three_byte and 0x80 <= op <= 0x8F
        ):
            rel = (
                _i8(mem[cur_off + op_pos])
                if not two_byte
                else _i32(mem, cur_off + op_pos)
            )
            if 0 < rel <= 16384:
                max_branch_dest = max(max_branch_dest, cur_off + inst_len + rel)
            if rel < 0:
                emit_token1(5, can_emit, rel_inst_off)
            else:
                emit_token2(15, op & 0x0F, can_emit, rel_inst_off)
            eax_holds_call_ret = False
            reg_copy_of_ret = -1
            cur_off += inst_len
            continue

        # 5. PUSH imm8 (6A).
        if not two_byte and op == 0x6A and inst_len == 2:
            emit_token3(8, mem[cur_off + op_pos], can_emit, rel_inst_off)
            cur_off += 2
            continue

        # 6. Direct accumulator memory moves: A0..A3.
        if not two_byte and not addr16 and 0xA0 <= op <= 0xA3 and inst_len >= 5:
            mem_addr = _u32(mem, cur_off + op_pos)
            if op in (0xA0, 0xA1):
                pushed = (op == 0xA1) and try_push_api_or_string(
                    mem_addr, False, can_emit, rel_inst_off
                )
                if not pushed:
                    emit_token2(14, 12, can_emit, rel_inst_off)
                record_global_access(
                    mem_addr, cur_off, cur_off, GlobalAccessKind.READ, can_emit
                )
                reg_global_ptr[0] = 0
                reg_engfuncs[0] = 0
                eax_holds_call_ret = False
                reg_copy_of_ret = -1
            else:
                emit_token2(14, 13, can_emit, rel_inst_off)
                kind = (
                    GlobalAccessKind.WRITE_CALL_RET
                    if eax_holds_call_ret
                    else GlobalAccessKind.WRITE
                )
                trig = last_call_abs_off if eax_holds_call_ret else cur_off
                record_global_access(mem_addr, cur_off, trig, kind, can_emit)
            cur_off += inst_len
            continue

        # 7. Immediate 32-bit instructions without ModR/M.
        if (
            not two_byte
            and not op16
            and (
                op == 0x68
                or 0xB8 <= op <= 0xBF
                or op in (0x05, 0x0D, 0x25, 0x2D, 0x35, 0x3D, 0xA9)
            )
            and inst_len >= 5
        ):
            imm = _u32(mem, cur_off + inst_len - 4)
            imm_is_addr = mirror.imm_is_address(imm, cur_off + inst_len - 4)
            was_api_or_str = imm_is_addr and try_push_api_or_string(
                imm, False, can_emit, rel_inst_off
            )

            if not was_api_or_str:
                if not imm_is_addr:
                    push_const32_hash(imm, can_emit, rel_inst_off)
                    if 0xB8 <= op <= 0xBF:
                        dst_reg = op - 0xB8
                        reg_global_ptr[dst_reg] = 0
                        reg_engfuncs[dst_reg] = 0
                        if dst_reg == 0:
                            eax_holds_call_ret = False
                            reg_copy_of_ret = -1
                    elif op in (0x05, 0x0D, 0x25, 0x2D, 0x35):
                        reg_global_ptr[0] = 0
                        reg_engfuncs[0] = 0
                        eax_holds_call_ret = False
                        reg_copy_of_ret = -1
                elif 0xB8 <= op <= 0xBF:
                    dst_reg = op - 0xB8
                    if engfuncs_base != 0 and imm == engfuncs_base:
                        reg_engfuncs[dst_reg] = engfuncs_base
                        reg_global_ptr[dst_reg] = 0
                    elif is_global_data_address(imm):
                        reg_global_ptr[dst_reg] = imm
                        reg_engfuncs[dst_reg] = 0
                        if not is_reg_dereferenced_ahead(
                            cur_off + inst_len, max_end_off, dst_reg
                        ):
                            record_global_access(
                                imm,
                                cur_off,
                                cur_off,
                                GlobalAccessKind.ADDRESS,
                                can_emit,
                            )
                    else:
                        reg_global_ptr[dst_reg] = 0
                        reg_engfuncs[dst_reg] = 0
                    if dst_reg == 0:
                        eax_holds_call_ret = False
                        reg_copy_of_ret = -1
                elif op == 0x68 and is_global_data_address(imm):
                    record_global_access(
                        imm, cur_off, cur_off, GlobalAccessKind.ADDRESS, can_emit
                    )
            elif 0xB8 <= op <= 0xBF:
                dst_reg = op - 0xB8
                reg_global_ptr[dst_reg] = 0
                reg_engfuncs[dst_reg] = 0
                if dst_reg == 0:
                    eax_holds_call_ret = False
                    reg_copy_of_ret = -1

            cur_off += inst_len
            continue

        # 8. Function returns (C2 imm16, C3, CB).
        if not two_byte and op == 0xC2 and inst_len == 3:
            cleanup = _u16(mem, cur_off + op_pos)
            emit_token2(9, (cleanup // 4) & 0x0F, can_emit, rel_inst_off)
            eax_holds_call_ret = False
            reg_copy_of_ret = -1
            if cur_off >= max_branch_dest:
                frozen_nibbles = True
                break
            cur_off += 3
            continue

        if not two_byte and op in (0xC3, 0xCB):
            emit_token2(9, 0, can_emit, rel_inst_off)
            eax_holds_call_ret = False
            reg_copy_of_ret = -1
            if cur_off >= max_branch_dest:
                frozen_nibbles = True
                break
            cur_off += inst_len
            continue

        # 9. General ModR/M instructions.
        has_modrm = False
        if not two_byte:
            has_modrm = _ANALYZE_MODRM1[op]
        elif not three_byte:
            has_modrm = _ANALYZE_MODRM2[op]

        if has_modrm and not addr16 and op_pos < inst_len:
            modrm = mem[cur_off + op_pos]
            mod = (modrm >> 6) & 3
            reg = (modrm >> 3) & 7
            rm = modrm & 7
            disp_pos = op_pos + 1

            # Ignore stack pointer frame allocation/cleanup/alignment (add/sub/and esp, imm).
            if not two_byte and op in (0x81, 0x83) and mod == 3 and rm == 4:
                cur_off += inst_len
                continue

            if not two_byte and mod == 3:
                if op == 0x89 and reg == 0:
                    if eax_holds_call_ret:
                        reg_copy_of_ret = rm
                    reg_global_ptr[rm] = 0
                    reg_engfuncs[rm] = 0
                elif op == 0x8B and rm == 0:
                    if eax_holds_call_ret:
                        reg_copy_of_ret = reg
                    reg_global_ptr[reg] = 0
                    reg_engfuncs[reg] = 0
                elif op == 0x89:
                    reg_global_ptr[rm] = 0
                    reg_engfuncs[rm] = 0
                    if rm == 0:
                        eax_holds_call_ret = False
                        reg_copy_of_ret = -1
                elif op in (
                    0x8B,
                    0x31,
                    0x33,
                    0x29,
                    0x2B,
                    0x01,
                    0x03,
                    0x09,
                    0x0B,
                    0x21,
                    0x23,
                ):
                    clobber = reg if (op == 0x8B or (op & 2) != 0) else rm
                    reg_global_ptr[clobber] = 0
                    reg_engfuncs[clobber] = 0
                    if clobber == 0:
                        eax_holds_call_ret = False
                        reg_copy_of_ret = -1

            resolved_global_mem = 0
            handled_via_engfuncs_got = False
            handled_mem_token = False

            if mod != 3:
                if mod == 0 and rm == 5 and (disp_pos + 4) <= inst_len:
                    mem_addr = _u32(mem, cur_off + disp_pos)
                    handled_mem_token = try_push_api_or_string(
                        mem_addr, False, can_emit, rel_inst_off
                    )
                    resolved_global_mem = mem_addr
                elif (
                    mod == 0
                    and rm == 4
                    and (disp_pos + 5) <= inst_len
                    and (mem[cur_off + disp_pos] & 7) == 5
                ):
                    mem_addr = _u32(mem, cur_off + disp_pos + 1)
                    handled_mem_token = try_push_api_or_string(
                        mem_addr, False, can_emit, rel_inst_off
                    )
                    resolved_global_mem = mem_addr
                elif mod in (1, 2) and rm != 4 and pic_regs[rm] != 0:
                    pic_disp = (
                        _i8(mem[cur_off + disp_pos])
                        if mod == 1
                        else _i32(mem, cur_off + disp_pos)
                    )
                    eff_addr = (pic_regs[rm] + pic_disp) & 0xFFFFFFFF
                    handled_mem_token = try_push_api_or_string(
                        eff_addr, False, can_emit, rel_inst_off
                    )

                    if (
                        not two_byte
                        and op == 0x8B
                        and eff_addr >= live_base
                        and (eff_addr - live_base) + 4 <= lib_size
                    ):
                        got_ptr = _u32(mem, eff_addr - live_base)
                        if engfuncs_base != 0 and got_ptr == engfuncs_base:
                            reg_engfuncs[reg] = engfuncs_base
                            reg_global_ptr[reg] = 0
                            handled_via_engfuncs_got = True
                        else:
                            deref_later = collect_globals and is_reg_dereferenced_ahead(
                                cur_off + inst_len, max_end_off, reg
                            )
                            if is_global_data_address(got_ptr) and (
                                deref_later or pic_disp < 0
                            ):
                                reg_global_ptr[reg] = got_ptr
                                reg_engfuncs[reg] = 0
                                if not deref_later:
                                    record_global_access(
                                        got_ptr,
                                        cur_off,
                                        cur_off,
                                        GlobalAccessKind.ADDRESS,
                                        can_emit,
                                    )
                            else:
                                resolved_global_mem = eff_addr
                    else:
                        resolved_global_mem = eff_addr
                        if (
                            not two_byte
                            and op == 0x8D
                            and is_global_data_address(eff_addr)
                        ):
                            reg_global_ptr[reg] = eff_addr
                            reg_engfuncs[reg] = 0
                elif mod in (0, 1, 2) and rm != 4 and reg_engfuncs[rm] != 0:
                    eng_disp = (
                        0
                        if mod == 0
                        else (
                            _i8(mem[cur_off + disp_pos])
                            if mod == 1
                            else _i32(mem, cur_off + disp_pos)
                        )
                    )
                    if 0 <= eng_disp < SIZEOF_ENGINEFUNCS_T:
                        try_push_api_or_string(
                            (engfuncs_base + eng_disp) & 0xFFFFFFFF,
                            False,
                            can_emit,
                            rel_inst_off,
                        )
                        handled_via_engfuncs_got = True
                        handled_mem_token = True
                elif mod == 0 and rm not in (4, 5) and reg_global_ptr[rm] != 0:
                    resolved_global_mem = reg_global_ptr[rm]

                # Emit register-independent struct / member offset (Tag 13) for non-stack, non-PIC pointers.
                if (
                    not handled_mem_token
                    and not handled_via_engfuncs_got
                    and mod in (1, 2)
                    and not (not two_byte and op == 0xFF and reg in (2, 4))
                ):
                    struct_disp: typing.Optional[int] = None
                    if rm not in (4, 5) and pic_regs[rm] == 0 and reg_engfuncs[rm] == 0:
                        struct_disp = (
                            _i8(mem[cur_off + disp_pos])
                            if mod == 1
                            else _i32(mem, cur_off + disp_pos)
                        )
                    elif (
                        rm == 4
                        and (disp_pos + 1 + (1 if mod == 1 else 4)) <= inst_len
                    ):
                        sib_base = mem[cur_off + disp_pos] & 7
                        if sib_base not in (4, 5) and pic_regs[sib_base] == 0:
                            struct_disp = (
                                _i8(mem[cur_off + disp_pos + 1])
                                if mod == 1
                                else _i32(mem, cur_off + disp_pos + 1)
                            )

                    if struct_disp is not None:
                        is_write_or_lea = not two_byte and op in (
                            0x88,
                            0x89,
                            0xC6,
                            0xC7,
                            0x8D,
                            0x00,
                            0x01,
                            0x08,
                            0x09,
                            0x20,
                            0x21,
                            0x28,
                            0x29,
                            0x30,
                            0x31,
                        )
                        emit_struct_offset(
                            struct_disp, is_write_or_lea, can_emit, rel_inst_off
                        )

                if resolved_global_mem != 0 and is_global_data_address(
                    resolved_global_mem
                ):
                    kind = GlobalAccessKind.READ
                    trig = cur_off
                    if not two_byte:
                        if op == 0x8D:
                            kind = GlobalAccessKind.ADDRESS
                        elif op in (0x88, 0x89):
                            from_ret = eax_holds_call_ret and (
                                reg == 0 or reg == reg_copy_of_ret
                            )
                            kind = (
                                GlobalAccessKind.WRITE_CALL_RET
                                if from_ret
                                else GlobalAccessKind.WRITE
                            )
                            if from_ret:
                                trig = last_call_abs_off
                        elif op in (0xC6, 0xC7):
                            kind = GlobalAccessKind.WRITE_IMM
                        elif op in (0x80, 0x81, 0x82, 0x83):
                            if reg == 7:
                                kind = GlobalAccessKind.READ
                            elif reg == 4 and mem[cur_off + inst_len - 1] == 0:
                                kind = GlobalAccessKind.WRITE_IMM
                            else:
                                kind = GlobalAccessKind.WRITE
                        elif op in (0xFE, 0xFF):
                            kind = (
                                GlobalAccessKind.WRITE
                                if reg in (0, 1)
                                else GlobalAccessKind.READ
                            )
                        elif op in (
                            0x00,
                            0x01,
                            0x08,
                            0x09,
                            0x10,
                            0x11,
                            0x18,
                            0x19,
                            0x20,
                            0x21,
                            0x28,
                            0x29,
                            0x30,
                            0x31,
                        ):
                            kind = GlobalAccessKind.WRITE

                    record_global_access(
                        resolved_global_mem, cur_off, trig, kind, can_emit
                    )

            if not two_byte:
                if op == 0xFF and reg in (2, 4):
                    if not handled_via_engfuncs_got and not handled_mem_token:
                        if (
                            mod in (0, 1, 2)
                            and rm != 4
                            and not (mod == 0 and rm == 5)
                            and pic_regs[rm] == 0
                        ):
                            disp = (
                                0
                                if mod == 0
                                else (
                                    _i8(mem[cur_off + disp_pos])
                                    if mod == 1
                                    else _i32(mem, cur_off + disp_pos)
                                )
                            )
                            if 0 <= disp < 1024 and (disp % 4) == 0:
                                emit_token3(3, disp // 4, can_emit, rel_inst_off)
                        elif mod == 0 and rm == 5 and (disp_pos + 4) <= inst_len:
                            emit_token2(14, 11, can_emit, rel_inst_off)

                    if reg == 2:
                        reg_global_ptr[0] = reg_global_ptr[1] = reg_global_ptr[2] = 0
                        reg_engfuncs[0] = reg_engfuncs[1] = reg_engfuncs[2] = 0
                        eax_holds_call_ret = True
                        reg_copy_of_ret = -1
                        last_call_abs_off = cur_off
                    elif cur_off >= max_branch_dest:
                        frozen_nibbles = True
                        break
                    cur_off += inst_len
                    continue
                elif op in (0x69, 0x6B):
                    emit_token2(14, 7, can_emit, rel_inst_off)
                    imm = (
                        mem[cur_off + inst_len - 1]
                        if op == 0x6B
                        else _u32(mem, cur_off + inst_len - 4)
                    )
                    push_const32_hash(imm, can_emit, rel_inst_off)
                elif op in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3):
                    emit_token2(
                        14,
                        9 if reg == 4 else 10 if reg == 5 else 11,
                        can_emit,
                        rel_inst_off,
                    )
                    if op in (0xC0, 0xC1) and inst_len >= 3:
                        emit_token3(
                            8, mem[cur_off + inst_len - 1], can_emit, rel_inst_off
                        )
                elif op in (0xF6, 0xF7):
                    if reg in (4, 5):
                        emit_token2(14, 7, can_emit, rel_inst_off)
                    elif reg in (6, 7):
                        emit_token2(14, 8, can_emit, rel_inst_off)
                    elif reg in (2, 3):
                        emit_token2(14, 14, can_emit, rel_inst_off)
                    elif reg == 0:
                        if op == 0xF7 and not op16 and inst_len >= 6:
                            mask32 = _u32(mem, cur_off + inst_len - 4)
                            push_const32_hash(mask32, can_emit, rel_inst_off)
                        elif op == 0xF6 and inst_len >= 3:
                            emit_token3(
                                8, mem[cur_off + inst_len - 1], can_emit, rel_inst_off
                            )
                elif op <= 0x03:
                    emit_token2(14, 15, can_emit, rel_inst_off)
                elif 0x28 <= op <= 0x2B and not (mod == 3 and reg == rm):
                    emit_token2(14, 14, can_emit, rel_inst_off)
                elif 0x20 <= op <= 0x23:
                    emit_token2(14, 12, can_emit, rel_inst_off)
                elif 0x08 <= op <= 0x0B and not (mod == 3 and reg == rm):
                    emit_token2(14, 13, can_emit, rel_inst_off)
                elif 0x38 <= op <= 0x3B:
                    emit_token2(14, 4, can_emit, rel_inst_off)
                elif op in (0x84, 0x85) and mod != 3:
                    emit_token2(14, 5, can_emit, rel_inst_off)
                elif 0x80 <= op <= 0x83:
                    alu_cls = (
                        15
                        if reg == 0
                        else 14
                        if reg == 5
                        else 12
                        if reg == 4
                        else 13
                        if reg == 1
                        else 4
                    )
                    emit_token2(14, alu_cls, can_emit, rel_inst_off)
                    if op == 0x81 and not op16 and inst_len >= 6:
                        imm = _u32(mem, cur_off + inst_len - 4)
                        imm_is_addr = mirror.imm_is_address(imm, cur_off + inst_len - 4)
                        if not (
                            imm_is_addr
                            and try_push_api_or_string(imm, False, can_emit, rel_inst_off)
                        ) and not imm_is_addr:
                            push_const32_hash(imm, can_emit, rel_inst_off)
                    elif op in (0x80, 0x82, 0x83) and inst_len >= 3:
                        emit_token3(
                            8, mem[cur_off + inst_len - 1], can_emit, rel_inst_off
                        )
                elif op == 0xC7 and not op16 and inst_len >= 6:
                    imm = _u32(mem, cur_off + inst_len - 4)
                    imm_is_addr = mirror.imm_is_address(imm, cur_off + inst_len - 4)
                    if not (
                        imm_is_addr
                        and try_push_api_or_string(imm, False, can_emit, rel_inst_off)
                    ) and not imm_is_addr:
                        push_const32_hash(imm, can_emit, rel_inst_off)
                elif op == 0xC6 and inst_len >= 3:
                    emit_token3(8, mem[cur_off + inst_len - 1], can_emit, rel_inst_off)

                if mod != 3 and op in (0x8A, 0x8B):
                    if not handled_via_engfuncs_got and resolved_global_mem != 0:
                        reg_global_ptr[reg] = 0
                        reg_engfuncs[reg] = 0
                    if reg == 0:
                        eax_holds_call_ret = False
                        reg_copy_of_ret = -1
            elif not three_byte:
                if op == 0xAF:
                    emit_token2(14, 7, can_emit, rel_inst_off)
                elif op in (0xB6, 0xB7):
                    emit_token2(14, 8, can_emit, rel_inst_off)
                elif op in (0xBE, 0xBF):
                    emit_token2(14, 9, can_emit, rel_inst_off)
                elif (0x40 <= op <= 0x4F) or (0x90 <= op <= 0x9F):
                    emit_token2(15, op & 0x0F, can_emit, rel_inst_off)

                if 0xB6 <= op <= 0xBF:
                    reg_global_ptr[reg] = 0
                    reg_engfuncs[reg] = 0
                    if reg == 0:
                        eax_holds_call_ret = False
                        reg_copy_of_ret = -1
        elif not two_byte and 0x58 <= op <= 0x5F:
            pop_reg = op - 0x58
            reg_global_ptr[pop_reg] = 0
            reg_engfuncs[pop_reg] = 0
            if pop_reg == 0:
                eax_holds_call_ret = False
                reg_copy_of_ret = -1

        cur_off += inst_len

    return out_nibbles, full_tokens, capped_token_count, out_globals


def build_global_var_sigil_nibbles(
    full_tokens: typing.Sequence[int],
    prefix_tokens: int,
    hit: RawGlobalHit,
) -> list[int]:
    """Exact port of BuildGlobalVarSigilNibbles in ZeusFunctionManager.cpp."""
    cap = min(prefix_tokens, len(full_tokens))
    if hit.token_idx <= cap:
        res = pack_sigil_tokens_to_nibbles(full_tokens, 0, hit.token_idx)
        res.extend((10, hit.access_kind & 0x0F, hit.slot_ordinal & 0x0F))
        res.extend(pack_sigil_tokens_to_nibbles(full_tokens, hit.token_idx, cap))
        return res

    extra = min(hit.token_idx - cap, 255)
    res = pack_sigil_tokens_to_nibbles(full_tokens, 0, cap)
    res.extend(
        (
            11,
            hit.access_kind & 0x0F,
            extra & 0x0F,
            (extra >> 4) & 0x0F,
            hit.slot_ordinal & 0x0F,
        )
    )
    return res


def extract_global_from_function(
    mirror: ZeusBinaryMirror,
    func_start_off: int,
    desc: DecodedSigil,
) -> int:
    """Exact port of ExtractGlobalFromFunction (prefix match + Hirschberg DP alignment)."""
    _, cand_full_tokens, _, cand_globals = analyze_mirror_function(
        mirror, func_start_off, func_start_off, collect_globals=True
    )
    if not cand_globals:
        return 0

    target_tokens = desc.tokens
    m_len = len(target_tokens)
    if m_len > 0 and cand_full_tokens[:m_len] == target_tokens:
        for hit in cand_globals:
            if (
                hit.token_idx == desc.marker_token_idx
                and hit.access_kind == desc.target_access_kind
                and hit.slot_ordinal == desc.target_slot_ordinal
            ):
                return hit.global_addr

    align_n = (
        min(len(cand_full_tokens), m_len)
        if desc.is_extended_marker
        else min(len(cand_full_tokens), m_len + 8)
    )
    target_split = (
        m_len if desc.is_extended_marker else min(desc.marker_token_idx, m_len)
    )
    extra_after_cap = (
        (desc.marker_token_idx - m_len)
        if (desc.is_extended_marker and desc.marker_token_idx > m_len)
        else 0
    )

    dp_prefix = [[0] * (align_n + 1) for _ in range(m_len + 1)]
    for a in range(1, m_len + 1):
        tok_a = target_tokens[a - 1]
        weight_a = get_sigil_token_weight(tok_a)
        row_prev = dp_prefix[a - 1]
        row_cur = dp_prefix[a]
        for b in range(1, align_n + 1):
            best = row_prev[b] if row_prev[b] >= row_cur[b - 1] else row_cur[b - 1]
            if are_sigil_tokens_compatible(tok_a, cand_full_tokens[b - 1]):
                cand_v = row_prev[b - 1] + weight_a
                if cand_v > best:
                    best = cand_v
            row_cur[b] = best

    dp_suffix = [[0] * (align_n + 1) for _ in range(m_len + 1)]
    for a in range(m_len, 0, -1):
        tok_a = target_tokens[a - 1]
        weight_a = get_sigil_token_weight(tok_a)
        row_next = dp_suffix[a]
        row_cur = dp_suffix[a - 1]
        for b in range(align_n, 0, -1):
            best = row_next[b - 1] if row_next[b - 1] >= row_cur[b] else row_cur[b]
            if are_sigil_tokens_compatible(tok_a, cand_full_tokens[b - 1]):
                cand_v = row_next[b] + weight_a
                if cand_v > best:
                    best = cand_v
            row_cur[b - 1] = best

    max_split_weight = 0
    best_split_b = 0
    pref_row = dp_prefix[target_split]
    suff_row = dp_suffix[target_split]
    for b in range(align_n + 1):
        split_w = pref_row[b] + suff_row[b]
        if split_w > max_split_weight:
            max_split_weight = split_w
            best_split_b = b

    projected_token_idx = best_split_b + extra_after_cap
    best_score = -1000.0
    best_global_addr = 0

    write_kinds = (
        GlobalAccessKind.WRITE_CALL_RET,
        GlobalAccessKind.WRITE_IMM,
        GlobalAccessKind.WRITE,
    )

    for hit in cand_globals:
        clamped_b = min(hit.token_idx, align_n)
        split_w = pref_row[clamped_b] + suff_row[clamped_b]
        align_ratio = (split_w / max_split_weight) if max_split_weight > 0 else 1.0

        if (
            not desc.is_extended_marker
            and max_split_weight >= 6
            and align_ratio < 0.72
        ):
            continue

        score = align_ratio * 100.0
        token_dist = abs(hit.token_idx - projected_token_idx)
        score -= token_dist * 3.0

        hit_is_write = hit.access_kind in write_kinds
        tgt_is_write = desc.target_access_kind in write_kinds
        if hit.access_kind == desc.target_access_kind:
            score += 28.0
        elif hit_is_write and tgt_is_write:
            score += 14.0
        elif hit_is_write != tgt_is_write:
            score -= 18.0

        if (
            target_split > 0
            and hit.token_idx > 0
            and hit.token_idx <= len(cand_full_tokens)
        ):
            if are_sigil_tokens_compatible(
                target_tokens[target_split - 1], cand_full_tokens[hit.token_idx - 1]
            ):
                score += 12.0

        ord_diff = abs(hit.slot_ordinal - desc.target_slot_ordinal)
        score += max(0.0, 5.0 - ord_diff * 2.0)

        if score > best_score:
            best_score = score
            best_global_addr = hit.global_addr

    return best_global_addr


def detect_static_engfuncs_base(
    mirror: ZeusBinaryMirror, file_name: str = ""
) -> int:
    """
    Statically locate g_engfuncs via exported GiveFnptrsToDll or ELF symbols,
    matching CaptureLibraryMirror in ZeusFunctionManager.cpp across mod, Metamod,
    and AMXX binaries.
    """
    low_name = file_name.lower()
    is_engine_name = any(
        low_name.startswith(prefix)
        for prefix in ("hw.", "sw.", "swds.", "engine_i", "engine_amd")
    )
    if is_engine_name or mirror.size <= SIZEOF_ENGINEFUNCS_T:
        return 0

    def valid_engfuncs_addr(addr: int) -> bool:
        if addr < mirror.base_ea:
            return False
        off = addr - mirror.base_ea
        if off + SIZEOF_ENGINEFUNCS_T > mirror.size or mirror.is_exec_offset(off):
            return False
        if mirror.data_ranges:
            return any(
                s_off <= off and (off + SIZEOF_ENGINEFUNCS_T) <= e_off
                for s_off, e_off in mirror.data_ranges
            )
        return off >= 0x400

    # 1. Direct symbol table check (ELF .dynsym/.symtab or PDB/IDA names).
    for sym_name in ("g_engfuncs", "_g_engfuncs"):
        cand = mirror.symbols.get(sym_name, 0)
        if valid_engfuncs_addr(cand):
            return cand

    # 2. Locate exported GiveFnptrsToDll and walk its instructions identically to CaptureLibraryMirror.
    give_fnptrs_ea = 0
    for sym_name in (
        "GiveFnptrsToDll",
        "_GiveFnptrsToDll@8",
        "@GiveFnptrsToDll@8",
        "_GiveFnptrsToDll",
    ):
        if sym_name in mirror.symbols:
            give_fnptrs_ea = mirror.symbols[sym_name]
            break
    if give_fnptrs_ea == 0:
        for sym_name, cand_ea in mirror.symbols.items():
            if "givefnptrstodll" in sym_name.lower():
                give_fnptrs_ea = cand_ea
                break

    if give_fnptrs_ea != 0:
        resolved_fn = mirror.resolve_thunk_ea(give_fnptrs_ea)
        if mirror.base_ea <= resolved_fn < mirror.base_ea + mirror.size:
            mem = mirror.memory
            sz = mirror.size
            live_base = mirror.base_ea
            walk = resolved_fn - live_base
            pic = [0] * 8

            for _ in range(48):
                if walk + 6 > sz:
                    break
                op = mem[walk]
                if op in (0xCC, 0xC3, 0xC2, 0xCB):
                    break
                ilen = get_instruction_length(mem, walk)
                if ilen <= 0 or walk + ilen > sz:
                    break

                if op == 0xE8 and ilen == 5:
                    rel = _i32(mem, walk + 1)
                    callee = walk + 5 + rel
                    reg = -1
                    after = walk + 5
                    if (
                        rel == 0
                        and after < sz
                        and 0x58 <= mem[after] <= 0x5F
                        and mem[after] != 0x5C
                    ):
                        reg = mem[after] - 0x58
                        after += 1
                    elif (
                        0 <= callee
                        and callee + 4 <= sz
                        and mem[callee] == 0x8B
                        and (mem[callee + 1] & 0xC7) == 0x04
                        and mem[callee + 2] == 0x24
                        and mem[callee + 3] == 0xC3
                    ):
                        reg = (mem[callee + 1] >> 3) & 7
                    if reg >= 0:
                        if (
                            after + 6 <= sz
                            and mem[after] == 0x81
                            and mem[after + 1] == (0xC0 + reg)
                        ):
                            pic[reg] = (
                                live_base + walk + 5 + _u32(mem, after + 2)
                            ) & 0xFFFFFFFF
                        elif reg == 0 and after + 5 <= sz and mem[after] == 0x05:
                            pic[0] = (
                                live_base + walk + 5 + _u32(mem, after + 1)
                            ) & 0xFFFFFFFF
                elif (op == 0x68 or 0xB8 <= op <= 0xBF) and ilen == 5:
                    imm = _u32(mem, walk + 1)
                    if valid_engfuncs_addr(imm):
                        return imm
                elif (
                    op == 0xC7
                    and ilen == 7
                    and mem[walk + 1] == 0x04
                    and mem[walk + 2] == 0x24
                ):
                    imm = _u32(mem, walk + 3)
                    if valid_engfuncs_addr(imm):
                        return imm
                elif op in (0x8D, 0x8B) and ilen == 6:
                    modrm = mem[walk + 1]
                    m_val = (modrm >> 6) & 3
                    b_val = modrm & 7
                    if m_val == 2 and b_val != 4 and pic[b_val] != 0:
                        disp = _i32(mem, walk + 2)
                        eff = (pic[b_val] + disp) & 0xFFFFFFFF
                        if op == 0x8D and valid_engfuncs_addr(eff):
                            return eff
                        if (
                            op == 0x8B
                            and eff >= live_base
                            and (eff - live_base) + 4 <= sz
                        ):
                            got = _u32(mem, eff - live_base)
                            if valid_engfuncs_addr(got):
                                return got

                walk += ilen

            # Secondary fallback via full global operand analysis on GiveFnptrsToDll.
            saved_eng = mirror.engfuncs_base
            mirror.engfuncs_base = 0
            try:
                _, _, _, hits = analyze_mirror_function(
                    mirror, resolved_fn - live_base, resolved_fn - live_base, collect_globals=True
                )
            finally:
                mirror.engfuncs_base = saved_eng
            for hit in hits:
                if hit.access_kind == GlobalAccessKind.ADDRESS and valid_engfuncs_addr(
                    hit.global_addr
                ):
                    return hit.global_addr

    return 0


# =============================================================================
# Sigil v3: Compiler-Invariant Canonical Feature Sigils
# =============================================================================
#
# Sigil v2 serialized an ordered token trace of the first instructions of a function.
# That trace changes whenever the compiler reorders blocks, rotates/duplicates loops,
# changes register allocation, or a callee's machine code changes (Tag 12 hashed the
# callee's raw instructions), so the same function produced different Sigils in two
# builds (e.g. CBaseEntity::FindTimer in GCC 4.6 vs GCC 5.4 tfc.so).
#
# Sigil v3 instead encodes an *unordered, deduplicated set* of compiler-invariant
# features gathered from the whole function body (all reachable blocks, including
# out-of-line cold blocks and jump-table cases):
#
#   ENG    g_engfuncs slot used (call / pointer load)
#   VT     virtual call slot ([reg + disp] indirect call)
#   STR    referenced string literal (hash of its text)
#   IMP    called / referenced import (hash of its normalized symbol name)
#   CONST  non-trivial integer / float constant (floats normalized to float32 bits)
#   FIELD  struct member displacement (|disp| >= 0x10, stack frames excluded)
#   RET    stdcall/thiscall argument cleanup slots (Windows)
#   CALL   identity of an internal callee derived from the callee's strings,
#          engine calls and imports (never its raw machine code)
#   CALLER identity of a direct caller (context tier only)
#
# Feature extraction depends only on bytes, relocations and import names, never on
# the load base or on block layout, so IDA (any base), standalone files and the Zeus
# runtime all compute exactly the same set. The generator picks the smallest tier
# whose set is unique, and the resolver matches sets exactly first, then by weighted
# similarity, so a Sigil from a very old build keeps resolving in newer builds.
#
# Nibble layout: [0x0, 0x3, tier] + per feature [kind, v0, v1, v2, v3] (16-bit value,
# little-endian nibbles), features sorted ascending. A leading 0 nibble can never start
# a v2 Sigil (v2 tags are 1..15), so both formats coexist in the same JSON files.

SIGIL_V3_VERSION: int = 3

V3_RET: int = 1
V3_ENG: int = 2
V3_VT: int = 3
V3_STR: int = 4
V3_IMP: int = 5
V3_CALL: int = 6
V3_CONST: int = 7
V3_FIELD: int = 8
V3_CALLER: int = 9

V3_KIND_NAMES: dict[int, str] = {
    V3_RET: "RET",
    V3_ENG: "ENG",
    V3_VT: "VT",
    V3_STR: "STR",
    V3_IMP: "IMP",
    V3_CALL: "CALL",
    V3_CONST: "CONST",
    V3_FIELD: "FIELD",
    V3_CALLER: "CALLER",
}

# Cumulative tiers: the most build-stable feature kinds come first.
V3_TIER_KINDS: tuple[frozenset[int], ...] = (
    frozenset((V3_ENG, V3_VT, V3_STR, V3_IMP)),
    frozenset((V3_ENG, V3_VT, V3_STR, V3_IMP, V3_CONST)),
    frozenset((V3_RET, V3_ENG, V3_VT, V3_STR, V3_IMP, V3_CONST, V3_FIELD)),
    frozenset((V3_RET, V3_ENG, V3_VT, V3_STR, V3_IMP, V3_CONST, V3_FIELD, V3_CALL)),
)
V3_CTX_TIER: int = len(V3_TIER_KINDS)
V3_STRONG_KINDS: frozenset[int] = frozenset((V3_STR, V3_ENG, V3_IMP))
V3_WEIGHTS: dict[int, int] = {
    V3_RET: 2,
    V3_ENG: 5,
    V3_VT: 3,
    V3_STR: 6,
    V3_IMP: 4,
    V3_CALL: 3,
    V3_CONST: 3,
    V3_FIELD: 1,
    V3_CALLER: 3,
}
V3_MIN_WEIGHT: tuple[int, ...] = (6, 6, 6, 4)
V3_MAX_INSNS: int = 6000
V3_MAX_REGIONS: int = 32
V3_THIN_HEAD_INSNS: int = 28
V3_FUZZY_MIN_SCORE: float = 0.64
V3_FUZZY_MIN_MARGIN: float = 0.12
V3_FUZZY_MIN_SHARED_WEIGHT: int = 8

_V3_TRIVIAL_FLOAT_BITS: frozenset[int] = frozenset((0x00000000, 0x80000000, 0x3F800000, 0xBF800000))
_V3_MATH_FUNCS: frozenset[str] = frozenset(
    (
        "sin", "cos", "tan", "sincos", "sqrt", "ceil", "floor", "fabs", "atan", "atan2",
        "acos", "asin", "pow", "exp", "exp2", "log", "log2", "log10", "fmod", "round",
        "lround", "trunc", "modf", "frexp", "ldexp", "hypot", "cbrt", "rint", "lrint",
    )
)
# SSE scalar/packed float opcodes (0F xx) whose memory operand is a floating-point source.
_V3_SSE_FLOAT_OPS: frozenset[int] = frozenset(
    (0x10, 0x28, 0x2E, 0x2F, 0x51, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5C, 0x5D, 0x5E, 0x5F)
)
_V3_REG_DEST_OPS1: frozenset[int] = frozenset(
    (0x8A, 0x02, 0x03, 0x0A, 0x0B, 0x12, 0x13, 0x1A, 0x1B, 0x22, 0x23, 0x2A, 0x2B, 0x32, 0x33, 0x69, 0x6B)
)
_V3_RM_DEST_OPS1: frozenset[int] = frozenset(
    (0x88, 0x00, 0x01, 0x08, 0x09, 0x10, 0x11, 0x18, 0x19, 0x20, 0x21, 0x28, 0x29, 0x30, 0x31,
     0xC6, 0xC7, 0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3, 0xF6, 0xF7, 0xFE, 0xFF)
)


def v3_fnv(h: int, byte_val: int) -> int:
    return ((h ^ (byte_val & 0xFF)) * 16777619) & 0xFFFFFFFF


def v3_fold16(h: int) -> int:
    return (h ^ (h >> 16)) & 0xFFFF


def v3_hash_bytes(data: bytes | bytearray) -> int:
    h = 2166136261
    for b in data:
        h = v3_fnv(h, b)
    return v3_fold16(h)


def v3_hash_u32(value: int) -> int:
    return v3_hash_bytes(struct.pack("<I", value & 0xFFFFFFFF))


def v3_feature(kind: int, value: int) -> int:
    return ((kind & 0x0F) << 16) | (value & 0xFFFF)


def v3_hash_features(features: typing.Iterable[int]) -> int:
    h = 2166136261
    for f in sorted(features):
        h = v3_fnv(h, f & 0xFF)
        h = v3_fnv(h, (f >> 8) & 0xFF)
        h = v3_fnv(h, (f >> 16) & 0xFF)
    return v3_fold16(h)


def v3_normalize_import_name(name: str) -> str:
    """Normalize import names so libm float/double variants and fortify wrappers compare equal."""
    n = name.split("@", 1)[0]
    if n.startswith("__imp_"):
        n = n[6:]
    if n.startswith("__") and n.endswith("_chk"):
        n = n[2:-4]
    if not n.startswith("_Z") and not n.startswith("?"):
        n = n.lstrip("_")
    if n not in _V3_MATH_FUNCS and n[-1:] in ("f", "l") and n[:-1] in _V3_MATH_FUNCS:
        n = n[:-1]
    if n == "stpcpy":
        n = "strcpy"
    return n


def v3_import_hash(name: str) -> int:
    return v3_hash_bytes(v3_normalize_import_name(name).encode("latin1", errors="ignore"))


def v3_weight(features: typing.Iterable[int]) -> int:
    return sum(V3_WEIGHTS.get(f >> 16, 1) for f in features)


def v3_tier_set(features: typing.Iterable[int], tier: int) -> frozenset[int]:
    kinds = V3_TIER_KINDS[min(max(tier, 0), len(V3_TIER_KINDS) - 1)]
    return frozenset(f for f in features if (f >> 16) in kinds)


def v3_format_features(features: typing.Iterable[int]) -> str:
    return " ".join(
        f"{V3_KIND_NAMES.get(f >> 16, '?')}:{f & 0xFFFF:04X}" for f in sorted(features)
    )


@dataclasses.dataclass(slots=True, frozen=True)
class DecodedSigilV3:
    """Unpacked Sigil v3: tier, canonical feature set, and optional caller-context values."""

    tier: int
    features: frozenset[int]
    ctx: tuple[int, ...] = ()


def encode_sigil_v3(tier: int, features: typing.Iterable[int], ctx: typing.Iterable[int] = ()) -> str:
    nibbles = [0, SIGIL_V3_VERSION, tier & 0x0F]
    items = sorted(features) + sorted(v3_feature(V3_CALLER, c) for c in set(ctx))
    for f in items:
        val = f & 0xFFFF
        nibbles.extend(((f >> 16) & 0x0F, val & 0x0F, (val >> 4) & 0x0F, (val >> 8) & 0x0F, (val >> 12) & 0x0F))
    return encode_distances(nibbles)


def decode_sigil_v3(sigil: str) -> typing.Optional[DecodedSigilV3]:
    """Decode a v3 Sigil (returns None for v2 Sigils or malformed input)."""
    nibbles = decode_sigil_nibbles(sigil)
    if not nibbles or len(nibbles) < 3 or nibbles[0] != 0 or nibbles[1] != SIGIL_V3_VERSION:
        return None
    tier = nibbles[2]
    if tier > V3_CTX_TIER:
        return None
    feats: set[int] = set()
    ctx: set[int] = set()
    i = 3
    while i + 5 <= len(nibbles):
        kind = nibbles[i]
        val = nibbles[i + 1] | (nibbles[i + 2] << 4) | (nibbles[i + 3] << 8) | (nibbles[i + 4] << 12)
        i += 5
        if kind == 0:
            continue
        if kind == V3_CALLER:
            ctx.add(val)
        else:
            feats.add(v3_feature(kind, val))
    if not feats and not ctx:
        return None
    return DecodedSigilV3(tier=tier, features=frozenset(feats), ctx=tuple(sorted(ctx)))


def is_sigil_v3(sigil: str) -> bool:
    clean, _, _ = split_inline_sigil_offset(sigil)
    return decode_sigil_v3(clean) is not None


@dataclasses.dataclass(slots=True)
class _V3OwnFeatures:
    features: frozenset[int]
    callees: tuple[tuple[int, bool], ...]
    insn_count: int
    out_of_line: frozenset[int] = frozenset()


class SigilV3Extractor:
    """
    Compiler-invariant feature extraction (exact mirror of ZeusSigilV3 in ZeusFunctionManager.cpp).

    Results are a pure function of the image bytes, relocations, import names and the located
    g_engfuncs table, so every environment (IDA at any base, standalone files, Zeus runtime)
    produces identical canonical sets.
    """

    def __init__(self, mirror: ZeusBinaryMirror) -> None:
        self.m = mirror
        self._own: dict[int, _V3OwnFeatures] = {}
        self._identity: dict[tuple[int, int], int] = {}
        self._canon: dict[int, frozenset[int]] = {}
        self._full: dict[int, frozenset[int]] = {}
        self._expanded: dict[int, frozenset[int]] = {}
        self._entry_set: frozenset[int] = frozenset()
        self._exported_set: frozenset[int] = frozenset()
        self._callers: dict[int, set[int]] = {}
        self._split_target: dict[int, int] = {}
        self.subchunk_parent: dict[int, int] = {}

    # ------------------------------------------------------------------ helpers
    def _in_image(self, addr: int) -> bool:
        return self.m.base_ea <= addr < self.m.base_ea + self.m.size

    def _string_hash(self, off: int) -> typing.Optional[int]:
        mem = self.m.memory
        size = self.m.size
        if off < 0 or off >= size:
            return None
        h = 2166136261
        n = 0
        while off + n < size and n < 96:
            c = mem[off + n]
            if c == 0:
                break
            if not (0x20 <= c <= 0x7E or c in (0x09, 0x0A, 0x0D)):
                return None
            h = v3_fnv(h, c)
            n += 1
        return v3_fold16(h) if n >= 3 else None

    def _import_name_at(self, addr: int) -> typing.Optional[str]:
        name = self.m.extern_names.get(addr & 0xFFFFFFFF)
        if name:
            return name
        return self.m.import_slots.get(addr - self.m.base_ea)

    def _slot_import_name(self, slot_addr: int) -> typing.Optional[str]:
        name = self._import_name_at(slot_addr)
        if name:
            return name
        off = slot_addr - self.m.base_ea
        if 0 <= off and off + 4 <= self.m.size:
            return self.m.extern_names.get(_u32(self.m.memory, off))
        return None

    def _float_bits(self, off: int, width: int) -> typing.Optional[int]:
        mem = self.m.memory
        if off < 0 or off + width > self.m.size:
            return None
        if width == 8:
            dval = struct.unpack_from("<d", mem, off)[0]
            try:
                return struct.unpack("<I", struct.pack("<f", dval))[0]
            except (OverflowError, struct.error, ValueError):
                return None
        return _u32(mem, off)

    def resolve_code_target(
        self, off: int, pic_ebx: typing.Optional[int]
    ) -> typing.Optional[tuple[str, typing.Union[str, int]]]:
        """Follow E9 thunks and PLT / IAT stubs. Returns ('imp', name), ('int', offset) or None."""
        m = self.m
        mem = m.memory
        size = m.size
        base = m.base_ea
        for _ in range(8):
            if off < 0 or off >= size:
                name = m.extern_names.get((base + off) & 0xFFFFFFFF)
                return ("imp", name) if name else None
            p = off
            if p + 4 <= size and mem[p : p + 4] == b"\xf3\x0f\x1e\xfb":
                p += 4
            if p + 6 > size:
                return None
            if mem[p] == 0xE9:
                name = m.import_refs.get(p + 1)
                if name:
                    return ("imp", name)
                nxt = p + 5 + _i32(mem, p + 1)
                if nxt == off:
                    return None
                off = nxt
                continue
            if mem[p] == 0xFF and mem[p + 1] in (0x25, 0xA3):
                if mem[p + 1] == 0x25:
                    slot = _u32(mem, p + 2)
                else:
                    got = pic_ebx if pic_ebx else m.got_base
                    if not got:
                        return None
                    slot = (got + _i32(mem, p + 2)) & 0xFFFFFFFF
                name = self._slot_import_name(slot)
                if name:
                    return ("imp", name)
                soff = slot - base
                if 0 <= soff and soff + 4 <= size:
                    val = _u32(mem, soff)
                    if base <= val < base + size and m.is_code_offset(val - base):
                        off = val - base
                        continue
                return None
            if not m.is_code_offset(off):
                return None
            return ("int", off)
        return None

    # ------------------------------------------------------------------ walker
    def own(self, func_off: int) -> _V3OwnFeatures:
        cached = self._own.get(func_off)
        if cached is not None:
            return cached
        self._own[func_off] = _V3OwnFeatures(frozenset(), (), 0)
        res = self._walk(func_off)
        self._own[func_off] = res
        return res

    def _walk(self, func_off: int) -> _V3OwnFeatures:
        m = self.m
        mem = m.memory
        size = m.size
        base = m.base_ea
        eng = m.engfuncs_base
        eng_end = eng + SIZEOF_ENGINEFUNCS_T if eng else 0
        feats: set[int] = set()
        callees: dict[int, bool] = {}
        known: list[typing.Optional[int]] = [None] * 8
        ret_slots = 0
        total = 0

        if func_off < 0 or func_off + 16 > size:
            return _V3OwnFeatures(frozenset(), (), 0)

        p = func_off
        if mem[p : p + 4] == b"\xf3\x0f\x1e\xfb":
            p += 4
        if mem[p : p + 2] == b"\x8b\xff":
            p += 2
        ebp_frame = mem[p] == 0x55 and mem[p + 1 : p + 3] in (b"\x8b\xec", b"\x89\xe5")

        def add(kind: int, val: int) -> None:
            feats.add(v3_feature(kind, val))

        def add_import(name: str) -> None:
            add(V3_IMP, v3_import_hash(name))

        def add_code_ref(target_off: int, is_tail: bool) -> None:
            res = self.resolve_code_target(target_off, known[3])
            if res is None:
                return
            if res[0] == "imp":
                add_import(typing.cast(str, res[1]))
                return
            tgt = typing.cast(int, res[1])
            if tgt != func_off:
                callees[tgt] = callees.get(tgt, True) and is_tail

        def classify_pointee(val: int) -> None:
            if eng and val == eng:
                return
            name = m.extern_names.get(val)
            if name:
                add_import(name)
                return
            voff = val - base
            sh = self._string_hash(voff)
            if sh is not None:
                add(V3_STR, sh)
                return
            if m.is_code_offset(voff):
                add_code_ref(voff, False)

        def classify_addr(addr: int, mode: int, fp_width: int, dst: int) -> None:
            """mode: 0 = address reference (imm / lea), 1 = pointer-sized load, 2 = other memory access."""
            addr &= 0xFFFFFFFF
            if eng and eng <= addr < eng_end:
                if mode == 0 and addr == eng:
                    if dst >= 0:
                        known[dst] = eng
                    return
                add(V3_ENG, (addr - eng) // 4)
                return
            name = self._import_name_at(addr)
            if name:
                add_import(name)
                return
            off = addr - base
            if not (0 <= off < size):
                return
            if fp_width:
                bits = self._float_bits(off, fp_width)
                if bits is not None and bits not in _V3_TRIVIAL_FLOAT_BITS:
                    add(V3_CONST, v3_hash_u32(bits))
                return
            if mode == 1:
                is_ptr_slot = (
                    off in m.reloc_offsets
                    if m.reloc_offsets
                    else (off + 4 <= size and _u32(mem, off) != 0 and self._in_image(_u32(mem, off)))
                )
                if is_ptr_slot and off + 4 <= size:
                    val = _u32(mem, off)
                    slot_name = m.extern_names.get(val)
                    if slot_name:
                        add_import(slot_name)
                    elif eng and val == eng:
                        if dst >= 0:
                            known[dst] = eng
                    elif self._in_image(val):
                        if dst >= 0:
                            known[dst] = val
                        classify_pointee(val)
                return
            sh = self._string_hash(off)
            if sh is not None:
                add(V3_STR, sh)
                return
            if m.is_code_offset(off):
                add_code_ref(off, False)
                return
            if mode == 0 and dst >= 0:
                known[dst] = addr

        regions: collections.deque[int] = collections.deque([func_off])
        seen_regions: set[int] = set()
        visited_insns: set[int] = set()
        out_of_line: set[int] = set()

        while regions and total < V3_MAX_INSNS and len(seen_regions) < V3_MAX_REGIONS:
            start = regions.popleft()
            if start in seen_regions or not (0 <= start < size - 16):
                continue
            seen_regions.add(start)
            cur = start
            max_br = start

            while total < V3_MAX_INSNS and cur < size - 16:
                if mem[cur] == 0xCC:
                    break
                ilen = get_instruction_length(mem, cur)
                if ilen <= 0 or cur + ilen > size:
                    break
                visited_insns.add(cur)
                total += 1
                nxt = cur + ilen

                op_pos = 0
                op16 = False
                addr16 = False
                seg = False
                rep = 0
                while op_pos < ilen and _IS_PREFIX[mem[cur + op_pos]]:
                    pfx = mem[cur + op_pos]
                    if pfx == 0x66:
                        op16 = True
                    elif pfx == 0x67:
                        addr16 = True
                    elif pfx in (0x64, 0x65):
                        seg = True
                    elif pfx in (0xF2, 0xF3):
                        rep = pfx
                    op_pos += 1
                if seg or op_pos >= ilen:
                    cur = nxt
                    continue

                two = False
                three = False
                op = mem[cur + op_pos]
                op_pos += 1
                if op == 0x0F and op_pos < ilen:
                    two = True
                    op = mem[cur + op_pos]
                    op_pos += 1
                    if op in (0x38, 0x3A) and op_pos < ilen:
                        three = True
                        op = mem[cur + op_pos]
                        op_pos += 1

                # ---- direct calls / PIC thunks
                if not two and op == 0xE8 and ilen == 5:
                    rel = _i32(mem, cur + op_pos)
                    tgt = nxt + rel
                    if rel == 0 and nxt < size and 0x58 <= mem[nxt] <= 0x5F and mem[nxt] != 0x5C:
                        known[mem[nxt] - 0x58] = (base + nxt) & 0xFFFFFFFF
                        cur = nxt + 1
                        continue
                    if (
                        0 <= tgt
                        and tgt + 4 <= size
                        and mem[tgt] == 0x8B
                        and (mem[tgt + 1] & 0xC7) == 0x04
                        and mem[tgt + 2] == 0x24
                        and mem[tgt + 3] == 0xC3
                    ):
                        known[(mem[tgt + 1] >> 3) & 7] = (base + nxt) & 0xFFFFFFFF
                        cur = nxt
                        continue
                    ref_name = m.import_refs.get(cur + op_pos)
                    if ref_name:
                        add_import(ref_name)
                    else:
                        add_code_ref(tgt, False)
                    known[0] = known[1] = known[2] = None
                    cur = nxt
                    continue

                # ---- branches
                is_jcc8 = not two and (0x70 <= op <= 0x7F or op in (0xE0, 0xE1, 0xE2, 0xE3))
                is_jcc32 = two and not three and 0x80 <= op <= 0x8F
                if (not two and op in (0xE9, 0xEB)) or is_jcc8 or is_jcc32:
                    if not two and op == 0xE9:
                        rel = _i32(mem, cur + op_pos) if ilen >= 5 else 0
                    elif is_jcc32:
                        rel = _i32(mem, cur + op_pos)
                    else:
                        rel = _i8(mem[cur + op_pos])
                    tgt = nxt + rel
                    uncond = not two and op in (0xE9, 0xEB)
                    if not two and op == 0xE9:
                        ref_name = m.import_refs.get(cur + op_pos)
                        if ref_name:
                            add_import(ref_name)
                        elif tgt in visited_insns or start <= tgt <= max_br:
                            pass
                        elif (
                            0 < rel <= 1024
                            and (tgt & 0xF) != 0
                            and not _is_top_frame_prologue(mem, size, tgt)
                        ):
                            max_br = max(max_br, tgt)
                        elif rel != 0:
                            add_code_ref(tgt, True)
                    elif 0 < rel <= 16384:
                        max_br = max(max_br, tgt)
                    elif rel != 0 and (tgt < start or rel > 16384) and 0 <= tgt < size and m.is_code_offset(tgt):
                        regions.append(tgt)
                        if tgt != func_off:
                            out_of_line.add(tgt)
                    if uncond and cur >= max_br:
                        break
                    cur = nxt
                    continue

                if not two and op in (0xC3, 0xCB, 0xC2):
                    if op == 0xC2 and ilen >= 3:
                        ret_slots = max(ret_slots, _u16(mem, cur + op_pos) // 4)
                    if cur >= max_br:
                        break
                    cur = nxt
                    continue
                if two and not three and op == 0x0B:  # ud2
                    if cur >= max_br:
                        break
                    cur = nxt
                    continue

                # ---- moffs accumulator moves (A0..A3)
                if not two and 0xA0 <= op <= 0xA3 and not addr16 and op_pos + 4 <= ilen:
                    moffs = _u32(mem, cur + op_pos)
                    ref_name = m.import_refs.get(cur + op_pos)
                    if ref_name:
                        add_import(ref_name)
                        if op == 0xA1:
                            known[0] = None
                    elif op == 0xA1:
                        known[0] = None
                        classify_addr(moffs, 1, 0, 0)
                    else:
                        classify_addr(moffs, 2, 0, -1)
                        if op == 0xA0:
                            known[0] = None
                    cur = nxt
                    continue

                # ---- ModR/M decode
                if not two:
                    has_modrm = _OP1_HAS_MODRM[op]
                elif three:
                    has_modrm = True
                else:
                    has_modrm = _OP2_HAS_MODRM[op]

                mod = reg = rm = -1
                disp = 0
                disp_off = -1
                mem_abs: typing.Optional[int] = None
                base_reg = -1
                has_index = False
                mem_op = False
                if has_modrm and op_pos < ilen:
                    modrm = mem[cur + op_pos]
                    mod = (modrm >> 6) & 3
                    reg = (modrm >> 3) & 7
                    rm = modrm & 7
                    dp = op_pos + 1
                    if mod != 3 and not addr16:
                        mem_op = True
                        if rm == 4:
                            sib = mem[cur + dp]
                            dp += 1
                            base_reg = sib & 7
                            has_index = ((sib >> 3) & 7) != 4
                            if base_reg == 5 and mod == 0:
                                base_reg = -1
                                disp_off = cur + dp
                                disp = _i32(mem, cur + dp)
                                dp += 4
                                mem_abs = disp & 0xFFFFFFFF
                        elif rm == 5 and mod == 0:
                            disp_off = cur + dp
                            disp = _i32(mem, cur + dp)
                            dp += 4
                            mem_abs = disp & 0xFFFFFFFF
                        else:
                            base_reg = rm
                        if mod == 1:
                            disp = _i8(mem[cur + dp])
                            dp += 1
                        elif mod == 2:
                            disp_off = cur + dp
                            disp = _i32(mem, cur + dp)
                            dp += 4
                        if base_reg >= 0 and known[base_reg] is not None:
                            mem_abs = (typing.cast(int, known[base_reg]) + disp) & 0xFFFFFFFF

                fp_width = 0
                if mem_op and not two and 0xD8 <= op <= 0xDF:
                    if op == 0xD8:
                        fp_width = 4
                    elif op == 0xDC:
                        fp_width = 8
                    elif op == 0xD9 and reg in (0, 2, 3):
                        fp_width = 4
                    elif op == 0xDD and reg in (0, 2, 3):
                        fp_width = 8
                elif mem_op and two and not three and op in _V3_SSE_FLOAT_OPS:
                    fp_width = 8 if (rep == 0xF2 or (op16 and rep == 0)) else 4

                # ---- indirect call / jmp
                if not two and op == 0xFF and reg in (2, 4):
                    if mem_op:
                        ref_name = m.import_refs.get(disp_off) if disp_off >= 0 and base_reg < 0 else None
                        if ref_name:
                            add_import(ref_name)
                        elif mem_abs is not None:
                            if eng and eng <= mem_abs < eng_end:
                                add(V3_ENG, (mem_abs - eng) // 4)
                            else:
                                slot_name = self._slot_import_name(mem_abs)
                                if slot_name:
                                    add_import(slot_name)
                                elif reg == 4 and has_index:
                                    toff = mem_abs - base
                                    for k in range(512):
                                        if toff < 0 or toff + 4 * k + 4 > size:
                                            break
                                        val = _u32(mem, toff + 4 * k)
                                        if not self._in_image(val) or not m.is_code_offset(val - base):
                                            break
                                        regions.append(val - base)
                                        if (val - base) != func_off:
                                            out_of_line.add(val - base)
                        elif (
                            base_reg >= 0
                            and base_reg != 4
                            and not (base_reg == 5 and ebp_frame)
                            and not has_index
                            and 0 <= disp < 2048
                            and disp % 4 == 0
                        ):
                            add(V3_VT, disp // 4)
                    if reg == 2:
                        known[0] = known[1] = known[2] = None
                        cur = nxt
                        continue
                    if cur >= max_br:
                        break
                    cur = nxt
                    continue

                # ---- immediates
                imm: typing.Optional[int] = None
                imm_off = -1
                imm_small: typing.Optional[int] = None
                skip_const = False
                if not two:
                    if op == 0x68 and not op16 and ilen >= 5:
                        imm_off = cur + ilen - 4
                    elif op == 0x6A:
                        imm_small = _i8(mem[cur + ilen - 1])
                    elif 0xB8 <= op <= 0xBF and not op16 and ilen >= 5:
                        imm_off = cur + ilen - 4
                    elif op in (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D, 0xA9) and not op16 and ilen >= 5:
                        imm_off = cur + ilen - 4
                    elif op in (0x04, 0x0C, 0x14, 0x1C, 0x24, 0x2C, 0x34, 0x3C, 0xA8):
                        imm_small = mem[cur + ilen - 1]
                    elif op == 0xC7 and reg == 0 and not op16 and ilen >= 6:
                        imm_off = cur + ilen - 4
                    elif op == 0xC6 and reg == 0:
                        imm_small = mem[cur + ilen - 1]
                    elif op == 0x81 and not op16 and ilen >= 6:
                        imm_off = cur + ilen - 4
                        skip_const = mod == 3 and rm == 4
                    elif op in (0x80, 0x82):
                        imm_small = mem[cur + ilen - 1]
                    elif op == 0x83:
                        imm_small = _i8(mem[cur + ilen - 1])
                        skip_const = mod == 3 and rm == 4
                    elif op == 0x69 and not op16 and ilen >= 6:
                        imm_off = cur + ilen - 4
                    elif op == 0x6B:
                        imm_small = _i8(mem[cur + ilen - 1])
                    elif op == 0xF7 and reg == 0 and not op16 and ilen >= 6:
                        imm_off = cur + ilen - 4
                    elif op == 0xF6 and reg == 0:
                        imm_small = mem[cur + ilen - 1]
                if imm_off >= 0:
                    imm = _u32(mem, imm_off)

                # PIC GOT setup: add reg, imm32 on a register holding a known address.
                if not two and op == 0x81 and mod == 3 and reg == 0 and imm is not None and known[rm] is not None:
                    known[rm] = (typing.cast(int, known[rm]) + imm) & 0xFFFFFFFF
                    cur = nxt
                    continue
                if not two and op == 0x05 and imm is not None and known[0] is not None:
                    known[0] = (typing.cast(int, known[0]) + imm) & 0xFFFFFFFF
                    cur = nxt
                    continue

                dst_imm_reg = -1
                if not two and 0xB8 <= op <= 0xBF:
                    dst_imm_reg = op - 0xB8
                    known[dst_imm_reg] = None
                elif not two and 0xB0 <= op <= 0xB7:
                    known[op & 3] = None

                if imm is not None:
                    ref_name = m.import_refs.get(imm_off)
                    if ref_name:
                        add_import(ref_name)
                    elif m.imm_is_address(imm, imm_off):
                        if dst_imm_reg >= 0:
                            known[dst_imm_reg] = imm
                        classify_addr(imm, 0, 0, -1)
                    elif not skip_const:
                        sval = imm - 0x100000000 if imm & 0x80000000 else imm
                        if not (-16 <= sval <= 16):
                            add(V3_CONST, v3_hash_u32(imm))
                elif imm_small is not None and not skip_const:
                    if not (-16 <= imm_small <= 16):
                        add(V3_CONST, v3_hash_u32(imm_small & 0xFFFFFFFF))

                # ---- memory operand features
                is_lea = not two and op == 0x8D
                is_load = not two and op == 0x8B
                if mem_op:
                    ref_name = m.import_refs.get(disp_off) if disp_off >= 0 and base_reg < 0 else None
                    if ref_name:
                        add_import(ref_name)
                        if is_lea or is_load:
                            known[reg] = None
                    elif mem_abs is not None:
                        if is_lea:
                            known[reg] = None
                            classify_addr(mem_abs, 0, 0, reg)
                            if known[reg] is None and self._in_image(mem_abs):
                                known[reg] = mem_abs
                        elif is_load:
                            known[reg] = None
                            classify_addr(mem_abs, 1, 0, reg)
                        else:
                            classify_addr(mem_abs, 2, fp_width, -1)
                    elif base_reg >= 0 and base_reg != 4 and not (base_reg == 5 and ebp_frame):
                        if 0x10 <= disp <= 4096:
                            add(V3_FIELD, disp & 0xFFFF)
                        if is_lea or is_load:
                            known[reg] = None
                    elif is_lea or is_load:
                        known[reg] = None

                # ---- register clobber tracking
                if has_modrm and reg >= 0:
                    if is_lea or is_load:
                        if not mem_op and is_load:
                            known[reg] = known[rm]
                    elif not two and op == 0x89 and mod == 3:
                        known[rm] = known[reg]
                    elif (not two and op in _V3_REG_DEST_OPS1) or (
                        two and not three and (op in (0xB6, 0xB7, 0xBE, 0xBF, 0xAF) or 0x40 <= op <= 0x4F)
                    ):
                        known[reg] = None
                    if mod == 3 and not two:
                        if op in _V3_RM_DEST_OPS1 or (op in (0x80, 0x81, 0x82, 0x83) and reg != 7):
                            known[rm] = None
                elif not two and 0x58 <= op <= 0x5F:
                    known[op - 0x58] = None
                elif not two and 0x91 <= op <= 0x97:
                    known[0] = None
                    known[op - 0x90] = None
                elif not two and 0x40 <= op <= 0x4F:
                    known[op & 7] = None

                cur = nxt

        if ret_slots:
            add(V3_RET, ret_slots)
        return _V3OwnFeatures(
            features=frozenset(feats),
            callees=tuple(sorted(callees.items())),
            insn_count=total,
            out_of_line=frozenset(out_of_line),
        )

    # ------------------------------------------------------------------ derived sets
    def _effective_callees(self, func_off: int) -> list[tuple[int, bool]]:
        own = self.own(func_off)
        if not self._entry_set:
            return list(own.callees)
        return [
            (c, is_tail)
            for c, is_tail in own.callees
            if not (is_tail and c not in self._entry_set)
        ]

    def bind_entries(
        self,
        entry_offsets: typing.Iterable[int],
        exported_offsets: typing.Iterable[int] = (),
    ) -> None:
        """
        Bind the binary's indexed function set to identify single-caller GCC .part/.isra
        split bodies and out-of-line .cold fragments so they merge cleanly into their parent.
        """
        self._entry_set = frozenset(entry_offsets)
        self._exported_set = frozenset(exported_offsets)
        self._identity.clear()
        self._full.clear()
        self._canon.clear()
        self._expanded.clear()
        self._callers.clear()
        self._split_target.clear()
        self.subchunk_parent.clear()

        for off in self._entry_set:
            own = self.own(off)
            for c, is_tail in own.callees:
                if is_tail and c not in self._entry_set:
                    continue
                self._callers.setdefault(c, set()).add(off)
            for cold_off in own.out_of_line:
                if cold_off in self._entry_set and cold_off not in self._exported_set:
                    self.subchunk_parent.setdefault(cold_off, off)

        for off in self._entry_set:
            if off in self.subchunk_parent:
                continue
            own = self.own(off)
            if own.insn_count > V3_THIN_HEAD_INSNS:
                continue
            callees = self._effective_callees(off)
            if len(callees) != 1:
                continue
            target, is_tail = callees[0]
            if target == off:
                continue
            callers_of_t = self._callers.get(target, set())
            has_strong = any((f >> 16) in V3_STRONG_KINDS for f in own.features)
            is_single_caller_split = (
                len(callers_of_t) == 1
                and target not in self._exported_set
                and not has_strong
            )
            if is_tail or is_single_caller_split:
                self._split_target[off] = target
                if len(callers_of_t) == 1 and target not in self._exported_set:
                    self.subchunk_parent[target] = off

    def thin_tail(self, func_off: int) -> typing.Optional[int]:
        """Return the absorbed split body / tail-call target of a thin head, if any."""
        if self._entry_set:
            return self._split_target.get(func_off)
        own = self.own(func_off)
        if own.insn_count > V3_THIN_HEAD_INSNS or not own.callees:
            return None
        tails = [c for c, is_tail in own.callees if is_tail]
        if len(tails) != 1 or len(own.callees) != 1 or tails[0] == func_off:
            return None
        return tails[0]

    def identity(self, func_off: int, depth: int = 2) -> int:
        """Build-stable callee identity (strings, engine calls and imports only; -1 if none)."""
        key = (func_off, depth)
        cached = self._identity.get(key)
        if cached is not None:
            return cached
        self._identity[key] = -1
        own = self.own(func_off)
        strong = {f for f in own.features if (f >> 16) in V3_STRONG_KINDS}
        tail = self.thin_tail(func_off)
        callees = self._effective_callees(func_off)
        if tail is not None:
            strong |= {f for f in self.own(tail).features if (f >> 16) in V3_STRONG_KINDS}
            callees = [ct for ct in callees if ct[0] != tail] + self._effective_callees(tail)
        if not strong and depth > 1:
            for callee, _ in callees:
                sub = self.identity(callee, depth - 1)
                if sub >= 0:
                    strong.add(v3_feature(V3_CALL, sub))
        value = v3_hash_features(strong) if strong else -1
        self._identity[key] = value
        return value

    def full(self, func_off: int) -> frozenset[int]:
        cached = self._full.get(func_off)
        if cached is not None:
            return cached
        own = self.own(func_off)
        out = set(own.features)
        for callee, _ in self._effective_callees(func_off):
            ident = self.identity(callee)
            if ident >= 0:
                out.add(v3_feature(V3_CALL, ident))
        res = frozenset(out)
        self._full[func_off] = res
        return res

    def canonical(self, func_off: int) -> frozenset[int]:
        cached = self._canon.get(func_off)
        if cached is not None:
            return cached
        tail = self.thin_tail(func_off)
        if tail is None:
            res = self.full(func_off)
        else:
            own = self.own(func_off)
            tail_own = self.own(tail)
            out = set(own.features) | set(tail_own.features)
            merged_callees = [
                c for c, _ in self._effective_callees(func_off) if c != tail
            ] + [c for c, _ in self._effective_callees(tail) if c != func_off]
            for callee in merged_callees:
                ident = self.identity(callee)
                if ident >= 0:
                    out.add(v3_feature(V3_CALL, ident))
            res = frozenset(out)
        self._canon[func_off] = res
        return res

    def expanded(self, func_off: int) -> frozenset[int]:
        """Canonical set plus strong features of direct callees (fuzzy matching across inlining changes)."""
        cached = self._expanded.get(func_off)
        if cached is not None:
            return cached
        out = set(self.canonical(func_off))
        callees = [c for c, _ in self._effective_callees(func_off)]
        tail = self.thin_tail(func_off)
        if tail is not None:
            callees.extend(c for c, _ in self._effective_callees(tail))
        for callee in callees:
            out |= {f for f in self.own(callee).features if (f >> 16) in V3_STRONG_KINDS}
        res = frozenset(out)
        self._expanded[func_off] = res
        return res

    def caller_identities_set(self, func_off: int) -> frozenset[int]:
        """Set of build-stable identities of direct callers of func_off."""
        out: set[int] = set()
        for caller in self._callers.get(func_off, ()):
            parent = self.subchunk_parent.get(caller, caller)
            ident = self.identity(parent)
            if ident >= 0:
                out.add(ident)
        return frozenset(out)


# =============================================================================
# Zeus 3-Pass Function Index, Lookup Engine, and Unique Sigil Generators
# =============================================================================


@dataclasses.dataclass(slots=True)
class CachedSigilEntry:
    """Indexed function entry mirroring ZeusCachedSigilEntry in FindAllSigils."""

    live_addr: int
    func_start_off: int
    tokens: list[int]
    packed_tokens: bytes
    token_inst_offsets: list[int]
    ret_slots: int
    cum_weights: array.array


@dataclasses.dataclass(slots=True, frozen=True)
class GeneratedSigilResult:
    """Verified unique Sigil result ready for clipboard export and IDA logging."""

    sigil: str
    resolved_ea: int
    anchor_ea: int
    method: str
    is_global: bool
    token_weight: int
    details: str = ""


class ZeusSigilIndex:
    """Builds Zeus's 3-pass function cache and performs exact Sigil creation and lookup."""

    def __init__(
        self,
        mirror: ZeusBinaryMirror,
        progress_cb: typing.Optional[typing.Callable[[str], None]] = None,
        cancel_cb: typing.Optional[typing.Callable[[], bool]] = None,
    ) -> None:
        self.mirror = mirror
        self._progress_cb = progress_cb
        self._cancel_cb = cancel_cb or (lambda: False)
        self._last_cancel_poll = 0.0
        self._poll_ticks = 0
        self.entries: list[CachedSigilEntry] = []
        self._by_first_token: dict[int, list[CachedSigilEntry]] = {}
        self._by_live_addr: dict[int, CachedSigilEntry] = {}
        self._mid_token_postings: typing.Optional[dict[int, list[CachedSigilEntry]]] = None
        self._call_xrefs_cache: typing.Optional[dict[int, list[tuple[int, int]]]] = None
        self._v3 = SigilV3Extractor(mirror)
        self._v3_active_entries: list[CachedSigilEntry] = []
        self._v3_by_tier: list[dict[frozenset[int], list[CachedSigilEntry]]] = [
            {} for _ in V3_TIER_KINDS
        ]
        self._v3_inv: dict[int, list[CachedSigilEntry]] = {}
        self._v3_idf_weight: dict[int, float] = {}
        self._build_index(progress_cb)

    def _poll_cancel(self) -> None:
        self._poll_ticks += 1
        if (self._poll_ticks & 63) != 0:
            return
        now = time.monotonic()
        if (now - self._last_cancel_poll) >= 0.04:
            self._last_cancel_poll = now
            if self._cancel_cb():
                raise UserCanceledError()

    def _build_index(
        self, progress_cb: typing.Optional[typing.Callable[[str], None]]
    ) -> None:
        mirror = self.mirror
        mem = mirror.memory
        lib_size = mirror.size
        visited_offsets: set[int] = set()
        resolved_addrs: set[int] = set()
        discovered_calls: list[int] = []

        def index_offset(off: int, collect_calls: bool) -> None:
            if (
                off >= 4
                and mem[off - 4] == 0xF3
                and mem[off - 3] == 0x0F
                and mem[off - 2] == 0x1E
                and mem[off - 1] == 0xFB
            ):
                off -= 4
            if (
                not mirror.is_exec_indexable_offset(off)
                or is_msvc_eh_unwind_stub(mem, off, lib_size)
                or is_elf_plt_stub(mem, off, lib_size)
                or off in visited_offsets
            ):
                return
            visited_offsets.add(off)
            self._poll_cancel()

            if collect_calls:
                walk = off
                max_br = off
                for _ in range(256):
                    if not mirror.is_exec_indexable_offset(walk):
                        break
                    b_val = mem[walk]
                    if b_val == 0xCC:
                        break
                    if b_val in (0xC3, 0xC2, 0xCB) and walk >= max_br:
                        break
                    step_len = get_instruction_length(mem, walk)
                    if 0x70 <= b_val <= 0x7F and step_len == 2:
                        r8 = _i8(mem[walk + 1])
                        if r8 > 0:
                            max_br = max(max_br, walk + 2 + r8)
                    elif b_val == 0xEB and step_len == 2:
                        r8 = _i8(mem[walk + 1])
                        if r8 > 0:
                            max_br = max(max_br, walk + 2 + r8)
                        elif walk >= max_br:
                            break
                    elif b_val == 0x0F and step_len == 6 and 0x80 <= mem[walk + 1] <= 0x8F:
                        r32 = _i32(mem, walk + 2)
                        if 0 < r32 <= 2048:
                            max_br = max(max_br, walk + 6 + r32)
                    elif b_val == 0xE8 and step_len == 5:
                        if (walk + 1) not in mirror.import_refs:
                            rel = _i32(mem, walk + 1)
                            dest = walk + 5 + rel
                            if (
                                rel not in (0, -4)
                                and dest >= 0
                                and mirror.is_exec_indexable_offset(dest)
                            ):
                                discovered_calls.append(dest)
                    walk += step_len

            resolved_ea, resolved_off = mirror.resolve_thunk_index_off(off)
            if (
                is_msvc_eh_unwind_stub(mem, resolved_off, lib_size)
                or is_elf_plt_stub(mem, resolved_off, lib_size)
                or resolved_ea in resolved_addrs
            ):
                return

            inst_offsets: list[int] = []
            _, tokens, _, _ = analyze_mirror_function(
                mirror,
                resolved_off,
                resolved_off,
                collect_globals=False,
                out_inst_offsets=inst_offsets,
            )
            if not tokens:
                return

            resolved_addrs.add(resolved_ea)
            ret_slots = (tokens[-1] & 0x0F) if (tokens[-1] >> 8) == 9 else -1
            packed = array.array("H", tokens).tobytes()
            cum_w = array.array("H", [0])
            running_w = 0
            for tok in tokens:
                running_w += get_sigil_token_weight(tok)
                cum_w.append(running_w)
            entry = CachedSigilEntry(
                live_addr=resolved_ea,
                func_start_off=resolved_off,
                tokens=tokens,
                packed_tokens=packed,
                token_inst_offsets=inst_offsets,
                ret_slots=ret_slots,
                cum_weights=cum_w,
            )
            self.entries.append(entry)
            self._by_first_token.setdefault(tokens[0], []).append(entry)
            self._by_live_addr[resolved_ea] = entry

        if progress_cb:
            progress_cb("Indexing executable prologues (Pass 1/3)...")

        # Pass 1: Standard prologues strictly inside executable code sections.
        scan_code_ranges = mirror.code_ranges or mirror.exec_ranges
        for s_off, e_off in scan_code_ranges:
            last_accepted_off = -1
            for i in iter_candidate_entry_offsets(
                mem, s_off, e_off, mirror.is_linux_elf
            ):
                is_entry = is_function_entry_point(mem, e_off, i)
                if (
                    not is_entry
                    and mirror.is_linux_elf
                    and (i % 16) == 0
                    and i >= 4
                    and mem[i] not in (0x00, 0xCC, 0x90, 0xE9)
                    and get_alignment_nop_length(mem, lib_size, i) == 0
                    and mem[i - 1] == 0x00
                    and mem[i - 2] in (0x26, 0x27, 0x00)
                ):
                    is_entry = True
                if is_entry:
                    if last_accepted_off >= 0 and is_inside_active_stream(
                        mem, last_accepted_off, i
                    ):
                        continue
                    last_accepted_off = i
                    index_offset(i, True)

        if progress_cb:
            progress_cb("Indexing discovered E8 callees (Pass 2/3)...")

        # Pass 2: Unpadded FPO functions reached via verified E8 calls.
        initial_calls = list(discovered_calls)
        discovered_calls.clear()
        for call_off in initial_calls:
            index_offset(call_off, False)

        if progress_cb:
            progress_cb("Indexing exported, symbol, and vtable functions (Pass 3/3)...")

        # Pass 3: Exported DLL functions (PE), ELF .dynsym/.symtab/.eh_frame functions,
        # and relocated C++ vtable / callback function pointers (critical for stripped .so mods).
        if not mirror.is_linux_elf:
            for exp_rva in mirror.export_rvas:
                if mirror.is_exec_indexable_offset(exp_rva):
                    index_offset(exp_rva, True)
        else:
            for sym_off in mirror.elf_func_offsets:
                if mirror.is_exec_indexable_offset(sym_off):
                    index_offset(sym_off, True)

        if mirror.reloc_offsets:
            jump_table_slots: set[int] = set()
            for s_off, e_off in scan_code_ranges:
                pos = mem.find(b"\xff\x24", s_off, max(s_off, e_off - 7))
                while pos >= 0:
                    if (mem[pos + 2] & 0xC7) == 0x85:
                        jt_off = _u32(mem, pos + 3) - mirror.base_ea
                        for k in range(512):
                            slot_off = jt_off + k * 4
                            if slot_off not in mirror.reloc_offsets:
                                break
                            jump_table_slots.add(slot_off)
                    pos = mem.find(b"\xff\x24", pos + 1, max(s_off, e_off - 7))

            for roff in mirror.reloc_offsets:
                if (
                    mirror.is_code_offset(roff)
                    or roff in jump_table_slots
                    or roff + 4 > lib_size
                ):
                    continue
                target_off = _u32(mem, roff) - mirror.base_ea
                if (
                    mirror.is_exec_indexable_offset(target_off)
                    and (
                        (target_off & 0x0F) == 0
                        or _is_top_frame_prologue(mem, lib_size, target_off)
                    )
                    and get_alignment_nop_length(mem, lib_size, target_off) == 0
                ):
                    index_offset(target_off, True)

        while discovered_calls:
            batch = list(discovered_calls)
            discovered_calls.clear()
            for call_off in batch:
                index_offset(call_off, False)

        self._build_v3_index(progress_cb)

    def _build_v3_index(
        self, progress_cb: typing.Optional[typing.Callable[[str], None]]
    ) -> None:
        if progress_cb:
            progress_cb("Building compiler-invariant Sigil v3 index...")

        mirror = self.mirror
        exported_offs: set[int] = set(mirror.export_rvas)
        for sym_ea in mirror.symbols.values():
            rel = sym_ea - mirror.base_ea
            if 0 <= rel < mirror.size:
                exported_offs.add(mirror.resolve_thunk_index_off(rel)[1])

        for idx, entry in enumerate(self.entries):
            if (idx & 127) == 0:
                self._poll_cancel()
            self._v3.own(entry.func_start_off)

        entry_offs = [e.func_start_off for e in self.entries]
        self._v3.bind_entries(entry_offs, exported_offs)

        self._v3_active_entries = [
            e
            for e in self.entries
            if e.func_start_off not in self._v3.subchunk_parent
        ]
        self._v3_by_tier = [{} for _ in V3_TIER_KINDS]
        self._v3_inv = {}

        for idx, entry in enumerate(self._v3_active_entries):
            if (idx & 127) == 0:
                self._poll_cancel()
            cf = self._v3.canonical(entry.func_start_off)
            if not cf:
                continue
            for tier_idx in range(len(V3_TIER_KINDS)):
                ts = v3_tier_set(cf, tier_idx)
                if ts:
                    self._v3_by_tier[tier_idx].setdefault(ts, []).append(entry)
            for feat in cf:
                self._v3_inv.setdefault(feat, []).append(entry)

        n_active = max(1, len(self._v3_active_entries))
        self._v3_idf_weight = {
            feat: V3_WEIGHTS.get(feat >> 16, 1)
            * (1.0 + 0.35 * math.log(n_active / max(1, len(postings))))
            for feat, postings in self._v3_inv.items()
        }

    def _ensure_mid_postings(self) -> dict[int, list[CachedSigilEntry]]:
        if self._mid_token_postings is not None:
            return self._mid_token_postings

        postings: dict[int, list[CachedSigilEntry]] = {}
        for entry in self.entries:
            self._poll_cancel()
            if len(entry.tokens) <= 1:
                continue
            for tok in set(entry.tokens[1:]):
                postings.setdefault(tok, []).append(entry)

        self._mid_token_postings = postings
        return postings

    def _scan_mid_slice_hits(
        self,
        target_tokens: typing.Sequence[int],
        ret_slots: int = -1,
        has_inline_offset: bool = False,
        max_results: int = 0,
    ) -> list[tuple[int, int]]:
        """
        Exact port of Mode B Step 2 in ZeusFunctionManager::FindAllSigils:
        locate contiguous mid-function token slices starting on instruction boundaries.
        """
        target_len = len(target_tokens)
        if target_len == 0:
            return []

        postings = self._ensure_mid_postings()
        rarest_tok = min(
            dict.fromkeys(target_tokens), key=lambda t: len(postings.get(t, ()))
        )
        cand_entries = postings.get(rarest_tok)
        if not cand_entries:
            return []

        packed_target = array.array("H", target_tokens).tobytes()
        ends_in_ret = (target_tokens[-1] >> 8) == 9
        hits: list[tuple[int, int]] = []
        seen_funcs: set[int] = set()

        for entry in cand_entries:
            self._poll_cancel()
            if len(entry.tokens) <= target_len:
                continue
            if (
                ends_in_ret
                and ret_slots >= 0
                and entry.ret_slots >= 0
                and ret_slots != entry.ret_slots
            ):
                continue

            idx_byte = entry.packed_tokens.find(packed_target, 2)
            while idx_byte >= 2:
                if (idx_byte & 1) == 0:
                    pos = idx_byte >> 1
                    inst_offs = entry.token_inst_offsets
                    if pos >= len(inst_offs) or inst_offs[pos] != inst_offs[pos - 1]:
                        mid_off = entry.func_start_off + (
                            inst_offs[pos] if pos < len(inst_offs) else 0
                        )
                        hits.append((entry.func_start_off, mid_off))
                        seen_funcs.add(entry.func_start_off)
                        if not has_inline_offset:
                            break
                        if max_results > 0 and len(hits) >= max_results:
                            return hits
                idx_byte = entry.packed_tokens.find(packed_target, idx_byte + 1)

            if not has_inline_offset and max_results > 0 and len(seen_funcs) >= max_results:
                return hits

        return hits

    def find_all_sigils(
        self, sigil: str, max_results: int = 0, allow_fuzzy: bool = True
    ) -> list[int]:
        """Exact port of ZeusFunctionManager::FindAllSigils (plus '@symbol' lookup)."""
        if not sigil or self.mirror.size <= 32:
            return []

        clean_sigil, inline_offset, has_inline_offset = split_inline_sigil_offset(sigil)
        if not clean_sigil:
            return []

        mirror = self.mirror

        # '@symbol' lookup matching ResolveSigilTarget Step 1.
        if clean_sigil.startswith("@"):
            sym_name = clean_sigil[1:]
            sym_ea = mirror.symbols.get(sym_name, 0)
            if sym_ea == 0 and _HAS_IDA:
                cand_ea = idaapi.get_name_ea(idaapi.BADADDR, sym_name)
                if cand_ea != idaapi.BADADDR:
                    sym_ea = int(cand_ea)
            if sym_ea != 0:
                if has_inline_offset:
                    sym_ea += inline_offset
                rel = sym_ea - mirror.base_ea
                is_exec = 0 <= rel < mirror.size and mirror.is_exec_offset(rel)
                return [mirror.resolve_thunk_ea(sym_ea) if is_exec else sym_ea]

        # Raw byte signature fallback matching FindAllSigils.
        if is_byte_signature_string(clean_sigil):
            raw_matches = find_all_pattern_matches(mirror.memory, clean_sigil)
            results: list[int] = []
            if has_inline_offset:
                for off in raw_matches:
                    results.append(
                        mirror.resolve_thunk_ea(mirror.base_ea + off + inline_offset)
                    )
            else:
                _, wildcards = parse_byte_signature_pattern(clean_sigil)
                seen: set[int] = set()
                for off in raw_matches:
                    resolved = mirror.resolve_smart_signature(
                        mirror.base_ea + off, wildcards
                    )
                    if resolved not in seen:
                        seen.add(resolved)
                        results.append(resolved)
            return results

        def apply_result_offset(addr: int, is_global: bool) -> int:
            if has_inline_offset:
                addr += inline_offset
            return addr if is_global else mirror.resolve_thunk_ea(addr)

        # =====================================================================
        # Sigil v3: Compiler-Invariant Canonical Feature-Set Resolution
        # =====================================================================
        v3_desc = decode_sigil_v3(clean_sigil)
        if v3_desc is not None:
            return self._resolve_sigil_v3(
                v3_desc,
                apply_result_offset=apply_result_offset,
                max_results=max_results,
                allow_fuzzy=allow_fuzzy,
            )

        desc = decode_sigil_descriptor(clean_sigil)
        if desc is None:
            return []

        # =====================================================================
        # MODE A: Global Variable Extraction Sigil (Tag 10 / Tag 11)
        # =====================================================================
        if desc.extracts_global:
            matched_funcs: list[CachedSigilEntry] = []

            if desc.tokens:
                packed_prefix = array.array("H", desc.tokens).tobytes()
                for entry in self._by_first_token.get(desc.tokens[0], ()):
                    if entry.packed_tokens.startswith(packed_prefix):
                        matched_funcs.append(entry)

            if not matched_funcs and allow_fuzzy and desc.tokens:
                target_len = len(desc.tokens)
                complete_fn = (desc.tokens[-1] >> 8) == 9
                target_weight = compute_tokens_weight(desc.tokens)
                if target_weight >= 8:
                    target_anchor_w = get_sigil_anchor_weight(desc.tokens)
                    req_anchor_w = (
                        max(4, target_anchor_w // 2)
                        if target_anchor_w >= 4
                        else target_anchor_w
                    )
                    extra = (
                        max(12, target_len // 2)
                        if complete_fn
                        else max(10, (target_len * 2) // 3)
                    )
                    best_score = 0.0
                    second_score = 0.0
                    best_anchor_w = 0
                    best_entry: typing.Optional[CachedSigilEntry] = None
                    fuzzy_entries: list[CachedSigilEntry] = []

                    for entry in self.entries:
                        if not entry.tokens:
                            continue
                        if not mirror.is_linux_elf:
                            if (
                                desc.ret_slots >= 0
                                and entry.ret_slots > 0
                                and desc.ret_slots != entry.ret_slots
                            ):
                                continue
                        else:
                            if (
                                desc.ret_slots > 0
                                and entry.ret_slots > 0
                                and desc.ret_slots != entry.ret_slots
                            ):
                                continue

                        win_len = min(len(entry.tokens), target_len + extra)
                        norm_len = (
                            win_len
                            if complete_fn
                            else min(len(entry.tokens), target_len + (extra // 4))
                        )
                        cand_weight = entry.cum_weights[norm_len]
                        if cand_weight * 5 < target_weight * 2:
                            continue

                        win_weight = entry.cum_weights[win_len]
                        max_possible_dp = (
                            target_weight if target_weight < win_weight else win_weight
                        )
                        upper_bound = 0.60 * (max_possible_dp / target_weight) + 0.40 * (
                            (2.0 * max_possible_dp) / (target_weight + cand_weight)
                        )
                        if upper_bound <= second_score and upper_bound < 0.60:
                            continue

                        matched_w, matched_aw = _weighted_lcs_with_anchors(
                            desc.tokens, entry.tokens[:win_len]
                        )
                        recall = matched_w / target_weight
                        dice = (2.0 * matched_w) / (target_weight + cand_weight)
                        score = 0.60 * recall + 0.40 * dice

                        if score > best_score:
                            second_score = best_score
                            best_score = score
                            best_entry = entry
                            best_anchor_w = matched_aw
                        elif score > second_score:
                            second_score = score

                        if score >= 0.60 and matched_aw >= req_anchor_w:
                            fuzzy_entries.append(entry)

                    if (
                        best_entry is not None
                        and best_score >= 0.60
                        and (best_score - second_score) >= 0.08
                        and best_anchor_w >= req_anchor_w
                    ):
                        matched_funcs.append(best_entry)
                    elif len(fuzzy_entries) >= 2:
                        matched_funcs = fuzzy_entries

            unique_globals: set[int] = set()
            live_results: list[int] = []
            for fn_entry in matched_funcs:
                global_addr = extract_global_from_function(
                    mirror, fn_entry.func_start_off, desc
                )
                if global_addr != 0:
                    final_global = apply_result_offset(global_addr, True)
                    if final_global not in unique_globals:
                        unique_globals.add(final_global)
                        live_results.append(final_global)
                        if max_results > 0 and len(live_results) >= max_results:
                            return live_results
            return live_results

        # =====================================================================
        # MODE B: Function & Mid-Function Sigil Resolution
        # =====================================================================
        target_tokens = desc.tokens
        target_len = len(target_tokens)
        if target_len == 0:
            return []

        ends_in_ret = (target_tokens[-1] >> 8) == 9
        has_fwd_branch = any((t >> 8) in (4, 15) for t in target_tokens)
        require_exact_stub_len = target_len <= 4 and ends_in_ret and not has_fwd_branch

        # 1. Exact Function Entry Token-Prefix Match Pass.
        bucket = self._by_first_token.get(target_tokens[0])
        if bucket:
            packed_target = array.array("H", target_tokens).tobytes()
            seen_entry: set[int] = set()
            entry_results: list[int] = []
            for entry in bucket:
                if len(entry.tokens) < target_len:
                    continue
                if require_exact_stub_len and len(entry.tokens) != target_len:
                    continue
                if entry.packed_tokens.startswith(packed_target):
                    hit_ea = apply_result_offset(entry.live_addr, False)
                    if hit_ea not in seen_entry:
                        seen_entry.add(hit_ea)
                        entry_results.append(hit_ea)
                        if max_results > 0 and len(entry_results) >= max_results:
                            return entry_results
            if entry_results:
                return entry_results

        # 2. Exact Mid-Function Contiguous Token-Slice Pass.
        mid_hits = self._scan_mid_slice_hits(
            target_tokens,
            ret_slots=desc.ret_slots,
            has_inline_offset=has_inline_offset,
            max_results=0,
        )
        if mid_hits:
            seen_mid: set[int] = set()
            results_mid: list[int] = []
            for func_off, mid_off in mid_hits:
                resolved = (
                    apply_result_offset(mirror.base_ea + mid_off, False)
                    if has_inline_offset
                    else mirror.resolve_thunk_ea(mirror.base_ea + func_off)
                )
                if resolved not in seen_mid:
                    seen_mid.add(resolved)
                    results_mid.append(resolved)
                    if max_results > 0 and len(results_mid) >= max_results:
                        return results_mid
            if results_mid:
                return results_mid

        if not allow_fuzzy:
            return []

        # 3. Cross-Build Weighted Fuzzy Pass (prefix-windowed weighted LCS).
        target_ret_slots = desc.ret_slots
        target_weight = compute_tokens_weight(target_tokens)
        if target_weight < 10:
            return []

        target_anchor_w = get_sigil_anchor_weight(target_tokens)
        req_anchor_w = (
            max(4, target_anchor_w // 2) if target_anchor_w >= 4 else target_anchor_w
        )
        extra = (
            max(12, target_len // 2)
            if ends_in_ret
            else max(10, (target_len * 2) // 3)
        )

        best_score = 0.0
        second_score = 0.0
        best_anchor_w = 0
        best_addr: typing.Optional[int] = None
        fuzzy_results: list[int] = []

        for idx, entry in enumerate(self.entries):
            if (idx & (_CANCEL_POLL_STRIDE - 1)) == 0:
                self._poll_cancel()
            if not entry.tokens:
                continue

            if not mirror.is_linux_elf:
                if (
                    target_ret_slots >= 0
                    and entry.ret_slots > 0
                    and target_ret_slots != entry.ret_slots
                ):
                    continue
            else:
                if (
                    target_ret_slots > 0
                    and entry.ret_slots > 0
                    and target_ret_slots != entry.ret_slots
                ):
                    continue

            win_len = min(len(entry.tokens), target_len + extra)
            norm_len = (
                win_len
                if ends_in_ret
                else min(len(entry.tokens), target_len + (extra // 4))
            )
            cand_weight = entry.cum_weights[norm_len]
            if cand_weight * 5 < target_weight * 2:
                continue

            win_weight = entry.cum_weights[win_len]
            max_possible_dp = (
                target_weight if target_weight < win_weight else win_weight
            )
            upper_bound = 0.60 * (max_possible_dp / target_weight) + 0.40 * (
                (2.0 * max_possible_dp) / (target_weight + cand_weight)
            )
            if upper_bound <= second_score and upper_bound < 0.62:
                continue

            matched_w, matched_aw = _weighted_lcs_with_anchors(
                target_tokens, entry.tokens[:win_len]
            )
            recall = matched_w / target_weight
            dice = (2.0 * matched_w) / (target_weight + cand_weight)
            score = 0.60 * recall + 0.40 * dice

            if score > best_score:
                second_score = best_score
                best_score = score
                best_addr = apply_result_offset(entry.live_addr, False)
                best_anchor_w = matched_aw
            elif score > second_score:
                second_score = score

            if score >= 0.62 and matched_aw >= req_anchor_w:
                fuzzy_results.append(apply_result_offset(entry.live_addr, False))

        if (
            best_addr is not None
            and best_score >= 0.62
            and (best_score - second_score) >= 0.10
            and best_anchor_w >= req_anchor_w
        ):
            return [best_addr]

        if len(fuzzy_results) >= 2:
            return fuzzy_results

        return []

    def verify_unique_sigil(
        self,
        sigil: str,
        expected_ea: int,
        func_head_resolver: typing.Optional[typing.Callable[[int], int]] = None,
    ) -> typing.Optional[int]:
        """
        Verify that sigil resolves to a single address in memory matching expected_ea.

        Returns the single resolved EA on success, or None if 0 or >1 entries match.
        """
        if not sigil:
            return None
        matches = self.find_all_sigils(sigil, max_results=2, allow_fuzzy=False)
        if len(matches) != 1:
            return None

        hit_ea = matches[0]
        if hit_ea == expected_ea:
            return hit_ea

        resolved_expected = self.mirror.resolve_thunk_ea(expected_ea)
        if hit_ea == resolved_expected:
            return hit_ea

        if func_head_resolver is not None:
            if func_head_resolver(hit_ea) == func_head_resolver(resolved_expected):
                return hit_ea

        return None

    def _select_unique_prefix_sigil(
        self,
        tokens: typing.Sequence[int],
        expected_ea: int,
        is_entry: bool,
        inline_delta: typing.Optional[int] = None,
        func_head_resolver: typing.Optional[typing.Callable[[int], int]] = None,
    ) -> tuple[typing.Optional[tuple[str, int, int]], str]:
        """
        Grow a minimal Semantic Sigil v2 token prefix until verify_unique_sigil
        confirms a strict 1-of-1 match for expected_ea.

        Returns ((sigil, verified_ea, weight), last_tested_sigil).
        """
        if not tokens:
            return None, ""

        min_k = len(tokens)
        acc_w = 0
        for idx, tok in enumerate(tokens):
            acc_w += get_sigil_token_weight(tok)
            if (idx + 1) >= 10 and acc_w >= 20:
                min_k = idx + 1
                break

        step_caps = (14, 18, 24, 32, 44, 60, 88, 128, 192, 256, 384, 512)
        try_caps = [min_k]
        for step in step_caps:
            if min_k < step < len(tokens):
                try_caps.append(step)
        if try_caps[-1] != len(tokens):
            try_caps.append(len(tokens))

        valid_fallback: typing.Optional[tuple[str, int, int]] = None
        last_tested = ""

        for cap_k in try_caps:
            self._poll_cancel()
            sub_toks = tokens[:cap_k]
            nibbles = pack_sigil_tokens_to_nibbles(sub_toks)
            base_sigil = encode_distances(nibbles)
            if not base_sigil:
                continue
            full_sigil = (
                f"{base_sigil}{format_inline_offset(inline_delta)}"
                if inline_delta is not None
                else base_sigil
            )
            last_tested = full_sigil

            verified_ea = self.verify_unique_sigil(
                full_sigil, expected_ea, func_head_resolver
            )
            if verified_ea is not None:
                weight = compute_tokens_weight(sub_toks)
                if (
                    is_entry
                    and inline_delta is None
                    and cap_k < 20
                    and cap_k < len(tokens)
                ):
                    # Step up once on short prefixes if they also appear mid-body in another function.
                    own_off = verified_ea - self.mirror.base_ea
                    mid_overlaps = self._scan_mid_slice_hits(sub_toks, max_results=2)
                    has_other_mid = any(f_off != own_off for f_off, _ in mid_overlaps)
                    if has_other_mid:
                        if valid_fallback is None:
                            valid_fallback = (full_sigil, verified_ea, weight)
                        continue
                return (full_sigil, verified_ea, weight), last_tested

        return valid_fallback, last_tested

    def _build_verified_global_sigil(
        self,
        full_tokens: typing.Sequence[int],
        hit: RawGlobalHit,
        expected_global_ea: int,
    ) -> typing.Optional[tuple[str, int, int]]:
        """Grow enclosing function token prefix until the Tag 10/11 global Sigil is 1-of-1 unique."""
        if not full_tokens:
            return None

        for raw_cap in (14, 24, 40, 72, 128, len(full_tokens)):
            cap = min(raw_cap, len(full_tokens))
            if hit.token_idx > cap and (hit.token_idx - cap) > 255:
                cap = min(len(full_tokens), hit.token_idx)
            var_nibbles = build_global_var_sigil_nibbles(full_tokens, cap, hit)
            var_sigil = encode_distances(var_nibbles)
            verified = self.verify_unique_sigil(var_sigil, expected_global_ea)
            if verified is not None:
                return var_sigil, verified, compute_tokens_weight(full_tokens[:cap])
            if cap == len(full_tokens):
                break
        return None

    def _resolve_indexed_func_off(self, code_ea: int) -> int:
        """Find the enclosing function start offset in mirror for code_ea."""
        mirror = self.mirror
        resolved_ea = mirror.resolve_thunk_ea(code_ea)
        entry = self._by_live_addr.get(resolved_ea)
        if entry is not None:
            return entry.func_start_off

        rel_off = code_ea - mirror.base_ea
        if is_function_entry_point(mirror.memory, mirror.size, rel_off):
            return rel_off

        back_ea = mirror.backtrack_to_function_start_ea(rel_off)
        if mirror.base_ea <= back_ea < mirror.base_ea + mirror.size:
            cand_off = back_ea - mirror.base_ea
            if cand_off <= rel_off and verify_instruction_stream(
                mirror.memory, cand_off, rel_off
            ):
                return cand_off
        return rel_off

    def _resolve_sigil_v3(
        self,
        v3_desc: DecodedSigilV3,
        apply_result_offset: typing.Callable[[int, bool], int],
        max_results: int = 0,
        allow_fuzzy: bool = True,
    ) -> list[int]:
        """Resolve a Sigil v3 descriptor via exact tier match, core-anchor match, or IDF fuzzy set match."""
        q_feats = v3_desc.features
        if not q_feats:
            return []

        tier_idx = min(v3_desc.tier, len(V3_TIER_KINDS) - 1)
        kinds = V3_TIER_KINDS[tier_idx]
        ctx_set = set(v3_desc.ctx)

        def emit_entries(entries: typing.Iterable[CachedSigilEntry]) -> list[int]:
            seen: set[int] = set()
            out: list[int] = []
            for ent in entries:
                ea = apply_result_offset(ent.live_addr, False)
                if ea not in seen:
                    seen.add(ea)
                    out.append(ea)
                    if max_results > 0 and len(out) >= max_results:
                        return out
            return out

        # 1. Exact tier feature-set match (plus caller context disambiguation when present).
        exact_hits = self._v3_by_tier[tier_idx].get(q_feats)
        if exact_hits:
            if ctx_set:
                ctx_hits = [
                    ent
                    for ent in exact_hits
                    if ctx_set <= self._v3.caller_identities_set(ent.func_start_off)
                ]
                if ctx_hits:
                    return emit_entries(ctx_hits)
                if not allow_fuzzy:
                    return []
            else:
                return emit_entries(exact_hits)

        if not allow_fuzzy:
            return []

        # 2. Lower-tier core-anchor exact match (survives struct offset shifts & helper changes).
        if not ctx_set:
            for lower_t in range(tier_idx):
                sub = v3_tier_set(q_feats, lower_t)
                if v3_weight(sub) >= 8:
                    lower_hits = self._v3_by_tier[lower_t].get(sub)
                    if lower_hits and len(lower_hits) == 1:
                        return emit_entries(lower_hits)

        # 3. Cross-build IDF-weighted canonical & expanded set similarity.
        cand_map: dict[int, CachedSigilEntry] = {}
        for feat in q_feats:
            for ent in self._v3_inv.get(feat, ()):
                cand_map[ent.func_start_off] = ent
        if not cand_map:
            return []

        idf = self._v3_idf_weight

        def f_weight(f: int) -> float:
            w = idf.get(f)
            return w if w is not None else float(V3_WEIGHTS.get(f >> 16, 1))

        wq = sum(f_weight(f) for f in q_feats)
        if wq <= 0.0:
            return []

        scored: list[tuple[float, int, CachedSigilEntry]] = []
        for idx, (f_off, ent) in enumerate(cand_map.items()):
            if (idx & 127) == 0:
                self._poll_cancel()

            cf = frozenset(f for f in self._v3.canonical(f_off) if (f >> 16) in kinds)
            if not cf:
                continue
            inter = q_feats & cf
            raw_shared = v3_weight(inter)
            sc = (2.0 * sum(f_weight(f) for f in inter)) / (wq + sum(f_weight(f) for f in cf))

            ef = frozenset(f for f in self._v3.expanded(f_off) if (f >> 16) in kinds)
            if len(ef) != len(cf):
                inter2 = q_feats & ef
                raw_shared = max(raw_shared, v3_weight(inter2))
                sc2 = 0.95 * (2.0 * sum(f_weight(f) for f in inter2)) / (
                    wq + sum(f_weight(f) for f in ef)
                )
                if sc2 > sc:
                    sc = sc2

            if ctx_set:
                c_callers = self._v3.caller_identities_set(f_off)
                if not (ctx_set & c_callers):
                    continue
                sc += 0.08

            if sc >= V3_FUZZY_MIN_SCORE and raw_shared >= V3_FUZZY_MIN_SHARED_WEIGHT:
                scored.append((sc, raw_shared, ent))

        if not scored:
            return []

        scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
        best_sc, _best_raw, best_ent = scored[0]
        second_sc = scored[1][0] if len(scored) > 1 else 0.0
        if (best_sc - second_sc) >= V3_FUZZY_MIN_MARGIN:
            return emit_entries((best_ent,))

        return emit_entries(ent for _, _, ent in scored)

    def _make_v3_function_sigil(
        self,
        resolved_func_ea: int,
        inline_delta: typing.Optional[int] = None,
        func_head_resolver: typing.Optional[typing.Callable[[int], int]] = None,
    ) -> typing.Optional[tuple[str, int, int]]:
        """
        Generate a verified 1-of-1 canonical Sigil v3 for resolved_func_ea.

        Selects the lowest (most build-invariant) cumulative tier whose feature set is
        strictly unique in the binary, falling back to caller-context disambiguation if needed.
        """
        func_off = resolved_func_ea - self.mirror.base_ea
        if func_off in self._v3.subchunk_parent:
            return None
        if resolved_func_ea not in self._by_live_addr:
            return None

        cf = self._v3.canonical(func_off)
        if not cf:
            return None

        expected_ea = (
            resolved_func_ea + inline_delta
            if inline_delta is not None
            else resolved_func_ea
        )

        for tier_idx in range(len(V3_TIER_KINDS)):
            self._poll_cancel()
            ts = v3_tier_set(cf, tier_idx)
            if not ts:
                continue
            w = v3_weight(ts)
            if w < V3_MIN_WEIGHT[tier_idx]:
                continue
            if len(self._v3_by_tier[tier_idx].get(ts, ())) != 1:
                continue
            base_sigil = encode_sigil_v3(tier_idx, ts)
            full_sigil = (
                f"{base_sigil}{format_inline_offset(inline_delta)}"
                if inline_delta is not None
                else base_sigil
            )
            verified = self.verify_unique_sigil(
                full_sigil, expected_ea, func_head_resolver
            )
            if verified is not None:
                return full_sigil, verified, w

        # Caller-context tier for small helper functions whose own features collide.
        last_tier = len(V3_TIER_KINDS) - 1
        ts_last = v3_tier_set(cf, last_tier)
        if ts_last:
            ctx = sorted(self._v3.caller_identities_set(func_off))[:4]
            w_ctx = v3_weight(ts_last) + 3 * len(ctx)
            if ctx and w_ctx >= 6:
                base_sigil = encode_sigil_v3(V3_CTX_TIER, ts_last, ctx)
                full_sigil = (
                    f"{base_sigil}{format_inline_offset(inline_delta)}"
                    if inline_delta is not None
                    else base_sigil
                )
                verified = self.verify_unique_sigil(
                    full_sigil, expected_ea, func_head_resolver
                )
                if verified is not None:
                    return full_sigil, verified, w_ctx

        return None

    # -------------------------------------------------------------------------
    # Mode 1: Make sigil from beginning of function
    # -------------------------------------------------------------------------
    def make_from_function_start(
        self,
        func_ea: int,
        func_head_resolver: typing.Optional[typing.Callable[[int], int]] = None,
    ) -> GeneratedSigilResult:
        mirror = self.mirror
        if func_ea < mirror.base_ea or func_ea >= mirror.base_ea + mirror.size:
            raise SigilError(f"Address 0x{func_ea:X} lies outside the binary image.")

        resolved_func_ea = mirror.resolve_thunk_ea(func_ea)
        func_off = resolved_func_ea - mirror.base_ea

        v3_selected = self._make_v3_function_sigil(
            resolved_func_ea, func_head_resolver=func_head_resolver
        )
        if v3_selected is not None:
            sigil, verified_ea, weight = v3_selected
            return GeneratedSigilResult(
                sigil=sigil,
                resolved_ea=verified_ea,
                anchor_ea=resolved_func_ea,
                method="Beginning of function",
                is_global=False,
                token_weight=weight,
            )

        indexed = self._by_live_addr.get(resolved_func_ea)
        if indexed is not None:
            tokens = indexed.tokens
        else:
            _, tokens, _, _ = analyze_mirror_function(
                mirror, func_off, func_off, collect_globals=False
            )

        if not tokens:
            raise SigilError(
                f"Function 0x{resolved_func_ea:X} produced no structural Sigil tokens."
            )

        selected, last_sigil = self._select_unique_prefix_sigil(
            tokens,
            resolved_func_ea,
            is_entry=True,
            func_head_resolver=func_head_resolver,
        )
        if selected is None:
            matches = self.find_all_sigils(last_sigil) if last_sigil else []
            if len(matches) == 0:
                raise SigilError(
                    f"Function 0x{resolved_func_ea:X} is not reachable in Zeus's runtime prologue/callee index. "
                    "Use 'Make sigil from xref' or 'Choose the best available method'."
                )
            if len(matches) > 1:
                raise SigilError(
                    f"Beginning-of-function Sigil for 0x{resolved_func_ea:X} is NOT unique "
                    f"({len(matches)} matches in memory). Try 'Choose the best available method' or 'Make sigil from xref'."
                )
            raise SigilError(
                f"Beginning-of-function Sigil resolved to 0x{matches[0]:X} instead of 0x{resolved_func_ea:X}."
            )

        sigil, verified_ea, weight = selected
        return GeneratedSigilResult(
            sigil=sigil,
            resolved_ea=verified_ea,
            anchor_ea=resolved_func_ea,
            method="Beginning of function",
            is_global=False,
            token_weight=weight,
        )

    # -------------------------------------------------------------------------
    # Global Variable Sigil Helper (Tag 10 / Tag 11)
    # -------------------------------------------------------------------------
    def _make_global_sigil(
        self,
        global_ea: int,
        candidate_func_eas: typing.Optional[typing.Sequence[int]] = None,
    ) -> GeneratedSigilResult:
        mirror = self.mirror
        if global_ea < mirror.base_ea or global_ea >= mirror.base_ea + mirror.size:
            raise SigilError(f"Global address 0x{global_ea:X} lies outside the binary.")

        func_offsets: list[int] = []
        seen_offs: set[int] = set()

        if candidate_func_eas:
            for fn_ea in candidate_func_eas:
                resolved = mirror.resolve_thunk_ea(fn_ea)
                if mirror.base_ea <= resolved < mirror.base_ea + mirror.size:
                    off = resolved - mirror.base_ea
                    if off not in seen_offs:
                        seen_offs.add(off)
                        func_offsets.append(off)

        if not func_offsets:
            for entry in self.entries:
                if entry.func_start_off not in seen_offs:
                    seen_offs.add(entry.func_start_off)
                    func_offsets.append(entry.func_start_off)

        best_score = -1
        best_result: typing.Optional[GeneratedSigilResult] = None

        for idx, fn_off in enumerate(func_offsets):
            if (idx & (_CANCEL_POLL_STRIDE - 1)) == 0:
                self._poll_cancel()

            _, full_tokens, _, raw_globals = analyze_mirror_function(
                mirror, fn_off, fn_off, collect_globals=True
            )
            if not full_tokens or not raw_globals:
                continue

            base_weight = compute_tokens_weight(full_tokens[:24])
            if base_weight < 3:
                continue

            for hit in raw_globals:
                if hit.global_addr != global_ea:
                    continue

                built = self._build_verified_global_sigil(full_tokens, hit, global_ea)
                if built is None:
                    continue
                var_sigil, verified, fn_weight = built

                score = (
                    10000
                    + global_access_priority(hit.access_kind) * 10
                    + (200 if hit.token_idx <= 16 else 0)
                    + min(base_weight, 60) * 4
                )
                if score > best_score:
                    best_score = score
                    xref_ea = mirror.base_ea + fn_off + hit.inst_offset_in_func
                    best_result = GeneratedSigilResult(
                        sigil=var_sigil,
                        resolved_ea=verified,
                        anchor_ea=xref_ea,
                        method=f"Global XREF ({describe_access_kind(hit.access_kind)})",
                        is_global=True,
                        token_weight=fn_weight,
                        details=f"Enclosing function 0x{mirror.base_ea + fn_off:X} +0x{hit.inst_offset_in_func:X}",
                    )

        if best_result is None and candidate_func_eas:
            return self._make_global_sigil(global_ea, candidate_func_eas=None)

        if best_result is None:
            raise SigilError(
                f"Could not generate a unique global variable Sigil for 0x{global_ea:X}."
            )
        return best_result

    # -------------------------------------------------------------------------
    # Mode 2: Make sigil from where the user selected
    # -------------------------------------------------------------------------
    def make_from_selection(
        self,
        start_ea: int,
        end_ea: typing.Optional[int] = None,
        func_ea: typing.Optional[int] = None,
        force_global: bool = False,
        xref_func_eas: typing.Optional[typing.Sequence[int]] = None,
        func_head_resolver: typing.Optional[typing.Callable[[int], int]] = None,
    ) -> GeneratedSigilResult:
        mirror = self.mirror
        if start_ea < mirror.base_ea or start_ea >= mirror.base_ea + mirror.size:
            raise SigilError(f"Selected address 0x{start_ea:X} lies outside the binary.")

        rel_start = start_ea - mirror.base_ea

        # Selection in a non-executable data segment targets the global variable directly.
        if not mirror.is_exec_offset(rel_start):
            return self._make_global_sigil(start_ea, candidate_func_eas=xref_func_eas)

        enclosing_func_off = (
            (mirror.resolve_thunk_ea(func_ea) - mirror.base_ea)
            if (
                func_ea is not None
                and mirror.base_ea <= func_ea < mirror.base_ea + mirror.size
            )
            else self._resolve_indexed_func_off(start_ea)
        )
        resolved_func_ea = mirror.resolve_thunk_ea(mirror.base_ea + enclosing_func_off)
        indexed_entry = self._by_live_addr.get(resolved_func_ea)
        if indexed_entry is not None and indexed_entry.func_start_off <= rel_start:
            enclosing_func_off = indexed_entry.func_start_off

        is_mid_function = rel_start != enclosing_func_off
        is_direct_entry = is_function_entry_point(mirror.memory, mirror.size, rel_start)
        is_known_func_entry = (
            is_direct_entry
            or (func_ea is not None and not is_mid_function)
            or (indexed_entry is not None and indexed_entry.func_start_off == rel_start)
        )
        if force_global or (end_ea is None and (is_mid_function or not is_known_func_entry)):
            first_op = mirror.memory[rel_start]
            second_b = mirror.memory[rel_start + 1] if (rel_start + 1) < mirror.size else 0
            is_indirect_call = first_op == 0xFF and ((second_b >> 3) & 7) == 2

            if force_global or not is_indirect_call:
                _, full_tokens, _, raw_globals = analyze_mirror_function(
                    mirror, enclosing_func_off, enclosing_func_off, collect_globals=True
                )
                if force_global or is_mid_function or not is_known_func_entry:
                    target_in_func = rel_start - enclosing_func_off
                    span = (
                        max(1, end_ea - start_ea)
                        if (end_ea is not None and end_ea > start_ea)
                        else max(1, get_instruction_length(mirror.memory, rel_start))
                    )
                    for hit in raw_globals:
                        direct_hit = (
                            target_in_func
                            <= hit.inst_offset_in_func
                            < target_in_func + span
                        ) or (
                            hit.access_kind == GlobalAccessKind.WRITE_CALL_RET
                            and target_in_func
                            <= hit.trigger_offset_in_func
                            < target_in_func + span
                        )
                        if direct_hit:
                            built = self._build_verified_global_sigil(
                                full_tokens, hit, hit.global_addr
                            )
                            if built is not None:
                                var_sigil, verified, fn_weight = built
                                return GeneratedSigilResult(
                                    sigil=var_sigil,
                                    resolved_ea=verified,
                                    anchor_ea=start_ea,
                                    method=f"Selected global operand ({describe_access_kind(hit.access_kind)})",
                                    is_global=True,
                                    token_weight=fn_weight,
                                    details=f"Function 0x{mirror.base_ea + enclosing_func_off:X} +0x{target_in_func:X}",
                                )
                            if force_global:
                                return self._make_global_sigil(
                                    hit.global_addr, candidate_func_eas=xref_func_eas
                                )
            if force_global:
                raise SigilError(
                    f"No unique global variable operand found at selected instruction 0x{start_ea:X}."
                )

        # Build list of instruction start offsets to test inside [start_ea, end_ea).
        cand_offsets: list[int] = [rel_start]
        if end_ea is not None and end_ea > start_ea:
            rel_end = min(mirror.size - 16, end_ea - mirror.base_ea)
            cur = rel_start
            while cur < rel_end:
                ilen = get_instruction_length(mirror.memory, cur)
                if ilen <= 0:
                    break
                cur += ilen
                if cur < rel_end:
                    cand_offsets.append(cur)

        best_candidate: typing.Optional[GeneratedSigilResult] = None
        last_failed_sigil = ""

        for cand_off in cand_offsets:
            self._poll_cancel()
            if (
                cand_off == enclosing_func_off
                and not force_global
                and (end_ea is None or len(cand_offsets) == 1)
            ):
                v3_sel = self._make_v3_function_sigil(
                    resolved_func_ea, func_head_resolver=func_head_resolver
                )
                if v3_sel is not None:
                    sigil, verified_ea, weight = v3_sel
                    return GeneratedSigilResult(
                        sigil=sigil,
                        resolved_ea=verified_ea,
                        anchor_ea=mirror.base_ea + cand_off,
                        method="Selected address (function start)",
                        is_global=False,
                        token_weight=weight,
                    )

            _, cand_tokens, _, _ = analyze_mirror_function(
                mirror, enclosing_func_off, cand_off, collect_globals=False
            )
            if not cand_tokens:
                continue
            selected, tested = self._select_unique_prefix_sigil(
                cand_tokens,
                resolved_func_ea,
                is_entry=(cand_off == enclosing_func_off),
                func_head_resolver=func_head_resolver,
            )
            if selected is not None:
                sigil, verified_ea, weight = selected
                label = (
                    "Selected address (function start)"
                    if cand_off == enclosing_func_off
                    else f"Selected address (+0x{cand_off - enclosing_func_off:X} in function)"
                )
                res = GeneratedSigilResult(
                    sigil=sigil,
                    resolved_ea=verified_ea,
                    anchor_ea=mirror.base_ea + cand_off,
                    method=label,
                    is_global=False,
                    token_weight=weight,
                )
                if len(cand_offsets) == 1:
                    return res
                if best_candidate is None or res.token_weight > best_candidate.token_weight:
                    best_candidate = res
            elif tested:
                last_failed_sigil = tested

        if best_candidate is not None:
            return best_candidate

        # If the selected instruction is near the end of sub_xxx (insufficient forward tokens),
        # expand backward through earlier instructions in sub_xxx until enough context is included.
        if rel_start > enclosing_func_off and (rel_start - enclosing_func_off) <= 16384:
            preceding_heads: list[int] = []
            walk_cur = enclosing_func_off
            while walk_cur < rel_start:
                preceding_heads.append(walk_cur)
                step_l = get_instruction_length(mirror.memory, walk_cur)
                if step_l <= 0:
                    break
                walk_cur += step_l

            last_token_len = -1
            for back_off in reversed(preceding_heads):
                self._poll_cancel()
                if back_off == enclosing_func_off and not force_global:
                    v3_back = self._make_v3_function_sigil(
                        resolved_func_ea, func_head_resolver=func_head_resolver
                    )
                    if v3_back is not None:
                        sigil, verified_ea, weight = v3_back
                        return GeneratedSigilResult(
                            sigil=sigil,
                            resolved_ea=verified_ea,
                            anchor_ea=mirror.base_ea + back_off,
                            method="Selected address (expanded to function start)",
                            is_global=False,
                            token_weight=weight,
                            details=f"Selected at 0x{start_ea:X}, anchored at 0x{mirror.base_ea + back_off:X}",
                        )

                _, back_tokens, _, _ = analyze_mirror_function(
                    mirror, enclosing_func_off, back_off, collect_globals=False
                )
                if not back_tokens or len(back_tokens) == last_token_len:
                    continue
                last_token_len = len(back_tokens)

                selected, tested = self._select_unique_prefix_sigil(
                    back_tokens,
                    resolved_func_ea,
                    is_entry=(back_off == enclosing_func_off),
                    func_head_resolver=func_head_resolver,
                )
                if selected is not None:
                    sigil, verified_ea, weight = selected
                    label = (
                        "Selected address (expanded to function start)"
                        if back_off == enclosing_func_off
                        else f"Selected address (expanded to +0x{back_off - enclosing_func_off:X} in function)"
                    )
                    return GeneratedSigilResult(
                        sigil=sigil,
                        resolved_ea=verified_ea,
                        anchor_ea=mirror.base_ea + back_off,
                        method=label,
                        is_global=False,
                        token_weight=weight,
                        details=f"Selected at 0x{start_ea:X}, anchored at 0x{mirror.base_ea + back_off:X}",
                    )
                if tested:
                    last_failed_sigil = tested

        last_matches = (
            self.find_all_sigils(last_failed_sigil) if last_failed_sigil else []
        )
        if not last_matches:
            raise SigilError(
                f"Selected address 0x{start_ea:X} lies inside an unindexed function. "
                f"Use 'Make sigil from xref' or 'Choose the best available method'."
            )
        sample_eas = ", ".join(f"0x{m:X}" for m in last_matches[:5])
        raise SigilError(
            f"Sigil at selected address 0x{start_ea:X} is NOT unique "
            f"({len(last_matches)} matches in memory: {sample_eas})."
        )

    # -------------------------------------------------------------------------
    # Mode 3: Make sigil from xref
    # -------------------------------------------------------------------------
    def make_from_xref(
        self,
        target_ea: int,
        xref_sites: typing.Sequence[tuple[int, typing.Optional[int]]],
        force_global: bool = False,
        func_head_resolver: typing.Optional[typing.Callable[[int], int]] = None,
    ) -> GeneratedSigilResult:
        """
        Generate a unique Sigil from cross-references into target_ea.

        xref_sites is a sequence of (xref_ea, enclosing_caller_func_ea) pairs.
        """
        mirror = self.mirror
        if target_ea < mirror.base_ea or target_ea >= mirror.base_ea + mirror.size:
            raise SigilError(f"Target address 0x{target_ea:X} lies outside the binary.")

        rel_target = target_ea - mirror.base_ea

        if force_global or not mirror.is_exec_offset(rel_target):
            caller_eas = [
                fn_ea if fn_ea is not None else xr_ea for xr_ea, fn_ea in xref_sites
            ]
            return self._make_global_sigil(target_ea, candidate_func_eas=caller_eas)

        resolved_target_ea = mirror.resolve_thunk_ea(target_ea)

        sites = list(xref_sites)
        if not sites:
            sites = self._discover_code_xrefs_to_function(resolved_target_ea)

        if not sites:
            raise SigilError(
                f"No code cross-references found for function 0x{resolved_target_ea:X}."
            )

        # Sort XREF sites closest-first so we can stop as soon as optimal candidates are found.
        sites.sort(key=lambda item: abs(item[0] - resolved_target_ea))
        candidates: list[tuple[tuple[int, int, int], GeneratedSigilResult]] = []

        for idx, (xref_ea, caller_fn_ea) in enumerate(sites):
            if (idx & 15) == 0:
                self._poll_cancel()

            # Once we have a close call-site XREF and remaining sites are farther away, stop early.
            if candidates and candidates[0][0][0] <= 1:
                best_dist = candidates[0][0][1]
                if abs(xref_ea - resolved_target_ea) > best_dist + 64:
                    break

            if xref_ea < mirror.base_ea or xref_ea >= mirror.base_ea + mirror.size:
                continue
            xref_off = xref_ea - mirror.base_ea
            if not mirror.is_exec_offset(xref_off):
                continue

            caller_entry_ea = (
                mirror.resolve_thunk_ea(caller_fn_ea)
                if caller_fn_ea is not None
                else mirror.backtrack_to_function_start_ea(xref_off)
            )
            if caller_entry_ea == resolved_target_ea and mirror.memory[xref_off] != 0xE9:
                continue

            # 1. Zero-offset E9 jump-thunk XREF (ResolveThunk follows E9 natively).
            if (
                xref_off + 5 <= mirror.size
                and mirror.memory[xref_off] == 0xE9
                and mirror.resolve_thunk_ea(xref_ea) == resolved_target_ea
            ):
                _, thk_tokens, _, _ = analyze_mirror_function(
                    mirror, xref_off, xref_off, collect_globals=False
                )
                selected, _ = self._select_unique_prefix_sigil(
                    thk_tokens,
                    resolved_target_ea,
                    is_entry=True,
                    func_head_resolver=func_head_resolver,
                )
                if selected is not None:
                    thk_sigil, verified, weight = selected
                    return GeneratedSigilResult(
                        sigil=thk_sigil,
                        resolved_ea=verified,
                        anchor_ea=xref_ea,
                        method="XREF (E9 jump thunk)",
                        is_global=False,
                        token_weight=weight,
                        details=f"Thunk at 0x{xref_ea:X}",
                    )

            caller_off = self._resolve_indexed_func_off(caller_entry_ea)
            indexed_caller = self._by_live_addr.get(caller_entry_ea)
            if indexed_caller is not None:
                caller_off = indexed_caller.func_start_off
                caller_entry_ea = indexed_caller.live_addr

            # 2. Mid-function Sigil anchored at (or walked back from) the XREF instruction with inline offset to sub_xxx.
            if xref_off > caller_off and (xref_off - caller_off) <= 16384:
                anchor_offs: list[int] = [xref_off]
                walk_c = caller_off
                prev_heads: list[int] = []
                while walk_c < xref_off:
                    if walk_c > caller_off:
                        prev_heads.append(walk_c)
                    sl = get_instruction_length(mirror.memory, walk_c)
                    if sl <= 0:
                        break
                    walk_c += sl
                anchor_offs.extend(reversed(prev_heads[-6:]))

                last_tok_cnt = -1
                for anc_off in anchor_offs:
                    _, mid_tokens, _, _ = analyze_mirror_function(
                        mirror, caller_off, anc_off, collect_globals=False
                    )
                    if not mid_tokens or len(mid_tokens) == last_tok_cnt:
                        continue
                    last_tok_cnt = len(mid_tokens)

                    anc_ea = mirror.base_ea + anc_off
                    delta = resolved_target_ea - anc_ea
                    selected, _ = self._select_unique_prefix_sigil(
                        mid_tokens,
                        resolved_target_ea,
                        is_entry=False,
                        inline_delta=delta,
                        func_head_resolver=func_head_resolver,
                    )
                    if selected is not None:
                        xref_sigil, verified, weight = selected
                        candidates.append(
                            (
                                (1, abs(delta), len(xref_sigil) - weight),
                                GeneratedSigilResult(
                                    sigil=xref_sigil,
                                    resolved_ea=verified,
                                    anchor_ea=anc_ea,
                                    method="XREF (call site)",
                                    is_global=False,
                                    token_weight=weight,
                                    details=f"Caller 0x{caller_entry_ea:X}, site 0x{xref_ea:X}",
                                ),
                            )
                        )
                        candidates.sort(key=lambda item: item[0])
                        break

            # 3. Caller function-entry Sigil with inline offset to sub_xxx.
            if (
                not candidates
                and indexed_caller is not None
                and indexed_caller.tokens
            ):
                delta = resolved_target_ea - indexed_caller.live_addr
                selected, _ = self._select_unique_prefix_sigil(
                    indexed_caller.tokens,
                    resolved_target_ea,
                    is_entry=True,
                    inline_delta=delta,
                    func_head_resolver=func_head_resolver,
                )
                if selected is not None:
                    caller_sigil, verified, weight = selected
                    candidates.append(
                        (
                            (2, abs(delta), len(caller_sigil) - weight),
                            GeneratedSigilResult(
                                sigil=caller_sigil,
                                resolved_ea=verified,
                                anchor_ea=indexed_caller.live_addr,
                                method="XREF (caller entry)",
                                is_global=False,
                                token_weight=weight,
                                details=f"Caller 0x{indexed_caller.live_addr:X} (via XREF 0x{xref_ea:X})",
                            ),
                        )
                    )
                    candidates.sort(key=lambda item: item[0])

        if not candidates:
            raise SigilError(
                f"None of the {len(sites)} cross-references into 0x{resolved_target_ea:X} produced a unique Sigil."
            )

        candidates.sort(key=lambda item: item[0])
        return candidates[0][1]

    def _discover_code_xrefs_to_function(
        self, target_func_ea: int
    ) -> list[tuple[int, int]]:
        """Fallback raw-byte E8/E9 XREF index used when running standalone without IDA."""
        if self._call_xrefs_cache is None:
            mirror = self.mirror
            mem = mirror.memory
            xref_map: dict[int, list[tuple[int, int]]] = {}

            plt_map: dict[int, int] = {}
            if mirror.is_linux_elf:
                got_base = mirror.symbols.get("_GLOBAL_OFFSET_TABLE_", 0)
                for s_off, e_off in mirror.exec_ranges:
                    pos = mem.find(b"\xff\xa3", s_off, max(s_off, e_off - 6))
                    while pos >= 0:
                        if got_base != 0:
                            disp = _i32(mem, pos + 2)
                            slot_ea = (got_base + disp) & 0xFFFFFFFF
                            if (
                                mirror.base_ea
                                <= slot_ea
                                <= mirror.base_ea + mirror.size - 4
                            ):
                                dest_ea = _u32(mem, slot_ea - mirror.base_ea)
                                if (
                                    mirror.base_ea
                                    <= dest_ea
                                    < mirror.base_ea + mirror.size
                                    and mirror.is_exec_offset(dest_ea - mirror.base_ea)
                                ):
                                    plt_map[pos] = mirror.resolve_thunk_ea(dest_ea)
                        pos = mem.find(b"\xff\xa3", pos + 1, max(s_off, e_off - 6))

            for entry in self.entries:
                walk = entry.func_start_off
                max_br = walk
                for _ in range(512):
                    if walk + 5 > mirror.size:
                        break
                    op = mem[walk]
                    if op == 0xCC:
                        break
                    ilen = get_instruction_length(mem, walk)
                    if ilen <= 0:
                        break
                    if 0x70 <= op <= 0x7F and ilen == 2:
                        r8 = _i8(mem[walk + 1])
                        if r8 > 0:
                            max_br = max(max_br, walk + 2 + r8)
                    elif op == 0xEB and ilen == 2:
                        r8 = _i8(mem[walk + 1])
                        if r8 > 0:
                            max_br = max(max_br, walk + 2 + r8)
                    elif op == 0x0F and ilen == 6 and 0x80 <= mem[walk + 1] <= 0x8F:
                        r32 = _i32(mem, walk + 2)
                        if 0 < r32 <= 16384:
                            max_br = max(max_br, walk + 6 + r32)
                    elif op in (0xE8, 0xE9) and ilen == 5:
                        rel = _i32(mem, walk + 1)
                        dest_off = walk + 5 + rel
                        if rel != 0 and 0 <= dest_off < mirror.size:
                            if op == 0xE8 or rel < -512 or rel > 1024:
                                dest_ea = plt_map.get(
                                    dest_off,
                                    mirror.resolve_thunk_ea(mirror.base_ea + dest_off),
                                )
                                xref_map.setdefault(dest_ea, []).append(
                                    (mirror.base_ea + walk, entry.live_addr)
                                )
                            elif rel > 0:
                                max_br = max(max_br, walk + 5 + rel)
                    elif op in (0xC3, 0xC2, 0xCB) and walk >= max_br:
                        break
                    walk += ilen

            self._call_xrefs_cache = xref_map

        return list(self._call_xrefs_cache.get(target_func_ea, ()))

    # -------------------------------------------------------------------------
    # Mode 4: Choose the best available method to generate a sigil
    # -------------------------------------------------------------------------
    def make_best_available(
        self,
        cursor_ea: int,
        func_ea: typing.Optional[int],
        xref_sites: typing.Sequence[tuple[int, typing.Optional[int]]],
        force_global: bool = False,
        func_head_resolver: typing.Optional[typing.Callable[[int], int]] = None,
    ) -> GeneratedSigilResult:
        """
        Automatically evaluate available strategies and return the strongest unique Sigil:
          1. Global Variable XREF (for .data/.bss targets or explicit global operand mode)
          2. Beginning of function (participates in both exact and cross-build fuzzy lookup)
          3. Best bare mid-function Sigil inside sub_xxx (resolves to sub_xxx with zero offset)
          4. XREF Sigil into sub_xxx
        """
        mirror = self.mirror
        if cursor_ea < mirror.base_ea or cursor_ea >= mirror.base_ea + mirror.size:
            raise SigilError(f"Address 0x{cursor_ea:X} lies outside the binary.")

        rel_cursor = cursor_ea - mirror.base_ea

        if not mirror.is_exec_offset(rel_cursor):
            caller_eas = [
                fn_ea if fn_ea is not None else xr_ea for xr_ea, fn_ea in xref_sites
            ]
            return self._make_global_sigil(cursor_ea, candidate_func_eas=caller_eas)

        if force_global:
            return self.make_from_selection(
                cursor_ea,
                func_ea=func_ea,
                force_global=True,
                func_head_resolver=func_head_resolver,
            )

        target_func_ea = (
            mirror.resolve_thunk_ea(func_ea)
            if func_ea is not None
            else mirror.backtrack_to_function_start_ea(rel_cursor)
        )

        # Strategy 1: Function entry point Sigil.
        with contextlib.suppress(SigilError):
            entry_res = self.make_from_function_start(
                target_func_ea, func_head_resolver=func_head_resolver
            )
            return dataclasses.replace(
                entry_res,
                method="Best available (beginning of function)",
            )

        # Strategy 2: Best bare mid-function Sigil inside target_func_ea (zero inline offset).
        best_mid = self._find_best_mid_function_sigil(
            target_func_ea, func_head_resolver=func_head_resolver
        )
        if best_mid is not None:
            return best_mid

        # Strategy 3: Cross-reference Sigil into target_func_ea.
        with contextlib.suppress(SigilError):
            xref_res = self.make_from_xref(
                target_func_ea,
                xref_sites,
                force_global=False,
                func_head_resolver=func_head_resolver,
            )
            return dataclasses.replace(
                xref_res,
                method=f"Best available ({xref_res.method})",
            )

        raise SigilError(
            f"No unique Sigil could be generated for 0x{target_func_ea:X} "
            "via function start, mid-function body, or cross-references."
        )

    def _find_best_mid_function_sigil(
        self,
        func_ea: int,
        func_head_resolver: typing.Optional[typing.Callable[[int], int]] = None,
    ) -> typing.Optional[GeneratedSigilResult]:
        """
        Check mid-function suffixes only when func_ea hit the 512-token cap and
        diverged past token 512; if <512 tokens collided at entry, every suffix
        collides identically so we skip redundant suffix checks.
        """
        mirror = self.mirror
        resolved_ea = mirror.resolve_thunk_ea(func_ea)
        indexed = self._by_live_addr.get(resolved_ea)
        if indexed is None or len(indexed.tokens) < 512:
            return None

        inst_offs = indexed.token_inst_offsets
        base_off = indexed.func_start_off
        for step_idx in (128, 256, 384):
            if step_idx >= len(inst_offs) or inst_offs[step_idx] == inst_offs[step_idx - 1]:
                continue
            self._poll_cancel()
            cand_off = base_off + inst_offs[step_idx]
            _, mid_toks, _, _ = analyze_mirror_function(
                mirror, base_off, cand_off, collect_globals=False
            )
            selected, _ = self._select_unique_prefix_sigil(
                mid_toks,
                resolved_ea,
                is_entry=False,
                func_head_resolver=func_head_resolver,
            )
            if selected is not None:
                sigil, verified, weight = selected
                return GeneratedSigilResult(
                    sigil=sigil,
                    resolved_ea=verified,
                    anchor_ea=mirror.base_ea + cand_off,
                    method=f"Best available (mid-function +0x{inst_offs[step_idx]:X})",
                    is_global=False,
                    token_weight=weight,
                )

        return None


def _weighted_lcs_with_anchors(
    tokens_a: typing.Sequence[int], tokens_b: typing.Sequence[int]
) -> tuple[int, int]:
    """Compute packed (matched_total_weight, matched_anchor_weight) LCS between token lists."""
    m_len = len(tokens_b)
    if not tokens_a or m_len == 0:
        return 0, 0
    dp = [0] * (m_len + 1)
    for tok_a in tokens_a:
        prev = 0
        for b_idx in range(1, m_len + 1):
            temp = dp[b_idx]
            match_w, anchor_w = get_compatible_sigil_match_weight(
                tok_a, tokens_b[b_idx - 1]
            )
            if match_w > 0:
                cand_dp = prev + ((match_w << 16) | anchor_w)
                if cand_dp > dp[b_idx]:
                    dp[b_idx] = cand_dp
            if dp[b_idx - 1] > dp[b_idx]:
                dp[b_idx] = dp[b_idx - 1]
            prev = temp
    packed = dp[m_len]
    return (packed >> 16), (packed & 0xFFFF)


def _weighted_lcs(tokens_a: typing.Sequence[int], tokens_b: typing.Sequence[int]) -> int:
    """Compute Zeus's weighted LCS score between two structural token lists."""
    return _weighted_lcs_with_anchors(tokens_a, tokens_b)[0]


# =============================================================================
# Raw PE / ELF Header Parsers (Used for Pass 3 Exports/Symbols & Standalone Tests)
# =============================================================================


def parse_pe_export_rvas_from_bytes(data: bytes | bytearray) -> list[int]:
    """Parse IMAGE_DIRECTORY_ENTRY_EXPORT function RVAs from a PE image or file."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return []
    e_lfanew = _u32(data, 0x3C)
    if e_lfanew <= 0 or e_lfanew + 24 + 96 + 8 > len(data):
        return []
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return []

    machine, num_sections = struct.unpack_from("<HH", data, e_lfanew + 4)
    opt_hdr_size = _u16(data, e_lfanew + 20)
    magic = _u16(data, e_lfanew + 24)
    if machine != 0x014C or magic != 0x010B:
        return []

    exp_rva, exp_size = struct.unpack_from("<II", data, e_lfanew + 24 + 96)
    if exp_rva == 0 or exp_size == 0:
        return []

    sec_table = e_lfanew + 24 + opt_hdr_size
    if sec_table + num_sections * 40 > len(data):
        return []

    sections: list[tuple[int, int, int, int]] = []
    for idx in range(num_sections):
        va, vsz, raw_ptr, raw_sz = struct.unpack_from(
            "<IIII", data, sec_table + idx * 40 + 12
        )
        sections.append((va, vsz, raw_ptr, raw_sz))

    def rva_to_off(rva: int) -> int:
        for va, vsz, raw_ptr, raw_sz in sections:
            span = max(vsz, raw_sz)
            if va <= rva < va + span:
                off = raw_ptr + (rva - va)
                return off if 0 <= off < len(data) else -1
        return rva if 0 <= rva < len(data) else -1

    exp_off = rva_to_off(exp_rva)
    if exp_off < 0 or exp_off + 40 > len(data):
        return []

    num_funcs = _u32(data, exp_off + 20)
    func_table_rva = _u32(data, exp_off + 28)
    if num_funcs == 0 or num_funcs > 16384 or func_table_rva == 0:
        return []

    fn_off = rva_to_off(func_table_rva)
    if fn_off < 0 or fn_off + num_funcs * 4 > len(data):
        return []

    rvas: list[int] = []
    for idx in range(num_funcs):
        rva = _u32(data, fn_off + idx * 4)
        if rva == 0 or (exp_rva <= rva < exp_rva + exp_size):
            continue
        rvas.append(rva)
    return rvas


def parse_pe_named_exports_from_bytes(
    data: bytes | bytearray, base_ea: int
) -> dict[str, int]:
    """Parse exported symbol names -> live EAs from a raw PE file."""
    named: dict[str, int] = {}
    if len(data) < 0x40 or data[:2] != b"MZ":
        return named
    e_lfanew = _u32(data, 0x3C)
    if e_lfanew <= 0 or e_lfanew + 24 + 96 + 8 > len(data):
        return named
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return named

    machine, num_sections = struct.unpack_from("<HH", data, e_lfanew + 4)
    opt_hdr_size = _u16(data, e_lfanew + 20)
    magic = _u16(data, e_lfanew + 24)
    if machine != 0x014C or magic != 0x010B:
        return named

    exp_rva, exp_size = struct.unpack_from("<II", data, e_lfanew + 24 + 96)
    if exp_rva == 0 or exp_size == 0:
        return named

    sec_table = e_lfanew + 24 + opt_hdr_size
    if sec_table + num_sections * 40 > len(data):
        return named

    sections = [
        struct.unpack_from("<IIII", data, sec_table + idx * 40 + 12)
        for idx in range(num_sections)
    ]

    def rva_to_off(rva: int) -> int:
        for va, vsz, raw_ptr, raw_sz in sections:
            if va <= rva < va + max(vsz, raw_sz):
                off = raw_ptr + (rva - va)
                return off if 0 <= off < len(data) else -1
        return rva if 0 <= rva < len(data) else -1

    exp_off = rva_to_off(exp_rva)
    if exp_off < 0 or exp_off + 40 > len(data):
        return named

    n_funcs, n_names, fn_rva, name_rva, ord_rva = struct.unpack_from(
        "<IIIII", data, exp_off + 20
    )
    fn_off = rva_to_off(fn_rva)
    nm_off = rva_to_off(name_rva)
    ord_off = rva_to_off(ord_rva)
    if (
        n_names == 0
        or n_names > 16384
        or fn_off < 0
        or nm_off < 0
        or ord_off < 0
        or nm_off + n_names * 4 > len(data)
        or ord_off + n_names * 2 > len(data)
    ):
        return named

    for idx in range(n_names):
        nr = _u32(data, nm_off + idx * 4)
        ord_idx = _u16(data, ord_off + idx * 2)
        no = rva_to_off(nr)
        if no >= 0 and ord_idx < n_funcs and fn_off + (ord_idx + 1) * 4 <= len(data):
            nul = data.find(b"\x00", no)
            if nul > no:
                nm = data[no:nul].decode("latin1", errors="ignore")
                fr = _u32(data, fn_off + ord_idx * 4)
                if fr != 0 and not (exp_rva <= fr < exp_rva + exp_size):
                    named[nm] = base_ea + fr
    return named


def parse_elf32_eh_frame_func_offsets(
    raw: bytes | bytearray, min_base_ea: int, load_bias: int, scan_size: int
) -> list[int]:
    """
    Parse function start offsets from PT_GNU_EH_FRAME (.eh_frame_hdr).

    Present inside PT_LOAD even in completely stripped Linux C++ binaries (e.g. Sven Co-op,
    ReGameDLL), giving exact function entry points without .symtab or DWARF sections.
    """
    out: list[int] = []
    if len(raw) < 52 or raw[:4] != b"\x7fELF" or raw[4] != 1 or raw[5] != 1:
        return out
    e_phoff = _u32(raw, 0x1C)
    e_phentsize = _u16(raw, 0x2A)
    e_phnum = _u16(raw, 0x2C)
    if not e_phoff or e_phentsize < 32 or e_phoff + e_phnum * e_phentsize > len(raw):
        return out

    for i in range(e_phnum):
        p_type, p_off, p_vaddr, _p_paddr, p_filesz = struct.unpack_from(
            "<IIIII", raw, e_phoff + i * e_phentsize
        )
        if p_type != 0x6474E550 or p_filesz < 12 or p_off + 12 > len(raw):
            continue
        ver, _eh_enc, fde_enc, tab_enc = struct.unpack_from("<BBBB", raw, p_off)
        if ver != 1 or (fde_enc & 0x0F) not in (2, 3, 4) or tab_enc != 0x3B:
            continue
        fde_count = _u32(raw, p_off + 8)
        pos = p_off + 12
        for _ in range(min(fde_count, 65536)):
            if pos + 8 > len(raw) or pos + 8 > p_off + p_filesz:
                break
            init_rel = _i32(raw, pos)
            fn_live = (load_bias + ((p_vaddr + init_rel) & 0xFFFFFFFF)) & 0xFFFFFFFF
            if min_base_ea <= fn_live < min_base_ea + scan_size:
                out.append(fn_live - min_base_ea)
            pos += 8
        break
    return out


def parse_elf32_symbols_from_file(
    file_path: pathlib.Path, min_base_ea: int, load_bias: int, scan_size: int
) -> tuple[list[int], dict[str, int]]:
    """Parse STT_FUNC offsets (including .eh_frame_hdr) and named symbols from an ELF32 .so on disk."""
    func_offsets: list[int] = []
    named_syms: dict[str, int] = {}
    if not file_path.is_file():
        return func_offsets, named_syms

    try:
        raw = file_path.read_bytes()
    except OSError:
        return func_offsets, named_syms

    if len(raw) < 52 or raw[:4] != b"\x7fELF" or raw[4] != 1 or raw[5] != 1:
        return func_offsets, named_syms

    func_offsets.extend(
        parse_elf32_eh_frame_func_offsets(raw, min_base_ea, load_bias, scan_size)
    )

    e_shoff = _u32(raw, 0x20)
    e_shentsize = _u16(raw, 0x2E)
    e_shnum = _u16(raw, 0x30)
    if (
        e_shoff == 0
        or e_shentsize < 40
        or e_shnum == 0
        or e_shnum > 256
        or e_shoff + e_shnum * e_shentsize > len(raw)
    ):
        return func_offsets, named_syms

    shdrs = [
        struct.unpack_from("<IIIIIIIIII", raw, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]

    for sh in shdrs:
        sh_type = sh[1]
        sh_offset = sh[4]
        sh_size = sh[5]
        sh_link = sh[6]
        if (
            sh_type not in (2, 11)  # SHT_SYMTAB, SHT_DYNSYM
            or sh_size < 16
            or sh_size > 16 * 1024 * 1024
            or sh_offset + sh_size > len(raw)
        ):
            continue

        strtab = b""
        if 0 <= sh_link < len(shdrs):
            str_off = shdrs[sh_link][4]
            str_sz = shdrs[sh_link][5]
            if str_off + str_sz <= len(raw):
                strtab = raw[str_off : str_off + str_sz]

        sym_count = sh_size // 16
        for s_idx in range(sym_count):
            st_name, st_value, _st_size, st_info, _st_other, st_shndx = (
                struct.unpack_from("<IIIBBH", raw, sh_offset + s_idx * 16)
            )
            if st_shndx == 0 or st_value == 0:
                continue
            sym_live = (load_bias + st_value) & 0xFFFFFFFF
            st_type = st_info & 0x0F

            if st_type == 2 and min_base_ea <= sym_live < min_base_ea + scan_size:
                func_offsets.append(sym_live - min_base_ea)

            if strtab and st_name < len(strtab):
                end_nul = strtab.find(b"\x00", st_name)
                if end_nul > st_name:
                    name = strtab[st_name:end_nul].decode("latin1", errors="ignore")
                    if name and name not in named_syms:
                        named_syms[name] = sym_live

    return func_offsets, named_syms


def apply_elf32_relocations_and_metadata(
    raw: bytes,
    mem: typing.Optional[bytearray],
    min_addr: int,
    load_bias: int,
    img_size: int,
) -> tuple[frozenset[int], dict[int, str], dict[int, str], int, list[tuple[int, int]]]:
    """
    Walk ELF32 SHT_REL sections exactly like ld.so would and collect Sigil v3 metadata.

    When mem is provided, relocations are applied in place (R_386_RELATIVE, R_386_32,
    R_386_GLOB_DAT, R_386_JMP_SLOT and R_386_PC32 against defined symbols), so non-PIC
    TEXTREL objects (e.g. GCC 4.6 SteamPipe mods) get real call targets instead of
    'E8 FC FF FF FF' placeholders.

    Returns (reloc_offsets, import_slots, import_refs, got_base, code_ranges).
    """
    reloc_offsets: set[int] = set()
    import_slots: dict[int, str] = {}
    import_refs: dict[int, str] = {}
    got_base = 0
    code_ranges: list[tuple[int, int]] = []

    if len(raw) < 52:
        return frozenset(), import_slots, import_refs, got_base, code_ranges

    e_shoff = _u32(raw, 0x20)
    e_shentsize = _u16(raw, 0x2E)
    e_shnum = _u16(raw, 0x30)
    e_shstrndx = _u16(raw, 0x32)
    if not e_shoff or e_shentsize < 40 or e_shoff + e_shnum * e_shentsize > len(raw):
        return frozenset(), import_slots, import_refs, got_base, code_ranges

    shdrs = [
        struct.unpack_from("<IIIIIIIIII", raw, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr = b""
    if e_shstrndx < len(shdrs):
        shstr_off, shstr_sz = shdrs[e_shstrndx][4], shdrs[e_shstrndx][5]
        shstr = raw[shstr_off : shstr_off + shstr_sz]

    def sec_name(sh: tuple[int, ...]) -> bytes:
        if not shstr or sh[0] >= len(shstr):
            return b""
        return shstr[sh[0] :].split(b"\x00", 1)[0]

    for sh in shdrs:
        sh_type, sh_flags, sh_addr, sh_size = sh[1], sh[2], sh[3], sh[5]
        if sec_name(sh) == b".got.plt" and sh_addr:
            got_base = (load_bias + sh_addr) & 0xFFFFFFFF
        if sh_type == 1 and (sh_flags & 0x6) == 0x6 and sh_size > 0:  # PROGBITS, ALLOC|EXECINSTR
            s_off = (load_bias + sh_addr) - min_addr
            e_off = min(s_off + sh_size, img_size)
            if 0 <= s_off < e_off:
                code_ranges.append((s_off, e_off))

    for sh in shdrs:
        if sh[1] != 9:  # SHT_REL
            continue
        rel_off_file, rel_sz, sym_sec_idx = sh[4], sh[5], sh[6]
        if rel_off_file + rel_sz > len(raw) or sym_sec_idx >= len(shdrs):
            continue
        sym_sh = shdrs[sym_sec_idx]
        str_sh = shdrs[sym_sh[6]] if sym_sh[6] < len(shdrs) else None
        for r_i in range(rel_sz // 8):
            r_offset, r_info = struct.unpack_from("<II", raw, rel_off_file + r_i * 8)
            r_type = r_info & 0xFF
            r_sym = r_info >> 8
            target_off = (load_bias + r_offset) - min_addr
            if target_off < 0 or target_off + 4 > img_size:
                continue

            st_val = 0
            st_shndx = 0
            sym_name = ""
            if r_sym != 0 and sym_sh[4] + (r_sym + 1) * 16 <= len(raw):
                st_name, st_val, _, _, _, st_shndx = struct.unpack_from(
                    "<IIIBBH", raw, sym_sh[4] + r_sym * 16
                )
                if str_sh is not None and st_name < str_sh[5]:
                    s0 = str_sh[4] + st_name
                    nul = raw.find(b"\x00", s0)
                    if nul > s0:
                        sym_name = raw[s0:nul].decode("latin1", errors="ignore")
            undefined = r_sym != 0 and st_shndx == 0

            if r_type in (1, 6, 7, 8):
                reloc_offsets.add(target_off)
            if undefined and sym_name:
                if r_type in (6, 7):
                    import_slots[target_off] = sym_name
                elif r_type in (1, 2):
                    import_refs[target_off] = sym_name

            if mem is None:
                continue
            addend = _u32(mem, target_off)
            if r_type == 8:  # R_386_RELATIVE
                struct.pack_into("<I", mem, target_off, (load_bias + addend) & 0xFFFFFFFF)
            elif r_type in (1, 2, 6, 7) and not undefined and r_sym != 0 and (st_val != 0 or st_shndx != 0):
                sym_addr = (load_bias + st_val) & 0xFFFFFFFF
                if r_type == 1:
                    val = (sym_addr + addend) & 0xFFFFFFFF
                elif r_type == 2:  # R_386_PC32: S + A - P
                    val = (sym_addr + addend - (load_bias + r_offset)) & 0xFFFFFFFF
                else:
                    val = sym_addr
                struct.pack_into("<I", mem, target_off, val)

    return frozenset(reloc_offsets), import_slots, import_refs, got_base, code_ranges


def parse_pe32_sigil_metadata(
    img: bytes | bytearray, size_of_image: int
) -> tuple[frozenset[int], dict[int, str], list[tuple[int, int]]]:
    """Parse PE32 base relocations, import address table names, and executable sections (image layout)."""
    reloc_rvas: set[int] = set()
    import_slots: dict[int, str] = {}
    code_ranges: list[tuple[int, int]] = []
    if len(img) < 0x40 or img[:2] != b"MZ":
        return frozenset(), import_slots, code_ranges
    e_lfanew = _u32(img, 0x3C)
    if e_lfanew + 24 + 96 + 16 * 8 > len(img) or img[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return frozenset(), import_slots, code_ranges
    num_sections = _u16(img, e_lfanew + 6)
    opt_hdr_size = _u16(img, e_lfanew + 20)
    dd_base = e_lfanew + 24 + 96
    imp_rva, imp_sz = struct.unpack_from("<II", img, dd_base + 1 * 8)
    rel_rva, rel_sz = struct.unpack_from("<II", img, dd_base + 5 * 8)

    sec_table = e_lfanew + 24 + opt_hdr_size
    for idx in range(num_sections):
        s_base = sec_table + idx * 40
        if s_base + 40 > len(img):
            break
        vsz, va, raw_sz = struct.unpack_from("<III", img, s_base + 8)
        chars = _u32(img, s_base + 36)
        sec_len = vsz if vsz != 0 else raw_sz
        sec_end = min(va + sec_len, size_of_image)
        if (chars & 0x20000000) and va + 16 < sec_end:
            code_ranges.append((va, sec_end))

    # IMAGE_DIRECTORY_ENTRY_BASERELOC: IMAGE_REL_BASED_HIGHLOW entries.
    pos = rel_rva
    end = min(rel_rva + rel_sz, len(img))
    while rel_rva and pos + 8 <= end:
        blk_va, blk_sz = struct.unpack_from("<II", img, pos)
        if blk_sz < 8:
            break
        for k in range((blk_sz - 8) // 2):
            if pos + 8 + k * 2 + 2 > len(img):
                break
            ent = _u16(img, pos + 8 + k * 2)
            if (ent >> 12) == 3:
                reloc_rvas.add(blk_va + (ent & 0xFFF))
        pos += blk_sz

    # IMAGE_DIRECTORY_ENTRY_IMPORT: map every IAT slot to its imported name.
    def read_cstr(rva: int) -> str:
        if rva <= 0 or rva >= len(img):
            return ""
        nul = img.find(b"\x00", rva, min(len(img), rva + 512))
        return img[rva:nul].decode("latin1", errors="ignore") if nul > rva else ""

    pos = imp_rva
    for _ in range(4096):
        if not imp_rva or pos + 20 > len(img):
            break
        oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", img, pos)
        if oft == 0 and name_rva == 0 and ft == 0:
            break
        lookup = oft if oft else ft
        for k in range(16384):
            t_off = lookup + k * 4
            if t_off + 4 > len(img):
                break
            thunk = _u32(img, t_off)
            if thunk == 0:
                break
            if thunk & 0x80000000:
                nm = f"#{thunk & 0xFFFF}"
            else:
                nm = read_cstr(thunk + 2)
            if nm:
                import_slots[ft + k * 4] = nm
        pos += 20

    return frozenset(reloc_rvas), import_slots, code_ranges


def parse_pe32_sigil_metadata_from_raw(
    raw: bytes | bytearray, max_image_span: int
) -> tuple[frozenset[int], dict[int, str], list[tuple[int, int]]]:
    """Parse PE32 relocations, IAT names, and executable sections from an on-disk PE file."""
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        return frozenset(), {}, []
    e_lfanew = _u32(raw, 0x3C)
    if e_lfanew <= 0 or e_lfanew + 24 + 96 + 16 * 8 > len(raw) or raw[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return frozenset(), {}, []
    num_sections = _u16(raw, e_lfanew + 6)
    opt_hdr_size = _u16(raw, e_lfanew + 20)
    size_of_image = max(_u32(raw, e_lfanew + 24 + 56), max_image_span)
    size_of_headers = _u32(raw, e_lfanew + 24 + 60)
    if size_of_image <= 0x40 or size_of_image > (256 * 1024 * 1024):
        return frozenset(), {}, []

    img = bytearray(size_of_image)
    hdr_copy = min(size_of_headers, len(raw), size_of_image)
    img[:hdr_copy] = raw[:hdr_copy]
    sec_table = e_lfanew + 24 + opt_hdr_size
    for idx in range(num_sections):
        s_base = sec_table + idx * 40
        if s_base + 40 > len(raw):
            break
        vsz, va, raw_sz, raw_ptr = struct.unpack_from("<IIII", raw, s_base + 8)
        sec_end = min(va + (vsz if vsz != 0 else raw_sz), size_of_image)
        copy_len = min(raw_sz, max(0, sec_end - va), max(0, len(raw) - raw_ptr))
        if copy_len > 0 and va < size_of_image:
            img[va : va + copy_len] = raw[raw_ptr : raw_ptr + copy_len]

    relocs, imp_slots, code_ranges = parse_pe32_sigil_metadata(img, max_image_span)
    relocs = frozenset(r for r in relocs if 0 <= r <= max_image_span - 4)
    imp_slots = {k: v for k, v in imp_slots.items() if 0 <= k <= max_image_span - 4}
    return relocs, imp_slots, code_ranges


def load_binary_mirror_from_file(file_path: str | pathlib.Path) -> ZeusBinaryMirror:
    """Load a standalone 32-bit PE (.dll) or ELF (.so) file into a ZeusBinaryMirror."""
    path = pathlib.Path(file_path)
    raw = path.read_bytes()

    # 32-bit PE DLL / EXE
    if len(raw) >= 0x40 and raw[:2] == b"MZ":
        e_lfanew = _u32(raw, 0x3C)
        if raw[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            raise SigilError("Invalid PE header signature.")
        num_sections = _u16(raw, e_lfanew + 6)
        opt_hdr_size = _u16(raw, e_lfanew + 20)
        image_base = _u32(raw, e_lfanew + 24 + 28)
        size_of_image = _u32(raw, e_lfanew + 24 + 56)
        size_of_headers = _u32(raw, e_lfanew + 24 + 60)

        mem = bytearray(size_of_image)
        hdr_copy = min(size_of_headers, len(raw), size_of_image)
        mem[:hdr_copy] = raw[:hdr_copy]

        exec_ranges: list[tuple[int, int]] = []
        data_ranges: list[tuple[int, int]] = []
        sec_table = e_lfanew + 24 + opt_hdr_size

        for idx in range(num_sections):
            s_base = sec_table + idx * 40
            vsz, va, raw_sz, raw_ptr = struct.unpack_from("<IIII", raw, s_base + 8)
            chars = _u32(raw, s_base + 36)
            sec_len = vsz if vsz != 0 else raw_sz
            sec_end = min(va + sec_len, size_of_image)
            copy_len = min(raw_sz, sec_end - va, max(0, len(raw) - raw_ptr))
            if copy_len > 0 and va < size_of_image:
                mem[va : va + copy_len] = raw[raw_ptr : raw_ptr + copy_len]

            if chars & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                if va + 16 < sec_end:
                    exec_ranges.append((va, sec_end))
            elif chars & 0x80000000:  # IMAGE_SCN_MEM_WRITE
                if va + 4 <= sec_end:
                    data_ranges.append((va, sec_end))

        export_rvas = parse_pe_export_rvas_from_bytes(raw)
        symbols: dict[str, int] = {}
        # Populate named PE exports so GiveFnptrsToDll can be located statically.
        exp_rva, exp_size = struct.unpack_from("<II", raw, e_lfanew + 24 + 96)
        if exp_rva != 0 and exp_rva + 40 <= size_of_image:
            n_funcs, n_names, fn_rva, name_rva, ord_rva = struct.unpack_from(
                "<IIIII", mem, exp_rva + 20
            )
            if (
                n_names <= 16384
                and name_rva + n_names * 4 <= size_of_image
                and ord_rva + n_names * 2 <= size_of_image
            ):
                for i in range(n_names):
                    nr = _u32(mem, name_rva + i * 4)
                    ord_idx = _u16(mem, ord_rva + i * 2)
                    if nr < size_of_image and ord_idx < n_funcs:
                        nul = mem.find(b"\x00", nr)
                        if nul > nr:
                            nm = mem[nr:nul].decode("latin1", errors="ignore")
                            fr = _u32(mem, fn_rva + ord_idx * 4)
                            if not (exp_rva <= fr < exp_rva + exp_size):
                                symbols[nm] = image_base + fr

        reloc_rvas, pe_import_slots, pe_code_ranges = parse_pe32_sigil_metadata(
            mem, size_of_image
        )
        mirror = ZeusBinaryMirror(
            base_ea=image_base,
            size=size_of_image,
            load_bias=image_base,
            memory=bytes(mem),
            exec_ranges=exec_ranges or [(0, size_of_image)],
            data_ranges=data_ranges,
            is_linux_elf=False,
            export_rvas=export_rvas,
            symbols=symbols,
            code_ranges=pe_code_ranges,
            reloc_offsets=reloc_rvas,
            import_slots=pe_import_slots,
        )
        mirror.engfuncs_base = detect_static_engfuncs_base(mirror, path.name)
        return mirror

    # 32-bit ELF shared object
    if len(raw) >= 52 and raw[:4] == b"\x7fELF" and raw[4] == 1 and raw[5] == 1:
        e_phoff = _u32(raw, 0x1C)
        e_phentsize = _u16(raw, 0x2A)
        e_phnum = _u16(raw, 0x2C)
        load_bias = 0x10000000

        pt_loads: list[tuple[int, int, int, int, int]] = []
        for i in range(e_phnum):
            p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, _align = (
                struct.unpack_from("<IIIIIIII", raw, e_phoff + i * e_phentsize)
            )
            if p_type == 1 and p_memsz > 0:  # PT_LOAD
                pt_loads.append((p_offset, p_vaddr, p_filesz, p_memsz, p_flags))

        if not pt_loads:
            raise SigilError("ELF binary contains no PT_LOAD segments.")

        min_addr = min(load_bias + vaddr for _, vaddr, _, _, _ in pt_loads)
        max_addr = max(load_bias + vaddr + memsz for _, vaddr, _, memsz, _ in pt_loads)
        img_size = max_addr - min_addr
        mem = bytearray(img_size)
        exec_ranges = []
        data_ranges = []

        for p_offset, p_vaddr, p_filesz, p_memsz, p_flags in pt_loads:
            rel_start = (load_bias + p_vaddr) - min_addr
            rel_end = rel_start + p_memsz
            copy_sz = min(p_filesz, p_memsz, max(0, len(raw) - p_offset))
            if copy_sz > 0:
                mem[rel_start : rel_start + copy_sz] = raw[
                    p_offset : p_offset + copy_sz
                ]
            if p_flags & 1:  # PF_X
                exec_ranges.append((rel_start, rel_end))
            elif p_flags & 2:  # PF_W
                data_ranges.append((rel_start, rel_end))

        elf_funcs, symbols = parse_elf32_symbols_from_file(
            path, min_addr, load_bias, img_size
        )

        # Apply ELF32 dynamic relocations (.rel.dyn / .rel.plt) exactly like ld.so, including
        # R_386_PC32 call fixups in non-PIC TEXTREL objects, and collect Sigil v3 metadata.
        (
            elf_relocs,
            elf_import_slots,
            elf_import_refs,
            elf_got_base,
            elf_code_ranges,
        ) = apply_elf32_relocations_and_metadata(raw, mem, min_addr, load_bias, img_size)
        if not elf_got_base:
            elf_got_base = symbols.get("_GLOBAL_OFFSET_TABLE_", 0)

        mirror = ZeusBinaryMirror(
            base_ea=min_addr,
            size=img_size,
            load_bias=load_bias,
            memory=bytes(mem),
            exec_ranges=exec_ranges or [(0, img_size)],
            data_ranges=data_ranges,
            is_linux_elf=True,
            elf_func_offsets=elf_funcs,
            symbols=symbols,
            code_ranges=elf_code_ranges,
            reloc_offsets=elf_relocs,
            import_slots=elf_import_slots,
            import_refs=elf_import_refs,
            got_base=elf_got_base,
        )
        mirror.engfuncs_base = detect_static_engfuncs_base(mirror, path.name)
        return mirror

    raise SigilError(f"Unsupported binary format in {path.name} (expected 32-bit PE or ELF).")


# =============================================================================
# IDA Professional 9.5+ UI Integration
# =============================================================================

if _HAS_IDA:

    @functools.total_ordering
    @dataclasses.dataclass(frozen=True)
    class IDAVersionInfo:
        major: int
        minor: int
        sdk_version: int

        def __eq__(self, other: object) -> bool:
            if isinstance(other, IDAVersionInfo):
                return (self.major, self.minor) == (other.major, other.minor)
            if isinstance(other, tuple):
                return (self.major, self.minor) == tuple(other[:2])
            return NotImplemented

        def __lt__(self, other: object) -> bool:
            if isinstance(other, IDAVersionInfo):
                return (self.major, self.minor) < (other.major, other.minor)
            if isinstance(other, tuple):
                return (self.major, self.minor) < tuple(other[:2])
            return NotImplemented

        @staticmethod
        @functools.cache
        def current() -> "IDAVersionInfo":
            ver_str = idaapi.get_kernel_version()
            parts = ver_str.split(".")
            major = int(parts[0]) if parts and parts[0].isdigit() else 9
            minor = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
            return IDAVersionInfo(major, minor, int(idaapi.IDA_SDK_VERSION))

    class Clipboard:
        """Cross-platform clipboard helper compatible with IDA 9.5 (PySide6) and older PyQt5."""

        @staticmethod
        def set_text(text: str) -> bool:
            try:
                if IDAVersionInfo.current() >= (9, 2):
                    from PySide6.QtGui import QGuiApplication  # type: ignore[import-not-found]

                    cb = QGuiApplication.clipboard()
                    if cb is not None:
                        cb.setText(text)
                        return True
                else:
                    from PyQt5.QtWidgets import QApplication  # type: ignore[import-not-found]

                    cb = QApplication.clipboard()
                    if cb is not None:
                        cb.setText(text)
                        return True
            except Exception as exc:
                idaapi.msg(f"[Sigil Maker] Clipboard error: {exc}\n")
            return False

    def _load_qt():
        """Import QtCore and QtWidgets matching the running IDA version."""
        try:
            if IDAVersionInfo.current() >= (9, 2):
                from PySide6 import QtCore, QtWidgets  # type: ignore[import-not-found]
            else:
                from PyQt5 import QtCore, QtWidgets  # type: ignore[import-not-found]
            return QtCore, QtWidgets
        except ImportError:
            return None, None

    class WaitBoxProgress:
        """Context manager wrapping IDA's modal wait box with format-safe updates."""

        def __init__(self, initial_message: str) -> None:
            self._initial = initial_message
            self._last_msg = ""
            self._active = False

        @staticmethod
        def _safe_fmt(text: str) -> str:
            # IDA's show_wait_box / replace_wait_box treat '%' as printf format specifiers.
            return text.replace("%", "%%")

        def __enter__(self) -> "WaitBoxProgress":
            if callable(getattr(idaapi, "is_idaq", None)) and idaapi.is_idaq():
                idaapi.show_wait_box(f"NODELAY\n{self._safe_fmt(self._initial)}")
                self._active = True
                self._last_msg = self._initial
            return self

        def update(self, message: str) -> None:
            if not self._active or message == self._last_msg:
                return
            self._last_msg = message
            idaapi.replace_wait_box(self._safe_fmt(message))

        @staticmethod
        def is_canceled() -> bool:
            fn = getattr(idaapi, "user_cancelled", None)
            if not callable(fn):
                return False
            try:
                return bool(fn())
            except Exception:
                return False

        def __exit__(self, exc_type, exc_val, exc_tb) -> None:
            if self._active:
                self._active = False
                with contextlib.suppress(Exception):
                    idaapi.hide_wait_box()

    def _check_supported_architecture() -> None:
        """Ensure the loaded database is 32-bit x86 as expected by Zeus."""
        if idaapi.ph_get_id() != idaapi.PLFM_386:
            raise SigilError(
                "Zeus Sigils support x86 binaries only (current processor is not PLFM_386)."
            )
        if idaapi.inf_is_64bit():
            raise SigilError(
                "Zeus Sigils target 32-bit GoldSrc binaries (current database is 64-bit)."
            )

    def _read_segment_bytes_into(
        dest: bytearray, dest_offset: int, start_ea: int, size: int
    ) -> None:
        """Copy loaded IDA segment bytes into dest, leaving uninitialized (.bss) bytes zeroed."""
        chunk_size = 65536
        off = 0
        is_loaded_fn = getattr(idaapi, "is_loaded", None)
        get_byte_fn = getattr(idaapi, "get_wide_byte", None) or getattr(
            idaapi, "get_db_byte", None
        )

        while off < size:
            cur_len = min(chunk_size, size - off)
            cur_ea = start_ea + off
            raw = idaapi.get_bytes(cur_ea, cur_len)
            if raw is not None:
                dest[dest_offset + off : dest_offset + off + len(raw)] = raw
            else:
                # Subdivide into 1 KB blocks so only the boundary page falls back to byte probes.
                sub_off = 0
                while sub_off < cur_len:
                    sub_len = min(1024, cur_len - sub_off)
                    sub_ea = cur_ea + sub_off
                    sub_raw = idaapi.get_bytes(sub_ea, sub_len)
                    if sub_raw is not None:
                        out_idx = dest_offset + off + sub_off
                        dest[out_idx : out_idx + len(sub_raw)] = sub_raw
                    elif callable(is_loaded_fn) and callable(get_byte_fn):
                        out_idx = dest_offset + off + sub_off
                        for j in range(sub_len):
                            if is_loaded_fn(sub_ea + j):
                                dest[out_idx + j] = int(get_byte_fn(sub_ea + j)) & 0xFF
                    sub_off += sub_len
            off += cur_len

    def build_ida_binary_mirror(
        progress: typing.Optional[WaitBoxProgress] = None,
    ) -> ZeusBinaryMirror:
        """Construct a ZeusBinaryMirror from the currently open IDA database."""
        _check_supported_architecture()

        if progress:
            progress.update("Reading binary segments from IDA database...")

        seg_bss_type = getattr(idaapi, "SEG_BSS", 9)
        seg_xtrn_type = getattr(idaapi, "SEG_XTRN", None)
        synthetic_types = {
            t
            for t in (
                seg_xtrn_type,
                getattr(idaapi, "SEG_ABSSYM", None),
                getattr(idaapi, "SEG_COMM", None),
                getattr(idaapi, "SEG_GRP", None),
                getattr(idaapi, "SEG_NULL", None),
                getattr(idaapi, "SEG_UNDF", None),
            )
            if t is not None and t != seg_bss_type
        }

        real_segs: list[typing.Any] = []
        xtrn_segs: list[typing.Any] = []
        seg = idaapi.get_first_seg()
        while seg is not None:
            s_type = int(seg.type)
            if s_type not in synthetic_types and seg.end_ea > seg.start_ea:
                real_segs.append(seg)
            elif seg_xtrn_type is not None and s_type == seg_xtrn_type and seg.end_ea > seg.start_ea:
                xtrn_segs.append(seg)
            seg = idaapi.get_next_seg(int(seg.start_ea))

        if not real_segs:
            raise SigilError("No loadable binary segments found in IDA database.")

        img_base = int(idaapi.get_imagebase())
        min_seg_ea = min(int(s.start_ea) for s in real_segs)
        max_seg_ea = max(int(s.end_ea) for s in real_segs)
        base_ea = img_base if (0 < img_base <= min_seg_ea) else min_seg_ea
        total_size = max_seg_ea - base_ea
        if total_size <= 32 or total_size > (256 * 1024 * 1024):
            raise SigilError(
                f"Binary address span (0x{total_size:X} bytes) is invalid for flat mirroring."
            )

        mem = bytearray(total_size)
        exec_ranges: list[tuple[int, int]] = []
        ida_code_ranges: list[tuple[int, int]] = []
        data_ranges: list[tuple[int, int]] = []
        got_plt_ea = 0

        file_type_name = ""
        with contextlib.suppress(Exception):
            file_type_name = str(idaapi.get_file_type_name()).lower()
        is_elf = "elf" in file_type_name

        non_code_seg_names = {
            ".rodata",
            "rodata",
            ".rdata",
            ".eh_frame",
            ".eh_frame_hdr",
            ".dynsym",
            ".dynstr",
            ".rel.dyn",
            ".rel.plt",
            ".gnu.hash",
            ".hash",
            ".note.gnu.build-id",
            ".note.abi-tag",
            ".interp",
            "header",
        }

        for s in real_segs:
            s_start = int(s.start_ea) - base_ea
            s_end = int(s.end_ea) - base_ea
            s_size = s_end - s_start
            if s_size <= 0:
                continue

            seg_name = ""
            with contextlib.suppress(Exception):
                seg_name = (idaapi.get_segm_name(s) or "").strip().lower()
            if seg_name == ".got.plt":
                got_plt_ea = int(s.start_ea)

            seg_type = int(s.type)
            if seg_type != seg_bss_type:
                _read_segment_bytes_into(mem, s_start, int(s.start_ea), s_size)

            perm = int(s.perm)
            is_exec = bool(perm & idaapi.SEGPERM_EXEC) or (
                perm == 0 and seg_type == idaapi.SEG_CODE
            )
            is_write = (
                bool(perm & idaapi.SEGPERM_WRITE)
                or seg_type == seg_bss_type
                or (perm == 0 and seg_type == idaapi.SEG_DATA)
            )

            if is_exec:
                if s_start + 16 < s_end:
                    exec_ranges.append((s_start, s_end))
                    if seg_name not in non_code_seg_names and seg_name != "load":
                        ida_code_ranges.append((s_start, s_end))
            elif is_write:
                if s_start + 4 <= s_end:
                    data_ranges.append((s_start, s_end))

        input_path_str = ""
        with contextlib.suppress(Exception):
            input_path_str = idaapi.get_input_file_path() or ""
        input_path = pathlib.Path(input_path_str) if input_path_str else None
        file_name = input_path.name if input_path is not None else ""

        if not is_elf and input_path is not None and input_path.suffix.lower() == ".so":
            is_elf = True

        export_rvas: list[int] = []
        elf_func_offsets: list[int] = []
        symbols: dict[str, int] = {}
        code_ranges: list[tuple[int, int]] = []
        reloc_offsets: set[int] = set()
        import_slots: dict[int, str] = {}
        import_refs: dict[int, str] = {}
        extern_names: dict[int, str] = {}
        got_base = 0
        elf_load_bias = img_base

        # Collect imported symbol names from IDA's synthetic 'extern' segments (SEG_XTRN).
        with contextlib.suppress(Exception):
            for xs in xtrn_segs:
                cur_ea = int(xs.start_ea)
                end_ea_x = int(xs.end_ea)
                while cur_ea != idaapi.BADADDR and cur_ea < end_ea_x:
                    nm = idaapi.get_name(cur_ea) or ""
                    if nm:
                        extern_names[cur_ea & 0xFFFFFFFF] = nm
                    nxt_ea = int(idaapi.next_head(cur_ea, end_ea_x))
                    cur_ea = nxt_ea if nxt_ea > cur_ea else (cur_ea + 4)

        # Collect PE/ELF import table slots directly from IDA's import module enumerator.
        with contextlib.suppress(Exception):
            imp_qty = int(idaapi.get_import_module_qty())
            for mod_idx in range(imp_qty):
                def _on_imp(ea: int, name: str, ordinal: int) -> bool:
                    imp_nm = name if name else (f"#{ordinal}" if ordinal else "")
                    if imp_nm:
                        ea_u = int(ea) & 0xFFFFFFFF
                        if base_ea <= ea_u <= base_ea + total_size - 4:
                            import_slots.setdefault(ea_u - base_ea, imp_nm)
                        else:
                            extern_names.setdefault(ea_u, imp_nm)
                    return True

                idaapi.enum_import_names(mod_idx, _on_imp)

        if input_path is not None and input_path.is_file():
            with contextlib.suppress(OSError):
                disk_bytes = input_path.read_bytes()
                if not is_elf and disk_bytes[:2] == b"MZ":
                    first_rel = min_seg_ea - base_ea
                    if first_rel > 0 and mem[:2] != b"MZ":
                        hdr_len = min(first_rel, len(disk_bytes), 0x1000)
                        mem[:hdr_len] = disk_bytes[:hdr_len]
                    export_rvas = parse_pe_export_rvas_from_bytes(disk_bytes)
                    symbols.update(
                        parse_pe_named_exports_from_bytes(disk_bytes, base_ea)
                    )
                    pe_relocs, pe_imps, pe_codes = parse_pe32_sigil_metadata_from_raw(
                        disk_bytes, total_size
                    )
                    reloc_offsets.update(pe_relocs)
                    import_slots.update(pe_imps)
                    code_ranges = pe_codes
                elif is_elf and len(disk_bytes) >= 52 and disk_bytes[:4] == b"\x7fELF":
                    e_phoff = _u32(disk_bytes, 0x1C)
                    e_phentsize = _u16(disk_bytes, 0x2A)
                    e_phnum = _u16(disk_bytes, 0x2C)
                    pt_vaddrs = [
                        _u32(disk_bytes, e_phoff + i * e_phentsize + 8)
                        for i in range(e_phnum)
                        if e_phoff + (i + 1) * e_phentsize <= len(disk_bytes)
                        and _u32(disk_bytes, e_phoff + i * e_phentsize) == 1
                        and _u32(disk_bytes, e_phoff + i * e_phentsize + 20) > 0
                    ]
                    min_pt_vaddr = min(pt_vaddrs) if pt_vaddrs else 0
                    elf_load_bias = (img_base - min_pt_vaddr) & 0xFFFFFFFF
                    elf_func_offsets, disk_syms = parse_elf32_symbols_from_file(
                        input_path, base_ea, elf_load_bias, total_size
                    )
                    symbols.update(disk_syms)
                    (
                        elf_relocs,
                        elf_imps,
                        elf_refs,
                        got_base,
                        elf_codes,
                    ) = apply_elf32_relocations_and_metadata(
                        disk_bytes, None, base_ea, elf_load_bias, total_size
                    )
                    reloc_offsets.update(elf_relocs)
                    import_slots.update(elf_imps)
                    import_refs.update(elf_refs)
                    code_ranges = elf_codes

        # Fallback for standalone .i64/.idb databases without the original binary file on disk.
        if not code_ranges and ida_code_ranges:
            code_ranges = ida_code_ranges
        if is_elf and not elf_func_offsets and mem[:4] == b"\x7fELF":
            elf_func_offsets.extend(
                parse_elf32_eh_frame_func_offsets(mem, base_ea, elf_load_bias, total_size)
            )
        if not reloc_offsets:
            with contextlib.suppress(Exception):
                fix_ea = int(idaapi.get_first_fixup_ea())
                fix_off32 = getattr(idaapi, "FIXUP_OFF32", 4)
                fd = idaapi.fixup_data_t() if hasattr(idaapi, "fixup_data_t") else None
                while fix_ea != idaapi.BADADDR:
                    if base_ea <= fix_ea <= base_ea + total_size - 4:
                        is_abs32 = True
                        if fd is not None and idaapi.get_fixup(fd, fix_ea):
                            is_abs32 = (int(fd.get_type()) & 0x0F) == fix_off32
                        if is_abs32:
                            reloc_offsets.add(fix_ea - base_ea)
                    nxt_fix = int(idaapi.get_next_fixup_ea(fix_ea))
                    if nxt_fix == idaapi.BADADDR or nxt_fix <= fix_ea:
                        break
                    fix_ea = nxt_fix

        # Supplement exports and entry names from IDA's entry table (handles standalone .i64/.idb).
        with contextlib.suppress(Exception):
            entry_qty = idaapi.get_entry_qty()
            for idx in range(entry_qty):
                ordinal = idaapi.get_entry_ordinal(idx)
                ent_ea = int(idaapi.get_entry(ordinal))
                if base_ea <= ent_ea < base_ea + total_size:
                    rel = ent_ea - base_ea
                    if is_elf:
                        elf_func_offsets.append(rel)
                    else:
                        export_rvas.append(rel)
                    ent_name = idaapi.get_entry_name(ordinal)
                    if ent_name:
                        symbols.setdefault(ent_name, ent_ea)

        for probe_sym in (
            "g_engfuncs",
            "_g_engfuncs",
            "GiveFnptrsToDll",
            "_GiveFnptrsToDll@8",
            "@GiveFnptrsToDll@8",
            "_GiveFnptrsToDll",
            "_GLOBAL_OFFSET_TABLE_",
            "Meta_Query",
            "_Meta_Query",
            "Meta_Attach",
            "_Meta_Attach",
            "AMXX_Query",
            "_AMXX_Query",
            "AMXX_Attach",
            "_AMXX_Attach",
        ):
            if probe_sym not in symbols:
                ea = int(idaapi.get_name_ea(idaapi.BADADDR, probe_sym))
                if ea != idaapi.BADADDR and base_ea <= ea < base_ea + total_size:
                    symbols[probe_sym] = ea

        if not got_base:
            got_base = symbols.get("_GLOBAL_OFFSET_TABLE_", 0) or got_plt_ea

        mirror = ZeusBinaryMirror(
            base_ea=base_ea,
            size=total_size,
            load_bias=elf_load_bias,
            memory=bytes(mem),
            exec_ranges=exec_ranges or [(0, total_size)],
            data_ranges=data_ranges,
            is_linux_elf=is_elf,
            export_rvas=list(dict.fromkeys(export_rvas)),
            elf_func_offsets=list(dict.fromkeys(elf_func_offsets)),
            symbols=symbols,
            code_ranges=code_ranges,
            reloc_offsets=frozenset(reloc_offsets),
            import_slots=import_slots,
            import_refs=import_refs,
            extern_names=extern_names,
            got_base=got_base,
        )
        mirror.engfuncs_base = detect_static_engfuncs_base(mirror, file_name)
        return mirror

    # -------------------------------------------------------------------------
    # IDA Cursor, Selection, Function Name, and XREF Helpers
    # -------------------------------------------------------------------------

    def _ida_func_head(ea: int) -> int:
        pfn = idaapi.get_func(ea)
        return int(pfn.start_ea) if pfn is not None else ea

    def _readable_symbol_name(raw_name: str) -> str:
        if not raw_name:
            return ""
        demangle_fn = getattr(idaapi, "demangle_name", None)
        if callable(demangle_fn):
            with contextlib.suppress(Exception):
                dem = demangle_fn(raw_name, 0)
                if isinstance(dem, str) and dem:
                    return dem
        return raw_name

    def _format_ea_label(ea: int) -> str:
        pfn = idaapi.get_func(ea)
        if pfn is not None:
            raw_fn = idaapi.get_func_name(int(pfn.start_ea)) or f"sub_{pfn.start_ea:X}"
            fn_name = _readable_symbol_name(raw_fn)
            delta = ea - int(pfn.start_ea)
            if delta == 0:
                return f"0x{ea:X} ({fn_name})"
            return f"0x{ea:X} ({fn_name}+0x{delta:X})"
        sym_name = _readable_symbol_name(idaapi.get_name(ea) or "")
        if sym_name:
            return f"0x{ea:X} ({sym_name})"
        return f"0x{ea:X}"

    def _get_pseudocode_selection_eas(widget: typing.Any) -> typing.Optional[tuple[int, int]]:
        """Map a Hex-Rays pseudocode selection back to [start_ea, end_ea)."""
        if widget is None or idaapi.get_widget_type(widget) != idaapi.BWN_PSEUDOCODE:
            return None
        get_vdui = getattr(idaapi, "get_widget_vdui", None)
        if not callable(get_vdui):
            return None
        vu = get_vdui(widget)
        if vu is None or vu.cfunc is None:
            return None

        p0, p1 = idaapi.twinpos_t(), idaapi.twinpos_t()
        if not idaapi.read_selection(widget, p0, p1):
            return None

        def line_no(pos: typing.Any) -> typing.Optional[int]:
            place = getattr(pos, "at", None)
            if place is None:
                return None
            sl = idaapi.place_t_as_simpleline_place_t(place)
            return int(sl.n) if sl is not None else None

        l0, l1 = line_no(p0), line_no(p1)
        if l0 is None or l1 is None:
            return None
        first_line, last_line = (l0, l1) if l0 <= l1 else (l1, l0)

        cfunc = vu.cfunc
        pfn = idaapi.get_func(int(cfunc.entry_ea))
        sv = cfunc.get_pseudocode()
        eas: list[int] = []
        for ln in range(max(0, first_line), min(last_line, len(sv) - 1) + 1):
            line_str = sv[ln].line
            width = len(idaapi.tag_remove(line_str))
            for col in range(width):
                item = idaapi.ctree_item_t()
                if not cfunc.get_line_item(line_str, col, True, None, item, None):
                    continue
                if item.citype == idaapi.VDI_EXPR and item.it.ea != idaapi.BADADDR:
                    cand_ea = int(item.it.ea)
                    if pfn is None or idaapi.func_contains(pfn, cand_ea):
                        eas.append(cand_ea)

        if not eas:
            return None
        min_ea = int(idc.get_item_head(min(eas)))
        max_end = int(idc.get_item_end(max(eas)))
        return (min_ea, max_end) if max_end > min_ea else (min_ea, min_ea + 1)

    def get_active_cursor_and_selection() -> tuple[int, typing.Optional[int], typing.Optional[int]]:
        """Return (start_ea, end_ea_or_none, enclosing_func_start_ea_or_none)."""
        viewer = idaapi.get_current_viewer()
        if viewer is not None:
            wtype = idaapi.get_widget_type(viewer)
            if wtype == idaapi.BWN_PSEUDOCODE:
                pseudo_sel = _get_pseudocode_selection_eas(viewer)
                if pseudo_sel is not None:
                    s_ea, e_ea = pseudo_sel
                    pfn = idaapi.get_func(s_ea)
                    return s_ea, e_ea, (int(pfn.start_ea) if pfn else None)

                get_vdui = getattr(idaapi, "get_widget_vdui", None)
                if callable(get_vdui):
                    vu = get_vdui(viewer)
                    if vu is not None and vu.cfunc is not None:
                        cur_ea = int(idaapi.get_screen_ea())
                        fn_ea = int(vu.cfunc.entry_ea)
                        pfn = idaapi.get_func(fn_ea)
                        if cur_ea == idaapi.BADADDR or (
                            pfn is not None and not idaapi.func_contains(pfn, cur_ea)
                        ):
                            cur_ea = fn_ea
                        else:
                            cur_ea = int(idc.get_item_head(cur_ea))
                        return cur_ea, None, fn_ea

            is_sel, s_ea, e_ea = idaapi.read_range_selection(viewer)
            if is_sel and s_ea != idaapi.BADADDR and e_ea > s_ea:
                head_ea = int(idc.get_item_head(s_ea))
                pfn = idaapi.get_func(head_ea)
                return head_ea, int(e_ea), (int(pfn.start_ea) if pfn else None)

        screen_ea = int(idaapi.get_screen_ea())
        if screen_ea == idaapi.BADADDR:
            raise SigilError("Place the cursor on a valid instruction or variable in IDA.")

        seg = idaapi.getseg(screen_ea)
        if seg is not None and (int(seg.perm) & idaapi.SEGPERM_EXEC):
            head = int(idc.get_item_head(screen_ea))
            if head != idaapi.BADADDR:
                screen_ea = head

        pfn = idaapi.get_func(screen_ea)
        return screen_ea, None, (int(pfn.start_ea) if pfn is not None else None)

    def collect_ida_xrefs_to(target_ea: int) -> list[tuple[int, typing.Optional[int]]]:
        """Collect all IDA cross-references pointing to target_ea."""
        sites: list[tuple[int, typing.Optional[int]]] = []
        seen: set[int] = set()

        xb = idaapi.xrefblk_t()
        ok = xb.first_to(target_ea, idaapi.XREF_ALL)
        while ok:
            frm = int(xb.frm)
            if frm != idaapi.BADADDR and frm not in seen:
                seen.add(frm)
                pfn = idaapi.get_func(frm)
                sites.append((frm, int(pfn.start_ea) if pfn is not None else None))
            ok = xb.next_to()

        # Expand XREFs through E9 jump thunks, PLT stubs (FF A3 / FF 25), .got.plt slots, and C++ vtables.
        for xr_ea, fn_ea in list(sites):
            seg = idaapi.getseg(xr_ea)
            is_exec_ref = seg is not None and bool(int(seg.perm) & idaapi.SEGPERM_EXEC)
            expand_thunk = False

            if not is_exec_ref:
                xb_got = idaapi.xrefblk_t()
                ok_got = xb_got.first_to(xr_ea, idaapi.XREF_ALL)
                while ok_got:
                    plt_ea = int(xb_got.frm)
                    plt_seg = idaapi.getseg(plt_ea) if plt_ea != idaapi.BADADDR else None
                    if plt_seg is not None and bool(int(plt_seg.perm) & idaapi.SEGPERM_EXEC):
                        raw_plt = idaapi.get_bytes(plt_ea, 6)
                        if raw_plt and (
                            raw_plt[0] == 0xE9
                            or (raw_plt[0] == 0xFF and raw_plt[1] in (0x25, 0xA3))
                        ):
                            xb_call = idaapi.xrefblk_t()
                            ok_call = xb_call.first_to(plt_ea, idaapi.XREF_ALL)
                            while ok_call:
                                c_frm = int(xb_call.frm)
                                if c_frm != idaapi.BADADDR and c_frm not in seen:
                                    seen.add(c_frm)
                                    c_pfn = idaapi.get_func(c_frm)
                                    sites.append(
                                        (c_frm, int(c_pfn.start_ea) if c_pfn else None)
                                    )
                                ok_call = xb_call.next_to()
                        elif plt_ea not in seen:
                            seen.add(plt_ea)
                            c_pfn = idaapi.get_func(plt_ea)
                            sites.append(
                                (plt_ea, int(c_pfn.start_ea) if c_pfn else None)
                            )
                    ok_got = xb_got.next_to()

                # Walk backward across C++ vtable slots to find constructor references to vtable_base.
                if seg is not None:
                    seg_start = int(seg.start_ea)
                    for slot_idx in range(1, 160):
                        cand_vt = xr_ea - slot_idx * 4
                        if cand_vt < seg_start:
                            break
                        slot_raw = idaapi.get_bytes(cand_vt, 4)
                        if not slot_raw or len(slot_raw) < 4:
                            break
                        slot_ptr = int.from_bytes(slot_raw, "little", signed=False)
                        if slot_ptr != 0:
                            ptr_seg = idaapi.getseg(slot_ptr)
                            if ptr_seg is None or not bool(
                                int(ptr_seg.perm) & idaapi.SEGPERM_EXEC
                            ):
                                break
                        xb_vt = idaapi.xrefblk_t()
                        ok_vt = xb_vt.first_to(cand_vt, idaapi.XREF_ALL)
                        found_ctor_ref = False
                        while ok_vt:
                            vt_frm = int(xb_vt.frm)
                            vt_seg = (
                                idaapi.getseg(vt_frm)
                                if vt_frm != idaapi.BADADDR
                                else None
                            )
                            if vt_seg is not None and bool(
                                int(vt_seg.perm) & idaapi.SEGPERM_EXEC
                            ):
                                found_ctor_ref = True
                                if vt_frm not in seen:
                                    seen.add(vt_frm)
                                    vt_pfn = idaapi.get_func(vt_frm)
                                    sites.append(
                                        (
                                            vt_frm,
                                            int(vt_pfn.start_ea) if vt_pfn else None,
                                        )
                                    )
                            ok_vt = xb_vt.next_to()
                        if found_ctor_ref:
                            break
            elif fn_ea is None or xr_ea == fn_ea:
                raw_b = idaapi.get_bytes(xr_ea, 6)
                if raw_b and (
                    raw_b[0] == 0xE9
                    or (raw_b[0] == 0xFF and raw_b[1] in (0x25, 0xA3))
                ):
                    expand_thunk = True

            if expand_thunk:
                xb2 = idaapi.xrefblk_t()
                ok2 = xb2.first_to(xr_ea, idaapi.XREF_ALL)
                while ok2:
                    frm2 = int(xb2.frm)
                    if frm2 != idaapi.BADADDR and frm2 not in seen:
                        seen.add(frm2)
                        pfn2 = idaapi.get_func(frm2)
                        sites.append(
                            (
                                frm2,
                                int(pfn2.start_ea) if pfn2 is not None else None,
                            )
                        )
                    ok2 = xb2.next_to()

        return sites

    # -------------------------------------------------------------------------
    # Native Qt Dialogs (Immune to C++ Symbol Characters & vask_form Crashes)
    # -------------------------------------------------------------------------

    def _show_create_sigil_dialog(
        target_summary: str, default_mode: CreateMode
    ) -> typing.Optional[tuple[CreateMode, bool, bool]]:
        """Display the native Qt 'Create Sigil' dialog and return (mode, force_global, rebuild_cache)."""
        QtCore, QtWidgets = _load_qt()
        app = QtWidgets.QApplication.instance() if QtWidgets is not None else None
        if QtCore is None or QtWidgets is None or app is None:
            # Headless / unit-test fallback when no Qt GUI application is running.
            return (default_mode, False, False)

        parent = app.activeWindow()
        dlg = QtWidgets.QDialog(parent)
        dlg.setWindowTitle(f"{PLUGIN_NAME} v{PLUGIN_VERSION} - Create Sigil")
        dlg.setMinimumWidth(460)

        root_layout = QtWidgets.QVBoxLayout(dlg)
        root_layout.setContentsMargins(14, 14, 14, 14)
        root_layout.setSpacing(10)

        display_target = (
            target_summary
            if len(target_summary) <= 88
            else (target_summary[:85] + "...")
        )
        lbl_target = QtWidgets.QLabel(f"Target: {display_target}", dlg)
        plain_fmt = getattr(QtCore.Qt, "PlainText", None)
        if plain_fmt is None:
            plain_fmt = QtCore.Qt.TextFormat.PlainText
        lbl_target.setTextFormat(plain_fmt)
        lbl_target.setToolTip(target_summary)
        root_layout.addWidget(lbl_target)

        grp_method = QtWidgets.QGroupBox("Select method", dlg)
        method_layout = QtWidgets.QVBoxLayout(grp_method)
        method_layout.setSpacing(6)

        rb_start = QtWidgets.QRadioButton("Make sigil from beginning of function", grp_method)
        rb_selected = QtWidgets.QRadioButton("Make sigil from where the user selected", grp_method)
        rb_xref = QtWidgets.QRadioButton("Make sigil from xref", grp_method)
        rb_best = QtWidgets.QRadioButton(
            "Choose the best available method to generate a sigil", grp_method
        )
        radios = [rb_start, rb_selected, rb_xref, rb_best]
        for idx, rb in enumerate(radios):
            rb.setChecked(idx == int(default_mode))
            method_layout.addWidget(rb)
        root_layout.addWidget(grp_method)

        grp_opts = QtWidgets.QGroupBox("Options", dlg)
        opts_layout = QtWidgets.QVBoxLayout(grp_opts)
        opts_layout.setSpacing(6)
        chk_global = QtWidgets.QCheckBox(
            "Target global variable operand at cursor", grp_opts
        )
        chk_rebuild = QtWidgets.QCheckBox("Rebuild binary Sigil cache", grp_opts)
        opts_layout.addWidget(chk_global)
        opts_layout.addWidget(chk_rebuild)
        root_layout.addWidget(grp_opts)

        btn_row = QtWidgets.QHBoxLayout()
        btn_row.addStretch(1)
        btn_generate = QtWidgets.QPushButton("Generate", dlg)
        btn_generate.setDefault(True)
        btn_cancel = QtWidgets.QPushButton("Cancel", dlg)
        btn_generate.clicked.connect(dlg.accept)
        btn_cancel.clicked.connect(dlg.reject)
        btn_row.addWidget(btn_generate)
        btn_row.addWidget(btn_cancel)
        root_layout.addLayout(btn_row)

        exec_fn = getattr(dlg, "exec", None) or getattr(dlg, "exec_")
        accepted_code = getattr(QtWidgets.QDialog, "Accepted", None)
        if accepted_code is None:
            accepted_code = QtWidgets.QDialog.DialogCode.Accepted

        if exec_fn() != accepted_code:
            return None

        chosen_mode = default_mode
        for idx, rb in enumerate(radios):
            if rb.isChecked():
                chosen_mode = CreateMode(idx)
                break

        return (chosen_mode, bool(chk_global.isChecked()), bool(chk_rebuild.isChecked()))

    def _show_find_sigil_dialog() -> typing.Optional[str]:
        """Prompt for a Zeus Sigil string using a native Qt dialog."""
        QtCore, QtWidgets = _load_qt()
        app = QtWidgets.QApplication.instance() if QtWidgets is not None else None
        if QtCore is None or QtWidgets is None or app is None:
            ask_fn = getattr(idaapi, "ask_str", None)
            if callable(ask_fn):
                return ask_fn("", getattr(idaapi, "HIST_SRCH", 0), "Enter Zeus Sigil")
            return None

        parent = app.activeWindow()
        dlg = QtWidgets.QDialog(parent)
        dlg.setWindowTitle(f"{PLUGIN_NAME} v{PLUGIN_VERSION} - Find sigil address")
        dlg.setMinimumWidth(460)

        layout = QtWidgets.QVBoxLayout(dlg)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(10)

        lbl = QtWidgets.QLabel("Enter Zeus Sigil:", dlg)
        layout.addWidget(lbl)

        edit = QtWidgets.QLineEdit(dlg)
        edit.setPlaceholderText("Example: mG4:.WS):.o*D<.5>d9.sB3")
        layout.addWidget(edit)

        btn_row = QtWidgets.QHBoxLayout()
        btn_row.addStretch(1)
        btn_find = QtWidgets.QPushButton("Find", dlg)
        btn_find.setDefault(True)
        btn_cancel = QtWidgets.QPushButton("Cancel", dlg)
        btn_find.clicked.connect(dlg.accept)
        btn_cancel.clicked.connect(dlg.reject)
        btn_row.addWidget(btn_find)
        btn_row.addWidget(btn_cancel)
        layout.addLayout(btn_row)

        edit.setFocus()
        exec_fn = getattr(dlg, "exec", None) or getattr(dlg, "exec_")
        accepted_code = getattr(QtWidgets.QDialog, "Accepted", None)
        if accepted_code is None:
            accepted_code = QtWidgets.QDialog.DialogCode.Accepted

        if exec_fn() != accepted_code:
            return None
        return edit.text()

    # -------------------------------------------------------------------------
    # IDA Actions, Popup Sub-Menu Hook, and Plugin Lifecycle
    # -------------------------------------------------------------------------

    class _ActionHandler(idaapi.action_handler_t):
        """Bridge an IDA UI action to a plugin callback."""

        def __init__(self, callback: typing.Callable[..., None]) -> None:
            super().__init__()
            self._callback = callback

        def activate(self, ctx: idaapi.action_ctx_base_t) -> int:
            self._callback(ctx)
            return 1

        def update(self, ctx: idaapi.action_ctx_base_t) -> int:
            return idaapi.AST_ENABLE_ALWAYS

    class _SigilPopupHooks(idaapi.UI_Hooks):
        """Attach the 'Sigil Maker' sub-menu to Disassembly and Pseudocode context menus."""

        def __init__(self, create_action: str, find_action: str) -> None:
            super().__init__()
            self._create_action = create_action
            self._find_action = find_action

        def finish_populating_widget_popup(
            self, widget: typing.Any, popup_handle: typing.Any, ctx: typing.Any = None
        ) -> None:
            wtype = idaapi.get_widget_type(widget)
            if wtype in (idaapi.BWN_DISASM, idaapi.BWN_PSEUDOCODE):
                idaapi.attach_action_to_popup(
                    widget, popup_handle, self._create_action, f"{PLUGIN_NAME}/"
                )
                idaapi.attach_action_to_popup(
                    widget, popup_handle, self._find_action, f"{PLUGIN_NAME}/"
                )

    class SigilMakerPlugin(idaapi.plugin_t):
        """IDA Pro 9.5+ plugin entry implementing Zeus Sigil creation and lookup."""

        flags = idaapi.PLUGIN_KEEP
        comment = (
            f"{PLUGIN_NAME} v{PLUGIN_VERSION} by {PLUGIN_AUTHOR} - "
            "Zeus Sigil generator and resolver"
        )
        help = "Right-click in Disassembly or Pseudocode -> Sigil Maker"
        wanted_name = PLUGIN_NAME
        wanted_hotkey = PLUGIN_HOTKEY

        ACTION_CREATE: str = "zeus_sigil_maker:create_sigil"
        ACTION_FIND: str = "zeus_sigil_maker:find_sigil_address"

        def __init__(self) -> None:
            super().__init__()
            self._hooks: typing.Optional[_SigilPopupHooks] = None
            self._create_handler: typing.Optional[_ActionHandler] = None
            self._find_handler: typing.Optional[_ActionHandler] = None
            self._cached_index: typing.Optional[ZeusSigilIndex] = None
            self._cached_key: typing.Optional[tuple[int, int, bytes]] = None
            self._last_mode: CreateMode = CreateMode.BEST_AVAILABLE

        def init(self) -> int:
            self._register_actions()
            self._hooks = _SigilPopupHooks(self.ACTION_CREATE, self.ACTION_FIND)
            self._hooks.hook()
            return idaapi.PLUGIN_KEEP

        def term(self) -> None:
            if self._hooks is not None:
                self._hooks.unhook()
                self._hooks = None
            self._unregister_actions()
            self._create_handler = None
            self._find_handler = None
            self._cached_index = None

        def _register_actions(self) -> None:
            self._unregister_actions()
            self._create_handler = _ActionHandler(self._on_create_sigil)
            self._find_handler = _ActionHandler(self._on_find_sigil_address)
            idaapi.register_action(
                idaapi.action_desc_t(
                    self.ACTION_CREATE,
                    "Create Sigil",
                    self._create_handler,
                    None,
                    "Generate a unique Zeus Sigil and copy it to the clipboard.",
                    154,
                )
            )
            idaapi.register_action(
                idaapi.action_desc_t(
                    self.ACTION_FIND,
                    "Find sigil address",
                    self._find_handler,
                    None,
                    "Resolve a Zeus Sigil and jump to the matching sub_xxx function in IDA.",
                    154,
                )
            )

        def _unregister_actions(self) -> None:
            idaapi.unregister_action(self.ACTION_CREATE)
            idaapi.unregister_action(self.ACTION_FIND)

        def _database_cache_key(self) -> tuple[str, int, int, bytes]:
            md5 = b""
            with contextlib.suppress(Exception):
                md5 = idaapi.retrieve_input_file_md5() or b""
            return (
                PLUGIN_VERSION,
                int(idaapi.get_imagebase()),
                int(idaapi.get_segm_qty()),
                md5,
            )

        def _get_or_build_index(
            self, progress: WaitBoxProgress, force_rebuild: bool = False
        ) -> ZeusSigilIndex:
            key = self._database_cache_key()
            if (
                not force_rebuild
                and self._cached_index is not None
                and self._cached_key == key
            ):
                self._cached_index._progress_cb = progress.update
                self._cached_index._cancel_cb = progress.is_canceled
                return self._cached_index

            mirror = build_ida_binary_mirror(progress=progress)
            index = ZeusSigilIndex(
                mirror,
                progress_cb=progress.update,
                cancel_cb=progress.is_canceled,
            )
            self._cached_index = index
            self._cached_key = key
            return index

        def run(self, arg: int) -> None:
            self._on_create_sigil(None)

        # ---------------------------------------------------------------------
        # Sub-menu Option 1: Create Sigil
        # ---------------------------------------------------------------------
        def _on_create_sigil(self, _ctx: typing.Any = None) -> None:
            try:
                _check_supported_architecture()
                start_ea, end_ea, func_ea = get_active_cursor_and_selection()
            except SigilError as err:
                idaapi.msg(f"[Sigil Maker] Error: {err}\n")
                return

            summary = _format_ea_label(start_ea)
            if end_ea is not None and end_ea > start_ea:
                summary += f" .. 0x{end_ea:X}"

            choice = _show_create_sigil_dialog(summary, self._last_mode)
            if choice is None:
                return
            mode, force_global, rebuild_cache = choice
            self._last_mode = mode

            try:
                with WaitBoxProgress(
                    "Sigil Maker\n\nGenerating unique Zeus Sigil...\n\nPress Cancel to stop"
                ) as progress:
                    index = self._get_or_build_index(
                        progress, force_rebuild=rebuild_cache
                    )
                    progress.update("Evaluating candidate Sigils and verifying uniqueness...")

                    if mode == CreateMode.FUNCTION_START:
                        if func_ea is None:
                            raise SigilError(
                                f"Address 0x{start_ea:X} is not inside a function. "
                                "Place the cursor inside a function or select another method."
                            )
                        result = index.make_from_function_start(
                            func_ea, func_head_resolver=_ida_func_head
                        )
                    elif mode == CreateMode.USER_SELECTED:
                        xref_fn_eas = (
                            [
                                fn if fn is not None else xr
                                for xr, fn in collect_ida_xrefs_to(start_ea)
                            ]
                            if not index.mirror.is_exec_offset(
                                start_ea - index.mirror.base_ea
                            )
                            else None
                        )
                        result = index.make_from_selection(
                            start_ea,
                            end_ea=end_ea,
                            func_ea=func_ea,
                            force_global=force_global,
                            xref_func_eas=xref_fn_eas,
                            func_head_resolver=_ida_func_head,
                        )
                    elif mode == CreateMode.XREF:
                        xref_target = (
                            start_ea
                            if (
                                force_global
                                or func_ea is None
                                or not index.mirror.is_exec_offset(
                                    start_ea - index.mirror.base_ea
                                )
                            )
                            else func_ea
                        )
                        sites = collect_ida_xrefs_to(xref_target)
                        result = index.make_from_xref(
                            xref_target,
                            sites,
                            force_global=force_global,
                            func_head_resolver=_ida_func_head,
                        )
                    else:
                        xref_target = (
                            start_ea
                            if (
                                force_global
                                or func_ea is None
                                or not index.mirror.is_exec_offset(
                                    start_ea - index.mirror.base_ea
                                )
                            )
                            else func_ea
                        )
                        sites = collect_ida_xrefs_to(xref_target)
                        result = index.make_best_available(
                            start_ea,
                            func_ea=func_ea,
                            xref_sites=sites,
                            force_global=force_global,
                            func_head_resolver=_ida_func_head,
                        )

                raw_sigil = result.sigil
                copied = Clipboard.set_text(raw_sigil)
                rva = result.resolved_ea - index.mirror.base_ea
                target_desc = _format_ea_label(result.resolved_ea)

                idaapi.msg("================ ZEUS SIGIL MAKER ================\n")
                idaapi.msg(f"Method  : {result.method}\n")
                idaapi.msg(f"Target  : {target_desc} (RVA 0x{rva:X})\n")
                if result.anchor_ea != result.resolved_ea:
                    idaapi.msg(
                        f"Anchor  : {_format_ea_label(result.anchor_ea)}\n"
                    )
                if result.details:
                    idaapi.msg(f"Details : {result.details}\n")
                idaapi.msg("Status  : UNIQUE (1 match in memory)\n")
                idaapi.msg(f"Sigil   : {raw_sigil}\n")
                if copied:
                    idaapi.msg("-> Unquoted Sigil copied to clipboard.\n")
                else:
                    idaapi.msg("-> Warning: Could not copy Sigil to system clipboard.\n")
                idaapi.msg("==================================================\n")

            except UserCanceledError:
                idaapi.msg("[Sigil Maker] Operation canceled.\n")
            except SigilError as err:
                idaapi.msg(f"[Sigil Maker] {err}\n")
            except Exception as exc:
                idaapi.msg(
                    f"[Sigil Maker] Unexpected error: {exc}\n{traceback.format_exc()}"
                )

        # ---------------------------------------------------------------------
        # Sub-menu Option 2: Find sigil address
        # ---------------------------------------------------------------------
        def _on_find_sigil_address(self, _ctx: typing.Any = None) -> None:
            try:
                _check_supported_architecture()
            except SigilError as err:
                idaapi.msg(f"[Sigil Maker] Error: {err}\n")
                return

            raw_query = _show_find_sigil_dialog()
            if not raw_query:
                return

            clean_sigil, _, has_inline_offset = split_inline_sigil_offset(raw_query)
            if not clean_sigil:
                idaapi.msg("[Sigil Maker] Empty Sigil input.\n")
                return

            desc = decode_sigil_descriptor(clean_sigil)
            is_global_sigil = bool(desc and desc.extracts_global)

            try:
                with WaitBoxProgress(
                    "Sigil Maker\n\nSearching binary for Zeus Sigil...\n\nPress Cancel to stop"
                ) as progress:
                    index = self._get_or_build_index(progress, force_rebuild=False)
                    progress.update("Resolving Sigil address...")
                    matches = index.find_all_sigils(raw_query)

                display_sigil = _strip_surrounding_quotes(raw_query)
                if not matches:
                    idaapi.msg(
                        f"[Sigil Maker] No match found in memory for Sigil: {display_sigil}\n"
                    )
                    return

                base_ea = index.mirror.base_ea
                if len(matches) == 1:
                    hit_ea = matches[0]
                    pfn = idaapi.get_func(hit_ea)
                    # Point directly back to the enclosing sub_xxx function when resolving function Sigils.
                    jump_ea = (
                        int(pfn.start_ea)
                        if (
                            pfn is not None
                            and not is_global_sigil
                            and not has_inline_offset
                        )
                        else hit_ea
                    )
                    rva = jump_ea - base_ea
                    idaapi.jumpto(jump_ea)

                    idaapi.msg("================ ZEUS SIGIL LOOKUP ===============\n")
                    idaapi.msg(f"Sigil   : {display_sigil}\n")
                    idaapi.msg("Status  : UNIQUE (1 match in memory)\n")
                    if is_global_sigil and desc is not None:
                        idaapi.msg(
                            f"Global  : {_format_ea_label(jump_ea)} (RVA 0x{rva:X})\n"
                        )
                        pure_fn = encode_distances(desc.pure_func_nibbles)
                        fn_hits = index.find_all_sigils(pure_fn) if pure_fn else []
                        if len(fn_hits) == 1:
                            idaapi.msg(
                                f"XREF Fn : {_format_ea_label(fn_hits[0])}\n"
                            )
                    else:
                        idaapi.msg(
                            f"Address : {_format_ea_label(jump_ea)} (RVA 0x{rva:X})\n"
                        )
                    if jump_ea != hit_ea:
                        idaapi.msg(
                            f"Raw Hit : 0x{hit_ea:X} (RVA 0x{hit_ea - base_ea:X})\n"
                        )
                    idaapi.msg("==================================================\n")
                else:
                    idaapi.msg("================ ZEUS SIGIL LOOKUP ===============\n")
                    idaapi.msg(f"Sigil   : {display_sigil}\n")
                    idaapi.msg(
                        f"Status  : NOT UNIQUE ({len(matches)} matches in memory)\n"
                    )
                    for m_idx, m_ea in enumerate(matches, start=1):
                        idaapi.msg(
                            f"  [{m_idx}] {_format_ea_label(m_ea)} (RVA 0x{m_ea - base_ea:X})\n"
                        )
                    idaapi.msg("==================================================\n")
                    idaapi.jumpto(matches[0])

            except UserCanceledError:
                idaapi.msg("[Sigil Maker] Search canceled.\n")
            except SigilError as err:
                idaapi.msg(f"[Sigil Maker] {err}\n")
            except Exception as exc:
                idaapi.msg(
                    f"[Sigil Maker] Unexpected error: {exc}\n{traceback.format_exc()}"
                )


def PLUGIN_ENTRY() -> "SigilMakerPlugin":
    """IDA Pro plugin entry point."""
    return SigilMakerPlugin()


if __name__ == "__main__" and _HAS_IDA:
    _prev = globals().get("_ACTIVE_SCRIPT_PLUGIN")
    if _prev is not None:
        with contextlib.suppress(Exception):
            _prev.term()
    _inst = SigilMakerPlugin()
    _inst.init()
    globals()["_ACTIVE_SCRIPT_PLUGIN"] = _inst
    _inst.run(0)

