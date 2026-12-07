from typing import List, Optional, Tuple

from .rules import MAX_BYTES


def parse_hex(blob: bytes) -> Tuple[Optional[bytes], Optional[str]]:
    """Return (bytes or None, error text or None) for a hex dump given as raw file bytes."""
    if len(blob) > 2 * MAX_BYTES + 4096:
        return None, "input is too large (limit is %d bytes of data)" % MAX_BYTES
    try:
        text = blob.decode("ascii")
    except UnicodeDecodeError:
        return None, "input is not ASCII hex text"
    digits = "".join(text.split())
    if len(digits) % 2 != 0:
        return None, "odd number of hex digits"
    if len(digits) // 2 > MAX_BYTES:
        return None, "input is too large (limit is %d bytes of data)" % MAX_BYTES
    for i, ch in enumerate(digits):
        if ch not in "0123456789abcdefABCDEF":
            return None, "not a hex digit at position %d" % (i + 1)
    out = bytearray()
    for i in range(0, len(digits), 2):
        out.append(int(digits[i:i + 2], 16))
    return bytes(out), None


def u16(data: bytes, pos: int) -> int:
    return data[pos] + 256 * data[pos + 1]


def first_nonzero(data: bytes, start: int, end: int) -> Optional[int]:
    for i in range(start, end):
        if data[i] != 0:
            return i
    return None


def names_from(text: str) -> List[str]:
    return text.split(",")
