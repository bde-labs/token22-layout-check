from typing import Dict, List, Sequence, Tuple

from .model import first_nonzero, u16
from .rules import (ACCOUNT_LEN, ACCOUNT_SIDE, FIXED_LEN, MAX_TYPE, MINT_LEN, MULTISIG_LEN, NAMES, NOTE,
                    REQUIRED_ACCOUNT_SIDE, TLV_START, TYPE_OFFSET)

# A finding is (severity, code, offset or -1, message).
Finding = Tuple[str, str, int, str]
# An entry is (type number, name, offset, declared length).
Entry = Tuple[int, str, int, int]


def article(kind: str) -> str:
    return "a mint" if kind == "mint" else "an account"


def type_name(number: int) -> str:
    return NAMES[number] if number <= MAX_TYPE else "Unknown(%d)" % number


def walk(data: bytes) -> Tuple[List[Entry], List[Finding]]:
    entries: List[Entry] = []
    findings: List[Finding] = []
    pos = TLV_START
    end = len(data)
    while pos < end:
        if end - pos < 2:
            findings.append(("error", "tlv-truncated", pos, "the type field is cut off"))
            break
        number = u16(data, pos)
        if number == 0:
            break
        if end - pos < 4:
            findings.append(("error", "tlv-truncated", pos, "the length field is cut off"))
            break
        length = u16(data, pos + 2)
        if pos + 4 + length > end:
            findings.append(("error", "tlv-truncated", pos, "the value runs past the end (needs %d bytes, %d left)" % (length, end - pos - 4)))
            break
        entries.append((number, type_name(number), pos, length))
        pos += 4 + length
    return entries, findings


def entry_findings(kind: str, entries: Sequence[Entry]) -> List[Finding]:
    findings: List[Finding] = []
    seen: Dict[int, int] = {}
    for number, name, offset, length in entries:
        if number > MAX_TYPE:
            findings.append(("error", "unknown-extension-type", offset, "type %d is above 28; a newer program version may define it" % number))
            continue
        if number in seen:
            findings.append(("warning", "duplicate-extension", offset, "%s appears again (first at offset %d)" % (name, seen[number])))
        else:
            seen[number] = offset
        on_account = name in ACCOUNT_SIDE
        if kind == "mint" and on_account:
            findings.append(("error", "extension-side-mismatch", offset, "%s belongs on a token account, not a mint" % name))
        if kind == "account" and not on_account:
            findings.append(("error", "extension-side-mismatch", offset, "%s belongs on a mint, not a token account" % name))
        if name in FIXED_LEN:
            if length != FIXED_LEN[name]:
                findings.append(("error", "length-mismatch", offset, "%s declares %d bytes, the table says %d" % (name, length, FIXED_LEN[name])))
        else:
            findings.append(("info", "size-not-checked", offset, "%s: no fixed size in the table, length %d not checked" % (name, length)))
    return findings


def combination_findings(names: Sequence[str]) -> List[Finding]:
    have = set(names)
    out: List[Finding] = []

    def bad(rule: str) -> None:
        out.append(("error", "invalid-combination", -1, rule))

    if "ConfidentialTransferFeeConfig" in have and not ("TransferFeeConfig" in have and "ConfidentialTransferMint" in have):
        bad("ConfidentialTransferFeeConfig needs both TransferFeeConfig and ConfidentialTransferMint")
    if "TransferFeeConfig" in have and "ConfidentialTransferMint" in have and "ConfidentialTransferFeeConfig" not in have:
        bad("TransferFeeConfig with ConfidentialTransferMint needs ConfidentialTransferFeeConfig")
    if "ConfidentialMintBurn" in have and "ConfidentialTransferMint" not in have:
        bad("ConfidentialMintBurn needs ConfidentialTransferMint")
    if "ScaledUiAmount" in have and "InterestBearingConfig" in have:
        bad("ScaledUiAmount cannot be combined with InterestBearingConfig")
    if "NonTransferable" in have and "ConfidentialTransferMint" in have and "ConfidentialMintBurn" not in have:
        bad("NonTransferable with ConfidentialTransferMint needs ConfidentialMintBurn")
    return out


def required_lines(names: Sequence[str]) -> List[str]:
    have = set(names)
    out: List[str] = []
    for mint_side, needs in REQUIRED_ACCOUNT_SIDE:
        if mint_side in have:
            out.append("account-must-carry: %s needs %s" % (mint_side, ", ".join(needs)))
    return out


def check_layout(kind: str, data: bytes) -> Tuple[List[Entry], List[Finding]]:
    base = MINT_LEN if kind == "mint" else ACCOUNT_LEN
    n = len(data)
    findings: List[Finding] = []
    if n < base:
        return [], [("error", "too-short", -1, "%d bytes; %s needs at least %d" % (n, article(kind), base))]
    if n == MULTISIG_LEN:
        findings.append(("error", "multisig-size", -1, "exactly 355 bytes; the program pads extension accounts so none is this size"))
    if n == base:
        return [], findings
    if n < TLV_START:
        findings.append(("error", "truncated", -1, "%d bytes is more than %d but less than %d" % (n, base, TLV_START)))
        return [], findings
    if kind == "mint":
        bad = first_nonzero(data, MINT_LEN, TYPE_OFFSET)
        if bad is not None:
            findings.append(("error", "nonzero-padding", bad, "padding byte at offset %d is not zero" % bad))
    want = 1 if kind == "mint" else 2
    got = data[TYPE_OFFSET]
    if got > 2:
        findings.append(("error", "bad-account-type", TYPE_OFFSET, "account type byte is %d; it must be 0, 1 or 2" % got))
    elif got != want:
        findings.append(("error", "account-type-mismatch", TYPE_OFFSET, "account type byte is %d; %s needs %d" % (got, article(kind), want)))
    entries, walk_findings = walk(data)
    in_order = walk_findings + entry_findings(kind, entries)
    in_order.sort(key=lambda f: f[2])
    findings.extend(in_order)
    if kind == "mint":
        findings.extend(combination_findings([e[1] for e in entries]))
    return entries, findings


def render_check(kind: str, data: bytes, entries: Sequence[Entry], findings: Sequence[Finding]) -> str:
    lines = ["kind: %s" % kind, "bytes: %d" % len(data)]
    for _number, name, offset, length in entries:
        lines.append("entry: %s offset %d length %d" % (name, offset, length))
    for sev, code, offset, message in findings:
        where = "" if offset < 0 else " offset %d" % offset
        lines.append("finding: %s %s%s: %s" % (sev, code, where, message))
    if kind == "mint":
        lines.extend(required_lines([e[1] for e in entries]))
    counts = {"error": 0, "warning": 0, "info": 0}
    for f in findings:
        counts[f[0]] += 1
    lines.append("findings: %d errors, %d warnings, %d info" % (counts["error"], counts["warning"], counts["info"]))
    lines.append(NOTE)
    return "".join(x + chr(10) for x in lines)


def has_errors(findings: Sequence[Finding]) -> bool:
    return any(f[0] == "error" for f in findings)


def required_len(kind: str, names: Sequence[str], table: Dict[str, int]) -> int:
    """Length by the source arithmetic. names must all be in table (the caller checks)."""
    distinct = []
    for name in names:
        if name not in distinct:
            distinct.append(name)
    if not distinct:
        return MINT_LEN if kind == "mint" else ACCOUNT_LEN
    total = TLV_START + sum(4 + table[name] for name in distinct)
    if total == MULTISIG_LEN:
        total += 2
    return total
