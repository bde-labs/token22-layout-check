import contextlib
import io
import os
import sys
import unittest
from typing import Dict, List, Optional, Tuple, Union

from token22_layout_check.checks import check_layout, combination_findings, required_len
from token22_layout_check.cli import main
from token22_layout_check.model import parse_hex
from token22_layout_check.rules import FIXED_LEN, NAMES, NOTE

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def le(n: int) -> bytes:
    return bytes([n % 256, n // 256])


def tlv(kind: int, value: bytes) -> bytes:
    return le(kind) + le(len(value)) + value


def mint_base() -> bytes:
    return bytes([5] * 82)


def mint_with(*entries: bytes) -> bytes:
    return mint_base() + bytes(83) + bytes([1]) + b"".join(entries)


def account_with(*entries: bytes) -> bytes:
    return bytes([7] * 165) + bytes([2]) + b"".join(entries)


def codes(kind: str, data: bytes) -> List[str]:
    return [f[1] for f in check_layout(kind, data)[1]]


def run(args: List[str], stdin: Optional[Union[str, bytes]] = None) -> List[object]:
    out, err = io.StringIO(), io.StringIO()
    saved = sys.stdin
    if stdin is not None:
        raw = stdin if isinstance(stdin, bytes) else stdin.encode("ascii")
        sys.stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="ascii")
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
    finally:
        sys.stdin = saved
    return [code, out.getvalue(), err.getvalue()]


def sample(name: str) -> str:
    return os.path.join(ROOT, "samples", name)


class LayoutTests(unittest.TestCase):
    def test_plain_mint_and_account_pass(self) -> None:
        self.assertEqual(check_layout("mint", mint_base())[1], [])
        self.assertEqual(check_layout("account", bytes([7] * 165))[1], [])
        self.assertEqual(codes("mint", mint_with(tlv(1, bytes(108)))), [])
        self.assertEqual(codes("account", account_with(tlv(2, bytes(8)))), [])

    def test_base_and_type_byte_findings(self) -> None:
        self.assertEqual(codes("mint", bytes(81)), ["too-short"])
        self.assertEqual(codes("account", bytes(164)), ["too-short"])
        self.assertEqual(codes("mint", bytes(83)), ["truncated"])
        self.assertEqual(codes("mint", bytes(165)), ["truncated"])
        padded = bytearray(mint_with())
        padded[164] = 1
        self.assertEqual(codes("mint", bytes(padded)), ["nonzero-padding"])
        padded[164] = 0
        padded[82] = 9
        self.assertEqual(check_layout("mint", bytes(padded))[1][0][2], 82)
        self.assertEqual(codes("mint", bytes(82) + bytes(83) + bytes([2])), ["account-type-mismatch"])
        self.assertEqual(codes("account", bytes(165) + bytes([1])), ["account-type-mismatch"])
        self.assertEqual(codes("account", bytes(165) + bytes([0])), ["account-type-mismatch"])
        self.assertEqual(codes("mint", bytes(165) + bytes([3])), ["bad-account-type"])
        self.assertEqual(codes("account", bytes(165) + bytes([255])), ["bad-account-type"])
        self.assertEqual(codes("account", bytes(355)), ["multisig-size", "account-type-mismatch"])
        self.assertIn("multisig-size", codes("mint", mint_with() + bytes(355 - 166)))

    def test_tlv_walk_entries_and_truncation(self) -> None:
        data = mint_with(tlv(3, bytes(32)), tlv(12, bytes(32)))
        entries, findings = check_layout("mint", data)
        self.assertEqual([(e[1], e[2], e[3]) for e in entries], [("MintCloseAuthority", 166, 32), ("PermanentDelegate", 202, 32)])
        self.assertEqual(findings, [])
        self.assertEqual(codes("mint", mint_with(tlv(3, bytes(32)), tlv(0, b"") + bytes(40))), [])
        self.assertEqual(codes("mint", mint_with(bytes([3]))), ["tlv-truncated"])
        self.assertEqual(codes("mint", mint_with(bytes([3, 0, 32]))), ["tlv-truncated"])
        self.assertEqual(codes("mint", mint_with(le(3) + le(32) + bytes(31))), ["tlv-truncated"])
        self.assertEqual(codes("mint", mint_with(le(0))), [])

    def test_unknown_and_duplicate_types(self) -> None:
        data = mint_with(tlv(29, b"ab"), tlv(65535, b""))
        findings = check_layout("mint", data)[1]
        self.assertEqual([(f[0], f[1]) for f in findings], [("error", "unknown-extension-type")] * 2)
        dup = check_layout("mint", mint_with(tlv(3, bytes(32)), tlv(3, bytes(32))))[1]
        self.assertEqual([(f[0], f[1], f[2]) for f in dup], [("warning", "duplicate-extension", 202)])

    def test_side_mismatch_both_ways(self) -> None:
        for name in ("ImmutableOwner", "TransferFeeAmount", "ConfidentialTransferAccount", "MemoTransfer", "NonTransferableAccount",
                     "TransferHookAccount", "CpiGuard", "ConfidentialTransferFeeAmount", "PausableAccount"):
            number = NAMES.index(name)
            self.assertIn("extension-side-mismatch", codes("mint", mint_with(tlv(number, bytes(FIXED_LEN.get(name, 0))))), name)
            self.assertNotIn("extension-side-mismatch", codes("account", account_with(tlv(number, bytes(FIXED_LEN.get(name, 0))))), name)
        self.assertEqual(codes("account", account_with(tlv(1, bytes(108)))), ["extension-side-mismatch"])
        self.assertEqual(codes("account", account_with(tlv(19, bytes(10)))), ["extension-side-mismatch", "size-not-checked"])

    def test_length_mismatch_and_size_not_checked(self) -> None:
        for name, size in FIXED_LEN.items():
            number = NAMES.index(name)
            kind = "account" if name in ("TransferFeeAmount", "MemoTransfer", "CpiGuard", "TransferHookAccount", "PausableAccount",
                                         "ImmutableOwner", "NonTransferableAccount") else "mint"
            build = account_with if kind == "account" else mint_with
            self.assertEqual(codes(kind, build(tlv(number, bytes(size)))), [], name)
            self.assertEqual(codes(kind, build(tlv(number, bytes(size + 1)))), ["length-mismatch"], name)
        info = check_layout("mint", mint_with(tlv(19, bytes(7))))[1]
        self.assertEqual([(f[0], f[1]) for f in info], [("info", "size-not-checked")])
        self.assertEqual(codes("mint", mint_with(tlv(4, bytes(65)), tlv(24, bytes(3)))), ["size-not-checked", "size-not-checked"])
        self.assertEqual(codes("mint", mint_with(tlv(24, bytes(3)))), ["size-not-checked", "invalid-combination"])

    def test_mint_combination_rules(self) -> None:
        def names(*parts: str) -> List[str]:
            return list(parts)

        rules: Dict[str, List[str]] = {
            "a": names("ConfidentialTransferFeeConfig"),
            "b": names("TransferFeeConfig", "ConfidentialTransferMint"),
            "c": names("ConfidentialMintBurn"),
            "d": names("ScaledUiAmount", "InterestBearingConfig"),
            "e": names("NonTransferable", "ConfidentialTransferMint"),
        }
        for key, have in rules.items():
            found = combination_findings(have)
            self.assertTrue(len(found) >= 1, key)
            self.assertEqual({f[1] for f in found}, {"invalid-combination"}, key)
        self.assertEqual(len(combination_findings(names("ConfidentialTransferFeeConfig"))), 1)
        self.assertEqual(len(combination_findings(names("ConfidentialMintBurn"))), 1)
        self.assertEqual(len(combination_findings(names("ScaledUiAmount", "InterestBearingConfig"))), 1)
        self.assertEqual(combination_findings(names("TransferFeeConfig", "ConfidentialTransferMint", "ConfidentialTransferFeeConfig")), [])
        self.assertEqual(combination_findings(names("NonTransferable", "ConfidentialTransferMint", "ConfidentialMintBurn")), [])
        self.assertEqual(combination_findings(names("ScaledUiAmount")), [])
        self.assertEqual(combination_findings(names("TransferFeeConfig")), [])
        code, out, err = run(["--kind", "mint", "-"], "".join("%02x" % b for b in mint_with(tlv(9, b""), tlv(26, bytes(33)), tlv(14, bytes(64)), tlv(1, bytes(108)))))
        self.assertEqual(code, 0, err)
        self.assertIn("account-must-carry: TransferFeeConfig needs TransferFeeAmount" + chr(10), out)
        self.assertIn("account-must-carry: NonTransferable needs NonTransferableAccount, ImmutableOwner" + chr(10), out)
        self.assertIn("account-must-carry: TransferHook needs TransferHookAccount" + chr(10), out)
        self.assertIn("account-must-carry: Pausable needs PausableAccount" + chr(10), out)
        self.assertNotIn("account-must-carry", run(["--kind", "account", "-"], "".join("%02x" % b for b in account_with()))[1])


class LengthTests(unittest.TestCase):
    def test_calc_len_golden_and_names(self) -> None:
        self.assertEqual(run(["--calc-len", "mint"]), [0, "mint required length: 82" + chr(10), ""])
        self.assertEqual(run(["--calc-len", "account"]), [0, "account required length: 165" + chr(10), ""])
        self.assertEqual(run(["--calc-len", "mint", "TransferFeeConfig"]), [0, "mint required length: 278" + chr(10), ""])
        self.assertEqual(run(["--calc-len", "account", "TransferFeeAmount"]), [0, "account required length: 178" + chr(10), ""])
        self.assertEqual(run(["--calc-len", "account", "TransferFeeAmount,TransferFeeAmount"])[1], "account required length: 178" + chr(10))
        self.assertEqual(run(["--calc-len", "account", "ImmutableOwner,MemoTransfer"])[1], "account required length: 175" + chr(10))
        code, out, err = run(["--calc-len", "mint", "TokenMetadata"])
        self.assertEqual([code, out], [2, ""])
        self.assertEqual(err, "error: TokenMetadata: size-not-checked, no fixed size in the table" + chr(10))
        code, out, err = run(["--calc-len", "mint", "Bogus"])
        self.assertEqual([code, out, err], [2, "", "error: unknown extension name Bogus" + chr(10)])
        self.assertEqual(run(["--calc-len", "mint", "Uninitialized"])[0], 2)
        self.assertEqual(run(["--calc-len", "mint", ""])[0], 2)

    def test_required_len_exactly_355(self) -> None:
        table: Dict[str, int] = {"Alpha": 185, "Beta": 10}
        self.assertEqual(required_len("mint", ["Alpha"], table), 357)
        self.assertEqual(required_len("account", ["Alpha", "Alpha"], table), 357)
        self.assertEqual(required_len("mint", ["Beta"], table), 180)
        self.assertEqual(required_len("mint", [], table), 82)
        self.assertEqual(required_len("account", [], table), 165)
        self.assertEqual(required_len("mint", ["Alpha", "Beta"], table), 369)


class InputTests(unittest.TestCase):
    def test_hex_parsing(self) -> None:
        self.assertEqual(parse_hex(b"00 ff" + chr(10).encode("ascii") + bytes([9]) + b"0A")[0], bytes([0, 255, 10]))
        self.assertEqual(parse_hex(b""), (b"", None))
        self.assertEqual(parse_hex(b"abc")[1], "odd number of hex digits")
        self.assertEqual(parse_hex(b"0g")[1], "not a hex digit at position 2")
        self.assertEqual(parse_hex(bytes([200, 200]))[1], "input is not ASCII hex text")
        self.assertEqual(parse_hex(b"0x00")[1], "not a hex digit at position 2")
        self.assertEqual(parse_hex(b"00" * 1000000)[1], None)
        self.assertEqual(parse_hex(b"00" * 1000001)[1], "input is too large (limit is 1000000 bytes of data)")
        self.assertEqual(parse_hex(b" " * 3000000)[1], "input is too large (limit is 1000000 bytes of data)")

    def test_sample_outputs_and_exit_codes(self) -> None:
        code, out, err = run(["--kind", "mint", sample("mint_fee.hex")])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(out, chr(10).join([
            "kind: mint",
            "bytes: 278",
            "entry: TransferFeeConfig offset 166 length 108",
            "account-must-carry: TransferFeeConfig needs TransferFeeAmount",
            "findings: 0 errors, 0 warnings, 0 info",
            NOTE,
        ]) + chr(10))
        self.assertEqual(run(["--kind", "mint", sample("mint_plain.hex")])[0], 0)
        self.assertEqual(run(["--kind", "account", sample("account_plain.hex")])[0], 0)
        self.assertEqual(run(["--kind", "account", sample("account_fee.hex")])[0], 0)
        code, out, err = run(["--kind", "mint", sample("mint_bad.hex")])
        self.assertEqual(code, 1)
        self.assertIn("findings: 7 errors, 1 warnings, 2 info" + chr(10), out)
        code, out, err = run(["--kind", "account", sample("account_bad.hex")])
        self.assertEqual(code, 1)
        self.assertIn("findings: 3 errors, 0 warnings, 0 info" + chr(10), out)
        self.assertEqual(run(["--kind", "account", sample("mint_plain.hex")])[0], 1)

    def test_usage_and_file_errors_exit_two(self) -> None:
        usage = "error: expected --kind mint|account HEX_FILE|- or --calc-len mint|account NAME[,NAME...]" + chr(10)
        for args in ([], ["--kind", "mint"], ["--kind", "coin", "x"], ["--kind", "mint", "x", "y"], ["--bogus"], ["--calc-len"],
                     ["--calc-len", "coin"], ["--calc-len", "mint", "A", "B"], ["--kind", "mint", ""]):
            self.assertEqual(run(args), [2, "", usage], args)
        code, out, err = run(["--kind", "mint", "missing.hex"])
        self.assertEqual([code, out, err], [2, "", "error: missing.hex: cannot read the file" + chr(10)])
        code, out, err = run(["--kind", "mint", "-"], "zz00")
        self.assertEqual([code, out, err], [2, "", "error: -: not a hex digit at position 1" + chr(10)])
        code, out, err = run(["--kind", "mint", sample("not_hex.txt")])
        self.assertEqual([code, out], [2, ""])
        path = sample("not_hex.txt")
        shown = path if len(path) <= 60 else path[:60] + "..."
        self.assertEqual(err, "error: %s: not a hex digit at position 1" % shown + chr(10))
        self.assertEqual(run(["--kind", "mint", "-"], "abc"), [2, "", "error: -: odd number of hex digits" + chr(10)])
        code, out, err = run(["--kind", "mint", "-"], "")
        self.assertEqual([code, err], [1, ""])
        self.assertIn("finding: error too-short: 0 bytes; a mint needs at least 82" + chr(10), out)


if __name__ == "__main__":
    unittest.main()
