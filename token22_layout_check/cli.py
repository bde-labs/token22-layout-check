import sys
from typing import List, Optional

from .checks import check_layout, has_errors, render_check, required_len
from .model import names_from, parse_hex
from .rules import FIXED_LEN, MAX_BYTES, NAMES, USAGE


def fail(lines: List[str]) -> int:
    sys.stderr.write("".join(x + chr(10) for x in lines))
    return 2


def read(path: str) -> Optional[bytes]:
    limit = 2 * MAX_BYTES + 4097
    try:
        if path == "-":
            return sys.stdin.buffer.read(limit)
        with open(path, "rb") as fh:
            return fh.read(limit)
    except OSError:
        return None


def show(text: str) -> str:
    out = "".join(c if " " <= c <= "~" else "?" for c in text)
    return out if len(out) <= 60 else out[:60] + "..."


def calc(kind: str, text: Optional[str]) -> int:
    names = names_from(text) if text is not None else []
    problems: List[str] = []
    for name in names:
        if name not in NAMES[1:]:
            problems.append("error: unknown extension name %s" % show(name))
        elif name not in FIXED_LEN:
            problems.append("error: %s: size-not-checked, no fixed size in the table" % name)
    if problems:
        return fail(problems)
    value = required_len(kind, names, FIXED_LEN)
    sys.stdout.write("%s required length: %d%s" % (kind, value, chr(10)))
    return 0


def main(argv: List[str]) -> int:
    if len(argv) >= 2 and argv[0] == "--calc-len" and argv[1] in ("mint", "account") and len(argv) <= 3:
        return calc(argv[1], argv[2] if len(argv) == 3 else None)
    if len(argv) != 3 or argv[0] != "--kind" or argv[1] not in ("mint", "account") or argv[2] == "":
        return fail([USAGE])
    blob = read(argv[2])
    if blob is None:
        return fail(["error: %s: cannot read the file" % show(argv[2])])
    data, problem = parse_hex(blob)
    if data is None:
        return fail(["error: %s: %s" % (show(argv[2]), problem)])
    entries, findings = check_layout(argv[1], data)
    sys.stdout.write(render_check(argv[1], data, entries, findings))
    return 1 if has_errors(findings) else 0


def main_cli() -> int:
    """Console-script entry point: run main() on the process arguments."""
    return main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
