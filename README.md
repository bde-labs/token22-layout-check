# token22-layout-check

Catch padding, account-type, TLV length and extension-placement errors in Solana Token-2022 mint and token account dumps.

[![Checks](https://github.com/bde-labs/token22-layout-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/token22-layout-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/token22-layout-check token22-layout-check --kind mint HEX_FILE

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/token22-layout-check
token22-layout-check --kind mint HEX_FILE

# Or clone the repository and run the module on the bundled synthetic samples
git clone https://github.com/bde-labs/token22-layout-check.git && cd token22-layout-check
python3 -B -m token22_layout_check --kind mint samples/mint_plain.hex
python3 -B -m token22_layout_check --kind mint samples/mint_bad.hex
bash check
```

Output of `python3 -B -m token22_layout_check --kind mint samples/mint_bad.hex` (exit code 1):

```text
kind: mint
bytes: 465
entry: TransferFeeConfig offset 166 length 100
entry: ImmutableOwner offset 270 length 0
entry: TransferFeeConfig offset 274 length 108
entry: ScaledUiAmount offset 386 length 4
entry: InterestBearingConfig offset 394 length 52
entry: Unknown(40) offset 450 length 2
finding: error nonzero-padding offset 100: padding byte at offset 100 is not zero
finding: error account-type-mismatch offset 165: account type byte is 2; a mint needs 1
finding: error length-mismatch offset 166: TransferFeeConfig declares 100 bytes, the table says 108
finding: error extension-side-mismatch offset 270: ImmutableOwner belongs on a token account, not a mint
...
note: byte layout against one interface tag (token-2022 interface@v4.0.0); the program on chain may still refuse the account; not advice about any token.
```

This checks the byte layout of a Solana Token-2022 mint or token account against one interface tag (`interface@v4.0.0` of solana-program/token-2022). It does not say that the program on chain accepts the account, and it is not advice about any token. It reads hex that you give it, decodes no extension value, and never touches a chain, a key or the network. All files in `samples/` are invented and were built byte by byte for this project.

The rules are written from the layout described in the Token-2022 documentation and the Apache-2.0 licensed Rust sources of tag `interface@v4.0.0` (`interface/src/extension/mod.rs`, `account_len.rs`, `state.rs`). No code is copied from them. The fixed sizes were derived by adding struct field widths, not by compiling the crate.

## Use

    python3 -B -m token22_layout_check.cli --kind mint|account HEX_FILE|-
    python3 -B -m token22_layout_check.cli --calc-len mint|account [NAME[,NAME...]]
    bash check

The hex file holds ASCII hex digits (either case); whitespace is ignored; there is no `0x` prefix. An odd number of digits, any other character or more than 1,000,000 bytes is exit 2. An empty file is a zero-byte dump.

## What is checked

- Length: under 82 (mint) or 165 (account) is `too-short`; the base length alone passes; more than the base but under 166 is `truncated`; exactly 355 bytes is `multisig-size` (the program pads extension accounts so none is that size).
- Type byte at offset 165: 1 for a mint and 2 for an account, else `account-type-mismatch`; above 2 is `bad-account-type`. For a mint, offsets 82 to 164 must be zero (`nonzero-padding`).
- Entries from offset 166: a u16 little-endian type, a u16 little-endian length, then the value. Type 0 ends the walk. A cut-off entry is `tlv-truncated`. A type above 28 is `unknown-extension-type` (newer program versions may add types). A repeated type is a `duplicate-extension` warning.
- Side and length: nine extensions belong on a token account and the rest on a mint (`extension-side-mismatch`). For 18 names with a fixed size, a different declared length is `length-mismatch`. Every other known name is the information line `size-not-checked` and is never a pass claim.
- Mint combinations: five refused combinations are `invalid-combination`; the account-side extensions a token account of the mint needs are listed as `account-must-carry` lines.

## Output and exit codes

`kind:`, `bytes:`, one `entry:` line per entry (name, offset, length), `finding:` lines (severity, code, offset, reason), the `account-must-carry` lines, a `findings:` count line and a fixed note line. Exit 1 if there is an error finding, 0 otherwise (warnings and information never change it), 2 for a usage problem or unusable input (one stderr line, nothing on stdout).

`--calc-len` prints the required length: 82 (mint) or 165 (account) with no names, otherwise 166 plus 4 plus the table length for each distinct name, plus 2 if the total is exactly 355. A name with no table size exits 2 with `size-not-checked`.

## Open facts and out of scope

Open: the sizes of ConfidentialTransferMint, ConfidentialTransferAccount, ConfidentialTransferFeeConfig, ConfidentialTransferFeeAmount, ConfidentialMintBurn, InterestBearingConfig, ScaledUiAmount, TokenGroup and TokenGroupMember were not derived; TokenMetadata is variable-length; whether the deployed program matches the tag and whether duplicate types are rejected on chain were not checked. Out of scope: decoding values, fetching accounts, instruction data, rent or fee math, the legacy token program.

## Contributing

Bug reports and ideas are welcome. Open an issue at https://github.com/bde-labs/token22-layout-check/issues or start a thread at https://github.com/bde-labs/token22-layout-check/discussions. Run `bash check` before you send a pull request.
