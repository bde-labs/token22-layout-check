from typing import Dict, List, Tuple

MAX_BYTES: int = 1000000
MINT_LEN: int = 82
ACCOUNT_LEN: int = 165
TYPE_OFFSET: int = 165
TLV_START: int = 166
MULTISIG_LEN: int = 355
MAX_TYPE: int = 28

NAMES: Tuple[str, ...] = (
    "Uninitialized", "TransferFeeConfig", "TransferFeeAmount", "MintCloseAuthority", "ConfidentialTransferMint",
    "ConfidentialTransferAccount", "DefaultAccountState", "ImmutableOwner", "MemoTransfer", "NonTransferable",
    "InterestBearingConfig", "CpiGuard", "PermanentDelegate", "NonTransferableAccount", "TransferHook",
    "TransferHookAccount", "ConfidentialTransferFeeConfig", "ConfidentialTransferFeeAmount", "MetadataPointer",
    "TokenMetadata", "GroupPointer", "TokenGroup", "GroupMemberPointer", "TokenGroupMember", "ConfidentialMintBurn",
    "ScaledUiAmount", "Pausable", "PausableAccount", "PermissionedBurn",
)

ACCOUNT_SIDE: Tuple[str, ...] = (
    "ImmutableOwner", "TransferFeeAmount", "ConfidentialTransferAccount", "MemoTransfer", "NonTransferableAccount",
    "TransferHookAccount", "CpiGuard", "ConfidentialTransferFeeAmount", "PausableAccount",
)

FIXED_LEN: Dict[str, int] = {
    "TransferFeeConfig": 108, "TransferFeeAmount": 8, "MintCloseAuthority": 32, "PermanentDelegate": 32, "MemoTransfer": 1,
    "CpiGuard": 1, "DefaultAccountState": 1, "TransferHook": 64, "TransferHookAccount": 1, "Pausable": 33,
    "PausableAccount": 0, "PermissionedBurn": 32, "MetadataPointer": 64, "GroupPointer": 64, "GroupMemberPointer": 64,
    "ImmutableOwner": 0, "NonTransferable": 0, "NonTransferableAccount": 0,
}

REQUIRED_ACCOUNT_SIDE: List[Tuple[str, Tuple[str, ...]]] = [
    ("TransferFeeConfig", ("TransferFeeAmount",)),
    ("NonTransferable", ("NonTransferableAccount", "ImmutableOwner")),
    ("TransferHook", ("TransferHookAccount",)),
    ("Pausable", ("PausableAccount",)),
]

NOTE: str = "note: byte layout against one interface tag (token-2022 interface@v4.0.0); the program on chain may still refuse the account; not advice about any token."
USAGE: str = "error: expected --kind mint|account HEX_FILE|- or --calc-len mint|account NAME[,NAME...]"
