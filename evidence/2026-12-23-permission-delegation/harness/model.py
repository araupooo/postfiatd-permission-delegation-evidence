#!/usr/bin/env python3
"""Offline postfiatd permission-delegation / DelegateSet rules model.

Pinned postfiatd 0085a1ff885d6a446369cf73a4430f75af22be55.
DelegateSet: src/xrpld/app/tx/detail/DelegateSet.cpp:30-170;
DelegateSet.h:27-52. Permission table / isDelegatable:
include/xrpl/protocol/Permissions.h:32-103,
src/libxrpl/protocol/Permissions.cpp:27-207,
include/xrpl/protocol/detail/permissions.macro:34-68,
include/xrpl/protocol/detail/transactions.macro:46-1150
(DelegateSet entry 840-847, Batch 940-943).
Delegated authorization: src/xrpld/app/misc/detail/DelegateUtils.cpp:25-64;
src/xrpld/app/tx/detail/Transactor.cpp:164-243 (preflight1),
314-328 (checkPermission), 379-477 (checkFee/payFee),
479-596 (seq proxy), 670-784 (apply/checkSign), 833-910
(single/multisig routing), 1150-1200 (reset fee/sequence);
applySteps.cpp:171-234 (preclaim order);
Transactor.h:410-435 (invokePreflight).
Granular overrides: SetAccount.cpp:191-244, SetTrust.cpp:130-191,
Payment.cpp:253-309, MPTokenIssuanceSet.cpp:143-178.
Batch: Batch.cpp:53-165,206-403,405-526; Batch.h:58-74;
apply.cpp:181-245. Ledger entry detail/ledger_entries.macro:482-489;
keylet src/libxrpl/protocol/Indexes.cpp:97,472-478; bound
include/xrpl/protocol/Protocol.h:318; features
detail/features.macro:41 (fixDelegateV1_1),51 (featureBatch),
53 (featurePermissionDelegation); fields detail/sfields.macro:119,328,
335,389,446; inner Permission object
src/libxrpl/protocol/InnerObjectFormats.cpp:158-160; common sfDelegate
src/libxrpl/protocol/TxFormats.cpp:32-50; reserve
include/xrpl/protocol/Fees.h:49-53; codes include/xrpl/protocol/TER.h:
52-68,87-144,166-188,214-244,281-364; flags
include/xrpl/protocol/TxFlags.h:60-63,115-125,176-179;
account-deletion cleanup DeleteAccount.cpp:185-226.
Synthetic stdlib model only; it does not execute postfiatd code,
sign or apply a transaction, call RPC, or observe any ledger.
Accounts are synthetic labels; amendment booleans, balances, reserve
settings, directory success and signer validity are inputs, not
live-state claims. Signature cryptography, keylet hashing and
serialization are not reproduced. Literal-table cases compare
transcribed literals against literals: self-consistency guards only,
labelled documented-only in REPORT.md; citations are source truth.
"""
import hashlib, json, sys

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"
PERMISSION_MAX_SIZE = 10          # Protocol.h:318
TT_DELEGATE_SET = 64              # transactions.macro:840
LT_DELEGATE = 0x0083              # ledger_entries.macro:482
UINT16_MAX = 65535                # Permissions.h:36-37, Permissions.cpp:90-94
# permissions.macro:35-68 (name, value, tx type value)
GRANULAR = [
    ("TrustlineAuthorize", 65537, 20), ("TrustlineFreeze", 65538, 20),
    ("TrustlineUnfreeze", 65539, 20), ("AccountDomainSet", 65540, 3),
    ("AccountEmailHashSet", 65541, 3), ("AccountMessageKeySet", 65542, 3),
    ("AccountTransferRateSet", 65543, 3), ("AccountTickSizeSet", 65544, 3),
    ("PaymentMint", 65545, 0), ("PaymentBurn", 65546, 0),
    ("MPTokenIssuanceLock", 65547, 56), ("MPTokenIssuanceUnlock", 65548, 56),
]
GRANULAR_BY_VALUE = {v: (n, t) for n, v, t in GRANULAR}
# transactions.macro:46-1150, transcribed: value -> [tag, name, delegation, amendment]
TX_TABLE = [
    [0, 'ttPAYMENT', 'Payment', 'delegatable', 'uint256{}'],
    [1, 'ttESCROW_CREATE', 'EscrowCreate', 'delegatable', 'uint256{}'],
    [2, 'ttESCROW_FINISH', 'EscrowFinish', 'delegatable', 'uint256{}'],
    [3, 'ttACCOUNT_SET', 'AccountSet', 'notDelegatable', 'uint256{}'],
    [4, 'ttESCROW_CANCEL', 'EscrowCancel', 'delegatable', 'uint256{}'],
    [5, 'ttREGULAR_KEY_SET', 'SetRegularKey', 'notDelegatable', 'uint256{}'],
    [7, 'ttOFFER_CREATE', 'OfferCreate', 'delegatable', 'uint256{}'],
    [8, 'ttOFFER_CANCEL', 'OfferCancel', 'delegatable', 'uint256{}'],
    [10, 'ttTICKET_CREATE', 'TicketCreate', 'delegatable', 'featureTicketBatch'],
    [12, 'ttSIGNER_LIST_SET', 'SignerListSet', 'notDelegatable', 'uint256{}'],
    [13, 'ttPAYCHAN_CREATE', 'PaymentChannelCreate', 'delegatable', 'uint256{}'],
    [14, 'ttPAYCHAN_FUND', 'PaymentChannelFund', 'delegatable', 'uint256{}'],
    [15, 'ttPAYCHAN_CLAIM', 'PaymentChannelClaim', 'delegatable', 'uint256{}'],
    [16, 'ttCHECK_CREATE', 'CheckCreate', 'delegatable', 'featureChecks'],
    [17, 'ttCHECK_CASH', 'CheckCash', 'delegatable', 'featureChecks'],
    [18, 'ttCHECK_CANCEL', 'CheckCancel', 'delegatable', 'featureChecks'],
    [19, 'ttDEPOSIT_PREAUTH', 'DepositPreauth', 'delegatable', 'featureDepositPreauth'],
    [20, 'ttTRUST_SET', 'TrustSet', 'delegatable', 'uint256{}'],
    [21, 'ttACCOUNT_DELETE', 'AccountDelete', 'notDelegatable', 'uint256{}'],
    [25, 'ttNFTOKEN_MINT', 'NFTokenMint', 'delegatable', 'featureNonFungibleTokensV1'],
    [26, 'ttNFTOKEN_BURN', 'NFTokenBurn', 'delegatable', 'featureNonFungibleTokensV1'],
    [27, 'ttNFTOKEN_CREATE_OFFER', 'NFTokenCreateOffer', 'delegatable', 'featureNonFungibleTokensV1'],
    [28, 'ttNFTOKEN_CANCEL_OFFER', 'NFTokenCancelOffer', 'delegatable', 'featureNonFungibleTokensV1'],
    [29, 'ttNFTOKEN_ACCEPT_OFFER', 'NFTokenAcceptOffer', 'delegatable', 'featureNonFungibleTokensV1'],
    [30, 'ttCLAWBACK', 'Clawback', 'delegatable', 'featureClawback'],
    [31, 'ttAMM_CLAWBACK', 'AMMClawback', 'delegatable', 'featureAMMClawback'],
    [35, 'ttAMM_CREATE', 'AMMCreate', 'delegatable', 'featureAMM'],
    [36, 'ttAMM_DEPOSIT', 'AMMDeposit', 'delegatable', 'featureAMM'],
    [37, 'ttAMM_WITHDRAW', 'AMMWithdraw', 'delegatable', 'featureAMM'],
    [38, 'ttAMM_VOTE', 'AMMVote', 'delegatable', 'featureAMM'],
    [39, 'ttAMM_BID', 'AMMBid', 'delegatable', 'featureAMM'],
    [40, 'ttAMM_DELETE', 'AMMDelete', 'delegatable', 'featureAMM'],
    [41, 'ttXCHAIN_CREATE_CLAIM_ID', 'XChainCreateClaimID', 'delegatable', 'featureXChainBridge'],
    [42, 'ttXCHAIN_COMMIT', 'XChainCommit', 'delegatable', 'featureXChainBridge'],
    [43, 'ttXCHAIN_CLAIM', 'XChainClaim', 'delegatable', 'featureXChainBridge'],
    [44, 'ttXCHAIN_ACCOUNT_CREATE_COMMIT', 'XChainAccountCreateCommit', 'delegatable', 'featureXChainBridge'],
    [45, 'ttXCHAIN_ADD_CLAIM_ATTESTATION', 'XChainAddClaimAttestation', 'delegatable', 'featureXChainBridge'],
    [46, 'ttXCHAIN_ADD_ACCOUNT_CREATE_ATTESTATION', 'XChainAddAccountCreateAttestation', 'delegatable', 'featureXChainBridge'],
    [47, 'ttXCHAIN_MODIFY_BRIDGE', 'XChainModifyBridge', 'delegatable', 'featureXChainBridge'],
    [48, 'ttXCHAIN_CREATE_BRIDGE', 'XChainCreateBridge', 'delegatable', 'featureXChainBridge'],
    [49, 'ttDID_SET', 'DIDSet', 'delegatable', 'featureDID'],
    [50, 'ttDID_DELETE', 'DIDDelete', 'delegatable', 'featureDID'],
    [51, 'ttORACLE_SET', 'OracleSet', 'delegatable', 'featurePriceOracle'],
    [52, 'ttORACLE_DELETE', 'OracleDelete', 'delegatable', 'featurePriceOracle'],
    [53, 'ttLEDGER_STATE_FIX', 'LedgerStateFix', 'delegatable', 'fixNFTokenPageLinks'],
    [54, 'ttMPTOKEN_ISSUANCE_CREATE', 'MPTokenIssuanceCreate', 'delegatable', 'featureMPTokensV1'],
    [55, 'ttMPTOKEN_ISSUANCE_DESTROY', 'MPTokenIssuanceDestroy', 'delegatable', 'featureMPTokensV1'],
    [56, 'ttMPTOKEN_ISSUANCE_SET', 'MPTokenIssuanceSet', 'delegatable', 'featureMPTokensV1'],
    [57, 'ttMPTOKEN_AUTHORIZE', 'MPTokenAuthorize', 'delegatable', 'featureMPTokensV1'],
    [58, 'ttCREDENTIAL_CREATE', 'CredentialCreate', 'delegatable', 'featureCredentials'],
    [59, 'ttCREDENTIAL_ACCEPT', 'CredentialAccept', 'delegatable', 'featureCredentials'],
    [60, 'ttCREDENTIAL_DELETE', 'CredentialDelete', 'delegatable', 'featureCredentials'],
    [61, 'ttNFTOKEN_MODIFY', 'NFTokenModify', 'delegatable', 'featureDynamicNFT'],
    [62, 'ttPERMISSIONED_DOMAIN_SET', 'PermissionedDomainSet', 'delegatable', 'featurePermissionedDomains'],
    [63, 'ttPERMISSIONED_DOMAIN_DELETE', 'PermissionedDomainDelete', 'delegatable', 'featurePermissionedDomains'],
    [64, 'ttDELEGATE_SET', 'DelegateSet', 'notDelegatable', 'featurePermissionDelegation'],
    [65, 'ttVAULT_CREATE', 'VaultCreate', 'delegatable', 'featureSingleAssetVault'],
    [66, 'ttVAULT_SET', 'VaultSet', 'delegatable', 'featureSingleAssetVault'],
    [67, 'ttVAULT_DELETE', 'VaultDelete', 'delegatable', 'featureSingleAssetVault'],
    [68, 'ttVAULT_DEPOSIT', 'VaultDeposit', 'delegatable', 'featureSingleAssetVault'],
    [69, 'ttVAULT_WITHDRAW', 'VaultWithdraw', 'delegatable', 'featureSingleAssetVault'],
    [70, 'ttVAULT_CLAWBACK', 'VaultClawback', 'delegatable', 'featureSingleAssetVault'],
    [71, 'ttBATCH', 'Batch', 'notDelegatable', 'featureBatch'],
    [74, 'ttLOAN_BROKER_SET', 'LoanBrokerSet', 'delegatable', 'featureLendingProtocol'],
    [75, 'ttLOAN_BROKER_DELETE', 'LoanBrokerDelete', 'delegatable', 'featureLendingProtocol'],
    [76, 'ttLOAN_BROKER_COVER_DEPOSIT', 'LoanBrokerCoverDeposit', 'delegatable', 'featureLendingProtocol'],
    [77, 'ttLOAN_BROKER_COVER_WITHDRAW', 'LoanBrokerCoverWithdraw', 'delegatable', 'featureLendingProtocol'],
    [78, 'ttLOAN_BROKER_COVER_CLAWBACK', 'LoanBrokerCoverClawback', 'delegatable', 'featureLendingProtocol'],
    [80, 'ttLOAN_SET', 'LoanSet', 'delegatable', 'featureLendingProtocol'],
    [81, 'ttLOAN_DELETE', 'LoanDelete', 'delegatable', 'featureLendingProtocol'],
    [82, 'ttLOAN_MANAGE', 'LoanManage', 'delegatable', 'featureLendingProtocol'],
    [84, 'ttLOAN_PAY', 'LoanPay', 'delegatable', 'featureLendingProtocol'],
    [100, 'ttAMENDMENT', 'EnableAmendment', 'notDelegatable', 'uint256{}'],
    [101, 'ttFEE', 'SetFee', 'notDelegatable', 'uint256{}'],
    [102, 'ttUNL_MODIFY', 'UNLModify', 'notDelegatable', 'uint256{}'],
    [1501, 'ttVALIDATOR_VOTE', 'ValidatorVote', 'notDelegatable', 'uint256{}'],
]
TX = {r[0]: r[1:] for r in TX_TABLE}
# TER.h implicit enumerators counted from anchored values (see REPORT)
CODES = {"telINSUF_FEE_P": -394, "temMALFORMED": -299, "temBAD_FEE": -295,
         "temINVALID": -277, "temINVALID_FLAG": -276, "temREDUNDANT": -275,
         "temDISABLED": -273, "temBAD_SIGNER": -272, "temARRAY_TOO_LARGE": -252,
         "temINVALID_INNER_BATCH": -250, "tefBAD_LEDGER": -195,
         "tefEXCEPTION": -193, "tefINTERNAL": -192, "terINSUF_FEE_B": -97,
         "terNO_ACCOUNT": -96, "tesSUCCESS": 0, "tecDIR_FULL": 121,
         "tecINSUFF_FEE": 136, "tecNO_TARGET": 138, "tecNO_PERMISSION": 139,
         "tecINSUFFICIENT_RESERVE": 141, "tecINTERNAL": 144,
         "tecNO_DELEGATE_PERMISSION": 198}
CONSTANTS = {"pin": PIN, "permission_max_size": PERMISSION_MAX_SIZE,
             "tt_delegate_set": TT_DELEGATE_SET, "lt_delegate": LT_DELEGATE,
             "granular": GRANULAR, "tx_table": TX_TABLE, "codes": CODES}
EXPECTED_CONSTANTS_SHA256 = "a4a92a0bb9d0e9879063b1010a399a2ce5d186832af0151b62d94598a5de24b9"

CASES = []
def case(name, expected, got):
    CASES.append({"case": name, "expected": expected, "got": got,
                  "pass": expected == got})

# ---------- Permission::isDelegatable (Permissions.cpp:163-207) ----------
def tx_to_permission(tx_type):
    return tx_type + 1

def permission_to_tx(value):
    return value - 1

def is_delegatable(value, fix_delegate_v1_1, enabled_features):
    # granular permissions are always allowed (checked first, no
    # amendment check on the underlying transaction type)
    if value in GRANULAR_BY_VALUE:
        return True
    entry = TX.get(permission_to_tx(value))
    if fix_delegate_v1_1:
        if entry is None:
            return False
        feature = entry[3]
        if feature != "uint256{}" and feature not in enabled_features:
            return False
    if entry is not None and entry[2] == "notDelegatable":
        return False
    return True

def permission_name(value):
    # Permissions.cpp:104-118: granular name, else tx name, else None
    if value in GRANULAR_BY_VALUE:
        return GRANULAR_BY_VALUE[value][0]
    entry = TX.get(permission_to_tx(value))
    return entry[1] if entry else None

# ---------- generic preflight order (Transactor.h:410-435, ----------
# ---------- Transactor.cpp:164-243 preflight1) ----------
def invoke_preflight(type_feature, enabled_features, delegate, account,
                     bad_flag, specific, ticket_bad=False):
    # type feature first; then preflight1: ticket gate, sfDelegate
    # gate (featurePermissionDelegation, then self), then preflight0
    # flag mask; then the specific preflight
    if type_feature != "uint256{}" and type_feature not in enabled_features:
        return "temDISABLED"
    if ticket_bad:
        return "temMALFORMED"
    if delegate is not None:
        if "featurePermissionDelegation" not in enabled_features:
            return "temDISABLED"
        if delegate == account:
            return "temBAD_SIGNER"
    if bad_flag:
        return "temINVALID_FLAG"
    return specific

# ---------- DelegateSet preflight/preclaim (DelegateSet.cpp:30-87) ----------
def delegate_preflight(perms, account, authorize, fix, enabled):
    if len(perms) > PERMISSION_MAX_SIZE:
        return "temARRAY_TOO_LARGE:too-many"
    if account == authorize:
        return "temMALFORMED:self"
    seen = set()
    for value in perms:
        if value in seen:
            return "temMALFORMED:duplicate"
        seen.add(value)
        if fix and not is_delegatable(value, fix, enabled):
            return "temMALFORMED:not-delegatable"
    return "tesSUCCESS"

def delegate_preclaim(account_exists, authorize_exists, perms, fix, enabled):
    if not account_exists:
        return "terNO_ACCOUNT"
    if not authorize_exists:
        return "tecNO_TARGET"
    if not fix:
        for value in perms:
            if not is_delegatable(value, fix, enabled):
                return "tecNO_PERMISSION"
    return "tesSUCCESS"

# ---------- DelegateSet doApply / deleteDelegate ----------
# ---------- (DelegateSet.cpp:89-170; Fees.h:49-53) ----------
def delete_delegate(sle_exists, dir_remove_ok, owner_exists):
    if not sle_exists:
        return "tecINTERNAL"
    if not dir_remove_ok:
        return "tefBAD_LEDGER"
    if not owner_exists:
        return "tecINTERNAL"
    return "tesSUCCESS"

def apply_delegate(state, owner_count, prior_balance, reserve_base,
                   increment, account, authorize, perms,
                   dir_ok=True, owner_exists=True, dir_remove_ok=True):
    """state: dict (account, authorize) -> list of permission values.
    Returns [code, owner_delta, stored_perms_or_None]; mutates a copy
    semantics via the returned stored value only (caller commits)."""
    if not owner_exists:
        return ["tefINTERNAL", 0, state.get((account, authorize))]
    key = (account, authorize)
    if key in state:
        if not perms:
            code = delete_delegate(True, dir_remove_ok, owner_exists)
            return [code, -1 if code == "tesSUCCESS" else 0,
                    None if code == "tesSUCCESS" else state[key]]
        return ["tesSUCCESS", 0, list(perms)]  # wholesale replace
    # reserve check runs before the empty-array check (lines 112-119)
    reserve = reserve_base + (owner_count + 1) * increment
    if prior_balance < reserve:
        return ["tecINSUFFICIENT_RESERVE", 0, None]
    if perms:
        if not dir_ok:
            return ["tecDIR_FULL", 0, None]
        return ["tesSUCCESS", 1, list(perms)]
    return ["tesSUCCESS", 0, None]  # empty + no entry: no-op success

# ---------- delegated authorization (DelegateUtils.cpp:25-64, ----------
# ---------- Transactor.cpp:314-328) ----------
def check_permission(entry_perms, delegate, tx_type):
    # entry_perms None = no delegate ledger entry at
    # keylet::delegate(account, delegate)
    if delegate is None:
        return "tesSUCCESS"
    if entry_perms is None:
        return "tecNO_DELEGATE_PERMISSION"
    for value in entry_perms:
        if value == tx_to_permission(tx_type):
            return "tesSUCCESS"
    return "tecNO_DELEGATE_PERMISSION"

def load_granular(entry_perms, tx_type):
    if entry_perms is None:
        return []
    return sorted(GRANULAR_BY_VALUE[v][0] for v in entry_perms
                  if v in GRANULAR_BY_VALUE
                  and GRANULAR_BY_VALUE[v][1] == tx_type)

# ---------- granular overrides ----------
def accountset_check(entry_perms, fields, set_flag=0, clear_flag=0,
                     bad_tx_flag=False):
    # SetAccount.cpp:191-244; entry_perms None = no entry. Note: no
    # tx-level checkTxPermission call at all in this override.
    if entry_perms is None:
        return "tecNO_DELEGATE_PERMISSION"
    granular = set(load_granular(entry_perms, 3))
    if set_flag != 0 or clear_flag != 0 or bad_tx_flag:
        return "tecNO_DELEGATE_PERMISSION"
    for field, perm in (("sfEmailHash", "AccountEmailHashSet"),
                        ("sfMessageKey", "AccountMessageKeySet"),
                        ("sfDomain", "AccountDomainSet"),
                        ("sfTransferRate", "AccountTransferRateSet"),
                        ("sfTickSize", "AccountTickSizeSet")):
        if field == "sfMessageKey":
            if "sfWalletLocator" in fields or "sfNFTokenMinter" in fields:
                return "tecNO_DELEGATE_PERMISSION"
        if field in fields and perm not in granular:
            return "tecNO_DELEGATE_PERMISSION"
    return "tesSUCCESS"

def trustset_check(entry_perms, flags, quality=False, line_exists=True,
                   limit_same=True):
    # SetTrust.cpp:130-191
    if entry_perms is None:
        return "tecNO_DELEGATE_PERMISSION"
    if check_permission(entry_perms, "D", 20) == "tesSUCCESS":
        return "tesSUCCESS"
    if "other" in flags:  # any flag in tfTrustSetPermissionMask
        return "tecNO_DELEGATE_PERMISSION"
    if quality:
        return "tecNO_DELEGATE_PERMISSION"
    if not line_exists:
        return "tecNO_DELEGATE_PERMISSION"
    granular = set(load_granular(entry_perms, 20))
    for flag, perm in (("tfSetfAuth", "TrustlineAuthorize"),
                       ("tfSetFreeze", "TrustlineFreeze"),
                       ("tfClearFreeze", "TrustlineUnfreeze")):
        if flag in flags and perm not in granular:
            return "tecNO_DELEGATE_PERMISSION"
    if not limit_same:
        return "tecNO_DELEGATE_PERMISSION"
    return "tesSUCCESS"

def payment_check(entry_perms, fix, amount, account, destination,
                  sendmax_asset=None):
    # Payment.cpp:253-309; amount = (kind, issuer), kind XRP/IOU/MPT;
    # sendmax_asset = asset identity label or None if absent
    if entry_perms is None:
        return "tecNO_DELEGATE_PERMISSION"
    if check_permission(entry_perms, "D", 0) == "tesSUCCESS":
        return "tesSUCCESS"
    granular = set(load_granular(entry_perms, 0))
    kind, issuer = amount
    if fix:
        if sendmax_asset is not None and sendmax_asset != (kind, issuer):
            return "tecNO_DELEGATE_PERMISSION"
        if "PaymentMint" in granular and kind != "XRP" and issuer == account:
            return "tesSUCCESS"
        if "PaymentBurn" in granular and kind != "XRP" \
                and issuer == destination:
            return "tesSUCCESS"
        return "tecNO_DELEGATE_PERMISSION"
    if kind == "MPT":
        return "tefEXCEPTION"
    if "PaymentMint" in granular and kind != "XRP" and issuer == account:
        return "tesSUCCESS"
    if "PaymentBurn" in granular and kind != "XRP" and issuer == destination:
        return "tesSUCCESS"
    return "tecNO_DELEGATE_PERMISSION"

def mpt_set_check(entry_perms, flags, other_flag=False):
    # MPTokenIssuanceSet.cpp:143-178
    if entry_perms is None:
        return "tecNO_DELEGATE_PERMISSION"
    if check_permission(entry_perms, "D", 56) == "tesSUCCESS":
        return "tesSUCCESS"
    if other_flag:  # tfMPTokenIssuanceSetPermissionMask; source: unreachable
        return "tecNO_DELEGATE_PERMISSION"
    granular = set(load_granular(entry_perms, 56))
    if "tfMPTLock" in flags and "MPTokenIssuanceLock" not in granular:
        return "tecNO_DELEGATE_PERMISSION"
    if "tfMPTUnlock" in flags and "MPTokenIssuanceUnlock" not in granular:
        return "tecNO_DELEGATE_PERMISSION"
    return "tesSUCCESS"

# ---------- signing route (Transactor.cpp:707-784) ----------
def signing_route(account, delegate, signers_present, parent_batch=False,
                  batch_enabled=False, simulate=False, signing_pubkey=True):
    # returns which account's master/regular key or signer list is
    # checked; cryptography itself is not modelled
    if parent_batch and batch_enabled:
        return "skip:batch-inner"
    if simulate and not signing_pubkey and not signers_present:
        return "skip:simulate"
    ident = delegate if delegate is not None else account
    return ("multisig:" if signers_present else "single:") + ident

# ---------- fee / sequence payer (Transactor.cpp:379-477, ----------
# ---------- 479-596, 670-705, 1150-1200) ----------
def check_fee(fee, fee_due, ledger_open, payer_balance, payer_exists=True,
              batch=False):
    if batch:
        return "tesSUCCESS" if fee == 0 else "temBAD_FEE"
    if fee < 0:
        return "temBAD_FEE"
    if ledger_open and fee < fee_due:
        return "telINSUF_FEE_P"
    if fee == 0:
        return "tesSUCCESS"  # before payer lookup
    if not payer_exists:
        return "terNO_ACCOUNT"
    if payer_balance < fee:
        if payer_balance > 0 and not ledger_open:
            return "tecINSUFF_FEE"
        return "terINSUF_FEE_B"
    return "tesSUCCESS"

def fee_and_sequence(account, delegate, fee, balances, sequences):
    # payFee deducts the delegate; consumeSeqProxy advances sfAccount
    balances = dict(balances); sequences = dict(sequences)
    payer = delegate if delegate is not None else account
    if payer not in balances:
        return ["tefINTERNAL", balances, sequences]
    balances[payer] -= fee
    sequences[account] += 1
    return ["tesSUCCESS", balances, sequences]

# ---------- preclaim branch order (applySteps.cpp:192-221) ----------
PRECLAIM_STAGES = ["checkSeqProxy", "checkPriorTxAndLastLedger",
                   "checkSign", "checkFee", "checkPermission", "preclaim"]
def preclaim_order(failures):
    for stage in PRECLAIM_STAGES:
        if stage in failures:
            return stage + ":" + failures[stage]
    return "tesSUCCESS"

# ---------- batch interaction (Batch.cpp:337-347,405-497; ----------
# ---------- Transactor.cpp:261-263,727-738; apply.cpp:181-245) ----------
def batch_required_signers(outer, inners):
    # inners: (account, counterparty_or_None, delegate_or_None);
    # sfDelegate is not consulted by preflightSigValidated
    required = set()
    for account, counterparty, _delegate in inners:
        if account != outer:
            required.add(account)
        if counterparty is not None and counterparty != outer:
            required.add(counterparty)
    return sorted(required)

def batch_inner_result(inner_type, delegate, account, entry_perms,
                       pd_enabled):
    # inner preflight (preflight1 sfDelegate gate), then inner
    # preclaim: checkSign skipped for batch inners, fee must be 0
    # (Batch::preflight), checkPermission still runs
    if inner_type == 71:
        return "temINVALID:inner-batch"
    if delegate is not None:
        if not pd_enabled:
            return "temINVALID_INNER_BATCH:temDISABLED"
        if delegate == account:
            return "temINVALID_INNER_BATCH:temBAD_SIGNER"
    return check_permission(entry_perms, delegate, inner_type)

ALL_FEATURES = {r[4] for r in TX_TABLE if r[4] != "uint256{}"}

def main():
    # literal-table self-consistency guards (documented-only)
    case("bounds_and_type_constants",
         [10, 64, 131, 65535, 12, 76, 66, 10],
         [PERMISSION_MAX_SIZE, TT_DELEGATE_SET, LT_DELEGATE, UINT16_MAX,
          len(GRANULAR), len(TX_TABLE),
          sum(1 for r in TX_TABLE if r[3] == "delegatable"),
          sum(1 for r in TX_TABLE if r[3] == "notDelegatable")])
    case("granular_permission_table",
         [["TrustlineAuthorize", 65537, 20], ["PaymentMint", 65545, 0],
          ["MPTokenIssuanceUnlock", 65548, 56], True],
         [list(GRANULAR[0]), list(GRANULAR[8]), list(GRANULAR[11]),
          all(v > UINT16_MAX for _n, v, _t in GRANULAR)])
    case("not_delegatable_table",
         [[3, "AccountSet"], [5, "SetRegularKey"], [12, "SignerListSet"],
          [21, "AccountDelete"], [64, "DelegateSet"], [71, "Batch"],
          [100, "EnableAmendment"], [101, "SetFee"], [102, "UNLModify"],
          [1501, "ValidatorVote"]],
         [[r[0], r[2]] for r in TX_TABLE if r[3] == "notDelegatable"])
    case("permission_id_mapping",
         [1, 21, 4, 65, 72, 1502, 0, 20, "Payment", "TrustlineAuthorize",
          None, None],
         [tx_to_permission(0), tx_to_permission(20), tx_to_permission(3),
          tx_to_permission(64), tx_to_permission(71), tx_to_permission(1501),
          permission_to_tx(1), permission_to_tx(21), permission_name(1),
          permission_name(65537), permission_name(0), permission_name(9999)])

    # amendment gates and preflight order
    case("amendment_gate_and_preflight_order",
         ["temDISABLED", "temINVALID_FLAG", "tesSUCCESS",
          "temDISABLED", "temBAD_SIGNER", "temINVALID_FLAG", "tesSUCCESS",
          "temMALFORMED"],
         [invoke_preflight("featurePermissionDelegation", set(), None,
                           "A", True, "temARRAY_TOO_LARGE"),
          invoke_preflight("featurePermissionDelegation",
                           {"featurePermissionDelegation"}, None, "A",
                           True, "tesSUCCESS"),
          invoke_preflight("featurePermissionDelegation",
                           {"featurePermissionDelegation"}, None, "A",
                           False, "tesSUCCESS"),
          invoke_preflight("uint256{}", set(), "D", "A", True, "tesSUCCESS"),
          invoke_preflight("uint256{}", {"featurePermissionDelegation"},
                           "A", "A", True, "tesSUCCESS"),
          invoke_preflight("uint256{}", {"featurePermissionDelegation"},
                           "D", "A", True, "tesSUCCESS"),
          invoke_preflight("uint256{}", {"featurePermissionDelegation"},
                           "D", "A", False, "tesSUCCESS"),
          invoke_preflight("uint256{}", set(), "D", "A", False,
                           "tesSUCCESS", ticket_bad=True)])
    case("delegateset_preflight_bounds_self_dup_order",
         ["temARRAY_TOO_LARGE:too-many", "tesSUCCESS", "tesSUCCESS",
          "temMALFORMED:self", "temARRAY_TOO_LARGE:too-many",
          "temMALFORMED:duplicate", "temMALFORMED:not-delegatable",
          "temMALFORMED:duplicate", "temMALFORMED:not-delegatable"],
         [delegate_preflight(list(range(1, 12)), "A", "D", True,
                             ALL_FEATURES),
          delegate_preflight([1, 2, 8, 9, 11, 14, 15, 17, 18, 20],
                             "A", "D", True, ALL_FEATURES),
          delegate_preflight([], "A", "D", True, ALL_FEATURES),
          delegate_preflight([1], "A", "A", True, ALL_FEATURES),
          delegate_preflight(list(range(1, 12)), "A", "A", True,
                             ALL_FEATURES),
          delegate_preflight([1, 1], "A", "D", True, ALL_FEATURES),
          delegate_preflight([9999, 9999], "A", "D", True, ALL_FEATURES),
          delegate_preflight([1, 9999, 1], "A", "D", False, ALL_FEATURES),
          # post-fix interleaving: unknown at index 1 fails before the
          # duplicate of the valid value at index 2 is reached
          delegate_preflight([1, 9999, 1], "A", "D", True, ALL_FEATURES)])
    # isDelegatable: pre-fix unknown/amendment-disabled values pass
    case("is_delegatable_pre_fix",
         [True, True, True, True, False, False, False, True, True, False],
         [is_delegatable(0, False, set()), is_delegatable(9999, False, set()),
          is_delegatable(65549, False, set()),
          is_delegatable(52, False, set()),  # OracleSet, feature off
          is_delegatable(4, False, set()), is_delegatable(65, False, set()),
          is_delegatable(72, False, set()),
          is_delegatable(65537, False, set()),
          is_delegatable(1, False, set()),
          is_delegatable(1502, False, set())])
    case("is_delegatable_post_fix",
         [False, False, False, False, True, True, False, True, False, False],
         [is_delegatable(0, True, ALL_FEATURES),
          is_delegatable(9999, True, ALL_FEATURES),
          is_delegatable(65549, True, ALL_FEATURES),
          is_delegatable(52, True, set()),
          is_delegatable(52, True, {"featurePriceOracle"}),
          is_delegatable(1, True, set()),  # no amendment required
          is_delegatable(4, True, ALL_FEATURES),
          is_delegatable(65547, True, set()),  # granular: no feature check
          is_delegatable(65, True, ALL_FEATURES),
          is_delegatable(72, True, ALL_FEATURES)])
    case("unknown_permission_timing_by_fix",
         ["temMALFORMED:not-delegatable", "tesSUCCESS", "tesSUCCESS",
          "tecNO_PERMISSION", "tesSUCCESS", "tesSUCCESS"],
         [delegate_preflight([9999], "A", "D", True, ALL_FEATURES),
          delegate_preflight([9999], "A", "D", False, ALL_FEATURES),
          # pre-fix isDelegatable passes unknown values, so the
          # preclaim check does not catch them either
          delegate_preclaim(True, True, [9999], False, ALL_FEATURES),
          delegate_preclaim(True, True, [4], False, ALL_FEATURES),
          delegate_preclaim(True, True, [9999], True, ALL_FEATURES),
          delegate_preclaim(True, True, [52], False, set())])
    case("delegateset_preclaim_order",
         ["terNO_ACCOUNT", "tecNO_TARGET", "tecNO_TARGET", "tesSUCCESS",
          "tesSUCCESS"],
         [delegate_preclaim(False, False, [9999], False, set()),
          delegate_preclaim(True, False, [9999], False, set()),
          delegate_preclaim(True, False, [], True, ALL_FEATURES),
          delegate_preclaim(True, True, [], True, ALL_FEATURES),
          delegate_preclaim(True, True, [1], False, set())])

    # apply: create / update / delete / reserve / lifecycle
    case("apply_create_reserve_and_dir",
         [["tesSUCCESS", 1, [1, 21]], ["tesSUCCESS", 1, [1]],
          ["tecINSUFFICIENT_RESERVE", 0, None], ["tecDIR_FULL", 0, None],
          ["tefINTERNAL", 0, None]],
         [apply_delegate({}, 0, 30, 10, 2, "A", "D", [1, 21]),
          apply_delegate({}, 0, 12, 10, 2, "A", "D", [1]),
          apply_delegate({}, 0, 11, 10, 2, "A", "D", [1]),
          apply_delegate({}, 0, 30, 10, 2, "A", "D", [1], dir_ok=False),
          apply_delegate({}, 0, 30, 10, 2, "A", "D", [1],
                         owner_exists=False)])
    case("apply_update_replace_no_reserve_check",
         [["tesSUCCESS", 0, [8]], ["tesSUCCESS", 0, [1, 2, 8, 9]],
          ["tesSUCCESS", 0, [65540]]],
         [apply_delegate({("A", "D"): [1, 21]}, 1, 0, 10, 2, "A", "D", [8]),
          apply_delegate({("A", "D"): [1]}, 1, 0, 10, 2, "A", "D",
                         [1, 2, 8, 9]),
          apply_delegate({("A", "D"): [1]}, 1, 0, 10, 2, "A", "D", [65540])])
    case("apply_delete_empty_and_noop_quirk",
         [["tesSUCCESS", -1, None], ["tefBAD_LEDGER", 0, [1]],
          ["tesSUCCESS", 0, None], ["tecINSUFFICIENT_RESERVE", 0, None],
          "tecINTERNAL", "tecINTERNAL"],
         [apply_delegate({("A", "D"): [1]}, 1, 0, 10, 2, "A", "D", []),
          apply_delegate({("A", "D"): [1]}, 1, 30, 10, 2, "A", "D", [],
                         dir_remove_ok=False),
          apply_delegate({}, 0, 12, 10, 2, "A", "D", []),
          apply_delegate({}, 0, 11, 10, 2, "A", "D", []),
          delete_delegate(False, True, True),
          delete_delegate(True, True, False)])
    # lifecycle composed through the state dict (tuple keylet identity
    # is the modelled assumption; hashing is documented-only)
    state, owner = {}, 0
    steps = []
    for perms, balance in (([1, 21], 30), ([8], 30), ([], 30), ([1], 30)):
        code, delta, stored = apply_delegate(state, owner, balance, 10, 2,
                                             "A", "D", perms)
        owner += delta
        if stored is None:
            state.pop(("A", "D"), None)
        else:
            state[("A", "D")] = stored
        steps.append([code, owner, state.get(("A", "D")),
                      check_permission(state.get(("A", "D")), "D", 0)])
    case("lifecycle_authorize_update_deauthorize_reauthorize",
         [["tesSUCCESS", 1, [1, 21], "tesSUCCESS"],
          ["tesSUCCESS", 1, [8], "tecNO_DELEGATE_PERMISSION"],
          ["tesSUCCESS", 0, None, "tecNO_DELEGATE_PERMISSION"],
          ["tesSUCCESS", 1, [1], "tesSUCCESS"]],
         steps)
    case("keylet_identity_is_ordered_pair",
         [True, False, False, "tecNO_DELEGATE_PERMISSION"],
         [("A", "D") == ("A", "D"), ("A", "D") == ("D", "A"),
          ("A", "D") == ("A", "E"),
          check_permission(None, "E", 0)])  # entry is for D, actor is E

    # delegated authorization, generic and grant-vs-use
    case("check_permission_generic",
         ["tesSUCCESS", "tecNO_DELEGATE_PERMISSION", "tesSUCCESS",
          "tecNO_DELEGATE_PERMISSION", "tecNO_DELEGATE_PERMISSION",
          "tesSUCCESS", "tesSUCCESS"],
         [check_permission(None, None, 0),
          check_permission(None, "D", 0),
          check_permission([1, 21], "D", 0),
          check_permission([21], "D", 0),
          check_permission([65537], "D", 20),  # granular != tx-level
          check_permission([65], "D", 64),  # stored value matches: use-time
          check_permission([72], "D", 71)])  # check does not re-test grant
    case("load_granular_filter_by_tx_type",
         [["TrustlineAuthorize", "TrustlineFreeze"], ["AccountDomainSet"],
          ["PaymentBurn", "PaymentMint"], []],
         [load_granular([65538, 65537, 65540, 1], 20),
          load_granular([65538, 65540], 3),
          load_granular([65545, 65546], 0),
          load_granular(None, 0)])

    # granular overrides
    all_acct = [65540, 65541, 65542, 65543, 65544]
    case("accountset_granular_permissions",
         ["tecNO_DELEGATE_PERMISSION", "tesSUCCESS",
          "tecNO_DELEGATE_PERMISSION", "tesSUCCESS",
          "tecNO_DELEGATE_PERMISSION",
          "tecNO_DELEGATE_PERMISSION", "tecNO_DELEGATE_PERMISSION",
          "tecNO_DELEGATE_PERMISSION", "tesSUCCESS", "tesSUCCESS",
          "tecNO_DELEGATE_PERMISSION", "tecNO_DELEGATE_PERMISSION"],
         [accountset_check(None, {"sfDomain"}),
          accountset_check(all_acct, {"sfDomain", "sfEmailHash"}),
          accountset_check([65541], {"sfDomain"}),
          accountset_check([], set()),
          accountset_check([4], {"sfDomain"}),  # tx-level value grants nothing
          accountset_check(all_acct, {"sfDomain"}, set_flag=1),
          accountset_check(all_acct, {"sfWalletLocator"}),
          accountset_check(all_acct, {"sfNFTokenMinter"}),
          accountset_check([], {"sfWalletSize"}),  # unchecked field
          accountset_check([], {"sfExclusionAdd"}),  # unchecked field
          # sfClearFlag / non-universal tx flag refuse even with all
          # five granular permissions (SetAccount.cpp:209-217)
          accountset_check(all_acct, {"sfDomain"}, clear_flag=1),
          accountset_check(all_acct, {"sfDomain"}, bad_tx_flag=True)])
    case("trustset_granular_permissions",
         ["tesSUCCESS", "tesSUCCESS", "tecNO_DELEGATE_PERMISSION",
          "tecNO_DELEGATE_PERMISSION", "tecNO_DELEGATE_PERMISSION",
          "tecNO_DELEGATE_PERMISSION", "tecNO_DELEGATE_PERMISSION",
          "tesSUCCESS", "tecNO_DELEGATE_PERMISSION"],
         [trustset_check([21], {"other"}, quality=True, line_exists=False,
                         limit_same=False),
          trustset_check([65537], {"tfSetfAuth"}),
          trustset_check([65538], {"tfSetfAuth"}),
          trustset_check([65537], {"tfSetfAuth", "other"}),
          trustset_check([65537], {"tfSetfAuth"}, quality=True),
          trustset_check([65537], {"tfSetfAuth"}, line_exists=False),
          trustset_check([65537], {"tfSetfAuth"}, limit_same=False),
          trustset_check([], set()),  # no flag, same limit: passes
          trustset_check(None, set())])
    case("payment_granular_pre_fix",
         ["tesSUCCESS", "tesSUCCESS", "tesSUCCESS",
          "tecNO_DELEGATE_PERMISSION", "tecNO_DELEGATE_PERMISSION",
          "tefEXCEPTION", "tesSUCCESS"],
         [payment_check([1], False, ("IOU", "X"), "A", "B"),
          payment_check([65545], False, ("IOU", "A"), "A", "B"),
          payment_check([65546], False, ("IOU", "B"), "A", "B"),
          payment_check([65545], False, ("IOU", "B"), "A", "B"),
          payment_check([65545], False, ("XRP", None), "A", "B"),
          payment_check([65545], False, ("MPT", "A"), "A", "B"),
          payment_check([65545], False, ("IOU", "A"), "A", "B",
                        sendmax_asset=("IOU", "C"))])
    case("payment_granular_post_fix",
         ["tecNO_DELEGATE_PERMISSION", "tesSUCCESS", "tesSUCCESS",
          "tecNO_DELEGATE_PERMISSION", "tecNO_DELEGATE_PERMISSION"],
         [payment_check([65545], True, ("IOU", "A"), "A", "B",
                        sendmax_asset=("IOU", "C")),
          payment_check([65545], True, ("IOU", "A"), "A", "B",
                        sendmax_asset=("IOU", "A")),
          payment_check([65546], True, ("IOU", "B"), "A", "B"),
          payment_check([65546], True, ("XRP", None), "A", "B"),
          payment_check([65545], True, ("MPT", "C"), "A", "B")])
    case("mpt_issuance_set_granular_permissions",
         ["tesSUCCESS", "tesSUCCESS", "tecNO_DELEGATE_PERMISSION",
          "tesSUCCESS", "tecNO_DELEGATE_PERMISSION",
          "tecNO_DELEGATE_PERMISSION"],
         [mpt_set_check([57], {"tfMPTLock", "tfMPTUnlock"}),
          mpt_set_check([65547], {"tfMPTLock"}),
          mpt_set_check([65547], {"tfMPTUnlock"}),
          mpt_set_check([], set()),  # no lock/unlock flag: passes
          mpt_set_check([65547, 65548], {"tfMPTLock"}, other_flag=True),
          mpt_set_check(None, set())])

    # signing, fee, sequence, preclaim order
    case("signing_identity_single_and_multisig",
         ["single:A", "single:D", "multisig:D", "multisig:A",
          "skip:batch-inner", "skip:simulate"],
         [signing_route("A", None, False), signing_route("A", "D", False),
          signing_route("A", "D", True), signing_route("A", None, True),
          signing_route("A", "D", True, parent_batch=True,
                        batch_enabled=True),
          signing_route("A", "D", False, simulate=True,
                        signing_pubkey=False)])
    case("check_fee_delegate_payer",
         ["telINSUF_FEE_P", "tesSUCCESS", "terNO_ACCOUNT", "tecINSUFF_FEE",
          "terINSUF_FEE_B", "tesSUCCESS", "temBAD_FEE", "temBAD_FEE"],
         [check_fee(5, 10, True, 100), check_fee(0, 10, False, 0,
                                               payer_exists=False),
          check_fee(5, 0, False, 0, payer_exists=False),
          check_fee(5, 0, False, 3), check_fee(5, 0, True, 3),
          check_fee(0, 0, True, 0, batch=True),
          check_fee(5, 0, True, 100, batch=True),
          check_fee(-1, 0, False, 100)])
    case("fee_from_delegate_sequence_from_account",
         [["tesSUCCESS", {"A": 100, "D": 95}, {"A": 8, "D": 3}],
          ["tesSUCCESS", {"A": 95, "D": 100}, {"A": 8, "D": 3}],
          ["tefINTERNAL", {"A": 100}, {"A": 7}]],
         [fee_and_sequence("A", "D", 5, {"A": 100, "D": 100},
                           {"A": 7, "D": 3}),
          fee_and_sequence("A", None, 5, {"A": 100, "D": 100},
                           {"A": 7, "D": 3}),
          fee_and_sequence("A", "D", 5, {"A": 100}, {"A": 7})])
    case("delegated_preclaim_branch_order",
         ["checkSeqProxy:terNO_ACCOUNT", "checkSign:tefBAD_AUTH",
          "checkFee:terINSUF_FEE_B",
          "checkPermission:tecNO_DELEGATE_PERMISSION",
          "preclaim:tecNO_TARGET", "tesSUCCESS"],
         [preclaim_order({"checkSeqProxy": "terNO_ACCOUNT",
                          "checkSign": "tefBAD_AUTH"}),
          preclaim_order({"checkSign": "tefBAD_AUTH",
                          "checkFee": "terINSUF_FEE_B",
                          "checkPermission": "tecNO_DELEGATE_PERMISSION"}),
          preclaim_order({"checkFee": "terINSUF_FEE_B",
                          "checkPermission": "tecNO_DELEGATE_PERMISSION"}),
          preclaim_order({"checkPermission": "tecNO_DELEGATE_PERMISSION",
                          "preclaim": "tecNO_TARGET"}),
          preclaim_order({"preclaim": "tecNO_TARGET"}),
          preclaim_order({})])

    # batch interaction
    case("batch_required_signers_ignore_delegate",
         [["A"], [], ["A", "C"], ["D"]],
         [batch_required_signers("O", [("A", None, "D")]),
          batch_required_signers("A", [("A", None, "D")]),
          batch_required_signers("O", [("A", "C", "D")]),
          batch_required_signers("O", [("D", None, None)])])
    case("batch_inner_delegate_permission_still_checked",
         ["temINVALID:inner-batch", "temINVALID_INNER_BATCH:temDISABLED",
          "temINVALID_INNER_BATCH:temBAD_SIGNER",
          "tecNO_DELEGATE_PERMISSION", "tesSUCCESS", "tesSUCCESS"],
         [batch_inner_result(71, "D", "A", [72], True),
          batch_inner_result(0, "D", "A", [1], False),
          batch_inner_result(0, "A", "A", [1], True),
          batch_inner_result(0, "D", "A", None, True),
          batch_inner_result(0, "D", "A", [1], True),
          batch_inner_result(64, None, "A", None, True)])
    case("delete_account_cleanup_delegate_entry",
         [["tesSUCCESS", -1, None], ["tefBAD_LEDGER", 0, [1]]],
         [apply_delegate({("A", "D"): [1]}, 1, 30, 10, 2, "A", "D", []),
          apply_delegate({("A", "D"): [1]}, 1, 30, 10, 2, "A", "D", [],
                         dir_remove_ok=False)])

    # literal-table guard + digest (documented-only)
    case("exact_result_codes",
         [-394, -299, -295, -277, -276, -275, -273, -272, -252, -250,
          -195, -193, -192, -97, -96, 0, 121, 136, 138, 139, 141, 144, 198],
         [CODES[k] for k in
          ["telINSUF_FEE_P", "temMALFORMED", "temBAD_FEE", "temINVALID",
           "temINVALID_FLAG", "temREDUNDANT", "temDISABLED", "temBAD_SIGNER",
           "temARRAY_TOO_LARGE", "temINVALID_INNER_BATCH", "tefBAD_LEDGER",
           "tefEXCEPTION", "tefINTERNAL", "terINSUF_FEE_B", "terNO_ACCOUNT",
           "tesSUCCESS", "tecDIR_FULL", "tecINSUFF_FEE", "tecNO_TARGET",
           "tecNO_PERMISSION", "tecINSUFFICIENT_RESERVE", "tecINTERNAL",
           "tecNO_DELEGATE_PERMISSION"]])
    digest = hashlib.sha256(json.dumps(
        CONSTANTS, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    case("constants_canonical_sha256_full", EXPECTED_CONSTANTS_SHA256, digest)

    overall = all(c["pass"] for c in CASES)
    print(json.dumps({"cases": CASES,
                      "constants_canonical_sha256": digest,
                      "overall_pass": overall, "pinned_commit": PIN},
                     indent=2, sort_keys=True))
    print(f"HARNESS {'PASS' if overall else 'FAIL'}: "
          f"{sum(c['pass'] for c in CASES)}/{len(CASES)} cases passed",
          file=sys.stderr)
    return 0 if overall else 1

if __name__ == "__main__":
    sys.exit(main())
