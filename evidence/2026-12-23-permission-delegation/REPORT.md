# Postfiatd permission delegation and DelegateSet evidence

Pinned commit: `0085a1ff885d6a446369cf73a4430f75af22be55`
(postfiatorg/postfiatd). Every line citation below was verified with
`grep -n` / direct reads on a local checkout at that pin
(`git rev-parse HEAD` equal to the pin). Labels: **verified** =
citation plus harness case; **modelled** = branch order or state
transition reproduced in `harness/model.py`; **documented-only** =
cited in source, not modelled; **unproven** = not established by
this pack. Literal-table cases (`bounds_and_type_constants`,
`granular_permission_table`, `not_delegatable_table`,
`exact_result_codes`) compare transcribed literals against literals:
they are self-consistency guards only, labelled **documented-only**,
with the citations as source truth; they do not verify the values.
The constants digest case is an integrity guard over the transcribed
table, not source verification. Where a case element is an input
assumption (account existence, balances, reserve settings, directory
success, amendment booleans, signer validity), that is stated at the
claim.

Limits, stated plainly: no live node was run, no transaction was
signed or applied, no RPC was called, and no ledger was observed.
Live behaviour, amendment state (featurePermissionDelegation,
fixDelegateV1_1, featureBatch, and every per-type feature),
configured reserve/fee settings, and actual account, delegate-entry,
balance, signer-list, and directory state are **unproven**. At the
pin each of fixDelegateV1_1 (features.macro:41), featureBatch
(features.macro:51), and featurePermissionDelegation
(features.macro:53) is declared
`Supported::no, VoteBehavior::DefaultNo`; what any running network has
enabled is **unproven**, so every pre-fix/post-fix statement below is
conditional on the fix boolean, which the harness takes as an input.
The harness is a synthetic Python-stdlib model over the cited rules:
accounts are synthetic labels, the delegate-entry key is the
(account, authorize) tuple (keylet hashing is **documented-only**),
and amendment booleans are inputs. It does not reproduce signature
cryptography, STObject serialization, keylet hashing, or the RPC
JSON layer. Search results stated as "none found" cover the files
named, at the pin, and nothing wider.

File shorthands: DelegateSet.cpp/.h, Transactor.cpp/.h,
SetAccount.cpp, SetTrust.cpp, Payment.cpp, MPTokenIssuanceSet.cpp,
Batch.cpp/.h, apply.cpp, applySteps.cpp, DeleteAccount.cpp =
`src/xrpld/app/tx/detail/<name>`; DelegateUtils.cpp =
`src/xrpld/app/misc/detail/DelegateUtils.cpp`; Permissions.h,
Protocol.h, TER.h, TxFlags.h, Fees.h, Indexes.h =
`include/xrpl/protocol/<name>`; Permissions.cpp, Indexes.cpp,
InnerObjectFormats.cpp, TxFormats.cpp = `src/libxrpl/protocol/<name>`;
transactions.macro, permissions.macro, features.macro,
ledger_entries.macro, sfields.macro =
`include/xrpl/protocol/detail/<name>`.

## 1. Types, fields, ledger entry, amendment gates

**documented-only** (transcribed literals; citations are source
truth): DelegateSet is `ttDELEGATE_SET` 64, itself
`Delegation::notDelegatable`, gated by featurePermissionDelegation,
with sfAuthorize and sfPermissions required (transactions.macro:
840-847). The ledger object is `ltDELEGATE` 0x0083 with sfAccount,
sfAuthorize, sfPermissions, sfOwnerNode, sfPreviousTxnID, and
sfPreviousTxnLgrSeq required (ledger_entries.macro:482-489). Each
inner Permission object requires sfPermissionValue
(InnerObjectFormats.cpp:158-160). Field types: sfPermissionValue
UINT32, sfAuthorize ACCOUNT, sfDelegate ACCOUNT, sfPermission
OBJECT, sfPermissions ARRAY (sfields.macro:119,328,335,389,446).
sfDelegate is an optional common field on every transaction type
(TxFormats.cpp:32-50), so any type can carry it syntactically;
whether it authorizes anything is the checkPermission question
(sections 5-7). The delegate entry identity is the keylet over
(account, authorizedAccount) in namespace 'E' (Indexes.cpp:97,
472-478) (**documented-only** hashing; ordered-pair identity
**modelled** in `keylet_identity_is_ordered_pair`, whose tuple
restates the modelled identity assumption): (A, D) and (D, A) are
different entries, and an entry granted to D does not authorize E.

**verified** (`amendment_gate_and_preflight_order`): the generic
`invokePreflight` checks the transaction-type feature first and
returns temDISABLED before any other check, then checkExtraFeatures,
then preflight1, then the specific preflight, then preflight2
(Transactor.h:410-435). DelegateSet overrides neither
checkExtraFeatures nor getFlagsMask (search: none found in
DelegateSet.cpp/.h), so the base checkExtraFeatures returns true
(Transactor.h:375-379) and the base mask is tfUniversalMask
(Transactor.cpp:302-306; TxFlags.h:60-63). Inside preflight1, in
order: a ticket-sequence gate (temMALFORMED when sfTicketSequence is
present and featureTicketBatch is off), then the sfDelegate gate —
sfDelegate present with featurePermissionDelegation off returns
temDISABLED, sfDelegate equal to sfAccount returns temBAD_SIGNER —
then preflight0 (flag mask etc.) (Transactor.cpp:164-185). So an
amendment-blocked DelegateSet fails temDISABLED even if its
permission list is also malformed, a delegated transaction of any
type fails temDISABLED when featurePermissionDelegation is off even
if a delegate entry exists, and self-delegation at use time
(sfDelegate == sfAccount) is temBAD_SIGNER, a different code from
self-authorization at grant time (section 2) (**modelled** order).

## 2. DelegateSet preflight: bounds, self, duplicate, unknown

**verified** (`delegateset_preflight_bounds_self_dup_order`):
DelegateSet::preflight (DelegateSet.cpp:30-55) checks, in exact
order: more than permissionMaxSize (10, Protocol.h:318) permissions
returns temARRAY_TOO_LARGE; sfAccount equal to sfAuthorize returns
temMALFORMED (cannot authorize self); then it walks the list in
order, returning temMALFORMED on the first duplicate
sfPermissionValue, and — only when fixDelegateV1_1 is enabled —
temMALFORMED on the first value for which isDelegatable is false
(section 4). The size check precedes the self check, so 11
permissions to self returns temARRAY_TOO_LARGE, not temMALFORMED;
the duplicate and delegatable checks interleave per element, so
[unknown, unknown] post-fix fails on the first element as
not-delegatable, while [valid, unknown, valid-duplicate] fails on
the unknown element before the later duplicate is reached
(**modelled** reasons; the code is temMALFORMED in all three).
An empty permission array passes preflight (it is the deauthorize
form, section 3); there is no minimum-size check. Exactly 10
permissions pass the bound.

## 3. DelegateSet preclaim, apply, reserve, lifecycle

**verified** (`delegateset_preclaim_order`,
`unknown_permission_timing_by_fix`, `apply_create_reserve_and_dir`,
`apply_update_replace_no_reserve_check`,
`apply_delete_empty_and_noop_quirk`,
`lifecycle_authorize_update_deauthorize_reauthorize`): preclaim
(DelegateSet.cpp:57-87), in order: the granting account missing
returns terNO_ACCOUNT; the sfAuthorize account missing returns
tecNO_TARGET (this check runs even for an empty, deauthorizing
list); then, only when fixDelegateV1_1 is **not** enabled, the
isDelegatable loop returns tecNO_PERMISSION on the first
non-delegatable value. Post-fix that loop is skipped in preclaim
because the check moved to preflight (section 2); the source
comment states both halves of the change (DelegateSet.cpp:73-82).

doApply (DelegateSet.cpp:89-140): a missing owner account returns
tefINTERNAL (**documented-only** reachability). If an entry already
exists at keylet::delegate(account, authorize): an empty permission
array deletes the entry via deleteDelegate, and a non-empty array
replaces sfPermissions wholesale — it is not a merge, shrinking and
growing are both plain replacement, the owner count does not change,
and no reserve check runs on update, so an update succeeds even at
zero balance in the model (balance is an input assumption). If no
entry exists, the reserve check runs **before** the empty-array
check: prior balance below accountReserve(ownerCount + 1) returns
tecINSUFFICIENT_RESERVE, where accountReserve(n) = reserve base +
n * increment (Fees.h:49-53; base/increment are ledger settings,
**unproven** values, modelled as inputs), exact equality passes.
Only then, a non-empty array creates the entry (sfAccount,
sfAuthorize, sfPermissions set; owner-directory insert failure
returns tecDIR_FULL, **documented-only** reachability; owner count
increased by exactly 1 regardless of permission count), while an
empty array with no existing entry is a no-op tesSUCCESS — but only
after passing that reserve check, so deauthorizing a delegate that
was never authorized can still fail tecINSUFFICIENT_RESERVE
(**modelled** quirk). deleteDelegate (DelegateSet.cpp:142-170):
missing entry returns tecINTERNAL, owner-directory removal failure
returns tefBAD_LEDGER, missing owner returns tecINTERNAL, otherwise
owner count decreases by 1, the entry is erased, tesSUCCESS. The
same helper is the account-deletion cleanup for ltDELEGATE
(DeleteAccount.cpp:185-195,221-222; **documented-only**,
account-deletion rules out of scope; the delete transition itself
is the modelled one above). Lifecycle (**modelled** composition):
authorize [Payment, TrustSet] (owner +1, delegated Payment passes),
update to [OfferCancel] (owner unchanged, delegated Payment now
fails tecNO_DELEGATE_PERMISSION), deauthorize with [] (owner -1,
entry gone, delegated Payment fails), re-authorize [Payment]
(owner +1 again). There is no expiry field on the entry
(ledger_entries.macro:482-489): a grant lasts until replaced,
deleted by an empty DelegateSet, or cleaned up with the account
(**documented-only**).

## 4. Permission values: type+1, granular, delegatable table

**verified** (`permission_id_mapping`, `is_delegatable_pre_fix`,
`is_delegatable_post_fix`; tables **documented-only**): a
transaction-level permission value is the transaction type plus one,
and the inverse subtracts one (Permissions.h:96-102,
Permissions.cpp:197-207): Payment 0 -> 1, TrustSet 20 -> 21,
AccountSet 3 -> 4, DelegateSet 64 -> 65, Batch 71 -> 72,
ValidatorVote 1501 -> 1502. Granular permissions are twelve values
65537-65548, each tied to one transaction type (TrustlineAuthorize/
Freeze/Unfreeze -> TrustSet; AccountDomainSet/EmailHashSet/
MessageKeySet/TransferRateSet/TickSizeSet -> AccountSet;
PaymentMint/Burn -> Payment; MPTokenIssuanceLock/Unlock ->
MPTokenIssuanceSet) (permissions.macro:34-68), deliberately above
UINT16_MAX so they cannot collide with a type+1 value
(Permissions.h:32-49). getPermissionName resolves granular names
first, then type+1 names, else nothing (Permissions.cpp:104-118):
value 0 and unknown value 9999 have no name (**modelled**).

Of the 76 transaction types in transactions.macro:46-1150, 66 are
delegatable and 10 are notDelegatable: AccountSet, SetRegularKey,
SignerListSet, AccountDelete, DelegateSet, Batch, EnableAmendment,
SetFee, UNLModify, ValidatorVote (**documented-only** table;
`not_delegatable_table` is a literal guard). isDelegatable
(Permissions.cpp:163-195) decides grantability of one value, in
order: a known granular value is always delegatable — checked
first, with no amendment check on its underlying type, so
MPTokenIssuanceLock is grantable even with featureMPTokensV1 off in
the model. Otherwise the value maps to type value-1. Post-fix
(fixDelegateV1_1 on): an unknown type (value 0, 9999, or unknown
granular-range 65549) is not delegatable, and a delegatable type
whose own amendment is disabled is not delegatable (OracleSet
permission 52 with featurePriceOracle off fails; with it on, or for
a no-amendment type like Payment, it passes). Pre-fix, both of
those pass: unknown values and amendment-disabled types are
grantable, which is exactly the behaviour the source comment says
the fix removes (DelegateSet.cpp:73-82). In both regimes a
notDelegatable type (4, 65, 72, 1502) is refused. Timing follows
section 2/3: post-fix refusal is temMALFORMED in preflight;
pre-fix refusal is tecNO_PERMISSION in preclaim, and pre-fix the
preclaim loop catches only notDelegatable types, since unknown and
amendment-disabled values pass isDelegatable there too
(**verified**, `unknown_permission_timing_by_fix`).

## 5. Delegated authorization at use time

**verified** (`check_permission_generic`, `load_granular_filter_by_tx_type`,
`delegated_preclaim_branch_order`): generic checkPermission
(Transactor.cpp:314-328) with checkTxPermission
(DelegateUtils.cpp:25-42): no sfDelegate returns tesSUCCESS; no
entry at keylet::delegate(sfAccount, sfDelegate) returns
tecNO_DELEGATE_PERMISSION — this is also the deleted/expired-entry
and wrong-delegate outcome, since the keylet is pair-scoped; an
entry containing exactly type+1 returns tesSUCCESS; anything else,
including a granular-only grant for that type (65537 does not
satisfy TrustSet's 21 in the generic check), returns
tecNO_DELEGATE_PERMISSION. loadGranularPermission
(DelegateUtils.cpp:44-64) collects only granular values whose tied
type equals the transaction type. Two faithful consequences,
**modelled**: delegatability is enforced at grant time, not use
time — the generic check does not re-test the delegatable table,
so an entry that somehow contains 65 or 72 satisfies a delegated
DelegateSet or Batch at use time even though granting 65/72 is
refused in both fix regimes; and AccountSet's override never calls
the generic check, so a stored 4 grants nothing there (section 6).
How such an entry could come to exist on a live ledger is
**unproven** (pre-fix unknown-value grants are one source-consistent
route for unknown values, not for 65/72, which were refused pre-fix
too). In invoke_preclaim the order is checkSeqProxy,
checkPriorTxAndLastLedger, checkSign, checkFee, checkPermission,
then the specific preclaim (applySteps.cpp:192-221), so a delegated
transaction with a bad signature or insufficient delegate fee fails
before its permission is ever examined (**modelled** order).

## 6. Granular overrides: AccountSet, TrustSet, Payment, MPTokenIssuanceSet

**verified** (`accountset_granular_permissions`,
`trustset_granular_permissions`, `payment_granular_pre_fix`,
`payment_granular_post_fix`, `mpt_issuance_set_granular_permissions`).
Only these four types override checkPermission (search:
checkPermission definitions in SetAccount.cpp, SetTrust.cpp,
Payment.cpp, MPTokenIssuanceSet.cpp, plus the Transactor base);
every other type uses the generic type+1 check, so granular values
for other types do not exist and a granular grant alone never
authorizes, e.g., an OfferCreate.

AccountSet (SetAccount.cpp:191-244) is notDelegatable at type level
but delegatable granularly: no entry returns
tecNO_DELEGATE_PERMISSION; any sfSetFlag/sfClearFlag or
non-universal tx flag returns tecNO_DELEGATE_PERMISSION even with
all five granular permissions; sfWalletLocator or sfNFTokenMinter
present returns tecNO_DELEGATE_PERMISSION; sfEmailHash,
sfMessageKey, sfDomain, sfTransferRate, sfTickSize each require
their granular permission. Fields the override does not inspect —
sfWalletSize, sfExclusionAdd, sfExclusionRemove (present in the
type's field list, transactions.macro:101-114; absent from
SetAccount.cpp:191-244, search of that range) — pass this check with
no granular grant at all (**modelled** quirk; whether later
preclaim/apply restricts them is out of scope, **unproven** here).
An AccountSet with no inspected field and an existing entry passes
even with an empty granular set.

TrustSet (SetTrust.cpp:130-191): a tx-level 21 grant bypasses all
granular restrictions. Otherwise: any flag in
tfTrustSetPermissionMask (everything except universal, tfSetfAuth,
tfSetFreeze, tfClearFreeze; TxFlags.h:115-125) fails; sfQualityIn/
sfQualityOut present fails; a nonexistent trustline fails (granular
grants cannot create one); tfSetfAuth/tfSetFreeze/tfClearFreeze
require TrustlineAuthorize/Freeze/Unfreeze respectively; changing
the limit amount fails. A granular-only TrustSet with no flags and
an unchanged limit passes even with no granular grant (**modelled**
quirk). All failures are tecNO_DELEGATE_PERMISSION.

Payment (Payment.cpp:253-309): a tx-level 1 grant bypasses granular
restrictions. Otherwise PaymentMint requires a non-XRP amount whose
issuer is sfAccount, PaymentBurn a non-XRP amount whose issuer is
the destination; XRP amounts fail both. Post-fix, a present
sfSendMax whose asset differs from the amount asset fails first
(cross-currency delegated mint/burn disallowed), and the check uses
the asset API; pre-fix there is no SendMax check (a cross-currency
SendMax still passes mint in the model) and an MPT amount returns
tefEXCEPTION instead of tecNO_DELEGATE_PERMISSION. Other failures
are tecNO_DELEGATE_PERMISSION.

MPTokenIssuanceSet (MPTokenIssuanceSet.cpp:143-178): a tx-level 57
grant bypasses; otherwise tfMPTLock/tfMPTUnlock require
MPTokenIssuanceLock/Unlock; any other flag in
tfMPTokenIssuanceSetPermissionMask fails (source notes this is
currently unreachable, **documented-only** reachability); a
delegated MPTokenIssuanceSet with neither lock nor unlock flag
passes with no granular grant (**modelled** quirk). Failures are
tecNO_DELEGATE_PERMISSION.

## 7. Signing, multisig, fee and sequence payer

**verified** routing (`signing_identity_single_and_multisig`,
`check_fee_delegate_payer`, `fee_from_delegate_sequence_from_account`;
cryptography **documented-only**): checkSign resolves the signing
identity to sfDelegate when present, else sfAccount
(Transactor.cpp:776-784), and that identity is used for both
single-sign (master/regular key of the delegate account,
Transactor.cpp:833-891) and multisig (the delegate account's signer
list and quorum, Transactor.cpp:893-910) — so a delegated
transaction is signed by the delegate, or by the delegate's
multisig signers, never by the granting account's keys; the
granting account's signer list is irrelevant. Batch inner
transactions skip this check (section 8) and simulate mode skips it
when no key/signers are supplied (Transactor.cpp:727-753). The RPC
signing helper mirrors this: with a Delegate field it verifies the
key against the delegate account, returning rpcDELEGATE_ACT_NOT_FOUND
if that account does not exist (TransactionSign.cpp:585-621;
**documented-only**, RPC layer not modelled).

Fee: checkFee and payFee use the delegate as payer when sfDelegate
is present (Transactor.cpp:379-477; checkFee 379-442, payFee
444-477): the delegate's balance must cover sfFee (the granting account's balance is not consulted),
and the fee is deducted from the delegate. Branch order
(**modelled**): batch inner fee must be zero (nonzero temBAD_FEE);
negative fee temBAD_FEE; on an open ledger fee below the due
minimum telINSUF_FEE_P before any balance check; zero fee passes
before the payer lookup, so a zero-fee delegated transaction passes
checkFee even if the delegate account is missing; missing payer
terNO_ACCOUNT; payer balance below fee is tecINSUFF_FEE on a closed
ledger with nonzero balance, else terINSUF_FEE_B. payFee on a
missing delegate account returns tefINTERNAL (**documented-only**
reachability). The tec-claim reset path likewise charges the
delegate while re-consuming the granting account's sequence
(Transactor.cpp:1150-1200). Sequence: checkSeqProxy and
consumeSeqProxy always use sfAccount (Transactor.cpp:479-596,
685-702) — a delegated transaction consumes the granting account's
sequence (or ticket), not the delegate's, while the delegate pays
the fee. That split is the modelled `fee_and_sequence` result:
delegate balance drops, granting account sequence advances,
delegate sequence unchanged.

## 8. Batch inner transactions

**verified** (`batch_required_signers_ignore_delegate`,
`batch_inner_delegate_permission_still_checked`): Batch itself is
notDelegatable (transactions.macro:940-943) and cannot be an inner
transaction (temINVALID, Batch.cpp:285-292); the disabled inner
types are the vault and lending types (Batch.h:58-74), DelegateSet
is not among them. Inner transactions run their own preflight
(Batch.cpp:337-347, failure wrapped as temINVALID_INNER_BATCH), so
an inner sfDelegate hits the preflight1 gate: featurePermissionDelegation
off or sfDelegate == inner sfAccount fails the inner preflight.
Inner signature fields must be empty and checkSign is skipped for
batch inners (Batch.cpp:240-272,302-325; Transactor.cpp:261-263,
727-738), and inner fees must be zero (Batch.cpp:327-335). But
inner apply still goes through invoke_preclaim (apply.cpp:181-217),
so checkPermission still runs for a delegated inner transaction:
no entry or no matching permission returns
tecNO_DELEGATE_PERMISSION for that inner transaction. Required
batch signers are computed from inner sfAccount (and sfCounterparty)
only — sfDelegate is not consulted (Batch.cpp:405-497): an inner
transaction for account A with delegate D inside a batch whose
outer account is O requires A's batch signature, not D's, and if
the outer account is A itself no batch signer is required for that
inner transaction even though D is the delegate (**modelled** from
the cited loop; whether that composition is reachable/intended on a
live network with both features enabled is **unproven**). An inner
DelegateSet without sfDelegate is not excluded by the batch rules
cited here (**documented-only** composition).

## 9. Exact result codes

Values from TER.h:52-68 (tel), 87-144 (tem), 166-188 (tef),
214-228 (ter), 244 (tes), 281-364 (tec), counting implicit
enumerators from the anchored values telLOCAL_ERROR -399,
temMALFORMED -299, tefFAILURE -199, terRETRY -99, tesSUCCESS 0, and
the explicit tec values. **documented-only** (citations are source
truth; `exact_result_codes` is a literal self-consistency guard,
not verification of the values): telINSUF_FEE_P -394,
temMALFORMED -299, temBAD_FEE -295, temINVALID -277,
temINVALID_FLAG -276, temREDUNDANT -275, temDISABLED -273,
temBAD_SIGNER -272, temARRAY_TOO_LARGE -252,
temINVALID_INNER_BATCH -250, tefBAD_LEDGER -195, tefEXCEPTION -193,
tefINTERNAL -192, terINSUF_FEE_B -97, terNO_ACCOUNT -96,
tesSUCCESS 0, tecDIR_FULL 121, tecINSUFF_FEE 136, tecNO_TARGET 138,
tecNO_PERMISSION 139, tecINSUFFICIENT_RESERVE 141, tecINTERNAL 144,
tecNO_DELEGATE_PERMISSION 198.

## 10. What remains unproven

Live amendment activation for featurePermissionDelegation,
fixDelegateV1_1, featureBatch, and every per-type feature,
configured reserve base/increment and fee settings, actual
account/delegate-entry/balance/signer-list/directory state,
signature cryptography and quorum arithmetic beyond routing,
STObject serialization, keylet hashing, RPC JSON encoding and
error-code numerics, invariant checks after apply, whether entries
containing non-grantable values can exist on a live ledger, the
batch-plus-delegate composition's live reachability, later-stage
restrictions on the unchecked AccountSet fields, and any behaviour
of operations not searched above are **unproven** by this pack. The
harness establishes the DelegateSet preflight/preclaim/apply branch
orders, bounds, duplicate/unknown/self handling and its fix-timing,
reserve and owner-count transitions including the empty-array
no-op quirk, the type+1 and granular permission mapping,
isDelegatable pre/post-fix including unknown and
amendment-disabled values, generic and granular use-time
authorization for the four overriding types, signing-identity
routing, the fee-from-delegate / sequence-from-account split, and
the batch-inner interaction above at the pinned commit; type,
bound, and code values rest on their citations, with literal-table
cases and the constants digest as self-consistency/integrity guards
only. It establishes nothing about a running ledger.
