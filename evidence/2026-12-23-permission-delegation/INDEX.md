# Index — 2026-12-23 permission delegation and DelegateSet

Pinned postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
Every claim in REPORT.md maps to a pinned citation or a harness case.
Literal-table cases are self-consistency guards labelled
documented-only; citations are source truth for those values
(`harness/model.py`, output in `logs/harness.json` / `logs/harness.log`).
DelegateSet.cpp/.h, Transactor.cpp/.h, SetAccount.cpp, SetTrust.cpp,
Payment.cpp, MPTokenIssuanceSet.cpp, Batch.cpp/.h, apply.cpp,
applySteps.cpp, DeleteAccount.cpp = `src/xrpld/app/tx/detail/<name>`;
DelegateUtils.cpp = `src/xrpld/app/misc/detail/DelegateUtils.cpp`;
Permissions.h, Protocol.h, TER.h, TxFlags.h, Fees.h, Indexes.h =
`include/xrpl/protocol/<name>`; Permissions.cpp, Indexes.cpp,
InnerObjectFormats.cpp, TxFormats.cpp = `src/libxrpl/protocol/<name>`;
transactions.macro, permissions.macro, features.macro,
ledger_entries.macro, sfields.macro =
`include/xrpl/protocol/detail/<name>`; TransactionSign.cpp =
`src/xrpld/rpc/detail/TransactionSign.cpp`.

| Claim | Source / case | Label |
|---|---|---|
| DelegateSet type 64, notDelegatable, feature gate, required fields (S1) | transactions.macro:840-847 (transcribed literals) | documented-only |
| Ledger entry ltDELEGATE 0x0083, field optionality (S1) | ledger_entries.macro:482-489; bounds_and_type_constants | documented-only |
| Inner Permission requires sfPermissionValue; field types (S1) | InnerObjectFormats.cpp:158-160; sfields.macro:119,328,335,389,446 | documented-only |
| sfDelegate optional common field on all types (S1) | TxFormats.cpp:32-50 | documented-only |
| Keylet identity (account, authorize), namespace E (S1) | Indexes.cpp:97,472-478; keylet_identity_is_ordered_pair (tuple assumption) | modelled |
| Type-feature temDISABLED before other checks (S1) | Transactor.h:410-435; amendment_gate_and_preflight_order | verified |
| No checkExtraFeatures/getFlagsMask override; universal mask (S1) | DelegateSet.cpp/.h (search); Transactor.h:375-379; Transactor.cpp:302-306; TxFlags.h:60-63 | verified |
| preflight1 ticket gate, sfDelegate temDISABLED/temBAD_SIGNER order (S1) | Transactor.cpp:164-185; amendment_gate_and_preflight_order | verified |
| Preflight bound 10, self, duplicate, order (S2) | DelegateSet.cpp:30-55; Protocol.h:318; delegateset_preflight_bounds_self_dup_order | verified |
| Post-fix delegatable check in preflight, interleaved (S2) | DelegateSet.cpp:41-52; delegateset_preflight_bounds_self_dup_order | modelled |
| Preclaim terNO_ACCOUNT, tecNO_TARGET even when empty (S3) | DelegateSet.cpp:57-65; delegateset_preclaim_order | verified |
| Pre-fix tecNO_PERMISSION in preclaim; post-fix skipped (S3) | DelegateSet.cpp:66-87; unknown_permission_timing_by_fix | verified |
| Update replaces wholesale, no reserve check, owner unchanged (S3) | DelegateSet.cpp:99-110; apply_update_replace_no_reserve_check | verified |
| Create reserve ownerCount+1, exact boundary, tecDIR_FULL (S3) | DelegateSet.cpp:112-137; Fees.h:49-53; apply_create_reserve_and_dir | verified |
| Empty + no entry: reserve check first, then no-op success (S3) | DelegateSet.cpp:112-140; apply_delete_empty_and_noop_quirk | modelled |
| deleteDelegate codes and owner -1 (S3) | DelegateSet.cpp:142-170; apply_delete_empty_and_noop_quirk | verified |
| Lifecycle authorize/update/deauthorize/re-authorize (S3) | DelegateSet.cpp:89-170; lifecycle_authorize_update_deauthorize_reauthorize | modelled |
| Account-deletion cleanup reuses deleteDelegate (S3) | DeleteAccount.cpp:185-195,221-222; delete_account_cleanup_delegate_entry | documented-only |
| No expiry field on entry (S3) | ledger_entries.macro:482-489 | documented-only |
| Permission value = type+1, inverse -1, name resolution (S4) | Permissions.h:96-102; Permissions.cpp:104-118,197-207; permission_id_mapping | verified |
| Granular table 65537-65548 tied types, above uint16 (S4) | permissions.macro:34-68; Permissions.h:32-49; granular_permission_table | documented-only |
| 76 types, 66 delegatable, 10 notDelegatable list (S4) | transactions.macro:46-1150; not_delegatable_table | documented-only |
| Granular always delegatable, no underlying feature check (S4) | Permissions.cpp:168-172; is_delegatable_post_fix | verified |
| Pre-fix unknown/amendment-disabled values grantable (S4) | Permissions.cpp:163-195; DelegateSet.cpp:73-82; is_delegatable_pre_fix | verified |
| Post-fix unknown/amendment-disabled refused (S4) | Permissions.cpp:177-194; is_delegatable_post_fix | verified |
| Generic check: no delegate/entry/exact type+1 (S5) | Transactor.cpp:314-328; DelegateUtils.cpp:25-42; check_permission_generic | verified |
| Granular-only grant fails generic check (S5) | DelegateUtils.cpp:31-41; check_permission_generic | verified |
| Grant-time vs use-time: stored 65/72 satisfies generic check (S5) | DelegateUtils.cpp:34-41 (no delegatable re-test); check_permission_generic | modelled |
| loadGranularPermission filters by tied type (S5) | DelegateUtils.cpp:44-64; load_granular_filter_by_tx_type | verified |
| Preclaim order seq/prior/sign/fee/permission/specific (S5) | applySteps.cpp:192-221; delegated_preclaim_branch_order | modelled |
| Only four checkPermission overrides (S6) | SetAccount.cpp:192; SetTrust.cpp:131; Payment.cpp:254; MPTokenIssuanceSet.cpp:144; Transactor.cpp:315 (search) | documented-only |
| AccountSet granular fields, flag/wallet/minter refusals (S6) | SetAccount.cpp:191-244; accountset_granular_permissions | verified |
| AccountSet unchecked fields sfWalletSize/sfExclusion* pass (S6) | transactions.macro:101-114; SetAccount.cpp:191-244 (search); accountset_granular_permissions | modelled |
| TrustSet tx-level bypass, granular flag/quality/line/limit rules (S6) | SetTrust.cpp:130-191; TxFlags.h:115-125; trustset_granular_permissions | verified |
| Payment mint/burn issuer rules, XRP refusal (S6) | Payment.cpp:253-309; payment_granular_pre_fix, payment_granular_post_fix | verified |
| Payment post-fix SendMax cross-asset refusal; pre-fix MPT tefEXCEPTION (S6) | Payment.cpp:272-308; payment_granular_pre_fix, payment_granular_post_fix | verified |
| MPTokenIssuanceSet lock/unlock granular, no-flag pass (S6) | MPTokenIssuanceSet.cpp:143-178; mpt_issuance_set_granular_permissions | verified |
| Signing identity = delegate, single and multisig routing (S7) | Transactor.cpp:707-784,833-910; signing_identity_single_and_multisig | verified (routing); cryptography documented-only |
| RPC sign verifies delegate account (S7) | TransactionSign.cpp:585-621 | documented-only |
| Fee payer = delegate, checkFee branch order (S7) | Transactor.cpp:379-477; check_fee_delegate_payer | verified |
| Sequence/ticket consumed from sfAccount, fee from delegate (S7) | Transactor.cpp:479-596,670-705,1150-1200; fee_from_delegate_sequence_from_account | verified |
| Batch notDelegatable, inner batch temINVALID, disabled inner types (S8) | transactions.macro:940-943; Batch.cpp:285-300; Batch.h:58-74; batch_inner_delegate_permission_still_checked | verified |
| Inner preflight sfDelegate gate wrapped temINVALID_INNER_BATCH (S8) | Batch.cpp:337-347; Transactor.cpp:174-181; batch_inner_delegate_permission_still_checked | modelled |
| Inner checkSign skipped, fee zero, checkPermission still runs (S8) | Batch.cpp:240-272,327-335; Transactor.cpp:261-263,727-738; apply.cpp:181-217; batch_inner_delegate_permission_still_checked | verified |
| Required batch signers from inner account/counterparty, not delegate (S8) | Batch.cpp:405-497; batch_required_signers_ignore_delegate | modelled |
| Exact result-code values (S9) | TER.h:52-68,87-144,166-188,214-244,281-364 (transcribed literals); exact_result_codes | documented-only |
| Constants digest integrity guard | harness/model.py constants_canonical_sha256_full | documented-only |
| Live amendments, reserves, ledger/RPC state (S10) | no live source in this pack | unproven |
