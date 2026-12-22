# Postfiatd permission delegation and DelegateSet evidence pack

DelegateSet (authorize/deauthorize semantics, permission list bounds
and values, granular permissions, duplicate/unknown handling,
self-delegation, reserve/owner-count, delegate entry lifecycle),
delegated transaction authorization (delegatable types, permission ID
mapping, account/delegate matching, signing, fee/sequence payer),
multisig and batch inner interactions, amendment gating, and exact
result codes and branch order, at a pinned commit.
Evidence: `evidence/2026-12-23-permission-delegation/` (REPORT.md,
INDEX.md, harness/model.py, scripts/verify-upstream-pin.sh,
unedited logs, MANIFEST.sha256, local-copy transcript; the genuine
clean-clone check runs in CI, not in that transcript). CI:
harness, upstream pin, manifest, tamper detection, clean clone;
separate tamper-abort expected-failure workflow. The archived CI
run evidence file (run IDs, conclusions, key step output) will be
added at the repository root after the CI runs complete; it is not
part of this initial pack.
