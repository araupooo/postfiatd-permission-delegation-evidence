#!/usr/bin/env bash
# Fetch postfiatd at the pinned commit, verify HEAD, and grep anchor
# symbols as spot checks. The greps below are anchors only: they do
# not verify every line cited in REPORT.md.
set -euo pipefail
PIN=0085a1ff885d6a446369cf73a4430f75af22be55
WORK="$(mktemp -d)"
echo "+ git init $WORK && cd $WORK"
git init -q "$WORK" && cd "$WORK"
echo "+ git remote add origin https://github.com/postfiatorg/postfiatd.git"
git remote add origin https://github.com/postfiatorg/postfiatd.git
echo "+ git fetch --depth 1 origin $PIN"
git fetch -q --depth 1 origin "$PIN"
echo "+ git checkout FETCH_HEAD"
git checkout -q FETCH_HEAD
echo "+ git rev-parse HEAD"
HEAD_SHA="$(git rev-parse HEAD)"
echo "$HEAD_SHA"
test "$HEAD_SHA" = "$PIN"
echo "PIN VERIFIED: HEAD == $PIN"
echo "+ grep -n permissionMaxSize include/xrpl/protocol/Protocol.h"
grep -n "permissionMaxSize" include/xrpl/protocol/Protocol.h
echo "+ grep -n featurePermissionDelegation include/xrpl/protocol/detail/transactions.macro"
grep -n "featurePermissionDelegation" include/xrpl/protocol/detail/transactions.macro
echo "+ grep -n ttDELEGATE_SET include/xrpl/protocol/detail/transactions.macro"
grep -n "ttDELEGATE_SET" include/xrpl/protocol/detail/transactions.macro
echo "+ grep -n ltDELEGATE include/xrpl/protocol/detail/ledger_entries.macro"
grep -n "ltDELEGATE" include/xrpl/protocol/detail/ledger_entries.macro
echo "+ grep -n DelegateSet::preflight src/xrpld/app/tx/detail/DelegateSet.cpp"
grep -n "DelegateSet::preflight" src/xrpld/app/tx/detail/DelegateSet.cpp
echo "+ grep -n DelegateSet::preclaim src/xrpld/app/tx/detail/DelegateSet.cpp"
grep -n "DelegateSet::preclaim" src/xrpld/app/tx/detail/DelegateSet.cpp
echo "+ grep -n DelegateSet::doApply src/xrpld/app/tx/detail/DelegateSet.cpp"
grep -n "DelegateSet::doApply" src/xrpld/app/tx/detail/DelegateSet.cpp
echo "+ grep -n isDelegatable src/libxrpl/protocol/Permissions.cpp"
grep -n "isDelegatable" src/libxrpl/protocol/Permissions.cpp
echo "+ grep -n TrustlineAuthorize include/xrpl/protocol/detail/permissions.macro"
grep -n "TrustlineAuthorize" include/xrpl/protocol/detail/permissions.macro
echo "+ grep -n checkTxPermission src/xrpld/app/misc/detail/DelegateUtils.cpp"
grep -n "checkTxPermission" src/xrpld/app/misc/detail/DelegateUtils.cpp
echo "+ grep -n tecNO_DELEGATE_PERMISSION include/xrpl/protocol/TER.h"
grep -n "tecNO_DELEGATE_PERMISSION" include/xrpl/protocol/TER.h
echo "+ grep -n fixDelegateV1_1 src/xrpld/app/tx/detail/DelegateSet.cpp"
grep -n "fixDelegateV1_1" src/xrpld/app/tx/detail/DelegateSet.cpp
echo "+ grep -n sfDelegate src/xrpld/app/tx/detail/Transactor.cpp"
grep -n "sfDelegate" src/xrpld/app/tx/detail/Transactor.cpp
echo "UPSTREAM PIN CHECK PASS"
