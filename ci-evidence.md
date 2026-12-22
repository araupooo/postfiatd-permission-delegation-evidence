# Archived CI run evidence

Repository: https://github.com/araupooo/postfiatd-permission-delegation-evidence
Runs at commit ecb7acd; pinned upstream 0085a1ff885d6a446369cf73a4430f75af22be55

## evidence workflow success
- Run 51161714789 https://github.com/araupooo/postfiatd-permission-delegation-evidence/actions/runs/51161714789
- Conclusion SUCCESS, total 29s, verify job 11s
- Steps: checkout, Run harness, Verify upstream pin, Verify manifest,
  Tamper detection, Clean-clone check
- Harness 31/31 overall_pass true, digest
  a4a92a0bb9d0e9879063b1010a399a2ce5d186832af0151b62d94598a5de24b9

## tamper-abort expected failure
- Run 51161929256 https://github.com/araupooo/postfiatd-permission-delegation-evidence/actions/runs/51161929256
- Conclusion FAILURE as expected, total 12s, job 4s
- Annotation: "tamper-abort — Process completed with exit code 1."
- Mutation: printf 'X' >> /tmp/tamper/REPORT.md (one byte, copy only,
  23794 -> 23795 bytes)
- Expected SHA-256 c17c93645024372caaf47645e551400f58a298110b5807ac705b3eadad3440fb
- Altered SHA-256 b14c19cc38ce10092503e680610ddce5d45da73637125dd226d3c0d8e6086bc9
- Detecting command sha256sum -c MANIFEST.sha256, output:
  REPORT.md: FAILED (other 6 files OK)
  sha256sum: WARNING: 1 computed checksum did NOT match
  exit 1
- Workflow: .github/workflows/tamper-abort.yml lines 9-15

Manifest ordering: ci.yml harness writes only harness-output.json at
root, no regeneration of logs/manifest; Verify manifest step follows.
