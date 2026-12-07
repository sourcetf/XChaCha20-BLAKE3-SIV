# Upstream sync candidate: BLAKE3 1.8.7 -> 1.8.9

This branch **imports upstream unpatched**. The local fork's fixes are not applied;
that is the comparison target, not a merge candidate.

| View | File |
| --- | --- |
| our current fork vs pristine old upstream | `upstream-sync/local-patches.diff` |
| pristine old upstream vs new upstream | `upstream-sync/upstream-changes.diff` |
| our current fork vs new upstream | `upstream-sync/combined.diff` |

Local patch diff touches 38 file(s); upstream changes touch
19 file(s). Check each local patch in
`upstream-sync/PATCHES.local.md` against `upstream-changes.diff`: if upstream now
contains the same correction, retire the local patch; if not, port it onto this tree.
Do not merge this branch until that pass is done, and do not let its CI result stand in
for the patched tree's tests.
