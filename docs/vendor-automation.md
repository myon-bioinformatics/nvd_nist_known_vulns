# Public vendor placement and CI verification

The checked-in `vendor.lock.json` records each allowlisted source and LICENSE
file with its upstream commit, Git blob and SHA-256. Checked-in copies support
offline local tests; application runtime dependencies are unchanged. Git
attributes retain upstream bytes on Windows and Unix.

CI resolves the allowlist once in a `resolve-vendor` job. That job uploads the
lock plus exact vendor bytes as `vendor-snapshot`; every Linux `test` job (each
Python version) downloads that same snapshot, verifies it offline, then tests
it. Upstream changes during the matrix cannot select different source commits.
The `Locked development` OS jobs (`portability`) do not wait for
`resolve-vendor` or download the snapshot: they test the checked-in vendor
copies of the same commit without Node, so the Node parity tests skip there. A
failure seen only in those jobs is therefore about the OS or the checked-in
bytes, not about the snapshot.

CI uses the shared stdlib tool from the parent repository's main branch.
The `recreate` command checks the baseline copies, fetches every locked
destination into empty staging, verifies the fetched bytes, then places them
over the checkout copies. The resulting snapshot is recorded in a separate
Actions artifact used by that run, including when tests fail. Source commits
and byte digests remain fixed by the lock. Automatic upstream
`promote` / `update` jobs are not part of this repository's CI.

There is no manual step required for normal push/PR CI. An ALM agent can use the
same commands after checking out the pinned shared tool in `.vendor-sync-tools`:

```sh
git clone https://github.com/myon-bioinformatics/myon-bioinformatics.git .vendor-sync-tools
git -C .vendor-sync-tools checkout --detach a449d116ce24b321e23ed0f27a36e032278c6d1d
python -S .vendor-sync-tools/tools/vendor_sync.py recreate --manifest vendor.lock.json
uv run --locked pytest tests
```

Offline local pytest continues to use checked-in copies and does not initiate
downloads.

Public source and metadata downloads are anonymous. API 403/429 uses a
temporary public Git snapshot with credential helpers disabled; it retains the
resolved SHA when available. Failure of both paths stays nonzero. No dedicated token, secret,
enable variable, scheduled PR creator, commit, push or automatic merge remains
in this vendor path. Both CI checkouts disable persisted Git credentials.
Changes exist only in the disposable run checkout and are not written back to
main. Existing test failures retain their exit status and evidence. Download,
hash-verification or unrecoverable fetch failures fail CI; they never silently
fall back to old files. Existing JUnit/native artifact handling and runtime
policies are unchanged.


## Lock-derived evidence staging

Vendor artifact membership is derived exclusively by the parent
`vendor_stage.py`, checked out together with `vendor_sync.py`. Workflow uploads point to its
generated directory; adding a locked source or LICENSE needs no upload path-list
edit. Artifact names and repository-relative paths inside each artifact are
preserved. `vendor-evidence.json` is additional metadata with byte hashes and
separate locked/candidate, runtime receipt, and legacy projection
classifications.

Staging runs even after a failed test, verifies every locked byte, and fails
nonzero on missing or modified members. It does not certify tests or promotion.
Locked runs exclude promotion receipts. Legacy projection formats, when
present, remain consumer-owned outputs of the lock. Exact source pins,
LICENSEs, test-only dependencies and Pages/MCP/runtime behavior are unchanged.
Central topology intent is owned by the parent's `vendor-consumers.json`;
recommended baselines belong to `vendor-catalog.json`; this consumer's lock
remains the authority for adopted bytes.


## Shared Node launcher

`vendor/py_launch.cjs` comes from the parent commit recorded in `vendor.lock.json`,
with exact upstream bytes and matching Git blob/SHA-256. The lock records the
adopted revision for each destination.

The entry's `noSite: true` applies to interpreter discovery and execution. The
shared launcher's separate opt-in `isolated` flag also applies to discovery;
it remains off for this entry. POSIX signal forwarding stays active after a
child acknowledges SIGINT, so another SIGINT and then SIGTERM still reach it.
Signal termination preserves exit 2 and text/JSON diagnostics. The Node >=26
minimum and Node 26 CI configuration are unchanged.
