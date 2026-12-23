# Native pytest evidence

CI writes `reports/pytest-events.jsonl` through the shared xprobe pytest adapter
and preserves it with the JUnit report, including when tests fail. Linux test
matrix jobs use the adapter; portability jobs preserve JUnit. Each job runs the
suite once. The application runtime remains stdlib-only.

For local runs, choose a fresh destination (existing evidence is never overwritten):

```sh
uv run --locked pytest -p vendor.xprobe_pytest --xprobe-jsonl=reports/local-001.jsonl --xprobe-repository=myon-bioinformatics/nvd_nist_known_vulns
```

The vendored adapter is byte-for-byte from `scripts/xprobe_pytest.py` at the
xprobe commit recorded in `vendor.lock.json`.
Its license lives alongside it in `vendor/`; `vendor.lock.json` records the source
commit and SHA-256/Git blob hashes for both files. See
[vendor automation](vendor-automation.md) for placement checks and update PRs.

Records distinguish setup/call/teardown and collection, with native failure,
error, skip, xfail, xpass and strict XPASS outcomes. Records describe phases,
not one final result per test. A finish record's `complete` means no observations
were dropped; it does not mean tests passed. Missing finish means partial evidence.
The pytest exit status is preserved. Serial pytest only; xdist is not supported.

🐺 In the Linux test matrix the suite runs under Err-o-RoadRunner's sentinel (`erroroadrunner.py run --timeout 120`):
a hang is stopped at 120 s instead of the 30-minute job limit, with what it was waiting on kept, and the exit status
stays pytest's. 🎭 The next step gates the declared propositions (`finishes`, `not_hung`; `keeps_talking` is reported
only) with NagoyAction's `role-report`, judged by PythDRagoras. Facts and the role report are the `sentinel-py<version>`
artifact; a null fact means unknown, not passed. The providers are fetched and the gate and artifact are run by the
parent's shared action `myon-bioinformatics/myon-bioinformatics/.github/actions/sentinel@main` (`stage: fetch` / `gate`).

Repository identity is explicit. Commit SHA stays null until supplied from the
canonical metadata producer; GitHub's environment SHA is not substituted.
Tracebacks, captured output, marker reasons and parameter labels are omitted.
Test names remain visible, and node hashes are not encryption. Reports are
14-day Actions artifacts, not published Pages content.

## Explore downloaded reports

Using an xprobe checkout at the adapter's locked commit (replace paths with your locations):

```sh
python /path/to/xprobe/xprobe.py --search '"outcome": "xfail"' --root /path/to/downloaded-reports --include '*.jsonl'
python /path/to/xprobe/xprobe.py --search '"phase": "teardown"' --root /path/to/downloaded-reports --include '*.jsonl'
```

For structured use, load the JSONL with `xprobe.corpus_from_json(text, jsonl=True)`.
Keep downloaded artifacts in separate job directories so identical filenames
do not overwrite each other. Run IDs distinguish observations across jobs.

Reproduction inputs and chat-text references must be explicit, reviewed records
linked by `origin_id`; this adapter does not infer causes or ingest chat history.
