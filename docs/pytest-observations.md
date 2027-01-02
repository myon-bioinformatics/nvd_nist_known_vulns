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

## Focused standard-library test discovery

Run from this repository root with Python 3.12 or newer. These commands use
Python’s built-in test runner; the listed checks need no third-party Python
package or browser installation. `-S` disables automatic `site` initialization
and its usual site-packages path additions; it is not a complete isolation boundary.

The runtime and uv/pytest development environment share the Python 3.12+ floor
declared in `pyproject.toml`. The runtime remains independent of the development
dependencies. CI runs the full suite once through pytest; these commands are
optional focused checks for local development.

```sh
python -S -m unittest discover -s tests -p test_nvd_nist_known_vulns.py -v
```

The file holds the offline behaviour tests (client and CLI, CPE helpers, query
scope); its plain pytest function is not collected here.

To narrow the first command to a test name, use the built-in `-k` filter
(available since Python 3.7, including all versions supported here):

```sh
python -S -m unittest discover -s tests -p test_nvd_nist_known_vulns.py -v -k test_format_handles_optional_fields_and_cvss30
```

`-s` is the discovery start directory, `-p` matches test filenames, `-k`
filters test names, `-v` prints each executed test, and `-f` stops at the first
failure. Quote filename patterns so the shell does not expand them. Check the
final `Ran N tests` line: zero tests is not a successful verification, even
though unittest can exit 0. `-k` runs selected tests; it is not a list-only mode.

These are focused checks, not the complete project suite. Keep the existing
pytest/CI command for full coverage and native JUnit or fixture support.
Unittest does not collect module-level pytest functions or apply pytest
fixtures, parametrization, markers, conftest hooks or configured pythonpath.
A broad `test*.py` pattern can import pytest-only modules and fail under `-S`.
Do not add an extra CI pass over tests already owned by pytest just to expose
this local command. No custom discovery runner is required.
