# Focused standard-library test discovery

Run from this repository root with Python 3.11 or newer. These commands use
Python’s built-in test runner; the listed checks need no third-party Python
package or browser installation. `-S` disables automatic `site` initialization
and its usual site-packages path additions; it is not a complete isolation boundary.

The runtime and uv/pytest development environment share the Python 3.11+ floor
declared in `pyproject.toml`. The runtime remains independent of the development
dependencies. The validation below covers CPython 3.13.18, not every supported
Python version.

```sh
python -S -m unittest discover -s tests -p test_nvd_nist_known_vulns.py -v
```

Validated on Linux / CPython 3.13.18: **64 tests, exit 0** (2026-11-15). The file holds every
offline behaviour test (client and CLI, CPE helpers, query scope); its one plain pytest function is
not collected here.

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
CI uses only the existing JSONL/exit-code case as its separate stdlib smoke:

```sh
python -S -m unittest tests.test_nvd_nist_known_vulns.NvdClientTests.test_main_jsonl_and_exit_code -v
```

The explicit test name fails if the test is removed or renamed. Pytest retains
all other regressions and the native evidence. Do not add another full CI pass
just to expose the local discovery command. No custom discovery runner is required.
