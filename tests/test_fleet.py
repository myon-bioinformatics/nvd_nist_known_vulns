"""🌐 Repository and CI contracts: vendor lock, parent pins, workflows, vendor evidence, xprobe adapter, Node parity.

Shared checks come from the parent's vendor/fleet_check.py; CI runs pytest once per environment.
The unittest classes also support focused local checks; plain functions need pytest and PyYAML.
"""
from pathlib import Path
import json
import os
import re
import subprocess
import sys
import tomllib
import unittest


from scripts.cli_support import ROOT, cli_args


fleet = cli_args.load_vendored("nvd_nist_known_vulns_fleet_check", ROOT / "vendor/fleet_check.py")

PARENT_WORKFLOW_PIN = "main"  # 🔁 own sources follow main (2026-11-28)
XPROBE = "myon-bioinformatics/xprobe"
# Every locked row's origin; a row from these repositories that is not listed here fails.
SOURCES = {
    "vendor/xprobe_pytest.py": (XPROBE, "scripts/xprobe_pytest.py"),
    "vendor/xprobe-LICENSE": (XPROBE, "LICENSE"),
    "vendor/myon-bioinformatics-LICENSE": (fleet.PARENT, "LICENSE"),
    "vendor/py_launch.cjs": (fleet.PARENT, "tools/py_launch.cjs"),
    "vendor/fleet_check.py": (fleet.PARENT, "tools/fleet_check.py"),
    "AGENTS.md": (fleet.PARENT, "templates/agents/nvd_nist_known_vulns.md"),
    "vendor/cli_args.py": ("myon-bioinformatics/cli_args", "cli_args.py"),
    "vendor/cli_args-LICENSE": ("myon-bioinformatics/cli_args", "LICENSE"),
}
# Node sources and the shared checks stay on accepted upstream commits with exact bytes;
# the xprobe adapter and its licence stay on one commit.
ACCEPTED = {
    "vendor/py_launch.cjs",
    "vendor/fleet_check.py",
    "AGENTS.md",  # 📜 the parent's canonical template
    "vendor/xprobe_pytest.py",
    "vendor/xprobe-LICENSE",
    "vendor/cli_args.py",
    "vendor/cli_args-LICENSE",
}  # 🔁 locked destinations; they follow main
TOOL, ENV_VAR = "nvd_nist_known_vulns.py", "NVD_NIST_KNOWN_VULNS_PYTHON"
CASES = {
    "help": (["--help"], 0),
    "bogus": (["--bogus"], 2),
    "missing-config": (["--config", "no-such-config.ini"], 2),
    "bad-timeout": (["--cpe", "x", "--timeout", "-1"], 2),
}
# In CI job "test" (which provisions Node 26) a missing Node fails here instead of skipping.
needs_node = unittest.skipIf(fleet.node() is None, "Node 26+ not available (set NODE)")


class FleetTests(unittest.TestCase):
    def test_vendor_lock_matches_checked_in_bytes_and_accepted_commits(self):
        self.assertEqual(set(fleet.check_lock(ROOT, sources=SOURCES)), set(SOURCES))
        retired = {"vendor/gh_identity.py", "vendor/gh_identity-LICENSE"}
        lock = json.loads((ROOT / "vendor.lock.json").read_text(encoding="utf-8"))
        self.assertTrue(retired.isdisjoint(row["destination"] for row in lock["files"]))
        self.assertFalse(any((ROOT / path).exists() for path in retired))

    def test_parent_workflow_references_use_reviewed_rollout_commit(self):
        self.assertEqual(set(fleet.parent_refs(ROOT)), {PARENT_WORKFLOW_PIN})
        fleet.check_actions(ROOT)  # every other action: full SHA with its version comment

    def test_project_and_lock_declare_python312_without_runtime_dependencies(self):
        self.assertEqual(fleet.python_floor(ROOT, job="test", workflow="ci.yml")[0], "3.12")  # project and lock agree; CI versions stay at or above the floor
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(project["project"]["dependencies"], [])
        self.assertFalse(project["tool"]["uv"]["package"])

    def test_ci_sets_up_python_and_node_before_tests(self):
        job = fleet.workflow_job(ROOT, "test", node_floor=26, setup="astral-sh/setup-uv@",
                                 inputs=('python-version: "${{ matrix.python-version }}"', "activate-environment: true"))
        self.assertLess(job.index("actions/setup-node@"), job.index("uv run --locked pytest"))
        self.assertNotIn("vendor/gh_identity.py", job)
        self.assertNotIn("node_major=", job)

    def test_benchmark_parity_in_both_interpreter_modes(self):
        reference = "mock.patch.object(g['subprocess'], 'check_output', return_value=open(%r, 'rb').read()).start()\n" % str(ROOT / TOOL)
        wrong = "mock.patch.object(g['nvd'], 'select_cpe_records', return_value=['different']).start()\n"
        for optimized in (False, True):
            for mismatch in (False, True):
                with self.subTest(optimized=optimized, mismatch=mismatch):
                    result = fleet.run_main(ROOT, "scripts/benchmark_cpe_count_index.py",
                                            reference + (wrong if mismatch else ""), optimized=optimized)
                    if mismatch:
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertEqual(result.stdout, "")
                        self.assertIn("result mismatch", result.stderr)
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertTrue(result.stdout.startswith("{"), result.stdout)

    def test_no_per_tool_wrapper_and_readme_documents_the_direct_command(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"node vendor/py_launch.cjs --env-var {ENV_VAR} -- {TOOL}", readme)
        pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
        self.assertEqual(pkg["engines"]["node"], ">=26")

    def test_vendor_evidence_staging_uses_locked_bytes_and_fails_closed(self):
        if not (ROOT / ".vendor-sync-tools/tools/vendor_stage.py").is_file():
            self.skipTest("requires the workflow full-SHA parent checkout")
        commands = fleet.vendor_staging(ROOT)
        self.assertEqual(len(commands), 2)
        self.assertTrue(all("--kind" not in command for command in commands), commands)

    @needs_node
    def test_node_matches_python(self):
        for case, (args, rc) in CASES.items():
            with self.subTest(case):
                via_node, via_python = fleet.node_parity(ROOT, TOOL, ENV_VAR, *args)
                self.assertEqual(via_python[0], rc)
                self.assertEqual(via_node, via_python)

    @needs_node
    def test_vendored_launcher_keeps_its_contract(self):
        fleet.launcher_contract(ROOT, ENV_VAR)


# ── CI workflows (parsed with PyYAML; pytest lane) ────────────────────────────────────────────────


def test_public_vendor_ci_locked_without_repository_writes():
    import yaml
    ci = yaml.load((ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8'), Loader=yaml.BaseLoader)
    jobs = ci['jobs']
    resolve = jobs['resolve-vendor']['steps']
    test = jobs['test']['steps']
    assert not any(s.get('name') == 'Update public vendor files for this run' for s in resolve)
    assert 'inputs' not in ci.get('on', {}).get('workflow_dispatch', {})
    assert set(jobs['test']['needs']) == {'changes', 'resolve-vendor'}
    assert jobs['resolve-vendor']['needs'] == 'changes'
    assert jobs['test']['if'] == "needs.changes.outputs.product_changed == 'true'"
    assert not any('vendor_sync.py promote' in s.get('run', '') for steps in (resolve, test) for s in steps)
    assert not any('vendor_sync.py update' in s.get('run', '') for steps in (resolve, test) for s in steps)
    commands = [s.get('run', '') for s in resolve]
    assert [c for c in commands if 'vendor_sync.py' in c] == [
        'python -S .vendor-sync-tools/tools/vendor_sync.py recreate --manifest vendor.lock.json'
    ]
    download = next(i for i,s in enumerate(test) if s.get('uses', '').startswith('actions/download-artifact@'))
    verify = next(i for i,s in enumerate(test) if s.get('name') == 'Verify resolved vendor snapshot')
    assert test[download]['with']['name'] == 'vendor-snapshot'
    assert download < verify
    assert 'vendor_sync.py check' in test[verify]['run']
    assert test[verify]['id'] == 'vendor_snapshot'
    native = [s for s in test if 'uv run --locked pytest' in s.get('run', '')]
    assert len(native) == 1
    # Missing/unverified vendor inputs and cancellation must stop execution.
    assert native[0]['if'] == "${{ !cancelled() && steps.vendor_snapshot.outcome == 'success' }}"
    assert '-p vendor.xprobe_pytest' in native[0]['run']
    assert '--junitxml=reports/pytest-${{ matrix.python-version }}.xml' in native[0]['run']
    for steps, name in ((resolve, 'Preserve resolved vendor snapshot'), (test, 'Preserve vendor lock used by this run')):
        upload = next(s for s in steps if s.get('name') == name)
        assert upload['if'] == 'always()'
        assert upload['with']['if-no-files-found'] == 'error'
        assert upload['with']['path'].startswith('build/vendor-evidence-')
    pins = [s['with']['ref'] for steps in (resolve, test) for s in steps
            if s.get('with', {}).get('repository') == 'myon-bioinformatics/myon-bioinformatics']
    assert pins == [PARENT_WORKFLOW_PIN] * 2
    # 🔁 own sources follow main: the parent checkout ref is main
    assert ci['permissions'] == {'contents': 'read'}
    for steps in (resolve, test):
        assert all(s['with']['persist-credentials'] == 'false' for s in steps if s.get('uses','').startswith('actions/checkout@'))
    text = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
    assert not any(word in text for word in ('VENDOR_UPDATE_TOKEN', 'VENDOR_UPDATES_ENABLED', 'GH_TOKEN', 'git push', 'git commit', 'gh pr', 'continue-on-error', 'vendor-mode', 'vendor-promotion.json'))
    for job in ('test', 'portability'):
        commands = [step.get('run', '') for step in jobs[job]['steps']]
        assert sum('uv run --locked pytest' in command for command in commands) == 1
        assert not any('-m unittest' in command or '-m py_compile' in command for command in commands)
    assert 'python -m pytest' not in text
    project = (ROOT / 'pyproject.toml').read_text(encoding='utf-8')
    assert 'pythonpath = ["."]' in project


def _assert_sentinel_gate(job):
    # 🐺 Err-o-RoadRunner watches each version's one suite run; 🎭 NagoyAction gates the declared propositions on its observation.
    deps, facts = ".test-deps/sentinel", "reports/sentinel/sentinel-facts.json"
    junit = "reports/pytest-${{ matrix.python-version }}.xml"
    suite = ("uv run --locked pytest tests -p vendor.xprobe_pytest --xprobe-jsonl=reports/pytest-events.jsonl"
             f" --xprobe-repository=myon-bioinformatics/nvd_nist_known_vulns --junitxml={junit}")
    observed = "        if: ${{ !cancelled() && hashFiles('reports/sentinel/sentinel-facts.json') != '' }}"
    steps = job.split("\n      - ")
    run = next(i for i, step in enumerate(steps) if "          " + suite in step.splitlines())
    folded = lambda step: " ".join(line.strip() for line in step.split("        run: >-\n", 1)[1].splitlines() if line.startswith("          "))
    assert folded(steps[run]) == (  # default --exit-mode child: the step's exit code is pytest's
        f"python -S {deps}/erroroadrunner/erroroadrunner.py run --timeout 120 --summary"
        f" --junit {junit} --report-json reports/sentinel/sentinel.json --facts-json {facts}"
        ' --require "finishes=timed_out == false" --require "not_hung=hung == false"'
        f' --expect "keeps_talking=longest_silence_seconds < 60" -- {suite}')
    # 🧩 The parent's shared action fetches the five providers from main, runs role-report and keeps the observation
    # (its contents are pinned by the parent's tests); here: where it is called, with which inputs, under which condition.
    shared = "        uses: myon-bioinformatics/myon-bioinformatics/.github/actions/sentinel@main"
    declared = lambda step: [line for line in step.splitlines() if line.strip() and not line.startswith("      #")]
    fetch = ["name: Fetch the sentinel and its gate providers", shared,
             "        with:", "          stage: fetch", f"          path: {deps}"]
    assert [declared(step) for step in steps[:run] if shared in step] == [fetch]  # once, unconditional, before the wrapped suite
    assert declared(steps[run + 1]) == [  # no continue-on-error: a failed proposition fails the job
        "name: Gate and preserve the suite observation", observed, shared,
        "        with:", "          stage: gate", f"          path: {deps}", "          observation: reports/sentinel",
        "          scope: ${{ github.run_id }}/attempt-${{ github.run_attempt }}/py${{ matrix.python-version }}",
        # Not junit-*: the collector's expected reports and artifact pattern stay exact.
        "          artifact: sentinel-py${{ matrix.python-version }}"]
    assert job.count(shared) == 2 and f"path: {deps}/" not in job  # no provider is fetched beside the shared action
    later = "\n      - ".join(steps[run + 2:])
    assert "name: junit-py${{ matrix.python-version }}\n          path: " + junit in later


def test_suite_runs_under_the_sentinel_and_its_propositions_gate_the_job():
    import pytest

    job = fleet.workflow_job(ROOT, "test", "ci.yml")
    _assert_sentinel_gate(job)
    assert ".test-deps/" in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "timeout-minutes: 30" in job
    assert 'artifact-pattern: "junit-*"' in fleet.workflow_job(ROOT, "failure-identity", "ci.yml")
    gate_if = ("      - name: Gate and preserve the suite observation\n"
               "        if: ${{ !cancelled() && hashFiles('reports/sentinel/sentinel-facts.json') != '' }}")
    fetch = "          stage: fetch\n          path: .test-deps/sentinel\n"
    for old, new in (
            (' --require "not_hung=hung == false"', ""),
            ("run --timeout 120 --summary", "run --timeout 120 --summary --exit-mode signal"),
            (gate_if, gate_if + "\n        continue-on-error: true"),
            (gate_if, gate_if.replace("!cancelled() && ", "")),
            ("observation: reports/sentinel\n", "observation: reports/other\n"),
            ("artifact: sentinel-py${{ matrix.python-version }}", "artifact: junit-sentinel-py${{ matrix.python-version }}"),
            ("/py${{ matrix.python-version }}\n          artifact:", "\n          artifact:"),
            (fetch, "          stage: fetch\n          path: .test-deps/other\n"),
            ("      - name: Fetch the sentinel and its gate providers\n", "      - name: Fetch the sentinel and its gate providers\n        if: runner.os == 'Linux'\n"),
            (fetch, fetch.replace("stage: fetch", "stage: gate")),
            ("--junitxml=reports/pytest-${{ matrix.python-version }}.xml\n", "--junitxml=reports/pytest-${{ matrix.python-version }}.xml || true\n"),
            ("actions/sentinel@main\n        with:\n          stage: gate", "actions/sentinel@v1\n        with:\n          stage: gate"),
            ("actions/sentinel@main\n        with:\n          stage: fetch", "actions/sentinel@v1\n        with:\n          stage: fetch")):
        mutated = job.replace(old, new)
        assert mutated != job, old
        with pytest.raises((AssertionError, StopIteration)):
            _assert_sentinel_gate(mutated)


def test_supported_runtime_versions_keep_existing_os_coverage():
    import yaml
    workflow = yaml.load((ROOT / '.github/workflows/ci.yml').read_text(), Loader=yaml.BaseLoader)
    jobs = workflow['jobs']
    assert jobs['test']['strategy']['matrix']['python-version'] == ['3.12', '3.15']
    runtime = jobs['portability']
    assert runtime['runs-on'] == '${{ matrix.os }}'
    selection = runtime['strategy']['matrix']['os']
    assert selection == (
        "${{ fromJSON(github.event_name == 'schedule' && github.event.schedule == '30 19 * * *' "
        "&& '[\"windows-latest\",\"macos-15-intel\",\"macos-latest\"]' || '[\"windows-latest\"]') }}"
    )
    scheduled_os, push_os = map(json.loads, re.findall(r"'(\[.*?\])'", selection))
    assert scheduled_os == ['windows-latest', 'macos-15-intel', 'macos-latest']
    assert push_os == ['windows-latest']
    report_selection = jobs['failure-identity']['with']['expected-reports']
    assert "needs.portability.result == 'skipped'" in report_selection
    assert "github.event_name == 'schedule' && github.event.schedule == '30 19 * * *'" in report_selection
    skipped, scheduled_reports, push_reports = map(json.loads, re.findall(r"'(\[.*?\])'", report_selection))
    assert skipped == ['junit-py3.12/pytest-3.12.xml', 'junit-py3.15/pytest-3.15.xml']
    for platforms, reports in ((scheduled_os, scheduled_reports), (push_os, push_reports)):
        assert reports == skipped + [f'junit-portability-{os}/portability-{os}.xml' for os in platforms]
    setup, = [step for step in runtime['steps']
              if step.get('uses', '').startswith('astral-sh/setup-uv@')]
    assert setup['with']['python-version'] == '3.15'
    assert setup['with']['activate-environment'] == 'true'
    sync, = [step for step in runtime['steps']
             if step.get('name') == 'Sync locked development environment']
    assert sync['run'] == 'uv sync --locked'
    native, = [step for step in runtime['steps']
               if 'uv run --locked pytest' in step.get('run', '')]
    assert '--python' not in native['run']
    assert runtime['steps'].index(setup) < runtime['steps'].index(sync) < runtime['steps'].index(native)
    assert workflow['permissions'] == {'contents': 'read'}
    assert workflow['on']['schedule'] == [{'cron': '30 19 * * *'}, {'cron': '30 0-18,20-23 * * *'}]
    assert jobs['follow-main']['with']['check'] == 'uv run --locked pytest tests -q'
    assert jobs['follow-main']['if'] == "github.event_name == 'schedule'"


def test_locked_cli_provider_reuses_fleet_module():
    assert Path(cli_args.__file__).resolve() == ROOT / "vendor/cli_args.py"
    assert cli_args.load_vendored("nvd_nist_known_vulns_fleet_check", ROOT / "vendor/fleet_check.py") is fleet


# ── xprobe pytest adapter: native evidence (pytest lane; provenance is in SOURCES/ACCEPTED) ────────────────────


def test_native_failure_evidence(tmp_path):
    suite = tmp_path / 'test_sample.py'
    suite.write_text('''import pytest
def test_failure():
    assert False, "private diagnostic"
@pytest.mark.xfail(reason="private reason")
def test_known_gap():
    assert False
@pytest.mark.xfail(strict=True)
def test_unexpected_pass():
    pass
@pytest.fixture
def resource():
    yield
    raise RuntimeError("private teardown")
def test_cleanup(resource):
    pass
''', encoding='utf-8')
    destination = tmp_path / 'events.jsonl'
    env = dict(os.environ, PYTHONPATH=str(ROOT), PYTEST_DISABLE_PLUGIN_AUTOLOAD='1')
    env.pop('PYTEST_ADDOPTS', None)
    (tmp_path / "conftest.py").write_text(
        "from scripts.cli_support import ROOT, cli_args\n"
        'cli_args.load_vendored("nvd_nist_known_vulns_xprobe_pytest", ROOT / "vendor/xprobe_pytest.py")\n'
        'pytest_plugins = ["nvd_nist_known_vulns_xprobe_pytest"]\n',
        encoding="utf-8")
    result = subprocess.run(
        [sys.executable, '-m', 'pytest', '-c', os.devnull, '--rootdir=' + str(tmp_path),
         '--xprobe-jsonl=' + str(destination), '--xprobe-repository=myon-bioinformatics/nvd_nist_known_vulns',
         str(suite)], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 1, result.stdout + result.stderr
    text = destination.read_text(encoding='utf-8')
    rows = [json.loads(line) for line in text.splitlines()]
    assert rows[0]['value']['schema'] == 'xprobe.pytest.v1'
    assert rows[-1]['value']['exitstatus'] == 1
    assert rows[-1]['value']['complete'] is True
    outcomes = {(r['value'].get('phase'), r['value'].get('outcome')) for r in rows}
    assert {('call', 'failed'), ('call', 'xfail'), ('call', 'xpass_strict'), ('teardown', 'error')} <= outcomes
    assert all(r['context']['commit_sha'] is None for r in rows)
    assert all(r['context']['repository'] == 'myon-bioinformatics/nvd_nist_known_vulns' for r in rows)
    assert 'private' not in text




class PortabilityFailureHandoffTests(unittest.TestCase):
    def test_portability_collector_keeps_real_report_scope(self):
        job = fleet.workflow_job(ROOT, "failure-identity", "ci.yml")
        self.assertIn("needs: [changes, resolve-vendor, test, actionlint, python-result-parity, portability]", job)
        self.assertIn("needs.portability.result == 'skipped'", job)
        self.assertIn("junit-portability-macos-15-intel/portability-macos-15-intel.xml", job)
        self.assertIn("producer-failed: ${{ contains(needs.*.result, 'failure') }}", job)
        self.assertIn("reusable-junit-identity.yml@main", job)
        self.assertIn("contents: read", job)
        self.assertIn("actions: read", job)
        self.assertNotIn(": write", job)
        self.assertIn("junit-portability-windows-latest/portability-windows-latest.xml", job)
        self.assertIn("junit-portability-macos-latest/portability-macos-latest.xml", job)


if __name__ == "__main__":
    unittest.main()


# 🧰 Scripts: 📝 each one describes itself and ⌨️ one that reads sys.argv declares its arguments (argparse /
# cli_args). Read with ast, never run; the portfolio's script catalog reads the same facts.

class ScriptsDescribeThemselves(unittest.TestCase):
    def test_every_script_has_a_description_and_declared_arguments(self):
        fleet.check_scripts(fleet.repo_root(__file__))

    def test_pull_request_ci_stays_quick(self):
        # ⏱ push limited to branches, superseded PR runs cancelled, every job timed (fleet_check.check_ci)
        fleet.check_ci(fleet.repo_root(__file__))

    def test_root_scripts_import_only_the_standard_library(self):
        fleet.check_imports(fleet.repo_root(__file__), "*.py")

    def test_no_top_level_vendor_package_imports(self):
        assert fleet.check_no_vendor_package_imports(ROOT) == []


class SharedFailureHandoffTests(unittest.TestCase):
    def test_all_ci_prerequisites_reach_parent_collector(self):
        with self.subTest(collector="failure-identity"):
            job = fleet.workflow_job(ROOT, "failure-identity", "ci.yml")
            self.assertIn("needs: [changes, resolve-vendor, test, actionlint, python-result-parity, portability]", job)
            self.assertIn("if: ${{ !cancelled() && (needs.changes.outputs.product_changed == 'true' || contains(needs.*.result, 'failure')) }}", job)
            self.assertIn("producer-failed: ${{ contains(needs.*.result, 'failure') }}", job)
            self.assertIn("reusable-junit-identity.yml@main", job)
            self.assertIn("contents: read", job)
            self.assertIn("actions: read", job)
            self.assertNotIn(": write", job)


def test_actionlint_is_consolidated_in_ci():
    lint = fleet.workflow_job(ROOT, "actionlint", "ci.yml")
    assert "needs: changes" in lint
    assert "needs.changes.result != 'success'" in lint
    assert "needs.changes.outputs.workflow_changed != 'false'" in lint
    assert "reusable-actionlint.yml@main" in lint
    assert "enforce-rfp: true" in lint
    assert "contents: read" in lint
    assert ": write" not in lint
    primary = fleet.workflow_job(ROOT, "test", "ci.yml")
    assert 'python-version: ["3.12", "3.15"]' in primary
    collector = fleet.workflow_job(ROOT, "failure-identity", "ci.yml")
    assert "needs.portability.result == 'skipped'" in collector
    assert '["junit-py3.12/pytest-3.12.xml","junit-py3.15/pytest-3.15.xml"]' in collector
    assert '["junit-py3.12/pytest-3.12.xml","junit-py3.15/pytest-3.15.xml","junit-portability-windows-latest/portability-windows-latest.xml","junit-portability-macos-15-intel/portability-macos-15-intel.xml","junit-portability-macos-latest/portability-macos-latest.xml"]' in collector


def test_artwork_provenance_has_one_document():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert not (ROOT / 'docs/brand/README.md').exists()
    for text in (
        'user-supplied project artwork sheet (2026-10-23)',
        '64x64 px',
        '#fafafa',
        'not a redrawn or AI-generated replacement',
        'nvd_nist_known_vulns.icon',
        'nvd_nist_known_vulns.favicon',
        '[docs/brand/manifest.toon](docs/brand/manifest.toon)',
    ):
        assert text in readme
