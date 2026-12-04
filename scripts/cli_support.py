"""Load the locked CLI provider once for checkout tests, without changing sys.path."""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_name = "nvd_nist_known_vulns_cli_args"
_source = (ROOT / "vendor/cli_args.py").resolve(strict=True)
if _name not in sys.modules:
    _spec = importlib.util.spec_from_file_location(_name, _source)
    cli_args = importlib.util.module_from_spec(_spec)
    sys.modules[_name] = cli_args
    try:
        _spec.loader.exec_module(cli_args)
    except BaseException:
        sys.modules.pop(_name, None)
        raise
cli_args = sys.modules[_name]
if Path(cli_args.__file__).resolve() != _source:
    raise ImportError("cli_args already loaded from a different source")
