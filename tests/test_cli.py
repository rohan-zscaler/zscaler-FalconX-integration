"""The command line: `python3 intelbridge [--dry-run]`."""
import importlib.util
import subprocess
import sys

import pytest

import intelbridge as ib
import util.util as util
from conftest import REPO


def bridge_main():
    """intelbridge/__main__.py, imported under another name."""
    spec = importlib.util.spec_from_file_location("bridge_main", REPO / "intelbridge" / "__main__.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_help_works_without_a_config(tmp_path):
    result = subprocess.run([sys.executable, str(REPO / "intelbridge"), "--help"], cwd=tmp_path,
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert "--dry-run" in result.stdout
    assert not (tmp_path / "logs").exists(), "--help starts nothing"


@pytest.mark.parametrize("argv, expect", [([], ("start", False)), (["--dry-run"], ("start", True))])
def test_each_mode_starts_the_bridge_its_way(monkeypatch, argv, expect):
    seen = []

    class Bridge:
        def __init__(self, dry_run=False):
            self.dry_run = dry_run

        def start(self):
            seen.append(("start", self.dry_run))
    monkeypatch.setattr(ib, "IntelBridge", Bridge)
    monkeypatch.setattr(util, "start_log", lambda: None)
    bridge_main().main(argv)
    assert seen == [expect]
