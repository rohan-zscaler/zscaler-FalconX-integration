"""The command line: `python3 intelbridge [--dry-run | --preflight]`."""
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
    assert "--dry-run" in result.stdout and "--preflight" in result.stdout
    assert not (tmp_path / "logs").exists(), "--help starts nothing"


def test_dry_run_and_preflight_cannot_be_combined(capsys):
    with pytest.raises(SystemExit) as exit_info:
        bridge_main().parse_args(["--dry-run", "--preflight"])
    assert exit_info.value.code == 2


@pytest.mark.parametrize("argv, expect", [([], ("start", False)), (["--dry-run"], ("start", True)),
                                          (["--preflight"], ("preflight", False))])
def test_each_mode_starts_the_bridge_its_way(monkeypatch, argv, expect):
    seen = []

    class Bridge:
        def __init__(self, dry_run=False):
            self.dry_run = dry_run

        def start(self):
            seen.append(("start", self.dry_run))

        def preflight(self):
            seen.append(("preflight", self.dry_run))
            return 0
    monkeypatch.setattr(ib, "IntelBridge", Bridge)
    monkeypatch.setattr(util, "start_log", lambda: None)
    main = bridge_main().main
    if expect[0] == "preflight":
        with pytest.raises(SystemExit) as exit_info:
            main(argv)
        assert exit_info.value.code == 0
    else:
        main(argv)
    assert seen == [expect]
