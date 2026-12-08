"""The bridge's own modules are found even when same-named packages are installed.

`python3 intelbridge` puts intelbridge/ first on sys.path and imports `auth`,
`indicators`, `util` and `zscaler` from it. Zscaler's Python SDK installs a
top-level package named `zscaler`; any installed package named like one of
these must not take its place.
"""
import os
import pathlib
import subprocess
import sys

import pytest

from conftest import REPO

PACKAGES = ("auth", "indicators", "util", "zscaler")


@pytest.fixture
def shadowing_packages(tmp_path):
    """A directory of regular packages named like the bridge's, as an installed SDK would be."""
    for name in PACKAGES:
        (tmp_path / name).mkdir()
        (tmp_path / name / "__init__.py").write_text('"""Not the bridge\'s package."""\n')
    return tmp_path


def test_installed_packages_with_the_same_names_do_not_shadow_the_bridges(shadowing_packages, workdir):
    bridge = REPO / "intelbridge"
    script = (
        "import sys\n"
        f"sys.path.insert(0, {str(bridge)!r})   # what `python3 intelbridge` does\n"
        "import auth.auth, indicators.indicators, util.util, zscaler.zscaler\n"
        "for m in (auth.auth, indicators.indicators, util.util, zscaler.zscaler):\n"
        "    print(m.__file__)\n"
    )
    env = {**os.environ, "PYTHONPATH": str(shadowing_packages)}
    result = subprocess.run([sys.executable, "-c", script], cwd=workdir, env=env,
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    files = [pathlib.Path(line) for line in result.stdout.splitlines()]
    assert len(files) == len(PACKAGES)
    assert all(bridge in f.parents for f in files), files
