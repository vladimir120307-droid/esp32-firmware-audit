import subprocess
import sys

import pytest


@pytest.fixture(scope="session")
def espressif(tmp_path_factory):
    """Runs one of Espressif's own tools and returns what it prints."""
    folder = tmp_path_factory.mktemp("espressif")

    def run(tool: str, *command) -> str:
        done = subprocess.run([sys.executable, "-m", tool, *map(str, command)], capture_output=True, text=True, cwd=folder)
        assert done.returncode == 0, done.stdout + done.stderr
        return done.stdout

    return run
