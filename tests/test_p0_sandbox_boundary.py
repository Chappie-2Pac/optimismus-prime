from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess

import pytest

from modules.p0_dispatch.runtime import P0DispatchError, ProcessExecutor


@pytest.mark.skipif(os.geteuid() == 0, reason="P0 workers must run unprivileged")
@pytest.mark.skipif(shutil.which("bwrap") is None, reason="bubblewrap is not installed")
def test_os_boundary_hides_host_home_runtime_and_network(tmp_path: Path) -> None:
    home = Path.home()
    command = [
        str(shutil.which("bwrap")),
        "--new-session",
        "--unshare-net",
        "--ro-bind", "/", "/",
        "--tmpfs", str(home.parent),
        "--dir", str(home),
        "--tmpfs", "/run",
        "--proc", "/proc",
        "--dev", "/dev",
        "--setenv", "HOME", str(home),
        "--",
        "python3",
        "-c",
        (
            "import os, socket; "
            "print('home_secret=' + str(os.path.exists(os.path.join(os.environ['HOME'], '.ssh')))); "
            "print('runtime_socket=' + str(os.path.exists('/run/user/%s/bus' % os.getuid()))); "
            "s=socket.socket(); s.settimeout(.2); connected=True; "
            "\ntry: s.connect(('127.0.0.1', 9))\nexcept OSError: connected=False; "
            "print('network=' + str(connected))"
        ),
    ]
    result = subprocess.run(command, cwd=tmp_path, text=True, capture_output=True, check=False)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "home_secret=False",
        "runtime_socket=False",
        "network=False",
    ]


@pytest.mark.skipif(os.geteuid() == 0, reason="P0 workers must run unprivileged")
def test_unsandboxed_process_executor_is_not_admissible(tmp_path: Path) -> None:
    with pytest.raises(P0DispatchError) as caught:
        ProcessExecutor(
            worker_script=tmp_path / "worker.py",
            sandbox=tmp_path / "sandbox",
            ack_path=tmp_path / "sandbox" / "ack.json",
            ack_timeout=1,
            hold_seconds=1,
            use_bwrap=False,
        )
    assert caught.value.code == "sandbox_required"
