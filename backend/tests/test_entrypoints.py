import subprocess
import sys
from collections.abc import Callable, Sequence

import pytest

from app import __version__
from app.capture.__main__ import main as capture_main
from app.worker.__main__ import main as worker_main


@pytest.mark.parametrize("module", ["app.capture", "app.worker"])
def test_module_prints_version(module: str) -> None:
    result = subprocess.run(  # noqa: S603 - comando fijo, sin entrada externa
        [sys.executable, "-m", module, "--version"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )

    assert result.returncode == 0
    assert __version__ in result.stdout


@pytest.mark.parametrize("main", [capture_main, worker_main])
def test_main_without_args_exits_cleanly(main: Callable[[Sequence[str] | None], int]) -> None:
    assert main([]) == 0
