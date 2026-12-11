"""Pytest fixtures isolating tests from ambient host environment."""

from __future__ import annotations

from collections.abc import Iterator
import os
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolate_ogk_environment(tmp_path: Path) -> Iterator[None]:
    """Clear ambient OGK_* env vars and isolate PROGRAMDATA per test."""
    with pytest.MonkeyPatch.context() as mp:
        keys = (
            "OGK_SERVER_URL",
            *(k for k in os.environ if k.startswith("OGK_")),
        )
        for key in keys:
            mp.delenv(key, raising=False)
        mp.setenv("PROGRAMDATA", str(tmp_path / "programdata"))
        yield
