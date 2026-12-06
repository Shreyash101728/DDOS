import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.config import Settings  # noqa: E402
from core.runtime import Runtime, reset_runtime  # noqa: E402


def make_rt(tmp_path, rules_dir=None) -> Runtime:
    s = Settings.from_env(backend="fake", state_dir=tmp_path / "state", log_dir=tmp_path / "logs",
                          **({"rules_dir": rules_dir} if rules_dir else {}))
    return reset_runtime(settings=s)


@pytest.fixture
def rt(tmp_path):
    r = make_rt(tmp_path)
    yield r
    if r.tx._timer:
        r.tx._timer.cancel()


@pytest.fixture
def S(rt):
    return rt.services


@pytest.fixture
def fake(rt):
    return rt.backend


@pytest.fixture
def rules_copy(tmp_path):
    d = tmp_path / "rules"
    shutil.copytree(ROOT / "rules", d)
    return d
