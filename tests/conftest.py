import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sovereign.core import Sovereign  # noqa: E402
from sovereign.governor import GovernorSupervisor, RuleGovernor  # noqa: E402
from sovereign.scheduler import WorldScheduler  # noqa: E402
from sovereign.world import LocalBackend  # noqa: E402


def make_platform(tmp_path, governor=None, **kw):
    data = tmp_path / "data"
    backend = LocalBackend(data / "worlds", acknowledge_insecure=True)
    gov = governor if governor is not None else GovernorSupervisor(primary=RuleGovernor())
    kw.setdefault("scheduler", WorldScheduler({"cpu": 64, "ram_gb": 256, "max_worlds": 100}, max_share=1.0, overcommit=1.0))
    return Sovereign(data, backend=backend, governor=gov, **kw)


@pytest.fixture
def platform(tmp_path):
    return make_platform(tmp_path)


@pytest.fixture
def doc_session(platform):
    """A Document Generation World (has python) for an agent."""
    return platform.open_session("agent-1", description="Generate a PDF report with charts from CSV data",
                                 world_profile_hint="document-generation")


@pytest.fixture
def react_session(platform):
    return platform.open_session("agent-1", description="Build a React todo app with a database backend",
                                 world_profile_hint="react-development")
