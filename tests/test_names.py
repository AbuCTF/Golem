from __future__ import annotations

import pytest

from golem.errors import GolemError
from golem.evidence import EvidenceStore
from golem.experiments import ExperimentStore
from golem.names import validate_session_name
from golem.research import ResearchGraph


@pytest.mark.parametrize("name", ["target", "target-01", "a.b_c", "7-device"])
def test_session_names_accept_safe_identifiers(name):
    assert validate_session_name(name) == name


@pytest.mark.parametrize(
    "name", ["", ".", "..", "../escape", "/tmp/escape", "a/b", "a\\b", "x" * 65]
)
def test_session_names_reject_path_escape(name):
    with pytest.raises(GolemError) as failure:
        validate_session_name(name)
    assert failure.value.code == "session_name_invalid"


@pytest.mark.parametrize("store", [EvidenceStore, ExperimentStore, ResearchGraph])
def test_durable_stores_validate_before_creating_directories(tmp_path, store):
    with pytest.raises(GolemError):
        store("../escape", base_dir=tmp_path)
    assert not (tmp_path.parent / "escape").exists()
