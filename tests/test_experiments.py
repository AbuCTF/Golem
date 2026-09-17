from __future__ import annotations

import pytest

from golem.errors import GolemError
from golem.experiments import ExperimentStore


def test_experiment_lifecycle_is_persistent(tmp_path):
    store = ExperimentStore("target", base_dir=tmp_path)
    experiment = store.start(
        "exported downloader",
        "an untrusted app can write a marker inside the target UID",
        scope="local emulator",
    )
    store.record(experiment.id, "precondition", "marker does not exist")
    store.record(
        experiment.id, "action", "invoke exported service", evidence_ids=["shell_0001"]
    )
    store.record(experiment.id, "observation", "marker exists as target UID")
    store.finish(experiment.id, "proven", "arbitrary private-path write reproduced")

    reloaded = ExperimentStore("target", base_dir=tmp_path).get(experiment.id)
    assert reloaded.status == "proven"
    assert [event.kind for event in reloaded.events] == [
        "precondition",
        "action",
        "observation",
    ]


def test_closed_experiment_cannot_be_mutated(tmp_path):
    store = ExperimentStore("target", base_dir=tmp_path)
    experiment = store.start("candidate", "input reaches sink")
    store.finish(experiment.id, "rejected", "sink was unreachable")
    with pytest.raises(GolemError) as failure:
        store.record(experiment.id, "note", "late mutation")
    assert failure.value.code == "experiment_closed"


def test_concurrent_experiment_stores_preserve_both_workers(tmp_path):
    first = ExperimentStore("target", base_dir=tmp_path)
    second = ExperimentStore("target", base_dir=tmp_path)

    experiment_a = first.start("worker a", "first hypothesis")
    experiment_b = second.start("worker b", "second hypothesis")

    reloaded = ExperimentStore("target", base_dir=tmp_path)
    assert {item.id for item in reloaded.list()} == {
        experiment_a.id,
        experiment_b.id,
    }


def test_experiment_snapshot_is_stable_and_changes_with_ledger(tmp_path):
    store = ExperimentStore("target", base_dir=tmp_path)
    experiment = store.start("candidate", "typed input reaches marker")
    before = store.export_snapshot()
    assert before == store.export_snapshot()
    assert len(before["sha256"]) == 64

    store.record(experiment.id, "observation", "marker unchanged")
    after = store.export_snapshot()
    assert after["sha256"] != before["sha256"]
