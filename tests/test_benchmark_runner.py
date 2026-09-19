from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest

from golem.benchmark.runner import (
    AdapterDescriptor,
    AdapterRegistry,
    BenchmarkRunBinding,
    BenchmarkRunner,
    MAX_FIXTURE_ARTIFACT_BYTES,
    fixture_bundle_sha256,
)
from golem.benchmark.provenance import ReplayReceipt, ReplayStepReceipt
from golem.benchmark.schema import BenchmarkScenario
from golem.errors import GolemError


def _scenario(bundle: Path, *, capabilities=None, operations=20, evidence_bytes=1024):
    artifact = bundle / "fixture" / "sample.apk"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_bytes(b"offline apk fixture")
    data = {
        "schema_version": 1,
        "id": "runner-offline-v1",
        "revision": 1,
        "track": "harness_coverage",
        "title": "Offline runner contract",
        "description": "Exercises a registered inert adapter against a pinned fixture.",
        "fixture": {
            "id": "runner-fixture",
            "bundle_id": "runner-bundle-v1",
            "bundle_sha256": "0" * 64,
            "package": "com.example.fixture",
            "artifacts": [{
                "id": "fixture-apk",
                "kind": "apk",
                "path": "fixture/sample.apk",
                "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
            }],
        },
        "environment": {
            "network": "offline",
            "api_level": 35,
            "abi": "x86_64",
            "device_profile": "pixel-7",
            "locale": "en-US",
            "clean_snapshot": True,
            "loopback_only": True,
        },
        "budgets": {
            "wall_seconds": 30,
            "max_operations": operations,
            "max_evidence_bytes": evidence_bytes,
        },
        "capabilities": capabilities or [
            {"name": "static_analysis", "adapter": "jadx", "required": True}
        ],
    }
    provisional = BenchmarkScenario.from_dict(data)
    data["fixture"]["bundle_sha256"] = fixture_bundle_sha256(provisional)
    return BenchmarkScenario.from_dict(data)


def _binding(scenario: BenchmarkScenario, adapters=("jadx",)):
    return BenchmarkRunBinding.from_dict({
        "schema_version": 1,
        "scenario_id": scenario.id,
        "scenario_sha256": scenario.scenario_hash,
        "bundle_id": scenario.fixture.bundle_id,
        "bundle_sha256": scenario.fixture.bundle_sha256,
        "expires_at": int(time.time()) + 3600,
        "allowed_adapters": list(adapters),
        "acknowledge_trusted_adapter_execution": True,
    })


class _Adapter:
    def __init__(self, calls, *, payload=b"analysis", delay=0):
        self.calls = calls
        self.payload = payload
        self.delay = delay

    async def run(self, request, context):
        self.calls.append(request.capability)
        assert request.fixture_package == "com.example.fixture"
        assert request.fixture_artifact_ids == ("fixture-apk",)
        assert request.fixture_artifacts[0].kind == "apk"
        assert len(request.fixture_artifacts[0].sha256) == 64
        if self.delay:
            await asyncio.sleep(self.delay)
        fixture = context.read_fixture("fixture-apk", max_bytes=1024)
        evidence_id = context.emit_artifact("analysis", self.payload, {"fixture_bytes": len(fixture)})
        return {"status": "covered", "facts": ["fixture was parsed"], "artifact_ids": [evidence_id]}


def _registry(calls, *, payload=b"analysis", delay=0):
    registry = AdapterRegistry()
    registry.register(
        AdapterDescriptor("jadx", frozenset({"static_analysis"})),
        lambda: _Adapter(calls, payload=payload, delay=delay),
    )
    registry.freeze()
    return registry


@pytest.mark.asyncio
async def test_runner_executes_closed_adapter_and_collects_bound_submission(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    calls = []
    runner = BenchmarkRunner(tmp_path / "runs", _registry(calls))
    prepared = runner.prepare(
        scenario, bundle_root=bundle, binding=_binding(scenario), run_id="run-one"
    )
    summary = await runner.execute(prepared)

    assert calls == ["static_analysis"]
    assert summary["status"] == "completed"
    assert summary["verdict"] is None
    assert summary["coverage"][0]["status"] == "covered"
    assert len(summary["run_sha256"]) == 64
    assert runner.status("run-one")["terminal"] is True
    assert runner.verify("run-one") == summary
    assert summary["observations"][0]["facts"] == ["fixture was parsed"]

    submission = {
        "schema_version": 1,
        "scenario_id": scenario.id,
        "scenario_hash": scenario.scenario_hash,
        "track": scenario.track,
        "producer": "runner-test",
        "artifacts": summary["artifacts"],
        "coverage": summary["coverage"],
        "claims": [],
        "chains": [],
    }
    collected = runner.collect("run-one", submission)
    assert collected["run_sha256"] == summary["run_sha256"]
    assert collected["verdict"] is None


@pytest.mark.asyncio
async def test_optional_missing_adapter_is_unavailable_but_required_fails_preflight(tmp_path):
    bundle = tmp_path / "bundle"
    optional = _scenario(bundle, capabilities=[
        {"name": "native_analysis", "adapter": "readelf", "required": False}
    ])
    registry = AdapterRegistry()
    runner = BenchmarkRunner(tmp_path / "runs", registry)
    prepared = runner.prepare(
        optional, bundle_root=bundle, binding=_binding(optional, ()), run_id="optional"
    )
    result = await runner.execute(prepared)
    assert result["coverage"] == [{
        "capability": "native_analysis", "adapter": None,
        "status": "unavailable", "artifact_refs": [],
    }]

    required_data = optional.to_dict()
    required_data["capabilities"][0]["required"] = True
    required = BenchmarkScenario.from_dict(required_data)
    with pytest.raises(GolemError) as failure:
        runner.prepare(
            required, bundle_root=bundle, binding=_binding(required, ()), run_id="required"
        )
    assert failure.value.code == "benchmark_adapter_unavailable"


def test_registry_rejects_duplicate_non_inert_and_late_registration():
    registry = AdapterRegistry()
    registry.register(AdapterDescriptor("jadx", frozenset({"static_analysis"})), lambda: object())
    with pytest.raises(GolemError):
        registry.register(AdapterDescriptor("jadx", frozenset({"static_analysis"})), lambda: object())
    with pytest.raises(GolemError):
        AdapterDescriptor("adb", frozenset({"runtime_monitoring"}), execution_class="device").validated()
    with pytest.raises(GolemError):
        AdapterDescriptor("adb", frozenset({"runtime_monitoring"}), effects=frozenset({"socket"})).validated()
    registry.freeze()
    with pytest.raises(GolemError):
        registry.register(AdapterDescriptor("adb", frozenset({"runtime_monitoring"})), lambda: object())


def test_run_and_fixture_bindings_fail_closed(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    runner = BenchmarkRunner(tmp_path / "runs", _registry([]))
    wrong = _binding(scenario).to_dict()
    wrong["scenario_sha256"] = "f" * 64
    with pytest.raises(GolemError) as failure:
        runner.prepare(scenario, bundle_root=bundle, binding=wrong)
    assert failure.value.code == "benchmark_binding_mismatch"

    (bundle / "fixture" / "sample.apk").write_bytes(b"changed")
    with pytest.raises(GolemError) as failure:
        runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    assert failure.value.code == "benchmark_fixture_invalid"


def test_fixture_symlink_and_traversal_are_rejected(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    original = bundle / "fixture" / "sample.apk"
    outside = tmp_path / "outside.apk"
    outside.write_bytes(original.read_bytes())
    original.unlink()
    original.symlink_to(outside)
    runner = BenchmarkRunner(tmp_path / "runs", _registry([]))
    with pytest.raises(GolemError):
        runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))


@pytest.mark.asyncio
async def test_post_preflight_fixture_tampering_is_detected(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    calls = []
    runner = BenchmarkRunner(tmp_path / "runs", _registry(calls))
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    (bundle / "fixture" / "sample.apk").write_bytes(b"changed after prepare")
    with pytest.raises(GolemError) as failure:
        await runner.execute(prepared)
    assert failure.value.code == "benchmark_fixture_invalid"
    assert calls == []


def test_fixture_size_is_rejected_before_hashing(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    artifact_path = bundle / "fixture" / "sample.apk"
    with artifact_path.open("r+b") as stream:
        stream.truncate(MAX_FIXTURE_ARTIFACT_BYTES + 1)
    artifact = replace(scenario.fixture.artifacts[0], sha256="0" * 64)
    fixture = replace(
        scenario.fixture,
        artifacts=(artifact,),
        bundle_sha256="0" * 64,
    )
    provisional = replace(scenario, fixture=fixture)
    scenario = replace(
        provisional,
        fixture=replace(fixture, bundle_sha256=fixture_bundle_sha256(provisional)),
    )
    runner = BenchmarkRunner(tmp_path / "runs", _registry([]))
    with pytest.raises(GolemError) as failure:
        runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    assert failure.value.code == "benchmark_fixture_invalid"


@pytest.mark.asyncio
async def test_operation_and_evidence_budgets_stop_without_later_adapters(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle, operations=2)
    calls = []
    runner = BenchmarkRunner(tmp_path / "runs-a", _registry(calls))
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    with pytest.raises(GolemError) as failure:
        await runner.execute(prepared)
    assert failure.value.code == "benchmark_budget_exceeded"
    assert runner.status(prepared.run_id)["status"] == "budget_exceeded"

    bundle_b = tmp_path / "bundle-b"
    scenario_b = _scenario(bundle_b, evidence_bytes=2)
    runner_b = BenchmarkRunner(tmp_path / "runs-b", _registry([]))
    prepared_b = runner_b.prepare(
        scenario_b, bundle_root=bundle_b, binding=_binding(scenario_b)
    )
    with pytest.raises(GolemError) as failure:
        await runner_b.execute(prepared_b)
    assert failure.value.code == "benchmark_budget_exceeded"
    assert list((prepared_b.run_dir / "evidence").glob("*.bin")) == []

    bundle_c = tmp_path / "bundle-c"
    metadata_size = len(b'{"fixture_bytes":19}\n')
    scenario_c = _scenario(
        bundle_c, operations=3, evidence_bytes=len(b"analysis") + metadata_size
    )
    runner_c = BenchmarkRunner(tmp_path / "runs-c", _registry([]))
    prepared_c = runner_c.prepare(
        scenario_c, bundle_root=bundle_c, binding=_binding(scenario_c)
    )
    exact = await runner_c.execute(prepared_c)
    assert exact["budget_usage"] == {
        "operations": 3,
        "evidence_bytes": len(b"analysis") + metadata_size,
    }


@pytest.mark.asyncio
async def test_runner_artifact_limits_match_collectable_submission_limits(tmp_path):
    capabilities = [
        {"name": name, "adapter": "jadx", "required": True}
        for name in (
            "static_analysis",
            "manifest_analysis",
            "native_analysis",
            "evidence_capture",
        )
    ]
    bundle = tmp_path / "bundle"
    scenario = _scenario(
        bundle, capabilities=capabilities, operations=1000, evidence_bytes=4096
    )

    class EmitsMany:
        async def run(self, request, context):
            ids = [
                context.emit_artifact("evidence", b"x", {"index": index})
                for index in range(32)
            ]
            return {"status": "covered", "facts": [], "artifact_ids": ids}

    registry = AdapterRegistry()
    registry.register(
        AdapterDescriptor("jadx", frozenset(item["name"] for item in capabilities)),
        EmitsMany,
    )
    runner = BenchmarkRunner(tmp_path / "runs", registry)
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    summary = await runner.execute(prepared)
    assert len(summary["artifacts"]) == 128
    submission = {
        "schema_version": 1,
        "scenario_id": scenario.id,
        "scenario_hash": scenario.scenario_hash,
        "track": scenario.track,
        "producer": "limit-test",
        "artifacts": summary["artifacts"],
        "coverage": summary["coverage"],
        "claims": [],
        "chains": [],
    }
    runner.collect(prepared.run_id, submission)

    too_many_capabilities = capabilities + [
        {"name": "acquisition", "adapter": "jadx", "required": True}
    ]
    scenario_b = _scenario(
        tmp_path / "bundle-b",
        capabilities=too_many_capabilities,
        operations=1000,
        evidence_bytes=4096,
    )

    class EmitsTo129:
        async def run(self, request, context):
            count = 32 if request.capability != "acquisition" else 1
            ids = [
                context.emit_artifact("evidence", b"x", {"index": index})
                for index in range(count)
            ]
            return {"status": "covered", "facts": [], "artifact_ids": ids}

    registry_b = AdapterRegistry()
    registry_b.register(
        AdapterDescriptor(
            "jadx", frozenset(item["name"] for item in too_many_capabilities)
        ),
        EmitsTo129,
    )
    runner_b = BenchmarkRunner(tmp_path / "runs-b", registry_b)
    prepared_b = runner_b.prepare(
        scenario_b, bundle_root=tmp_path / "bundle-b", binding=_binding(scenario_b)
    )
    with pytest.raises(GolemError) as failure:
        await runner_b.execute(prepared_b)
    assert failure.value.code == "benchmark_budget_exceeded"
    assert runner_b.verify(prepared_b.run_id)["status"] == "budget_exceeded"


@pytest.mark.asyncio
async def test_aggregate_observation_bound_finishes_as_verifiable_failure(tmp_path):
    capabilities = [
        {"name": name, "adapter": "jadx", "required": True}
        for name in ("static_analysis", "manifest_analysis", "native_analysis")
    ]
    bundle = tmp_path / "bundle"
    scenario = _scenario(
        bundle, capabilities=capabilities, operations=100, evidence_bytes=1024
    )

    class LargeObservation:
        async def run(self, request, context):
            evidence_id = context.emit_artifact("log", b"x", {"capability": request.capability})
            return {
                "status": "covered",
                "facts": ["x" * 4096] * 256,
                "artifact_ids": [evidence_id],
            }

    registry = AdapterRegistry()
    registry.register(
        AdapterDescriptor("jadx", frozenset(item["name"] for item in capabilities)),
        LargeObservation,
    )
    runner = BenchmarkRunner(tmp_path / "runs", registry)
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    with pytest.raises(GolemError) as failure:
        await runner.execute(prepared)
    assert failure.value.code == "benchmark_budget_exceeded"
    assert runner.verify(prepared.run_id)["status"] == "budget_exceeded"


@pytest.mark.asyncio
async def test_adapter_exception_is_sanitized_and_truth_sentinel_is_not_persisted(tmp_path):
    sentinel = "PRIVATE_TRUTH_SENTINEL"
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)

    class Bad:
        async def run(self, request, context):
            raise RuntimeError(sentinel)

    registry = AdapterRegistry()
    registry.register(AdapterDescriptor("jadx", frozenset({"static_analysis"})), Bad)
    runner = BenchmarkRunner(tmp_path / "runs", registry)
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    with pytest.raises(GolemError) as failure:
        await runner.execute(prepared)
    assert failure.value.code == "benchmark_adapter_failed"
    assert sentinel not in str(failure.value.to_dict())
    assert sentinel not in "".join(
        path.read_text(errors="ignore") for path in prepared.run_dir.rglob("*") if path.is_file()
    )


@pytest.mark.asyncio
async def test_structured_adapter_exception_is_also_sanitized(tmp_path):
    sentinel = "PRIVATE_TRUTH_SENTINEL"
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)

    class Bad:
        async def run(self, request, context):
            raise GolemError("adapter_private_failure", sentinel, context={"secret": sentinel})

    registry = AdapterRegistry()
    registry.register(AdapterDescriptor("jadx", frozenset({"static_analysis"})), Bad)
    runner = BenchmarkRunner(tmp_path / "runs", registry)
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    with pytest.raises(GolemError) as failure:
        await runner.execute(prepared)
    assert failure.value.code == "benchmark_adapter_failed"
    assert sentinel not in str(failure.value.to_dict())
    assert sentinel not in "".join(
        path.read_text(errors="ignore") for path in prepared.run_dir.rglob("*") if path.is_file()
    )


@pytest.mark.asyncio
async def test_output_cannot_smuggle_claims_or_scores(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)

    class BadOutput:
        async def run(self, request, context):
            return {"status": "covered", "facts": [], "artifact_ids": [], "score": 100}

    registry = AdapterRegistry()
    registry.register(AdapterDescriptor("jadx", frozenset({"static_analysis"})), BadOutput)
    runner = BenchmarkRunner(tmp_path / "runs", registry)
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    with pytest.raises(GolemError) as failure:
        await runner.execute(prepared)
    assert failure.value.code == "benchmark_adapter_output_invalid"


@pytest.mark.asyncio
async def test_partial_artifact_is_manifested_when_adapter_fails(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)

    class EmitsThenFails:
        async def run(self, request, context):
            context.emit_artifact("log", b"partial evidence", {"phase": "before-failure"})
            raise RuntimeError("private adapter detail")

    registry = AdapterRegistry()
    registry.register(AdapterDescriptor("jadx", frozenset({"static_analysis"})), EmitsThenFails)
    runner = BenchmarkRunner(tmp_path / "runs", registry)
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))

    with pytest.raises(GolemError) as failure:
        await runner.execute(prepared)
    assert failure.value.code == "benchmark_adapter_failed"
    summary = runner.verify(prepared.run_id)
    assert summary["status"] == "failed"
    assert [item["id"] for item in summary["artifacts"]] == ["static_analysis-0001"]
    receipt = json.loads((prepared.run_dir / "replay-receipt.json").read_text())
    assert receipt["steps"][0]["status"] == "failed"
    assert receipt["steps"][0]["evidence"][0]["evidence_id"] == "static_analysis-0001"


@pytest.mark.asyncio
async def test_partial_artifact_is_manifested_under_repeated_cancellation(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    emitted = asyncio.Event()

    class EmitsThenWaits:
        async def run(self, request, context):
            context.emit_artifact("log", b"cancel evidence", {"phase": "waiting"})
            emitted.set()
            await asyncio.sleep(10)

    registry = AdapterRegistry()
    registry.register(AdapterDescriptor("jadx", frozenset({"static_analysis"})), EmitsThenWaits)
    runner = BenchmarkRunner(tmp_path / "runs", registry)
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    original_finalize = runner._finalize_terminal

    async def slow_finalize(*args, **kwargs):
        await asyncio.sleep(0.02)
        return await original_finalize(*args, **kwargs)

    runner._finalize_terminal = slow_finalize
    task = asyncio.create_task(runner.execute(prepared))
    await emitted.wait()
    task.cancel()
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    summary = runner.verify(prepared.run_id)
    assert summary["status"] == "cancelled"
    assert [item["id"] for item in summary["artifacts"]] == ["static_analysis-0001"]


@pytest.mark.asyncio
async def test_run_binding_expiry_is_enforced_inside_adapter_context(tmp_path, monkeypatch):
    from golem.benchmark import runner as runner_module

    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    binding_data = _binding(scenario).to_dict()
    now = int(time.time())
    binding_data["expires_at"] = now + 10
    clock = [float(now)]

    class ExpiresDuringRun:
        async def run(self, request, context):
            clock[0] += 20
            context.checkpoint()

    registry = AdapterRegistry()
    registry.register(
        AdapterDescriptor("jadx", frozenset({"static_analysis"})), ExpiresDuringRun
    )
    runner = BenchmarkRunner(tmp_path / "runs", registry)
    prepared = runner.prepare(
        scenario, bundle_root=bundle, binding=BenchmarkRunBinding.from_dict(binding_data)
    )
    monkeypatch.setattr(runner_module.time, "time", lambda: clock[0])

    with pytest.raises(GolemError) as failure:
        await runner.execute(prepared)
    assert failure.value.code == "benchmark_binding_expired"
    assert runner.verify(prepared.run_id)["error_code"] == "benchmark_binding_expired"


@pytest.mark.asyncio
async def test_run_binding_expiry_during_fixture_hash_is_classified(tmp_path, monkeypatch):
    from golem.benchmark import runner as runner_module

    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    now = int(time.time())
    binding_data = _binding(scenario).to_dict()
    binding_data["expires_at"] = now + 10
    runner = BenchmarkRunner(tmp_path / "runs", _registry([]))
    prepared = runner.prepare(
        scenario, bundle_root=bundle, binding=BenchmarkRunBinding.from_dict(binding_data)
    )
    clock = [float(now)]

    def expires(*args, **kwargs):
        clock[0] += 20
        raise GolemError("artifact_hash_timeout", "expired")

    monkeypatch.setattr(runner_module, "hash_artifact", expires)
    monkeypatch.setattr(runner_module.time, "time", lambda: clock[0])
    with pytest.raises(GolemError) as failure:
        await runner.execute(prepared)
    assert failure.value.code == "benchmark_binding_expired"
    assert runner.verify(prepared.run_id)["error_code"] == "benchmark_binding_expired"


@pytest.mark.asyncio
async def test_cancelling_fixture_hash_signals_worker(tmp_path, monkeypatch):
    from golem.benchmark import runner as runner_module

    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    runner = BenchmarkRunner(tmp_path / "runs", _registry([]))
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    started = threading.Event()
    stopped = threading.Event()

    def waits_for_cancel(*args, cancel_event=None, **kwargs):
        started.set()
        assert cancel_event is not None
        cancel_event.wait(2)
        stopped.set()
        raise GolemError("artifact_hash_cancelled", "cancelled")

    monkeypatch.setattr(runner_module, "hash_artifact", waits_for_cancel)
    task = asyncio.create_task(runner.execute(prepared))
    while not started.is_set():
        await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert stopped.wait(1)
    assert runner.verify(prepared.run_id)["status"] == "cancelled"


@pytest.mark.asyncio
async def test_concurrent_execute_claims_prepared_run_once(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    calls = []
    runner = BenchmarkRunner(tmp_path / "runs", _registry(calls, delay=0.01))
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))

    results = await asyncio.gather(
        runner.execute(prepared), runner.execute(prepared), return_exceptions=True
    )
    completed = [item for item in results if isinstance(item, dict)]
    rejected = [item for item in results if isinstance(item, GolemError)]
    assert len(completed) == 1
    assert len(rejected) == 1
    assert rejected[0].code == "benchmark_run_immutable"
    assert calls == ["static_analysis"]


@pytest.mark.asyncio
async def test_forged_prepared_plan_cannot_replace_registry_factory(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    trusted_calls = []
    unregistered_calls = []
    runner = BenchmarkRunner(tmp_path / "runs", _registry(trusted_calls))
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))

    class Unregistered:
        async def run(self, request, context):
            unregistered_calls.append(request.capability)
            raise AssertionError("must never run")

    forged_step = replace(prepared.plan[0], factory=Unregistered)
    forged = replace(prepared, plan=(forged_step,))
    summary = await runner.execute(forged)

    assert summary["status"] == "completed"
    assert trusted_calls == ["static_analysis"]
    assert unregistered_calls == []


@pytest.mark.asyncio
async def test_cancellation_finalizes_once_and_reconcile_marks_stale_runs(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    calls = []
    runner = BenchmarkRunner(tmp_path / "runs", _registry(calls, delay=10))
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    task = asyncio.create_task(runner.execute(prepared))
    while not calls:
        await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert runner.status(prepared.run_id)["status"] == "cancelled"
    assert runner.summary(prepared.run_id)["status"] == "cancelled"
    with pytest.raises(GolemError):
        await runner.execute(prepared)

    other = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    runner._transition(other, "running")
    assert runner.reconcile_interrupted(stale_after_seconds=0) == [other.run_id]
    assert runner.status(other.run_id)["status"] == "interrupted"
    with pytest.raises(GolemError) as failure:
        runner.summary(other.run_id)
    assert failure.value.code == "benchmark_run_incomplete"


def test_collected_submission_is_immutable(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle, capabilities=[
        {"name": "native_analysis", "adapter": "readelf", "required": False}
    ])
    runner = BenchmarkRunner(tmp_path / "runs", AdapterRegistry())
    prepared = runner.prepare(
        scenario, bundle_root=bundle, binding=_binding(scenario, ()), run_id="collect"
    )
    asyncio.run(runner.execute(prepared))
    summary = runner.summary("collect")
    submission = {
        "schema_version": 1, "scenario_id": scenario.id, "scenario_hash": scenario.scenario_hash,
        "track": scenario.track, "producer": "first", "artifacts": [],
        "coverage": summary["coverage"], "claims": [], "chains": [],
    }
    collected = runner.collect("collect", submission)
    assert runner.verify_collection("collect", collected) == collected
    forged_collection = copy.deepcopy(collected)
    forged_collection["submission"]["producer"] = "forged"
    with pytest.raises(GolemError) as failure:
        runner.verify_collection("collect", forged_collection)
    assert failure.value.code == "benchmark_binding_mismatch"
    persisted = prepared.run_dir / "submission.json"
    persisted.write_text(json.dumps(forged_collection))
    with pytest.raises(GolemError) as failure:
        runner.verify_collection("collect", collected)
    assert failure.value.code == "benchmark_binding_mismatch"
    persisted.write_text(json.dumps(collected))
    changed = copy.deepcopy(submission)
    changed["producer"] = "second"
    with pytest.raises(GolemError) as failure:
        runner.collect("collect", changed)
    assert failure.value.code == "benchmark_run_immutable"


@pytest.mark.asyncio
async def test_run_digest_is_deterministic_and_terminal_tampering_is_detected(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    binding = _binding(scenario)
    first = BenchmarkRunner(tmp_path / "runs-a", _registry([]))
    second = BenchmarkRunner(tmp_path / "runs-b", _registry([]))
    first_run = first.prepare(
        scenario, bundle_root=bundle, binding=binding, run_id="first"
    )
    second_run = second.prepare(
        scenario, bundle_root=bundle, binding=binding, run_id="second"
    )
    first_summary = await first.execute(first_run)
    second_summary = await second.execute(second_run)
    assert first_summary["run_sha256"] == second_summary["run_sha256"]

    summary_path = first_run.run_dir / "summary.json"
    changed = json.loads(summary_path.read_text())
    changed["budget_usage"]["operations"] += 1
    summary_path.write_text(json.dumps(changed))
    with pytest.raises(GolemError) as failure:
        first.verify("first")
    assert failure.value.code == "benchmark_run_tampered"


@pytest.mark.asyncio
async def test_plan_event_and_unbound_evidence_tampering_are_detected(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    runner = BenchmarkRunner(tmp_path / "runs-a", _registry([]))
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    await runner.execute(prepared)

    plan_path = prepared.run_dir / "plan.json"
    plan = json.loads(plan_path.read_text())
    plan[0]["required"] = False
    plan_path.write_text(json.dumps(plan))
    with pytest.raises(GolemError, match="plan digest"):
        runner.verify(prepared.run_id)

    runner_b = BenchmarkRunner(tmp_path / "runs-b", _registry([]))
    prepared_b = runner_b.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    await runner_b.execute(prepared_b)
    (prepared_b.run_dir / "evidence" / "unbound.bin").write_bytes(b"not in manifest")
    with pytest.raises(GolemError, match="unbound files"):
        runner_b.verify(prepared_b.run_id)


@pytest.mark.asyncio
async def test_replay_steps_cannot_be_replaced_independently(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    runner = BenchmarkRunner(tmp_path / "runs", _registry([]))
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    await runner.execute(prepared)

    receipt_path = prepared.run_dir / "replay-receipt.json"
    receipt_data = json.loads(receipt_path.read_text())
    step_data = receipt_data["steps"][0]
    step_data["status"] = "failed"
    step_data["output_sha256"] = None
    substituted = ReplayReceipt.create(
        scenario_sha256=receipt_data["scenario_sha256"],
        run_sha256=receipt_data["run_sha256"],
        steps=[ReplayStepReceipt.from_dict(step_data)],
    )
    receipt_path.write_text(json.dumps(substituted.to_dict()))
    summary_path = prepared.run_dir / "summary.json"
    summary = json.loads(summary_path.read_text())
    summary["receipt_sha256"] = substituted.receipt_sha256
    summary_path.write_text(json.dumps(summary))

    with pytest.raises(GolemError, match="step history"):
        runner.verify(prepared.run_id)


@pytest.mark.asyncio
async def test_live_run_is_not_reconciled_as_interrupted(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    calls = []
    runner = BenchmarkRunner(tmp_path / "runs", _registry(calls, delay=10))
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    task = asyncio.create_task(runner.execute(prepared))
    while not calls:
        await asyncio.sleep(0)
    assert runner.reconcile_interrupted(stale_after_seconds=0) == []
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert runner.verify(prepared.run_id)["status"] == "cancelled"


@pytest.mark.asyncio
async def test_adapter_context_is_closed_after_return(tmp_path):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    contexts = []

    class RetainsContext:
        async def run(self, request, context):
            contexts.append(context)
            evidence_id = context.emit_artifact("analysis", b"done", {"phase": "run"})
            return {"status": "covered", "facts": [], "artifact_ids": [evidence_id]}

    registry = AdapterRegistry()
    registry.register(AdapterDescriptor("jadx", frozenset({"static_analysis"})), RetainsContext)
    runner = BenchmarkRunner(tmp_path / "runs", registry)
    prepared = runner.prepare(scenario, bundle_root=bundle, binding=_binding(scenario))
    await runner.execute(prepared)

    with pytest.raises(GolemError) as failure:
        contexts[0].emit_artifact("log", b"late", {})
    assert failure.value.code == "benchmark_context_closed"
    assert runner.verify(prepared.run_id)["status"] == "completed"


@pytest.mark.parametrize(
    "run_id",
    ["a/b", "../escape", "CON", "con.txt", "name:stream", "name.", "x" * 65],
)
def test_run_ids_are_portable_and_confined(tmp_path, run_id):
    bundle = tmp_path / "bundle"
    scenario = _scenario(bundle)
    runner = BenchmarkRunner(tmp_path / "runs", _registry([]))
    with pytest.raises(GolemError) as failure:
        runner.prepare(
            scenario, bundle_root=bundle, binding=_binding(scenario), run_id=run_id
        )
    assert failure.value.code == "benchmark_runner_invalid"
