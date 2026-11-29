from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from golem import config, static
from golem.errors import CommandError
from golem.runner import CommandResult
from golem.static import APKAnalysis


def _timeout_error(stderr: str = "") -> CommandError:
    return CommandError(
        "command_timeout", "command exceeded its timeout",
        command=["tool"], returncode=None, stderr=stderr,
    )


# ── timeout resolution ──

def test_resolve_stage_timeout_precedence_and_scaling(monkeypatch):
    monkeypatch.delenv("GOLEM_TIMEOUT_APKTOOL", raising=False)
    monkeypatch.delenv("GOLEM_TIMEOUT_SCALE", raising=False)

    floor, per_mb, _ = config.STAGE_TIMEOUT_DEFAULTS["apktool"]
    # Scales with input size.
    assert config.resolve_stage_timeout("apktool", 0) == pytest.approx(floor)
    assert config.resolve_stage_timeout("apktool", 100) == pytest.approx(floor + per_mb * 100)
    # Global scale multiplies the scaled default.
    assert config.resolve_stage_timeout("apktool", 100, scale=2) == pytest.approx((floor + per_mb * 100) * 2)
    # An explicit override wins over everything.
    assert config.resolve_stage_timeout("apktool", 100, override=42) == 42
    # An env override wins over the scaled default but not an explicit override.
    monkeypatch.setenv("GOLEM_TIMEOUT_APKTOOL", "1234")
    assert config.resolve_stage_timeout("apktool", 100) == 1234
    assert config.resolve_stage_timeout("apktool", 100, override=42) == 42


# ── apktool ──

def test_apktool_stage_records_timeout_without_raising(tmp_path, monkeypatch):
    monkeypatch.setattr(static, "_cmd_exists", lambda name: True)

    async def fake(name, command, **kwargs):
        raise _timeout_error("apktool: I/O on resources")

    monkeypatch.setattr(static, "_run_with_progress", fake)
    analysis = APKAnalysis(apk_path=str(tmp_path / "base.apk"))

    asyncio.run(static._run_apktool(tmp_path / "base.apk", tmp_path, analysis, timeout=5))

    stage = analysis.stages[-1]
    assert stage["name"] == "apktool"
    assert stage["status"] == "failed"
    assert stage["error"] == "timeout"
    assert stage["timeout_seconds"] == 5
    assert "resources" in stage["stderr_tail"]


# ── jadx resume / partial retention ──

def test_jadx_timeout_retains_partial_source_and_marks_reusable(tmp_path, monkeypatch):
    monkeypatch.setattr(static, "_cmd_exists", lambda name: True)

    async def fake(name, command, **kwargs):
        jadx_dir = tmp_path / "jadx"
        jadx_dir.mkdir(parents=True, exist_ok=True)
        (jadx_dir / "A.java").write_text("class A {}")
        raise _timeout_error()

    monkeypatch.setattr(static, "_run_with_progress", fake)
    analysis = APKAnalysis(apk_path=str(tmp_path / "base.apk"))

    asyncio.run(static._run_jadx([tmp_path / "base.apk"], tmp_path, analysis, timeout=5))

    stage = analysis.stages[-1]
    assert stage["status"] == "warnings"
    assert stage["partial"] is True
    assert analysis.source_dir == tmp_path / "jadx"
    assert (tmp_path / "jadx" / ".golem-complete").read_text().strip() == "partial"


def test_jadx_timeout_without_output_is_a_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(static, "_cmd_exists", lambda name: True)

    async def fake(name, command, **kwargs):
        raise _timeout_error()

    monkeypatch.setattr(static, "_run_with_progress", fake)
    analysis = APKAnalysis(apk_path=str(tmp_path / "base.apk"))

    asyncio.run(static._run_jadx([tmp_path / "base.apk"], tmp_path, analysis, timeout=5))

    stage = analysis.stages[-1]
    assert stage["status"] == "failed"
    assert stage["error"] == "timeout"
    assert stage["partial"] is False
    assert not (tmp_path / "jadx" / ".golem-complete").exists()


def test_jadx_resumes_unmarked_partial_output(tmp_path, monkeypatch):
    jadx_dir = tmp_path / "jadx"
    jadx_dir.mkdir()
    (jadx_dir / "A.java").write_text("class A {}")
    monkeypatch.setattr(static, "_cmd_exists", lambda name: True)

    async def fake(name, command, **kwargs):
        raise AssertionError("jadx must not re-run when reusable partial output exists")

    monkeypatch.setattr(static, "_run_with_progress", fake)
    analysis = APKAnalysis(apk_path=str(tmp_path / "base.apk"))

    asyncio.run(static._run_jadx([tmp_path / "base.apk"], tmp_path, analysis, timeout=5))

    stage = analysis.stages[-1]
    assert stage["status"] == "warnings"
    assert stage["cached"] is True
    assert analysis.source_dir == jadx_dir
    assert (jadx_dir / ".golem-complete").exists()


# ── apkid error surfacing ──

def test_apkid_surfaces_yara_timeout_behind_zero_exit(tmp_path, monkeypatch):
    monkeypatch.setattr(static, "_cmd_exists", lambda name: True)

    async def fake_run(command, **kwargs):
        return CommandResult(
            command=command, returncode=0, stdout='{"files": []}',
            stderr="yara.TimeoutError: scanning timed out\nTraceback (most recent call last):\n ...",
        )

    monkeypatch.setattr(static, "run", fake_run)
    analysis = APKAnalysis(apk_path=str(tmp_path / "base.apk"))

    asyncio.run(static._run_apkid(tmp_path / "base.apk", analysis, timeout=5))

    stage = analysis.stages[-1]
    assert stage["status"] == "warnings"
    assert stage["scan_errors"]
    assert analysis.packer_info == {"files": []}


def test_apkid_timeout_is_reported_as_failed(tmp_path, monkeypatch):
    monkeypatch.setattr(static, "_cmd_exists", lambda name: True)

    async def fake_run(command, **kwargs):
        raise _timeout_error("yara stall")

    monkeypatch.setattr(static, "run", fake_run)
    analysis = APKAnalysis(apk_path=str(tmp_path / "base.apk"))

    asyncio.run(static._run_apkid(tmp_path / "base.apk", analysis, timeout=5))

    stage = analysis.stages[-1]
    assert stage["status"] == "failed"
    assert stage["error"] == "timeout"


# ── analysis-level health ──

def test_stage_health_and_summary_reflect_failures():
    analysis = APKAnalysis(apk_path="base.apk")
    analysis.stages = [
        {"name": "apktool", "status": "ok"},
        {"name": "jadx", "status": "warnings"},
        {"name": "apkid", "status": "failed", "error": "timeout"},
    ]
    assert analysis.has_stage_failures() is True
    assert analysis.stage_health() == "failed"
    summary = analysis.summary()
    assert "apkid (timeout)" in summary


# ── top-level stage independence ──

def test_analyze_apks_isolates_a_failing_stage(tmp_path, monkeypatch):
    base = tmp_path / "base.apk"
    base.write_bytes(b"PK\x03\x04base")
    split = tmp_path / "split.apk"
    split.write_bytes(b"PK\x03\x04split")

    async def apktool_times_out(apks, out, analysis, *, timeout=None):
        raise _timeout_error("apktool killed")

    async def jadx_ok(apks, out, analysis, *, timeout=None):
        analysis.stages.append({"name": "jadx", "status": "ok"})

    async def apkid_ok(apk, analysis, *, timeout=None):
        analysis.stages.append({"name": "apkid", "status": "ok"})

    async def noop(*args, **kwargs):
        return None

    monkeypatch.setattr(static, "_run_apktool_set", apktool_times_out)
    monkeypatch.setattr(static, "_run_jadx", jadx_ok)
    monkeypatch.setattr(static, "_run_apkid", apkid_ok)
    monkeypatch.setattr(static, "_run_hermes", noop)
    monkeypatch.setattr(static, "_analyze_native_libs", noop)
    monkeypatch.setattr(static, "_scan_sources", noop)
    monkeypatch.setattr(static, "_write_review_guide", lambda path, analysis: None)
    monkeypatch.setattr(
        "golem.acquire.inspect_apk",
        lambda path: SimpleNamespace(
            package_name="com.x", version_name="1.0", min_sdk=26, target_sdk=34,
        ),
    )
    monkeypatch.setattr("golem.ipc_plan.build_static_ipc_probe_plan", lambda analysis: {})
    monkeypatch.setattr(
        "golem.coverage.build_static_coverage",
        lambda apks, out, analysis: (out / "coverage.sqlite", {"items": 0, "gaps": 0}),
    )

    analysis = asyncio.run(static.analyze_apks([str(base), str(split)], output_dir=str(tmp_path / "out")))

    by_name = {stage["name"]: stage for stage in analysis.stages}
    # The failing apktool stage is recorded but did not cancel its healthy siblings.
    assert by_name["apktool"]["status"] == "failed"
    assert by_name["apktool"]["error"] == "timeout"
    assert by_name["jadx"]["status"] == "ok"
    assert by_name["apkid"]["status"] == "ok"
    assert analysis.has_stage_failures() is True
