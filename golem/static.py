"""Static analysis pipeline for base and split APK sets.

The output is an attack-surface inventory, not a vulnerability verdict. Every
review signal retains a source location so an agent can verify it instead of
turning pattern matches into unsupported findings.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import shutil
import time
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from golem import config
from golem.errors import CommandError, GolemError
from golem.runner import executable, run, run_bounded

_MIB = 1024 * 1024


def _total_input_mb(apks: list[Path]) -> float:
    total = 0
    for path in apks:
        try:
            total += path.stat().st_size
        except OSError:
            continue
    return total / _MIB


def _resolve_timeouts(
    apks: list[Path],
    *,
    overrides: dict[str, float] | None = None,
    scale: float | None = None,
) -> dict[str, float]:
    """Resolve every static stage's effective timeout from input size, env, and overrides."""
    overrides = overrides or {}
    input_mb = _total_input_mb(apks)
    return {
        stage: config.resolve_stage_timeout(
            stage, input_mb, override=overrides.get(stage), scale=scale,
        )
        for stage in config.STAGE_TIMEOUT_DEFAULTS
    }


def _record_stage_exception(analysis: "APKAnalysis", name: str, exc: BaseException) -> None:
    """Record an unexpected stage exception without letting it cancel its siblings."""
    code = exc.code if isinstance(exc, GolemError) else type(exc).__name__
    log.warning("static stage %s failed: %s", name, code)
    analysis.stages.append({
        "name": name,
        "status": "failed",
        "error": "timeout" if code == "command_timeout" else code,
        "message": str(exc)[:500],
    })

log = logging.getLogger(__name__)


@dataclass
class APKAnalysis:
    apk_path: str
    apk_paths: list[str] = field(default_factory=list)
    report_schema_version: int = field(default=2, init=False)
    package_name: str | None = None
    version: str | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    permissions: list[str] = field(default_factory=list)
    activities: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    receivers: list[str] = field(default_factory=list)
    providers: list[str] = field(default_factory=list)
    exported_components: list[dict] = field(default_factory=list)
    declared_permissions: list[dict] = field(default_factory=list)
    ipc_probe_plan: dict = field(default_factory=dict)
    deep_links: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    secrets: list[dict] = field(default_factory=list)
    webview_bridges: list[str] = field(default_factory=list)
    native_libs: list[str] = field(default_factory=list)
    native_analysis: list[dict] = field(default_factory=list)
    chain_hypotheses: list[dict] = field(default_factory=list)
    sdk_packages: list[str] = field(default_factory=list)
    application_flags: dict = field(default_factory=dict)
    review_signals: list[dict] = field(default_factory=list)
    stages: list[dict] = field(default_factory=list)
    source_files_scanned: int = 0
    coverage_path: str | None = None
    coverage_summary: dict = field(default_factory=dict)
    report_path: str | None = None
    packer_info: dict | None = None
    source_dir: Path | None = None
    resources_dir: Path | None = None
    split_resource_dirs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items() if v}
        d["apk_path"] = self.apk_path
        if self.source_dir:
            d["source_dir"] = str(self.source_dir)
        if self.resources_dir:
            d["resources_dir"] = str(self.resources_dir)
        return d

    def summary(self) -> str:
        lines = [f"package: {self.package_name}"]
        lines.append(f"version: {self.version}  sdk: {self.min_sdk}→{self.target_sdk}")
        lines.append(f"permissions: {len(self.permissions)}")
        lines.append(f"exported: {len(self.exported_components)}")
        lines.append(f"IPC probe candidates: {len(self.ipc_probe_plan.get('candidates', []))}")
        lines.append(f"deep links: {len(self.deep_links)}")
        lines.append(f"endpoints: {len(self.endpoints)}")
        lines.append(f"secrets: {len(self.secrets)}")
        lines.append(f"webview bridges: {len(self.webview_bridges)}")
        lines.append(f"native libs: {len(self.native_libs)}")
        lines.append(f"chain hypotheses: {len(self.chain_hypotheses)}")
        lines.append(f"review signals: {len(self.review_signals)}")
        if self.coverage_summary:
            lines.append(
                f"coverage: {self.coverage_summary.get('items', 0)} items, "
                f"{self.coverage_summary.get('gaps', 0)} gaps"
            )
        lines.extend(self.stage_status_lines())
        return "\n".join(lines)

    def stage_status_lines(self) -> list[str]:
        """Human-readable lines naming failed and degraded stages (empty when every stage is ok)."""
        lines = []
        failed = [stage for stage in self.stages if stage.get("status") == "failed"]
        if failed:
            lines.append("stage failures: " + ", ".join(
                f"{stage['name']} ({stage.get('error', 'failed')})" for stage in failed
            ))
        degraded = [
            stage["name"] for stage in self.stages
            if stage.get("status") in {"warnings", "missing"}
        ]
        if degraded:
            lines.append(f"degraded stages: {', '.join(degraded)}")
        return lines

    def has_stage_failures(self) -> bool:
        """True when a stage failed outright (timeout or crash), so results are partial."""
        return any(stage.get("status") == "failed" for stage in self.stages)

    def stage_health(self) -> str:
        """Worst stage status: 'failed', 'warnings', or 'ok' (missing optional tools count as warnings)."""
        statuses = {stage.get("status") for stage in self.stages}
        if "failed" in statuses:
            return "failed"
        if statuses & {"warnings", "missing"}:
            return "warnings"
        return "ok"

    def agent_summary(self, *, limit: int = 25) -> dict:
        """Return a bounded MCP/agent payload while preserving full results on disk."""
        return {
            "ok": True,
            "stage_health": self.stage_health(),
            "package_name": self.package_name,
            "version": self.version,
            "apk_paths": self.apk_paths,
            "report_path": self.report_path,
            "coverage_path": self.coverage_path,
            "coverage_summary": self.coverage_summary,
            "source_dir": str(self.source_dir) if self.source_dir else None,
            "resources_dir": str(self.resources_dir) if self.resources_dir else None,
            "split_resource_dirs": self.split_resource_dirs,
            "counts": {
                "permissions": len(self.permissions),
                "exported_components": len(self.exported_components),
                "ipc_probe_candidates": len(self.ipc_probe_plan.get("candidates", [])),
                "deep_links": len(self.deep_links),
                "endpoints": len(self.endpoints),
                "secret_locations": len(self.secrets),
                "webview_bridges": len(self.webview_bridges),
                "native_libraries": len(self.native_libs),
                "native_risk_candidates": sum(
                    bool(item.get("dangerous_imports")) or item.get("nx_stack") is False
                    for item in self.native_analysis
                ),
                "chain_hypotheses": len(self.chain_hypotheses),
                "review_signals": len(self.review_signals),
                "source_files_scanned": self.source_files_scanned,
                "first_party_review_signals": sum(
                    item.get("origin") == "first-party" for item in self.review_signals
                ),
            },
            "application_flags": self.application_flags,
            "stages": self.stages,
            "top_exported_components": self.exported_components[:limit],
            "top_ipc_probe_candidates": self.ipc_probe_plan.get("candidates", [])[:limit],
            "top_deep_links": self.deep_links[:limit],
            "top_review_signals": self.review_signals[:limit],
            "top_chain_hypotheses": self.chain_hypotheses[:limit],
            "truncated": {
                "exported_components": len(self.exported_components) > limit,
                "ipc_probe_candidates": (
                    self.ipc_probe_plan.get("truncated", False)
                    or len(self.ipc_probe_plan.get("candidates", [])) > limit
                ),
                "deep_links": len(self.deep_links) > limit,
                "review_signals": len(self.review_signals) > limit,
                "chain_hypotheses": len(self.chain_hypotheses) > limit,
            },
        }


async def analyze_apk(apk_path: str, *, output_dir: str | None = None) -> APKAnalysis:
    """Backward-compatible wrapper for analyzing one APK."""
    return await analyze_apks([apk_path], output_dir=output_dir)


async def analyze_apks(
    apk_paths: list[str],
    *,
    output_dir: str | None = None,
    stage_timeouts: dict[str, float] | None = None,
    timeout_scale: float | None = None,
) -> APKAnalysis:
    """Run static analysis over a complete base/split install set."""
    if not apk_paths:
        raise GolemError("apk_set_empty", "at least one APK is required")
    apks = [Path(path).expanduser().resolve() for path in apk_paths]
    missing = [str(path) for path in apks if not path.is_file()]
    if missing:
        raise GolemError(
            "apk_missing",
            "one or more APK files do not exist",
            context={"missing": missing},
        )

    apk = apks[0]

    input_digest = _hash_inputs(apks)
    if output_dir:
        out = Path(output_dir)
    else:
        out = config.ARTIFACTS_DIR / f"{apk.stem}-{input_digest[:12]}"
    out.mkdir(parents=True, exist_ok=True)

    analysis = APKAnalysis(
        apk_path=str(apk),
        apk_paths=[str(path) for path in apks],
    )
    from golem.acquire import inspect_apk
    base_metadata = inspect_apk(apk)
    analysis.package_name = base_metadata.package_name
    analysis.version = base_metadata.version_name
    analysis.min_sdk = base_metadata.min_sdk
    analysis.target_sdk = base_metadata.target_sdk
    input_manifest = out / "inputs.json"
    expected_inputs = {"apks": [str(path) for path in apks], "digest": input_digest}
    if input_manifest.exists():
        try:
            prior_inputs = json.loads(input_manifest.read_text())
        except (json.JSONDecodeError, OSError):
            prior_inputs = None
        if prior_inputs != expected_inputs:
            raise GolemError(
                "analysis_cache_mismatch",
                f"{out} contains analysis for a different APK set",
                hints=["Choose a fresh output directory or remove the stale Golem analysis directory."],
                context={"expected": expected_inputs, "observed": prior_inputs},
            )
    else:
        input_manifest.write_text(json.dumps(expected_inputs, indent=2) + "\n")

    timeouts = _resolve_timeouts(apks, overrides=stage_timeouts, scale=timeout_scale)

    # Run the independent decode/scan stages concurrently. A failure in one (e.g. an apktool
    # timeout) must never cancel the others, so each stage records its own outcome and the gather
    # captures any unexpected exception as an isolated stage failure instead of aborting the run.
    stage_specs = [
        ("apktool", _run_apktool_set(apks, out, analysis, timeout=timeouts["apktool"])),
        ("jadx", _run_jadx(apks, out, analysis, timeout=timeouts["jadx"])),
        ("apkid", _run_apkid(apk, analysis, timeout=timeouts["apkid"])),
    ]
    outcomes = await asyncio.gather(
        *(coro for _, coro in stage_specs), return_exceptions=True
    )
    for (name, _), outcome in zip(stage_specs, outcomes):
        if isinstance(outcome, asyncio.CancelledError):
            raise outcome
        if isinstance(outcome, BaseException):
            _record_stage_exception(analysis, name, outcome)
    await _run_hermes(out, analysis, timeout=timeouts["hermes"])

    # Scan JADX Java and apktool Smali together. The Smali pass preserves
    # visibility when JADX cannot reconstruct an obfuscated or malformed method.
    if analysis.source_dir or analysis.resources_dir:
        await _scan_sources(out, analysis, timeout=timeouts["scan"])

    await _analyze_native_libs(apks, out, analysis)

    # Merge the base and dynamic/config split manifests. Every exported entry
    # retains its source manifest so agents can reproduce the exact surface.
    resource_dirs = ([analysis.resources_dir] if analysis.resources_dir else []) + [
        Path(path) for path in analysis.split_resource_dirs
    ]
    for resource_dir in resource_dirs:
        manifest = resource_dir / "AndroidManifest.xml"
        if manifest.exists():
            _parse_manifest(manifest, analysis)

    from golem.ipc_plan import build_static_ipc_probe_plan

    analysis.ipc_probe_plan = build_static_ipc_probe_plan(analysis)
    _build_chain_hypotheses(analysis)

    from golem.coverage import build_static_coverage

    coverage_path, coverage_summary = await asyncio.to_thread(
        build_static_coverage, apks, out, analysis
    )
    analysis.coverage_path = str(coverage_path)
    analysis.coverage_summary = coverage_summary

    report_path = out / "analysis.json"
    analysis.report_path = str(report_path)
    report_path.write_text(json.dumps(analysis.to_dict(), indent=2, default=str))
    _write_review_guide(out / "review.md", analysis)
    log.info("analysis saved to %s", report_path)

    return analysis


async def _run_apktool_set(
    apks: list[Path], out: Path, analysis: APKAnalysis, *, timeout: float | None = None
) -> None:
    """Decode the base plus every split manifest/Smali tree."""
    if timeout is None:
        timeout = config.resolve_stage_timeout("apktool", _total_input_mb(apks))
    await _run_apktool(apks[0], out, analysis, timeout=timeout)
    if len(apks) == 1 or not _cmd_exists("apktool"):
        return

    split_root = out / "apktool-splits"
    complete = split_root / ".golem-complete"
    expected_dirs = [
        split_root / f"{index:03d}-{_safe_stage_name(apk.stem)}"
        for index, apk in enumerate(apks[1:], 1)
    ]
    if complete.exists() and all(path.is_dir() for path in expected_dirs):
        analysis.split_resource_dirs = [str(path) for path in expected_dirs]
        analysis.stages.append({
            "name": "apktool-splits",
            "status": "ok",
            "cached": True,
            "decoded": len(expected_dirs),
        })
        return
    if split_root.exists():
        log.warning("removing incomplete apktool split stage at %s", split_root)
        shutil.rmtree(split_root)
    split_root.mkdir(parents=True)

    semaphore = asyncio.Semaphore(4)

    async def decode(apk: Path, destination: Path) -> dict:
        async with semaphore:
            try:
                result = await _run_with_progress(
                    f"apktool:{apk.name}",
                    ["apktool", "d", str(apk), "-o", str(destination), "-f"],
                    check=False,
                    timeout=timeout,
                )
            except CommandError as exc:
                return {
                    "apk": str(apk),
                    "output": str(destination),
                    "returncode": exc.context.get("returncode") or -1,
                    "error": "timeout" if exc.code == "command_timeout" else exc.code,
                    "stderr_tail": (exc.context.get("stderr_tail") or "")[-1000:],
                }
        return {
            "apk": str(apk),
            "output": str(destination),
            "returncode": result.returncode,
            "stderr_tail": result.stderr[-1000:],
        }

    started = time.monotonic()
    results = await asyncio.gather(*(
        decode(apk, destination)
        for apk, destination in zip(apks[1:], expected_dirs, strict=True)
    ))
    successful = [
        result for result in results
        if result["returncode"] == 0 and Path(result["output"]).is_dir()
    ]
    analysis.split_resource_dirs = [result["output"] for result in successful]
    failed = [result for result in results if result not in successful]
    if not failed:
        complete.write_text("ok\n")
    analysis.stages.append({
        "name": "apktool-splits",
        "status": "ok" if not failed else "warnings",
        "duration_seconds": round(time.monotonic() - started, 2),
        "timeout_seconds": round(timeout, 1),
        "decoded": len(successful),
        "failed": failed,
    })


async def _run_apktool(
    apk: Path, out: Path, analysis: APKAnalysis, *, timeout: float | None = None
) -> None:
    """Decompile resources and manifest with apktool."""
    if timeout is None:
        timeout = config.resolve_stage_timeout("apktool", _total_input_mb([apk]))
    apktool_dir = out / "apktool"
    complete = apktool_dir / ".golem-complete"
    if complete.exists():
        log.debug("apktool output exists, skipping")
        analysis.resources_dir = apktool_dir
        analysis.stages.append({"name": "apktool", "status": "ok", "cached": True})
        return
    if apktool_dir.exists():
        log.warning("removing incomplete apktool stage at %s", apktool_dir)
        shutil.rmtree(apktool_dir)

    if not _cmd_exists("apktool"):
        log.warning("apktool not found, skipping resource decompilation")
        analysis.stages.append({"name": "apktool", "status": "missing", "hint": "install apktool"})
        return

    started = time.monotonic()
    try:
        result = await _run_with_progress(
            "apktool",
            ["apktool", "d", str(apk), "-o", str(apktool_dir), "-f"],
            check=False,
            timeout=timeout,
        )
    except CommandError as exc:
        log.warning("apktool stage ended: %s", exc.code)
        analysis.stages.append({
            "name": "apktool",
            "status": "failed",
            "error": "timeout" if exc.code == "command_timeout" else exc.code,
            "duration_seconds": round(time.monotonic() - started, 2),
            "timeout_seconds": round(timeout, 1),
            "stderr_tail": (exc.context.get("stderr_tail") or "")[-1000:],
        })
        return
    if result.returncode != 0:
        log.warning("apktool failed: %s", result.stderr[:200])
        analysis.stages.append({
            "name": "apktool", "status": "failed", "error": "nonzero_exit",
            "duration_seconds": round(time.monotonic() - started, 2),
            "timeout_seconds": round(timeout, 1),
            "stderr_tail": result.stderr[-1000:],
        })
        return

    analysis.resources_dir = apktool_dir
    complete.write_text("ok\n")
    analysis.stages.append({
        "name": "apktool", "status": "ok",
        "duration_seconds": round(time.monotonic() - started, 2),
        "timeout_seconds": round(timeout, 1),
    })
    log.info("apktool decompiled to %s", apktool_dir)


def _safe_stage_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value)[:120] or "split"


def _has_java(tree: Path) -> bool:
    return tree.exists() and any(tree.rglob("*.java"))


async def _run_jadx(
    apks: list[Path], out: Path, analysis: APKAnalysis, *, timeout: float | None = None
) -> None:
    """Decompile all base and split DEX files into one searchable tree."""
    if timeout is None:
        timeout = config.resolve_stage_timeout("jadx", _total_input_mb(apks))
    jadx_dir = out / "jadx"
    complete = jadx_dir / ".golem-complete"
    if complete.exists():
        log.debug("jadx output exists, skipping")
        analysis.source_dir = jadx_dir
        analysis.stages.append({"name": "jadx", "status": "ok", "cached": True})
        return
    # Resume: a prior run that died mid-decompilation (timeout, OOM, kill) can leave a usable but
    # unmarked Java tree. Reuse it rather than spending hours redoing finished work; mark it reusable.
    if _has_java(jadx_dir):
        log.warning("reusing partial jadx output at %s (no completion marker)", jadx_dir)
        complete.write_text("partial\n")
        analysis.source_dir = jadx_dir
        analysis.stages.append({
            "name": "jadx", "status": "warnings", "partial": True, "cached": True,
            "hint": "reused partial source from an interrupted prior run",
        })
        return
    if jadx_dir.exists():
        log.warning("removing empty jadx stage at %s", jadx_dir)
        shutil.rmtree(jadx_dir)

    if not _cmd_exists("jadx"):
        log.warning("jadx not found, skipping source decompilation")
        analysis.stages.append({"name": "jadx", "status": "missing", "hint": "install jadx"})
        return

    started = time.monotonic()
    try:
        result = await _run_with_progress(
            "jadx",
            ["jadx", *[str(apk) for apk in apks], "-d", str(jadx_dir),
             "--no-res", "--threads-count", "4"],
            check=False,
            timeout=timeout,
        )
    except CommandError as exc:
        # On a timeout, salvage whatever source jadx already wrote and mark it reusable so a rerun
        # continues instead of restarting a multi-hour decompilation from scratch.
        salvaged = _has_java(jadx_dir)
        if salvaged:
            complete.write_text("partial\n")
            analysis.source_dir = jadx_dir
        log.warning("jadx stage ended: %s (partial source retained: %s)", exc.code, salvaged)
        analysis.stages.append({
            "name": "jadx",
            "status": "warnings" if salvaged else "failed",
            "error": "timeout" if exc.code == "command_timeout" else exc.code,
            "partial": salvaged,
            "duration_seconds": round(time.monotonic() - started, 2),
            "timeout_seconds": round(timeout, 1),
            "hint": "raise --stage-timeout jadx=<seconds> or GOLEM_TIMEOUT_JADX for a very large app",
        })
        return

    status = "ok" if result.returncode == 0 else "warnings"
    if result.returncode != 0:
        log.warning("jadx had warnings: %s", result.stderr[:200])

    analysis.source_dir = jadx_dir
    if _has_java(jadx_dir):
        complete.write_text("ok\n")
    analysis.stages.append({
        "name": "jadx", "status": status,
        "duration_seconds": round(time.monotonic() - started, 2),
        "timeout_seconds": round(timeout, 1),
        "stderr_tail": result.stderr[-1000:] if result.stderr else "",
    })
    log.info("jadx decompiled to %s", jadx_dir)


_APKID_ERROR_MARKERS = ("timeouterror", "traceback (most recent call last)", "scanning timed out")


def _apkid_scan_errors(stderr: str, stdout: str) -> list[str]:
    """Detect scanner errors (e.g. a yara.TimeoutError) that apkid hides behind a zero exit code."""
    errors = []
    haystack = f"{stderr}\n{stdout}".lower()
    for marker in _APKID_ERROR_MARKERS:
        if marker in haystack:
            errors.append(marker)
    return errors


async def _run_apkid(apk: Path, analysis: APKAnalysis, *, timeout: float | None = None) -> None:
    """Detect packers, obfuscators, and protections with APKiD."""
    if timeout is None:
        timeout = config.resolve_stage_timeout("apkid", _total_input_mb([apk]))
    if not _cmd_exists("apkid"):
        analysis.stages.append({"name": "apkid", "status": "missing", "hint": "install apkid"})
        return

    try:
        result = await run(["apkid", "-j", str(apk)], check=False, timeout=timeout)
    except CommandError as exc:
        analysis.stages.append({
            "name": "apkid", "status": "failed",
            "error": "timeout" if exc.code == "command_timeout" else exc.code,
            "timeout_seconds": round(timeout, 1),
            "stderr_tail": (exc.context.get("stderr_tail") or "")[-1000:],
        })
        return

    try:
        analysis.packer_info = json.loads(result.stdout)
    except json.JSONDecodeError:
        analysis.stages.append({
            "name": "apkid", "status": "failed", "error": "unparsable_output",
            "returncode": result.returncode,
            "stderr_tail": result.stderr[-1000:],
        })
        return

    # apkid can exit 0 while a yara scan timed out; the traceback is the only signal. Surface it
    # instead of reporting a clean success on partial results.
    scan_errors = _apkid_scan_errors(result.stderr, result.stdout)
    if scan_errors:
        analysis.stages.append({
            "name": "apkid", "status": "warnings", "error": "scanner_error",
            "scan_errors": scan_errors,
            "stderr_tail": result.stderr[-1000:],
        })
        return
    analysis.stages.append({"name": "apkid", "status": "ok"})


async def _run_hermes(out: Path, analysis: APKAnalysis, *, timeout: float | None = None) -> None:
    if timeout is None:
        timeout = config.resolve_stage_timeout("hermes", 0)
    roots = [path for path in [analysis.resources_dir] if path]
    roots.extend(Path(path) for path in analysis.split_resource_dirs)
    bundles = []
    for root in roots:
        for path in root.rglob("*"):
            if not path.is_file() or path.stat().st_size < 12:
                continue
            try:
                with path.open("rb") as handle:
                    header = handle.read(12)
            except OSError:
                continue
            if header[:4] == b"\xc6\x1f\xbc\x03":
                bundles.append((path, int.from_bytes(header[8:12], "little")))
    bundles = sorted(set(bundles), key=lambda item: str(item[0]))[:32]
    if not bundles:
        analysis.stages.append({"name": "hermes", "status": "ok", "bundles": 0})
        return
    if not _cmd_exists("hbc-decompiler"):
        analysis.stages.append(
            {
                "name": "hermes",
                "status": "missing",
                "bundles": len(bundles),
                "hint": "install the hermes extra: pip install 'golem[hermes]'",
            }
        )
        return

    destination = out / "hermes"
    complete = destination / ".golem-complete"
    if complete.exists():
        try:
            cached = json.loads(complete.read_text())
        except (OSError, ValueError):
            cached = None
        if isinstance(cached, dict):
            cached.update({"name": "hermes", "cached": True})
            analysis.stages.append(cached)
            return
        if any(destination.glob("*.js")):
            analysis.stages.append(
                {
                    "name": "hermes",
                    "status": "warnings",
                    "bundles": len(bundles),
                    "cached": True,
                    "hint": "cached output predates Hermes diagnostics",
                }
            )
            return
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True)

    started = time.monotonic()
    results = []
    for index, (bundle, version) in enumerate(bundles):
        output = destination / f"{index:03d}-{_safe_stage_name(bundle.name)}.js"
        result = await run_bounded(
            ["hbc-decompiler", str(bundle), str(output)],
            check=False,
            timeout=timeout,
            max_output_bytes=64 * 1024,
        )
        results.append(
            {
                "bundle": str(bundle.relative_to(out)),
                "bytecode_version": version,
                "output": str(output.relative_to(out)),
                "returncode": result.returncode,
                "stderr_tail": result.stderr[-4000:],
                "stderr_truncated": result.stderr_truncated,
            }
        )
    outputs_ok = True
    for item in results:
        output = out / item["output"]
        if item["returncode"] != 0 or not output.is_file() or output.stat().st_size == 0:
            outputs_ok = False
            break
    warned = any(item["stderr_tail"].strip() for item in results)
    stage = {
        "name": "hermes",
        "status": "warnings" if warned or not outputs_ok else "ok",
        "bundles": len(bundles),
        "duration_seconds": round(time.monotonic() - started, 2),
        "results": results,
    }
    if outputs_ok:
        complete.write_text(json.dumps(stage, sort_keys=True))
    analysis.stages.append(stage)


# ── Secret patterns ──

_SECRET_PATTERNS = [
    (r'(?:api[_-]?key|apikey)\s*[=:]\s*["\']([A-Za-z0-9_\-]{16,})["\']', "api_key"),
    (r'(?:(?:String|byte\[\])\s+|(?:val|var)\s+)(?:key|encryptionKey|cryptoKey|aesKey|hmacKey|signingKey|privateKey)\s*=\s*["\']([^"\']{16,})["\']', "key_material"),
    (r'(?:secret|token|password|passwd|pwd)\s*[=:]\s*["\']([^\s"\']{8,})["\']', "secret"),
    (r'(?:aws_access_key_id|AKIA)[A-Z0-9]{16}', "aws_key"),
    (r'["\']AIza[0-9A-Za-z_-]{35}["\']', "google_api_key"),
    (r'["\']ghp_[0-9a-zA-Z]{36}["\']', "github_token"),
    (r'["\']sk-[0-9a-zA-Z]{32,}["\']', "stripe_key"),
    (r'-----BEGIN (?:RSA |EC )?PRIVATE KEY-----', "private_key"),
    (r'eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*', "jwt"),
    (r'["\'](?:Bearer |Basic )[A-Za-z0-9+/=_-]{20,}["\']', "auth_header"),
    (r'firebase[_-]?(?:key|secret|token)\s*[=:]\s*["\']([^\s"\']+)["\']', "firebase"),
]

_COMPILED_SECRETS = [(re.compile(p, re.IGNORECASE), label) for p, label in _SECRET_PATTERNS]
_COMBINED_SECRET_PATTERN = re.compile(
    "|".join(f"(?P<S{index}>{pattern})" for index, (pattern, _) in enumerate(_SECRET_PATTERNS)),
    re.IGNORECASE,
)


_REVIEW_PATTERNS = [
    ("code-loading", "DexClassLoader", r"\bDexClassLoader\b", "high", "Trace whether an attacker controls a writable DEX/JAR path."),
    ("code-loading", "PathClassLoader", r"\bPathClassLoader\b", "medium", "Review the origin and integrity of every class path."),
    ("code-loading", "InMemoryDexClassLoader", r"\bInMemoryDexClassLoader\b", "high", "Trace the bytes supplied to the in-memory loader."),
    ("native-loading", "System.load", r"(?:\bSystem\.load\s*\(|Ljava/lang/System;->load\()", "high", "Check whether the absolute library path can be influenced."),
    ("native-loading", "System.loadLibrary", r"(?:\bSystem\.loadLibrary\s*\(|Ljava/lang/System;->loadLibrary\()", "medium", "Map JNI entry points and untrusted native inputs."),
    (
        "native-boundary",
        "native method declaration",
        r"(?:\bnative\s+[\w<>,?\[\]. ]+\s+\w+\s*\(|\bRegisterNatives\b)",
        "medium",
        "Map Java callers and attacker-controlled arguments reaching this native boundary.",
    ),
    ("command-execution", "Runtime.exec", r"(?:Runtime\.getRuntime\s*\(\)\.exec\s*\(|Ljava/lang/Runtime;->exec\()", "high", "Trace every argument to the process boundary."),
    ("command-execution", "ProcessBuilder", r"(?:\bProcessBuilder\s*\(|Ljava/lang/ProcessBuilder;-><init>\()", "high", "Trace command and environment construction."),
    ("archive", "ZipInputStream", r"\b(?:ZipInputStream|ZipFile)\b", "medium", "Verify canonical-path containment for extracted entries."),
    ("serialization", "ObjectInputStream", r"\bObjectInputStream\b", "high", "Check whether serialized bytes cross a trust boundary."),
    ("webview", "JavascriptInterface", r"\baddJavascriptInterface\s*\(|@JavascriptInterface|Landroid/webkit/JavascriptInterface;", "high", "Map bridge methods to every URL the WebView can load."),
    ("webview", "WebMessage listener", r"\baddWebMessageListener\s*\(", "high", "Resolve every allowed-origin rule and verify the receiver's origin before dispatch."),
    ("webview", "wildcard WebMessage origin", r"(?:new\s+String\s*\[\s*\]\s*\{\s*[\"']\*[\"']|(?:singleton|setOf|asList)\s*\(\s*[\"']\*[\"']\s*\))", "high", "Confirm whether this wildcard reaches a WebMessage listener or privileged bridge."),
    ("webview", "WebMessage channel", r"\b(?:createWebMessageChannel|postWebMessage|WebMessagePort)\b", "high", "Track which document receives each port and whether origin is revalidated before native dispatch."),
    ("webview", "JavaScript injection", r"\bevaluateJavascript\s*\(", "medium", "Determine which document origin receives the injected object or bootstrap code."),
    ("webview", "navigation callback", r"\bshouldOverrideUrlLoading\s*\(", "medium", "Prove the allowlist behavior for HTTP(S), redirects, intents, and custom schemes."),
    ("webview", "page-finished callback", r"\bonPageFinished\s*\(", "medium", "Check whether privileged bridges or ports are delivered after untrusted navigation."),
    ("webview", "embedded top-navigation capability", r"\ballow-top-navigation(?:-by-user-activation)?\b", "high", "Determine whether attacker-controlled embedded content can replace a privileged top-level WebView document."),
    ("webview", "JavaScript enabled", r"setJavaScriptEnabled\s*\(\s*true\s*\)", "medium", "Review navigation controls and bridge exposure."),
    ("webview", "universal file URL access", r"setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)", "high", "Check file-origin content for network and local-file access."),
    ("tls", "hostname verifier", r"HostnameVerifier|setHostnameVerifier\s*\(", "medium", "Confirm hostname verification cannot be disabled in production."),
    ("tls", "custom trust manager", r"X509TrustManager|checkServerTrusted\s*\(", "medium", "Inspect production trust decisions and pinning fallbacks."),
    ("storage", "external file write", r"getExternalStorageDirectory|getExternalFilesDir|getExternalCacheDir", "medium", "Trace integrity-sensitive files stored outside internal storage."),
    ("database", "raw SQL", r"\b(?:rawQuery|execSQL)\s*\(", "medium", "Check whether untrusted values are concatenated into SQL."),
    ("database", "cross-database SQLite", r"\b(?:ATTACH\s+DATABASE|openDatabase)\b", "high", "Trace attacker control over database paths and whether same-UID sensitive stores can be attached."),
    ("hybrid-bridge", "native command dispatcher", r"\b(?:onMessageFromJavascript|execSqliteBatch|execSql)\b", "high", "Enumerate commands, caller-origin checks, argument schemas, and privileged sinks."),
    ("ipc", "Parcelable input", r"getParcelableExtra|getSerializableExtra", "medium", "Review exported component inputs and class-loader handling."),
    ("ipc", "URI permission grant", r"FLAG_GRANT_(?:READ|WRITE)_URI_PERMISSION", "medium", "Verify the granted URI and recipient are constrained."),
    ("pending-intent", "mutable PendingIntent", r"FLAG_MUTABLE|PendingIntent\.get", "medium", "Review mutability, explicit targets, and attacker-controlled fill-in intents."),
]
_COMPILED_REVIEW_PATTERNS = [
    (category, name, re.compile(pattern), priority, guidance)
    for category, name, pattern, priority, guidance in _REVIEW_PATTERNS
]
_COMBINED_REVIEW_PATTERN = re.compile("|".join(
    f"(?P<R{index}>{pattern.pattern})"
    for index, (_, _, pattern, _, _) in enumerate(_COMPILED_REVIEW_PATTERNS)
))


async def _scan_sources(
    source_dir: Path, analysis: APKAnalysis, *, timeout: float | None = None
) -> None:
    """Collect source-linked signals using ripgrep acceleration when available."""
    if timeout is None:
        timeout = config.resolve_stage_timeout("scan", 0)
    started = time.monotonic()
    accelerator = "python"
    if executable("rg"):
        try:
            await _scan_sources_ripgrep(source_dir, analysis, timeout=timeout)
            accelerator = "ripgrep"
        except GolemError as exc:
            log.warning("ripgrep source scan failed, using Python fallback: %s", exc)
            _clear_source_scan_results(analysis)
            await asyncio.to_thread(_scan_sources_python, source_dir, analysis)
            accelerator = "python-fallback"
    else:
        await asyncio.to_thread(_scan_sources_python, source_dir, analysis)

    _sort_review_signals(analysis)
    analysis.stages.append({
        "name": "source-scan",
        "status": "ok",
        "accelerator": accelerator,
        "duration_seconds": round(time.monotonic() - started, 2),
        "files": analysis.source_files_scanned,
        "signals": len(analysis.review_signals),
    })
    log.info(
        "source scan: %d files, %d endpoints, %d secret locations, %d review signals (%s)",
        analysis.source_files_scanned,
        len(analysis.endpoints),
        len(analysis.secrets),
        len(analysis.review_signals),
        accelerator,
    )


def _scan_sources_python(source_dir: Path, analysis: APKAnalysis) -> None:
    """Portable source scanner used when ripgrep is absent or fails."""
    endpoints: set[str] = set()
    signals: set[tuple[str, str, int]] = set()
    sdk_packages: set[str] = set()
    code_files = [
        path
        for suffix in ("*.java", "*.smali", "*.kt", "*.js", "*.html", "*.htm")
        for path in source_dir.rglob(suffix)
    ]
    analysis.source_files_scanned = len(code_files)

    for source_file in code_files:
        try:
            content = source_file.read_text(errors="replace")
        except OSError:
            continue
        relative = str(source_file.relative_to(source_dir))
        newline_offsets: list[int] | None = None
        origin = _classify_origin(relative, analysis.package_name)

        def line_number(offset: int, source: str = content) -> int:
            nonlocal newline_offsets
            if newline_offsets is None:
                newline_offsets = [match.start() for match in re.finditer("\n", source)]
            return bisect_right(newline_offsets, offset) + 1

        parts = Path(relative).parts
        if "sources" in parts:
            index = parts.index("sources")
            package_parts = parts[index + 1:index + 4]
            if len(package_parts) >= 2:
                sdk_packages.add(".".join(package_parts).removesuffix(".java"))

        for match in _COMBINED_SECRET_PATTERN.finditer(content):
            index = int(match.lastgroup[1:])
            pattern, label = _COMPILED_SECRETS[index]
            focused = pattern.search(match.group())
            candidate = (
                focused.group(1)
                if focused and focused.lastindex
                else match.group()
            )
            analysis.secrets.append({
                "type": label,
                "preview": _redact(candidate),
                "sha256": hashlib.sha256(candidate.encode()).hexdigest(),
                "file": relative,
                "line": line_number(match.start()),
                "note": "Inspect the source location to validate; the report intentionally redacts values.",
            })

        for match in _COMBINED_ENDPOINT_PATTERN.finditer(content):
            url = match.group().strip("\"'").rstrip('")},;')
            if url not in endpoints and not _is_boilerplate_url(url):
                endpoints.add(url)
                analysis.endpoints.append(url)

        if "@JavascriptInterface" in content:
            bridge_pattern = re.compile(
                r'@JavascriptInterface\s+.*?(?:public\s+)?(\w+\s+\w+)\s*\(',
                re.DOTALL,
            )
            for match in bridge_pattern.finditer(content):
                analysis.webview_bridges.append(f"{relative}:{match.group(1)}")

        for match in _COMBINED_REVIEW_PATTERN.finditer(content):
            index = int(match.lastgroup[1:])
            category, name, _, priority, guidance = _COMPILED_REVIEW_PATTERNS[index]
            line = line_number(match.start())
            key = (name, relative, line)
            if key in signals:
                continue
            signals.add(key)
            analysis.review_signals.append({
                "category": category,
                "signal": name,
                "priority": priority,
                "origin": origin,
                "file": relative,
                "line": line,
                "guidance": guidance,
            })

    analysis.sdk_packages = sorted(sdk_packages)


async def _scan_sources_ripgrep(
    source_dir: Path, analysis: APKAnalysis, *, timeout: float | None = None
) -> None:
    """Use ripgrep JSON output to scan large source trees efficiently."""
    if timeout is None:
        timeout = config.resolve_stage_timeout("scan", 0)
    secret_pattern = "|".join(f"(?:{pattern})" for pattern, _ in _SECRET_PATTERNS)
    endpoint_pattern = "|".join(f"(?:{pattern.pattern})" for pattern in _ENDPOINT_PATTERNS)
    review_pattern = "|".join(
        f"(?:{pattern.pattern})" for _, _, pattern, _, _ in _COMPILED_REVIEW_PATTERNS
    )

    async def search(pattern: str, *, ignore_case: bool = False):
        command = [
            "rg", "--json", "--no-messages",
            "--glob", "*.java", "--glob", "*.smali", "--glob", "*.kt",
            "--glob", "*.js", "--glob", "*.html", "--glob", "*.htm",
            "--threads", "4", "--regexp", pattern,
        ]
        if ignore_case:
            command.insert(-2, "--ignore-case")
        command.append(str(source_dir))
        result = await run(command, check=False, timeout=timeout)
        if result.returncode not in {0, 1}:
            raise GolemError(
                "source_scan_failed",
                "ripgrep failed while scanning decompiled source",
                context=result.to_dict(),
            )
        return list(_parse_rg_matches(result.stdout, source_dir))

    files_result, secret_matches, endpoint_matches, review_matches = await asyncio.gather(
        run(
            [
                "rg", "--files", "--glob", "*.java", "--glob", "*.smali",
                "--glob", "*.kt", "--glob", "*.js", "--glob", "*.html",
                "--glob", "*.htm", str(source_dir),
            ],
            check=False,
            timeout=timeout,
        ),
        search(secret_pattern, ignore_case=True),
        search(endpoint_pattern, ignore_case=True),
        search(review_pattern),
    )
    if files_result.returncode not in {0, 1}:
        raise GolemError(
            "source_scan_failed",
            "ripgrep failed while enumerating decompiled source",
            context=files_result.to_dict(),
        )
    files = [Path(line) for line in files_result.stdout.splitlines() if line]
    analysis.source_files_scanned = len(files)
    analysis.sdk_packages = _sdk_packages_from_paths(files, source_dir)

    seen_secrets: set[tuple[str, str, int, str]] = set()
    for relative, line, matched in secret_matches:
        for pattern, label in _COMPILED_SECRETS:
            focused = pattern.search(matched)
            if not focused:
                continue
            candidate = focused.group(1) if focused.lastindex else focused.group()
            digest = hashlib.sha256(candidate.encode()).hexdigest()
            key = (label, relative, line, digest)
            if key not in seen_secrets:
                seen_secrets.add(key)
                analysis.secrets.append({
                    "type": label,
                    "preview": _redact(candidate),
                    "sha256": digest,
                    "file": relative,
                    "line": line,
                    "note": "Inspect the source location to validate; the report intentionally redacts values.",
                })
            break

    endpoints: set[str] = set()
    for _, _, matched in endpoint_matches:
        url = matched.strip("\"'").rstrip('")},;')
        if url not in endpoints and not _is_boilerplate_url(url):
            endpoints.add(url)
            analysis.endpoints.append(url)

    seen_signals: set[tuple[str, str, int]] = set()
    bridge_files: set[str] = set()
    for relative, line, matched in review_matches:
        for category, name, pattern, priority, guidance in _COMPILED_REVIEW_PATTERNS:
            if not pattern.search(matched):
                continue
            key = (name, relative, line)
            if key not in seen_signals:
                seen_signals.add(key)
                analysis.review_signals.append({
                    "category": category,
                    "signal": name,
                    "priority": priority,
                    "origin": _classify_origin(relative, analysis.package_name),
                    "file": relative,
                    "line": line,
                    "guidance": guidance,
                })
            if name == "JavascriptInterface":
                bridge_files.add(relative)
            break

    bridge_pattern = re.compile(
        r'@JavascriptInterface\s+.*?(?:public\s+)?(\w+\s+\w+)\s*\(', re.DOTALL
    )
    for relative in bridge_files:
        try:
            content = (source_dir / relative).read_text(errors="replace")
        except OSError:
            continue
        for match in bridge_pattern.finditer(content):
            analysis.webview_bridges.append(f"{relative}:{match.group(1)}")


def _parse_rg_matches(output: str, source_dir: Path):
    for raw_line in output.splitlines():
        try:
            event = json.loads(raw_line)
        except json.JSONDecodeError:
            continue
        if event.get("type") != "match":
            continue
        data = event["data"]
        path_text = data.get("path", {}).get("text")
        if not path_text:
            continue
        path = Path(path_text)
        try:
            relative = str(path.relative_to(source_dir))
        except ValueError:
            relative = str(path)
        line = int(data.get("line_number") or 0)
        for submatch in data.get("submatches", []):
            matched = submatch.get("match", {}).get("text")
            if matched:
                yield relative, line, matched


def _sdk_packages_from_paths(files: list[Path], source_dir: Path) -> list[str]:
    packages: set[str] = set()
    for path in files:
        try:
            parts = path.relative_to(source_dir).parts
        except ValueError:
            parts = path.parts
        if "sources" not in parts:
            continue
        index = parts.index("sources")
        package_parts = parts[index + 1:index + 4]
        if len(package_parts) >= 2:
            packages.add(".".join(package_parts).removesuffix(".java"))
    return sorted(packages)


def _classify_origin(relative: str, package_name: str | None) -> str:
    """Classify JADX or apktool paths without trusting package-name substrings."""
    if not package_name:
        return "dependency"
    normalized = "/" + relative.replace("\\", "/").lstrip("/")
    if "/apktool/assets/" in normalized or "/apktool/res/raw/" in normalized:
        return "first-party"
    package_path = package_name.replace(".", "/")
    if f"/sources/{package_path}/" in normalized:
        return "first-party"
    return (
        "first-party"
        if re.search(rf"/smali(?:_[^/]+)?/{re.escape(package_path)}/", normalized)
        else "dependency"
    )


def _sort_review_signals(analysis: APKAnalysis) -> None:
    priority_order = {"high": 0, "medium": 1, "low": 2}
    analysis.review_signals.sort(key=lambda item: (
        item.get("origin") != "first-party",
        priority_order.get(item["priority"], 9),
        item["category"],
        item["file"],
        item["line"],
    ))


def _build_chain_hypotheses(analysis: APKAnalysis) -> None:
    """Correlate review signals into parent hypotheses without claiming impact."""
    by_name: dict[str, list[dict]] = {}
    for signal in analysis.review_signals:
        if signal.get("origin") != "first-party":
            continue
        by_name.setdefault(signal["signal"], []).append(signal)

    bridge_names = {
        "JavascriptInterface",
        "WebMessage listener",
        "WebMessage channel",
        "native command dispatcher",
    }
    navigation_names = {
        "wildcard WebMessage origin",
        "navigation callback",
        "page-finished callback",
        "JavaScript injection",
        "embedded top-navigation capability",
    }
    sink_names = {
        "raw SQL",
        "cross-database SQLite",
        "Runtime.exec",
        "DexClassLoader",
        "external file write",
    }

    bridges = [item for name in bridge_names for item in by_name.get(name, [])]
    navigation = [item for name in navigation_names for item in by_name.get(name, [])]
    sinks = [item for name in sink_names for item in by_name.get(name, [])]
    if bridges and sinks:
        stages = []
        for label, candidates in (
            ("content and navigation trust", navigation),
            ("web-to-native bridge", bridges),
            ("privileged sink", sinks),
        ):
            if not candidates:
                continue
            stages.append({
                "stage": label,
                "signals": sorted({item["signal"] for item in candidates}),
                "evidence": [
                    {"file": item["file"], "line": item["line"]}
                    for item in candidates[:10]
                ],
            })
        analysis.chain_hypotheses.append({
            "id": "hybrid-webview-privileged-sink",
            "title": "Untrusted WebView content may reach a privileged native sink",
            "status": "unvalidated",
            "priority": "high",
            "stages": stages,
            "required_validation": [
                "Demonstrate a supported attacker-controlled content or navigation entry point.",
                "Show that the same untrusted document receives the bridge or message port.",
                "Trace controllable bridge arguments to the privileged sink.",
                "Prove a concrete unauthorized postcondition and record the shortest parent chain.",
            ],
            "note": "Global signal correlation can cross unrelated call paths; this is a review hypothesis, not a vulnerability finding.",
        })


def _clear_source_scan_results(analysis: APKAnalysis) -> None:
    analysis.endpoints.clear()
    analysis.secrets.clear()
    analysis.webview_bridges.clear()
    analysis.sdk_packages.clear()
    analysis.review_signals.clear()
    analysis.chain_hypotheses.clear()
    analysis.source_files_scanned = 0


def _redact(value: str) -> str:
    compact = value.strip("\"'")
    if len(compact) <= 8:
        return "<redacted>"
    return f"{compact[:4]}…{compact[-4:]}"


# ── Endpoint patterns ──

_ENDPOINT_PATTERNS = [
    re.compile(r'https?://[^\s"\'<>{}|\\^`\[\]]+', re.IGNORECASE),
    re.compile(r'["\'](/api/[^\s"\']+)["\']'),
    re.compile(r'["\'](/v[0-9]+/[^\s"\']+)["\']'),
]
_COMBINED_ENDPOINT_PATTERN = re.compile("|".join(
    f"(?P<E{index}>{pattern.pattern})"
    for index, pattern in enumerate(_ENDPOINT_PATTERNS)
), re.IGNORECASE)


def _is_boilerplate_url(url: str) -> bool:
    skip = [
        "schemas.android.com", "schemas.xmlsoap.org", "www.w3.org",
        "xmlns.", "ns.adobe.com", "purl.org", "apache.org",
        "google.com/schemas", "developer.android.com",
        ".xsd", ".dtd", ".example.com",
    ]
    return any(s in url.lower() for s in skip)


def _canonical_manifest_component(package: str, name: str) -> str:
    if name.startswith("."):
        return package + name
    if "." not in name:
        return f"{package}.{name}"
    return name


def _parse_manifest(manifest_path: Path, analysis: APKAnalysis) -> None:
    """Parse AndroidManifest.xml for security-relevant info."""
    import xml.etree.ElementTree as ET
    try:
        tree = ET.parse(manifest_path)
    except ET.ParseError:
        return

    root = tree.getroot()
    android_ns = "http://schemas.android.com/apk/res/android"

    def attr(element, name: str, default=None):
        return element.get(f"{{{android_ns}}}{name}", default)

    analysis.package_name = root.get("package") or analysis.package_name

    # SDK versions
    uses_sdk = root.find("uses-sdk")
    if uses_sdk is not None:
        min_sdk = attr(uses_sdk, "minSdkVersion")
        target_sdk = attr(uses_sdk, "targetSdkVersion")
        analysis.min_sdk = _parse_int(min_sdk)
        analysis.target_sdk = _parse_int(target_sdk)

    # Version
    analysis.version = attr(root, "versionName") or analysis.version

    # Permissions
    for perm in root.findall("uses-permission"):
        name = attr(perm, "name")
        if name and name not in analysis.permissions:
            analysis.permissions.append(name)
    for permission in root.findall("permission"):
        name = attr(permission, "name")
        if name:
            declared = {
                "name": name,
                "protection_level": attr(permission, "protectionLevel"),
                "manifest_path": str(manifest_path),
            }
            if declared not in analysis.declared_permissions:
                analysis.declared_permissions.append(declared)

    # Components
    app = root.find("application")
    if app is None:
        return

    decoded_flags = {
        "debuggable": attr(app, "debuggable", "false") == "true",
        "allow_backup": attr(app, "allowBackup"),
        "full_backup_content": attr(app, "fullBackupContent"),
        "data_extraction_rules": attr(app, "dataExtractionRules"),
        "uses_cleartext_traffic": attr(app, "usesCleartextTraffic"),
        "network_security_config": attr(app, "networkSecurityConfig"),
        "request_legacy_external_storage": attr(app, "requestLegacyExternalStorage"),
        "extract_native_libs": attr(app, "extractNativeLibs"),
        "application_permission": attr(app, "permission"),
    }
    if not analysis.application_flags:
        analysis.application_flags = decoded_flags
    else:
        for key, value in decoded_flags.items():
            if (
                key not in analysis.application_flags
                or analysis.application_flags[key] is None
            ) and value is not None:
                analysis.application_flags[key] = value

    for tag, store in [("activity", analysis.activities), ("activity-alias", analysis.activities),
                       ("service", analysis.services),
                       ("receiver", analysis.receivers), ("provider", analysis.providers)]:
        for comp in app.findall(tag):
            name = attr(comp, "name", "")
            if name not in store:
                store.append(name)

            exported = attr(comp, "exported")
            has_filter = comp.find("intent-filter") is not None
            legacy_provider_export = (
                tag == "provider"
                and exported is None
                and analysis.target_sdk is not None
                and analysis.target_sdk <= 16
            )
            if exported == "true" or (exported is None and has_filter) or legacy_provider_export:
                component = {
                    "type": tag,
                    "name": name,
                    "canonical_component": _canonical_manifest_component(
                        analysis.package_name or "", name
                    ),
                    "exported": exported if exported is not None else "implicit",
                    "exported_basis": (
                        "explicit"
                        if exported is not None
                        else ("legacy-provider-default" if legacy_provider_export else "intent-filter")
                    ),
                    "permission": attr(comp, "permission") or attr(app, "permission"),
                    "permission_source": (
                        "component"
                        if attr(comp, "permission")
                        else ("application" if attr(app, "permission") else "none")
                    ),
                    "process": attr(comp, "process"),
                    "enabled": attr(comp, "enabled", "true"),
                    "manifest_path": str(manifest_path),
                }
                if tag == "activity-alias":
                    component["target_activity"] = attr(comp, "targetActivity")
                if tag == "provider":
                    effective_permission = attr(comp, "permission") or attr(app, "permission")
                    component.update({
                        "authorities": attr(comp, "authorities"),
                        "read_permission": attr(comp, "readPermission") or effective_permission,
                        "write_permission": attr(comp, "writePermission") or effective_permission,
                        "read_permission_source": (
                            "provider_read"
                            if attr(comp, "readPermission")
                            else component["permission_source"]
                        ),
                        "write_permission_source": (
                            "provider_write"
                            if attr(comp, "writePermission")
                            else component["permission_source"]
                        ),
                        "grant_uri_permissions": attr(comp, "grantUriPermissions"),
                    })
                if has_filter:
                    actions: set[str] = set()
                    categories: set[str] = set()
                    intent_filters: list[dict] = []
                    for filter_index, intent_filter in enumerate(comp.findall("intent-filter")):
                        filter_actions = sorted(filter(None, (
                            attr(action, "name")
                            for action in intent_filter.findall("action")
                        )))
                        filter_categories = sorted(filter(None, (
                            attr(category, "name")
                            for category in intent_filter.findall("category")
                        )))
                        actions.update(filter_actions)
                        categories.update(filter_categories)
                        filter_data: list[dict] = []
                        for data in intent_filter.findall("data"):
                            scheme = attr(data, "scheme", "")
                            host = attr(data, "host", "")
                            port = attr(data, "port", "")
                            paths = {
                                "path": attr(data, "path"),
                                "path_prefix": attr(data, "pathPrefix"),
                                "path_pattern": attr(data, "pathPattern"),
                                "path_advanced_pattern": attr(data, "pathAdvancedPattern"),
                            }
                            path = next((value for value in paths.values() if value), "")
                            filter_data.append({
                                "scheme": scheme or None,
                                "host": host or None,
                                "port": port or None,
                                "mime_type": attr(data, "mimeType"),
                                **paths,
                            })
                            if scheme:
                                authority = host + (f":{port}" if port else "")
                                deep_link = f"{scheme}://{authority}{path}"
                                if deep_link not in analysis.deep_links:
                                    analysis.deep_links.append(deep_link)
                                component.setdefault("deep_links", []).append(deep_link)
                        intent_filters.append({
                            "index": filter_index,
                            "actions": filter_actions,
                            "categories": filter_categories,
                            "data": filter_data,
                        })
                    component["actions"] = sorted(actions)
                    component["categories"] = sorted(categories)
                    component["intent_filters"] = intent_filters
                if component not in analysis.exported_components:
                    analysis.exported_components.append(component)

async def _analyze_native_libs(apks: list[Path], out: Path, analysis: APKAnalysis) -> None:
    from golem.native import analyze_native_libraries

    libraries, stage = await analyze_native_libraries(apks, out)
    analysis.native_analysis = libraries
    analysis.native_libs = [
        f"{item['abi']}/{item['name']}@{item['sha256'][:12]}" for item in libraries
    ]
    analysis.stages.append(stage)
    unsafe_groups: dict[tuple, list[dict]] = {}
    executable_stack_groups: dict[tuple, list[dict]] = {}
    for item in libraries:
        dangerous = tuple(item.get("dangerous_imports", []))
        identity = (item["name"], tuple(item.get("jni_exports", [])))
        if dangerous:
            unsafe_groups.setdefault((*identity, dangerous), []).append(item)
        if item.get("nx_stack") is False:
            executable_stack_groups.setdefault(identity, []).append(item)

    for (_, _, dangerous), variants in unsafe_groups.items():
        abis = ", ".join(item["abi"] for item in variants)
        mitigations = []
        if any(item.get("stack_canary") is False for item in variants):
            mitigations.append("at least one variant has no stack-canary import")
        if any(item.get("nx_stack") is False for item in variants):
            mitigations.append("at least one variant has an executable stack")
        qualifier = f"; {', '.join(mitigations)}" if mitigations else ""
        analysis.review_signals.append({
            "category": "native-memory",
            "signal": "unsafe native memory APIs",
            "priority": "high",
            "origin": "first-party",
            "file": variants[0]["path"],
            "line": 0,
            "guidance": (
                f"ABI variants {abis} import {', '.join(dangerous)}{qualifier}. "
                "Disassemble each call site and trace attacker-controlled lengths before "
                "treating this as a vulnerability."
            ),
        })
    for _, variants in executable_stack_groups.items():
        abis = ", ".join(item["abi"] for item in variants)
        analysis.review_signals.append({
            "category": "native-hardening",
            "signal": "executable native stack",
            "priority": "high",
            "origin": "first-party",
            "file": variants[0]["path"],
            "line": 0,
            "guidance": (
                f"ABI variants {abis} request an executable stack. Confirm whether it is "
                "required and combine it with reachable memory-corruption evidence."
            ),
        })
    _sort_review_signals(analysis)


def _write_review_guide(path: Path, analysis: APKAnalysis) -> None:
    """Write a compact, source-linked queue for a human or agent reviewer."""
    lines = [
        f"# Static review queue for `{analysis.package_name or Path(analysis.apk_path).name}`",
        "",
        "These are review signals, not confirmed vulnerabilities. Validate reachability,",
        "attacker control, security boundaries, and concrete impact before reporting.",
        "",
        "## Manifest surface",
        "",
    ]
    if analysis.exported_components:
        for component in analysis.exported_components:
            permission = component.get("permission") or "no permission"
            lines.append(
                f"- `{component['type']}` `{component['name']}` ({permission})"
            )
    else:
        lines.append("- No exported components were resolved.")

    lines.extend(["", "## First-party code signals", ""])
    first_party = [
        item for item in analysis.review_signals
        if item.get("origin") == "first-party"
    ]
    if first_party:
        for signal in first_party[:100]:
            lines.append(
                f"- **{signal['priority']}** `{signal['signal']}` at "
                f"`{signal['file']}:{signal['line']}`. "
                f"{signal['guidance']}"
            )
    else:
        lines.append("- No first-party pattern matches were found.")

    lines.extend(["", "## Native libraries", ""])
    if analysis.native_analysis:
        for item in analysis.native_analysis:
            protections = (
                f"NX stack={item.get('nx_stack')}, RELRO={item.get('relro')}, "
                f"canary={item.get('stack_canary')}"
            )
            calls = ", ".join(item.get("dangerous_imports", [])) or "none detected"
            jni = ", ".join(item.get("jni_exports", [])[:5]) or "none exported"
            lines.append(
                f"- `{item['abi']}/{item['name']}`: {protections}; unsafe imports: "
                f"{calls}; JNI: {jni}. Evidence: `{item['path']}`"
            )
    else:
        lines.append("- No packaged native libraries were found.")

    lines.extend(["", "## Attack-chain hypotheses", ""])
    if analysis.chain_hypotheses:
        for hypothesis in analysis.chain_hypotheses:
            lines.append(
                f"- **{hypothesis['priority']}** `{hypothesis['title']}` "
                f"({hypothesis['status']}). {hypothesis['note']}"
            )
            for stage in hypothesis["stages"]:
                lines.append(
                    f"  - {stage['stage']}: {', '.join(stage['signals'])}"
                )
            lines.append("  - Validate: " + " ".join(hypothesis["required_validation"]))
    else:
        lines.append("- No cross-boundary parent hypotheses were correlated.")

    dependencies = [
        item for item in analysis.review_signals
        if item.get("origin") != "first-party"
    ]
    lines.extend(["", "## Dependency signal summary", ""])
    if dependencies:
        counts = Counter(
            (item["priority"], item["category"], item["signal"])
            for item in dependencies
        )
        priority_order = {"high": 0, "medium": 1, "low": 2}
        for (priority, category, signal), count in sorted(
            counts.items(),
            key=lambda item: (
                priority_order.get(item[0][0], 9),
                -item[1],
                item[0][1],
                item[0][2],
            ),
        ):
            lines.append(f"- **{priority}** `{category}/{signal}`: {count} locations")
        lines.extend([
            "",
            "Dependency matches require a first-party call path or externally reachable",
            "entry point before they should enter the test queue. Every source location",
            "remains available in `analysis.json`.",
        ])
    else:
        lines.append("- No dependency pattern matches were found.")

    lines.extend(["", "## Redacted secret candidates", ""])
    if analysis.secrets:
        for secret in analysis.secrets[:50]:
            lines.append(
                f"- `{secret['type']}` `{secret['preview']}` at "
                f"`{secret['file']}:{secret['line']}` (SHA-256 `{secret['sha256']}`)"
            )
        if len(analysis.secrets) > 50:
            lines.append(f"- {len(analysis.secrets) - 50} more locations are in `analysis.json`.")
    else:
        lines.append("- No candidate secret locations were found.")

    lines.extend([
        "",
        "## Suggested dynamic sequence",
        "",
        "1. Exercise each unpermissioned exported component with type-correct, harmless inputs.",
        "2. Trace network initialization before attempting endpoint or entitlement tests.",
        "3. Spawn under Frida for early-loaded code; attach for stable interactive flows.",
        "4. Record a baseline, one controlled change, and a postcondition for every experiment.",
        "5. Reset application or emulator state before claiming reproducibility.",
        "",
    ])
    path.write_text("\n".join(lines))


def _hash_inputs(paths: list[Path]) -> str:
    digest = hashlib.sha256()
    for path in paths:
        digest.update(path.name.encode())
        digest.update(str(path.stat().st_size).encode())
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    return digest.hexdigest()


def _parse_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value, 0)
    except ValueError:
        return None


def _cmd_exists(cmd: str) -> bool:
    return executable(cmd) is not None


async def _run_with_progress(name: str, command: list[str], **kwargs):
    """Run a long static stage while emitting proof-of-life log messages."""
    started = time.monotonic()
    task = asyncio.create_task(run(command, **kwargs))
    while True:
        done, _ = await asyncio.wait({task}, timeout=30)
        if task in done:
            return await task
        log.info("%s still running (%.0fs elapsed)", name, time.monotonic() - started)
