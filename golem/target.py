"""End-to-end target preparation for humans, agents, and CI harnesses."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path

from golem import config
from golem.acquire import AcquisitionResult, get_play_info, pull_from_play
from golem.doctor import diagnose
from golem.static import APKAnalysis, analyze_apks


@dataclass
class TargetResult:
    package_name: str
    workspace: str
    acquisition: AcquisitionResult
    analysis: APKAnalysis | None
    readiness: dict
    next_actions: list[dict]
    manifest_path: str

    def to_dict(self) -> dict:
        return {
            "ok": True,
            "package_name": self.package_name,
            "workspace": self.workspace,
            "acquisition": self.acquisition.to_dict(),
            "analysis": self.analysis.to_dict() if self.analysis else None,
            "readiness": self.readiness,
            "next_actions": self.next_actions,
            "manifest_path": self.manifest_path,
        }

    def summary(self) -> str:
        lines = [
            self.acquisition.summary(),
            f"workspace: {self.workspace}",
        ]
        if self.analysis:
            lines.extend(
                [
                    f"exported components: {len(self.analysis.exported_components)}",
                    f"review signals: {len(self.analysis.review_signals)}",
                    f"static report: {self.analysis.report_path}",
                ]
            )
            lines.extend(self.analysis.stage_status_lines())
        lines.append("next actions:")
        for index, action in enumerate(self.next_actions[:8], 1):
            lines.append(f"  {index}. {action['action']}")
        return "\n".join(lines)

    def agent_summary(self, *, limit: int = 25) -> dict:
        """Return the execution handoff without embedding the full static report."""
        compact_actions = []
        for action in self.next_actions[:limit]:
            item = dict(action)
            targets = item.get("targets")
            if isinstance(targets, list) and len(targets) > limit:
                item["targets"] = targets[:limit]
                item["target_count"] = len(targets)
                item["targets_truncated"] = True
            compact_actions.append(item)
        return {
            "ok": True,
            "package_name": self.package_name,
            "workspace": self.workspace,
            "manifest_path": self.manifest_path,
            "acquisition": {
                "version_code": self.acquisition.version_code,
                "version_name": self.acquisition.version_name,
                "install_set": self.acquisition.install_set,
                "manifest_path": self.acquisition.manifest_path,
            },
            "analysis": self.analysis.agent_summary(limit=limit)
            if self.analysis
            else None,
            "readiness_summary": self.readiness.get("summary", {}),
            "next_actions": compact_actions,
            "truncated": {"next_actions": len(self.next_actions) > limit},
        }


async def prepare_target(
    package_name: str,
    *,
    workspace: str | os.PathLike[str] | None = None,
    arch: str = "x86_64",
    locales: list[str] | None = None,
    version_code: int | None = None,
    run_static: bool = True,
    include_extras: bool = True,
    timeout: float = 1800,
    stage_timeouts: dict[str, float] | None = None,
    timeout_scale: float | None = None,
) -> TargetResult:
    """Acquire the latest app, analyze all splits, and emit an execution plan."""
    root = (
        Path(workspace).expanduser().resolve()
        if workspace
        else (config.ARTIFACTS_DIR / "targets" / package_name).resolve()
    )
    root.mkdir(parents=True, exist_ok=True)

    readiness = (await diagnose(profile="acquire")).to_dict()
    if version_code is None:
        play_info = await get_play_info(package_name, arch=arch)
        version_code = play_info.version_code
    apk_dir = root / "apk" / str(version_code)
    acquisition = await pull_from_play(
        package_name,
        output_dir=apk_dir,
        arch=arch,
        locales=locales,
        version_code=version_code,
        include_extras=include_extras,
        timeout=timeout,
    )

    analysis = None
    if run_static:
        version_label = str(acquisition.version_code or "unknown")
        static_dir = root / "static" / version_label
        analysis = await analyze_apks(
            acquisition.install_set,
            output_dir=str(static_dir),
            stage_timeouts=stage_timeouts,
            timeout_scale=timeout_scale,
        )

    actions = _next_actions(acquisition, analysis)
    manifest_path = root / "target.json"
    result = TargetResult(
        package_name=package_name,
        workspace=str(root),
        acquisition=acquisition,
        analysis=analysis,
        readiness=readiness,
        next_actions=actions,
        manifest_path=str(manifest_path),
    )
    _write_json_atomic(manifest_path, result.to_dict())
    return result


def _next_actions(
    acquisition: AcquisitionResult, analysis: APKAnalysis | None
) -> list[dict]:
    actions: list[dict] = [
        {
            "phase": "install",
            "action": "Install the complete APK set on an ABI-compatible disposable device.",
            "command": ["adb", "install-multiple", "-r", *acquisition.install_set],
            "success_condition": f"pm path {acquisition.package_name} lists the installed base and splits",
        }
    ]
    if analysis is None:
        return actions

    unprotected = [
        component
        for component in analysis.exported_components
        if not component.get("permission")
    ]
    if unprotected:
        actions.append(
            {
                "phase": "ipc",
                "action": f"Exercise {len(unprotected)} exported components that have no manifest permission.",
                "targets": unprotected,
                "success_condition": "Each test records its input, result, target process, and state delta.",
            }
        )
    if analysis.deep_links:
        actions.append(
            {
                "phase": "deep-links",
                "action": f"Test {len(analysis.deep_links)} declared deep-link patterns with benign boundary inputs.",
                "targets": analysis.deep_links,
                "success_condition": "Navigation, authentication, origin validation, and parameter handling are mapped.",
            }
        )

    high_categories = sorted(
        {
            item["category"]
            for item in analysis.review_signals
            if item["priority"] == "high"
        }
    )
    if high_categories:
        actions.append(
            {
                "phase": "trace",
                "action": "Trace attacker control and runtime reachability for high-priority static signals.",
                "categories": high_categories,
                "success_condition": "Every candidate is classified as unreachable, safe, primitive-only, or impact-proven.",
            }
        )
    if analysis.endpoints:
        actions.append(
            {
                "phase": "network",
                "action": "Map first-party endpoints to initiating UI actions and Java call stacks.",
                "target_count": len(analysis.endpoints),
                "success_condition": "Captured requests identify authentication, signing, tenancy, and object ownership controls.",
            }
        )
    if analysis.native_libs:
        actions.append(
            {
                "phase": "native",
                "action": "Map JNI entry points and file/media inputs for bundled native libraries.",
                "target_count": len(analysis.native_libs),
                "success_condition": "Untrusted inputs reaching native parsers are isolated for local fuzzing.",
            }
        )
    actions.append(
        {
            "phase": "evidence",
            "action": "Record a clean baseline and reset point before state-changing experiments.",
            "success_condition": "Every claimed impact has a before-state, one controlled action, and an after-state.",
        }
    )
    return actions


def _write_json_atomic(path: Path, data: dict) -> None:
    data["generated_at"] = time.time()
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(data, indent=2, default=str) + "\n")
    temporary.replace(path)
