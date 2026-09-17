from __future__ import annotations

from golem.acquire import AcquisitionResult, APKArtifact
from golem.static import APKAnalysis
from golem.target import TargetResult, _next_actions


def test_next_actions_prioritize_unprotected_ipc_and_code_loading():
    acquisition = AcquisitionResult(
        package_name="com.example.target",
        requested_arch="x86_64",
        requested_locales=[],
        output_dir="/tmp/apks",
        artifacts=[
            APKArtifact(
                path="/tmp/apks/base.apk",
                filename="base.apk",
                role="base",
                size=1,
                sha256="0" * 64,
                package_name="com.example.target",
            )
        ],
    )
    analysis = APKAnalysis(
        apk_path="/tmp/apks/base.apk",
        exported_components=[
            {"type": "service", "name": ".OpenService", "permission": None}
        ],
        review_signals=[{"category": "code-loading", "priority": "high"}],
        endpoints=["https://api.example.test"],
    )

    actions = _next_actions(acquisition, analysis)
    phases = [action["phase"] for action in actions]
    assert phases[:3] == ["install", "ipc", "trace"]
    assert "network" in phases


def test_target_agent_summary_does_not_embed_the_full_analysis():
    acquisition = AcquisitionResult(
        package_name="com.example.target",
        requested_arch="x86_64",
        requested_locales=[],
        output_dir="/tmp/apks",
        artifacts=[],
    )
    analysis = APKAnalysis(
        apk_path="/tmp/base.apk",
        report_path="/tmp/static/analysis.json",
        endpoints=[f"https://example.test/{index}" for index in range(100)],
    )
    result = TargetResult(
        package_name="com.example.target",
        workspace="/tmp/target",
        acquisition=acquisition,
        analysis=analysis,
        readiness={"summary": {"errors": 0}},
        next_actions=[],
        manifest_path="/tmp/target/target.json",
    )

    summary = result.agent_summary(limit=3)

    assert summary["analysis"]["counts"]["endpoints"] == 100
    assert "endpoints" not in summary["analysis"]
    assert summary["analysis"]["report_path"] == "/tmp/static/analysis.json"
