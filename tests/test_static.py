from __future__ import annotations

import asyncio
from pathlib import Path

from golem import static
from golem.runner import CommandResult
from golem.static import APKAnalysis, _parse_manifest, _scan_sources


def test_manifest_inventory_preserves_component_security_context(tmp_path):
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.target" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="35" />
  <uses-permission android:name="android.permission.INTERNET" />
  <application android:debuggable="false" android:allowBackup="true"
      android:usesCleartextTraffic="true">
    <service android:name=".DownloadService" android:exported="true">
      <intent-filter><action android:name="com.example.DOWNLOAD" /></intent-filter>
    </service>
    <activity android:name=".LinkActivity" android:exported="true"
        android:permission="com.example.PRIVILEGED">
      <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="example" android:host="open" android:pathPrefix="/item" />
      </intent-filter>
    </activity>
    <activity-alias android:name=".Alias" android:targetActivity=".LinkActivity"
        android:exported="true" />
  </application>
</manifest>
"""
    )
    analysis = APKAnalysis(apk_path="target.apk")
    _parse_manifest(manifest, analysis)

    assert analysis.package_name == "com.example.target"
    assert analysis.target_sdk == 35
    assert analysis.application_flags["allow_backup"] == "true"
    assert analysis.application_flags["uses_cleartext_traffic"] == "true"
    assert analysis.deep_links == ["example://open/item"]
    service = next(
        item for item in analysis.exported_components if item["type"] == "service"
    )
    assert service["permission"] is None
    activity = next(
        item for item in analysis.exported_components if item["type"] == "activity"
    )
    assert activity["permission"] == "com.example.PRIVILEGED"
    alias = next(
        item
        for item in analysis.exported_components
        if item["type"] == "activity-alias"
    )
    assert alias["target_activity"] == ".LinkActivity"


def test_source_scan_redacts_secrets_and_locates_execution_sinks(tmp_path):
    source = tmp_path / "sources" / "com" / "example" / "Loader.java"
    source.parent.mkdir(parents=True)
    source.write_text(
        """package com.example;
class Loader {
  String api_key = "abcdefghijklmnop123456";
  String endpoint = "https://api.example.test/v1/jobs";
  void load(String path) { new DexClassLoader(path, null, null, null); }
  void run(String command) throws Exception { Runtime.getRuntime().exec(command); }
}
"""
    )
    analysis = APKAnalysis(apk_path="target.apk")
    asyncio.run(_scan_sources(tmp_path, analysis))

    assert analysis.source_files_scanned == 1
    assert analysis.endpoints == ["https://api.example.test/v1/jobs"]
    assert analysis.secrets[0]["preview"] != "abcdefghijklmnop123456"
    assert {signal["signal"] for signal in analysis.review_signals} >= {
        "DexClassLoader",
        "Runtime.exec",
    }


def test_source_scan_keeps_smali_visibility_when_java_is_unavailable(tmp_path):
    source = (
        tmp_path / "apktool" / "smali_classes2" / "com" / "example" / "Runner.smali"
    )
    source.parent.mkdir(parents=True)
    source.write_text(
        """.class public Lcom/example/Runner;
.method public run(Ljava/lang/String;)V
    invoke-virtual {v0, p1}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;
    const-string v1, "https://api.example.test/v2/run"
    return-void
.end method
"""
    )
    analysis = APKAnalysis(apk_path="target.apk", package_name="com.example")
    asyncio.run(_scan_sources(tmp_path, analysis))

    runtime = next(
        item for item in analysis.review_signals if item["signal"] == "Runtime.exec"
    )
    assert runtime["origin"] == "first-party"
    assert runtime["file"].endswith("Runner.smali")
    assert "https://api.example.test/v2/run" in analysis.endpoints


def test_manifest_without_decoded_sdk_values_preserves_base_metadata(tmp_path):
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest package="com.example.target"><application /></manifest>'
    )
    analysis = APKAnalysis(
        apk_path="target.apk",
        version="2.3",
        min_sdk=24,
        target_sdk=35,
    )

    _parse_manifest(manifest, analysis)

    assert analysis.version == "2.3"
    assert analysis.min_sdk == 24
    assert analysis.target_sdk == 35


def test_apktool_stage_decodes_every_split(tmp_path, monkeypatch):
    base = tmp_path / "base.apk"
    split = tmp_path / "config.x86_64.apk"
    base.touch()
    split.touch()
    output = tmp_path / "analysis"
    output.mkdir()
    analysis = APKAnalysis(apk_path=str(base))

    async def base_stage(apk, out, target):
        target.resources_dir = out / "apktool"
        target.resources_dir.mkdir()

    async def decode_stage(label, command, **kwargs):
        destination = Path(command[4])
        destination.mkdir(parents=True)
        return CommandResult(command=command, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(static, "_cmd_exists", lambda name: True)
    monkeypatch.setattr(static, "_run_apktool", base_stage)
    monkeypatch.setattr(static, "_run_with_progress", decode_stage)

    asyncio.run(static._run_apktool_set([base, split], output, analysis))

    assert len(analysis.split_resource_dirs) == 1
    assert Path(analysis.split_resource_dirs[0]).is_dir()
    assert (output / "apktool-splits" / ".golem-complete").is_file()
    assert analysis.stages[-1]["decoded"] == 1


def test_agent_summary_is_bounded_and_points_to_full_report():
    analysis = APKAnalysis(
        apk_path="base.apk",
        apk_paths=["base.apk", "config.apk"],
        report_path="/tmp/analysis.json",
        exported_components=[{"name": str(index)} for index in range(5)],
        review_signals=[{"signal": str(index)} for index in range(7)],
    )

    summary = analysis.agent_summary(limit=2)

    assert summary["report_path"] == "/tmp/analysis.json"
    assert len(summary["top_exported_components"]) == 2
    assert len(summary["top_review_signals"]) == 2
    assert summary["counts"]["review_signals"] == 7
    assert summary["truncated"]["review_signals"] is True
