from __future__ import annotations

import asyncio
import zipfile
from pathlib import Path

from golem import static
from golem.native import extract_native_libraries, parse_readelf
from golem.ipc import IPCProbeRequest
from golem.ipc_plan import build_static_ipc_probe_plan
from golem.runner import CommandResult
from golem.static import (
    APKAnalysis,
    _analyze_native_libs,
    _build_chain_hypotheses,
    _parse_manifest,
    _run_hermes,
    _scan_sources,
)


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
    assert activity["canonical_component"] == "com.example.target.LinkActivity"
    assert activity["intent_filters"][0]["actions"] == ["android.intent.action.VIEW"]


def test_static_ipc_plan_is_bounded_unvalidated_and_keeps_filters_separate(tmp_path):
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.target">
  <uses-sdk android:targetSdkVersion="35" />
  <permission android:name="com.example.READ" android:protectionLevel="signature" />
  <application>
    <activity android:name=".Links" android:exported="true">
      <intent-filter>
        <action android:name="com.example.FIRST" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="first" android:host="open" android:path="/one" />
      </intent-filter>
      <intent-filter>
        <action android:name="com.example.SECOND" />
        <data android:scheme="second" android:host="open" android:path="/two" />
      </intent-filter>
    </activity>
    <provider android:name=".Items" android:exported="true"
        android:authorities="com.example.items;com.example.alt"
        android:readPermission="com.example.READ" />
  </application>
</manifest>"""
    )
    analysis = APKAnalysis(apk_path="target.apk")
    _parse_manifest(manifest, analysis)
    plan = build_static_ipc_probe_plan(analysis)

    assert plan["status"] == "unvalidated_static_candidates"
    assert plan["truncated"] is False
    assert all(item["status"] == "unvalidated" for item in plan["candidates"])
    assert all(item["safety"]["automatic_execution"] is False for item in plan["candidates"])
    activity = [
        item for item in plan["candidates"]
        if item["target"]["kind"] == "activity" and item["request"]["uri"]
    ]
    assert {(item["request"]["action"], item["request"]["uri"]) for item in activity} == {
        ("com.example.FIRST", "first://open/one"),
        ("com.example.SECOND", "second://open/two"),
    }
    assert all(
        IPCProbeRequest.from_dict(item["request"])
        for item in plan["candidates"]
    )
    providers = [item for item in plan["candidates"] if item["target"]["kind"] == "provider"]
    assert {item["target"]["authority"] for item in providers} == {
        "com.example.items",
        "com.example.alt",
    }
    assert all(item["target"]["permission"] == "com.example.READ" for item in providers)
    assert analysis.declared_permissions[0]["protection_level"] == "signature"


def test_static_ipc_candidate_ids_ignore_workspace_path_and_deduplicate_splits():
    component = {
        "type": "receiver",
        "name": ".Receiver",
        "canonical_component": "com.example.target.Receiver",
        "exported": "true",
        "exported_basis": "explicit",
        "enabled": "true",
        "permission": None,
        "permission_source": "none",
        "manifest_path": "/workspace/a/AndroidManifest.xml",
    }
    first = APKAnalysis(
        apk_path="a.apk",
        package_name="com.example.target",
        exported_components=[component, {**component, "manifest_path": "/workspace/a/split/AndroidManifest.xml"}],
    )
    second = APKAnalysis(
        apk_path="b.apk",
        package_name="com.example.target",
        exported_components=[{**component, "manifest_path": "/different/root/AndroidManifest.xml"}],
    )
    first_plan = build_static_ipc_probe_plan(first)
    second_plan = build_static_ipc_probe_plan(second)
    assert len(first_plan["candidates"]) == 1
    assert first_plan["candidates"][0]["id"] == second_plan["candidates"][0]["id"]
    assert len(first_plan["candidates"][0]["source"]["manifest_paths"]) == 2


def test_source_scan_redacts_secrets_and_locates_execution_sinks(tmp_path):
    source = tmp_path / "sources" / "com" / "example" / "Loader.java"
    source.parent.mkdir(parents=True)
    source.write_text(
        """package com.example;
class Loader {
  String api_key = "abcdefghijklmnop123456";
  String key = "This is the super secret key 123";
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
    assert {secret["type"] for secret in analysis.secrets} >= {"api_key", "key_material"}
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


def test_hybrid_webview_signals_form_one_unvalidated_parent_hypothesis(tmp_path):
    source = tmp_path / "jadx" / "sources" / "com" / "example" / "Hybrid.java"
    source.parent.mkdir(parents=True)
    source.write_text(
        '''package com.example;
class Hybrid {
  void wire() {
    addWebMessageListener("bridge", new String[]{"*"}, listener);
    createWebMessageChannel();
  }
  boolean shouldOverrideUrlLoading(WebView view, String url) { return false; }
  void onMessageFromJavascript(String message) { db.rawQuery(message, null); }
}
'''
    )
    asset = tmp_path / "apktool" / "assets" / "embed.html"
    asset.parent.mkdir(parents=True)
    asset.write_text('<iframe sandbox="allow-scripts allow-top-navigation-by-user-activation">')
    analysis = APKAnalysis(apk_path="target.apk", package_name="com.example")

    asyncio.run(_scan_sources(tmp_path, analysis))
    _build_chain_hypotheses(analysis)

    names = {signal["signal"] for signal in analysis.review_signals}
    assert {
        "WebMessage listener",
        "wildcard WebMessage origin",
        "WebMessage channel",
        "navigation callback",
        "native command dispatcher",
        "raw SQL",
        "embedded top-navigation capability",
    } <= names
    assert analysis.chain_hypotheses[0]["status"] == "unvalidated"
    assert analysis.chain_hypotheses[0]["id"] == "hybrid-webview-privileged-sink"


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

    async def base_stage(apk, out, target, **kwargs):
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


def test_hermes_stage_decompiles_bytecode_into_the_scanned_tree(tmp_path, monkeypatch):
    output = tmp_path / "analysis"
    bundle = output / "apktool" / "assets" / "index.android.bundle"
    bundle.parent.mkdir(parents=True)
    bundle.write_bytes(b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f" + (98).to_bytes(4, "little"))
    analysis = APKAnalysis(apk_path="target.apk", resources_dir=output / "apktool")

    async def decompile(command, **kwargs):
        Path(command[-1]).write_text('const endpoint = "https://api.example.test/v1";')
        return CommandResult(
            command=command,
            returncode=0,
            stdout="",
            stderr="warning\n" * 100,
            stderr_truncated=True,
        )

    monkeypatch.setattr(static, "_cmd_exists", lambda name: True)
    monkeypatch.setattr(static, "run_bounded", decompile)

    asyncio.run(_run_hermes(output, analysis))
    asyncio.run(_scan_sources(output, analysis))

    stage = next(item for item in analysis.stages if item["name"] == "hermes")
    assert stage["status"] == "warnings"
    assert stage["results"][0]["bytecode_version"] == 98
    assert stage["results"][0]["stderr_truncated"] is True
    assert (output / "hermes" / ".golem-complete").is_file()
    assert "https://api.example.test/v1" in analysis.endpoints

    cached = APKAnalysis(apk_path="target.apk", resources_dir=output / "apktool")
    asyncio.run(_run_hermes(output, cached))
    assert cached.stages[-1]["status"] == "warnings"
    assert cached.stages[-1]["cached"] is True


def test_hermes_stage_reports_missing_optional_decompiler(tmp_path, monkeypatch):
    output = tmp_path / "analysis"
    bundle = output / "apktool" / "assets" / "index.android.bundle"
    bundle.parent.mkdir(parents=True)
    bundle.write_bytes(b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f" + (98).to_bytes(4, "little"))
    analysis = APKAnalysis(apk_path="target.apk", resources_dir=output / "apktool")
    monkeypatch.setattr(static, "_cmd_exists", lambda name: False)

    asyncio.run(_run_hermes(output, analysis))

    assert analysis.stages[-1]["status"] == "missing"
    assert analysis.stages[-1]["bundles"] == 1


def test_hermes_stage_keeps_legacy_cached_output_as_a_warning(tmp_path, monkeypatch):
    output = tmp_path / "analysis"
    bundle = output / "apktool" / "assets" / "index.android.bundle"
    bundle.parent.mkdir(parents=True)
    bundle.write_bytes(b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f" + (98).to_bytes(4, "little"))
    cache = output / "hermes"
    cache.mkdir()
    (cache / "000-index.android.bundle.js").write_text("var app = true;")
    (cache / ".golem-complete").write_text("ok\n")
    analysis = APKAnalysis(apk_path="target.apk", resources_dir=output / "apktool")
    monkeypatch.setattr(static, "_cmd_exists", lambda name: True)

    asyncio.run(_run_hermes(output, analysis))

    assert analysis.stages[-1]["status"] == "warnings"
    assert analysis.stages[-1]["cached"] is True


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
    assert summary["stage_health"] == "ok"
    assert len(summary["top_exported_components"]) == 2
    assert len(summary["top_review_signals"]) == 2
    assert summary["counts"]["review_signals"] == 7
    assert summary["truncated"]["review_signals"] is True


def test_native_extraction_deduplicates_archive_entries(tmp_path):
    first = tmp_path / "base.apk"
    second = tmp_path / "split.apk"
    for apk in (first, second):
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr("lib/x86_64/libtarget.so", b"\x7fELFsame")

    libraries = extract_native_libraries([first, second], tmp_path / "analysis")

    assert len(libraries) == 1
    assert libraries[0]["abi"] == "x86_64"
    assert len(libraries[0]["sources"]) == 2
    assert Path(libraries[0]["path"]).read_bytes() == b"\x7fELFsame"


def test_readelf_parser_prioritizes_unsafe_jni_library():
    output = """
  Class:                             ELF64
  Type:                              DYN (Shared object file)
  Machine:                           Advanced Micro Devices X86-64
  GNU_STACK      0x000000 0x000000 0x000000 0x00000 0x00000 RWE 0x10
  GNU_RELRO      0x002000 0x002000 0x002000 0x00100 0x00100 R   0x1
 0x000000000000001e (FLAGS)              BIND_NOW
Symbol table '.dynsym' contains 4 entries:
   1: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND strcpy
   2: 0000000000000550    50 FUNC    GLOBAL DEFAULT   12 Java_com_example_Target_copy
   3: 0000000000000590    12 FUNC    GLOBAL DEFAULT   12 JNI_OnLoad
"""

    parsed = parse_readelf(output)

    assert parsed["dangerous_imports"] == ["strcpy"]
    assert parsed["nx_stack"] is False
    assert parsed["relro"] == "full"
    assert parsed["stack_canary"] is False
    assert parsed["jni_exports"] == ["JNI_OnLoad", "Java_com_example_Target_copy"]


def test_native_review_groups_equivalent_abi_variants(tmp_path, monkeypatch):
    async def fake_analysis(apks, output_dir):
        common = {
            "name": "libtarget.so",
            "dangerous_imports": ["strcpy"],
            "jni_exports": ["Java_com_example_Target_copy"],
            "nx_stack": False,
            "stack_canary": False,
        }
        return [
            {**common, "abi": "arm64-v8a", "sha256": "a" * 64, "path": "/tmp/arm.so"},
            {**common, "abi": "x86_64", "sha256": "b" * 64, "path": "/tmp/x86.so"},
        ], {"name": "native-analysis", "status": "ok"}

    monkeypatch.setattr("golem.native.analyze_native_libraries", fake_analysis)
    analysis = APKAnalysis(apk_path="target.apk")

    asyncio.run(_analyze_native_libs([tmp_path / "target.apk"], tmp_path, analysis))

    assert len(analysis.native_analysis) == 2
    assert sum(s["signal"] == "unsafe native memory APIs" for s in analysis.review_signals) == 1
    assert sum(s["signal"] == "executable native stack" for s in analysis.review_signals) == 1
    assert "arm64-v8a, x86_64" in analysis.review_signals[0]["guidance"]
