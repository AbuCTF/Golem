from __future__ import annotations

import json
from pathlib import Path
import sys
from types import SimpleNamespace
import zipfile

import pytest

from golem.coverage import CoverageLedger, build_static_coverage
from golem.cli import main
from golem.errors import GolemError


def _analysis() -> SimpleNamespace:
    return SimpleNamespace(
        package_name="com.example.target",
        version="1.2.3",
        stages=[
            {"name": "apktool", "status": "ok"},
            {"name": "source-scan", "status": "ok"},
            {"name": "jadx", "status": "warnings", "hint": "inspect jadx log"},
        ],
        native_analysis=[
            {
                "abi": "arm64-v8a",
                "name": "libtarget.so",
                "sha256": "a" * 64,
                "hardening": {"nx": True},
                "dangerous_imports": ["strcpy"],
                "jni_exports": ["Java_com_example_target_Native_run"],
            }
        ],
        activities=[".MainActivity"],
        services=[".SyncService"],
        receivers=[],
        providers=[".RecordsProvider"],
        endpoints=[
            "https://user:secret@api.example.test/v1/records?token=secret#fragment"
        ],
    )


def _fixture(tmp_path: Path) -> tuple[Path, Path]:
    apk = tmp_path / "target.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("classes.dex", b"dex\n035\x00")
        archive.writestr("assets/config.json", b"{}")
        archive.writestr("lib/arm64-v8a/libtarget.so", b"ELF")
    root = tmp_path / "analysis"
    source = root / "jadx" / "sources" / "com" / "example" / "target"
    source.mkdir(parents=True)
    (source / "MainActivity.java").write_text(
        "package com.example.target;\nclass MainActivity { void open() {} }\n"
    )
    smali = root / "apktool" / "smali" / "com" / "vendor" / "sdk"
    smali.mkdir(parents=True)
    (smali / "Client.smali").write_text(".class public Lcom/vendor/sdk/Client;\n")
    return apk, root


def test_static_coverage_accounts_for_artifacts_and_keeps_semantic_review_open(tmp_path):
    apk, root = _fixture(tmp_path)

    database, built_summary = build_static_coverage([apk], root, _analysis())

    assert database == root / "coverage.sqlite3"
    assert built_summary["semantic_review_complete"] is False
    assert built_summary["verdict"] is None
    assert built_summary["by_kind"] == {
        "apk_entry": 3,
        "component": 3,
        "endpoint": 1,
        "native_library": 1,
        "source_file": 2,
    }
    assert json.loads((root / "coverage-summary.json").read_text()) == built_summary

    with CoverageLedger(database) as ledger:
        first_party = ledger.query(kind="source_file", origin="first-party")
        dependency = ledger.query(kind="source_file", origin="dependency")
        endpoints = ledger.query(kind="endpoint")
        gaps = ledger.gaps()

    assert first_party["returned"] == 1
    assert dependency["returned"] == 1
    assert endpoints["items"][0]["details"]["endpoint"] == (
        "https://api.example.test/v1/records"
    )
    assert gaps["gaps"][0]["locator"] == "stages/jadx"


def test_coverage_merges_endpoints_that_only_differ_by_credentials_or_query(tmp_path):
    apk, root = _fixture(tmp_path)
    analysis = _analysis()
    analysis.endpoints.extend(
        [
            "https://api.example.test/v1/records?token=other",
            "https://second:password@api.example.test/v1/records#other",
        ]
    )

    database, summary = build_static_coverage([apk], root, analysis)

    assert summary["by_kind"]["endpoint"] == 1
    with CoverageLedger(database) as ledger:
        endpoint = ledger.query(kind="endpoint")["items"][0]
    assert endpoint["details"] == {
        "endpoint": "https://api.example.test/v1/records",
        "observations": 3,
    }


def test_source_slice_is_bounded_and_only_reads_registered_source(tmp_path):
    apk, root = _fixture(tmp_path)
    database, _ = build_static_coverage([apk], root, _analysis())

    with CoverageLedger(database) as ledger:
        item = ledger.query(
            kind="source_file", text="MainActivity.java"
        )["items"][0]
        source = ledger.source_slice(item["id"], start_line=2, line_count=1)
        with pytest.raises(GolemError, match="does not exist"):
            ledger.source_slice("0" * 64)

    assert source["text"] == "class MainActivity { void open() {} }"
    assert source["line_count"] == 1
    assert source["verdict"] is None


def test_coverage_database_must_remain_bound_to_its_analysis_directory(tmp_path):
    apk, root = _fixture(tmp_path)
    database, _ = build_static_coverage([apk], root, _analysis())
    moved = tmp_path / "moved.sqlite3"
    moved.write_bytes(database.read_bytes())

    with pytest.raises(GolemError, match="not bound"):
        CoverageLedger(moved)


def test_coverage_cli_queries_and_slices_registered_sources(
    tmp_path, monkeypatch, capsys
):
    apk, root = _fixture(tmp_path)
    database, _ = build_static_coverage([apk], root, _analysis())
    with CoverageLedger(database) as ledger:
        item_id = ledger.query(kind="source_file", text="MainActivity.java")[
            "items"
        ][0]["id"]

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "golem",
            "coverage",
            str(database),
            "slice",
            item_id,
            "--start-line",
            "2",
            "--lines",
            "1",
        ],
    )
    main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["text"] == "class MainActivity { void open() {} }"
    assert payload["verdict"] is None
