from __future__ import annotations

import zipfile

import pytest

from golem import acquire
from golem.errors import GolemError


def _apk(path, *, abi: str | None = None):
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"manifest")
        if abi:
            archive.writestr(f"lib/{abi}/libtarget.so", b"ELF")


def test_inventory_builds_install_set_and_ignores_nested_apks(tmp_path, monkeypatch):
    base = tmp_path / "com.example.target-7.apk"
    split = tmp_path / "com.example.target-7-config.x86_64.apk"
    nested = tmp_path / "old" / "com.example.target-6.apk"
    nested.parent.mkdir()
    _apk(base)
    _apk(split, abi="x86_64")
    _apk(nested)

    def badging(path):
        if "config.x86_64" in path.name:
            return {
                "name": "com.example.target",
                "versionCode": "7",
                "split": "config.x86_64",
            }
        if path.parent == nested.parent:
            return {"name": "com.example.target", "versionCode": "6"}
        return {
            "name": "com.example.target",
            "versionCode": "7",
            "versionName": "1.2.3",
            "sdkVersion": "24",
            "targetSdkVersion": "35",
        }

    monkeypatch.setattr(acquire, "_aapt_badging", badging)
    result = acquire.inventory_download(
        "com.example.target", tmp_path, requested_arch="x86_64"
    )

    assert result.version_code == 7
    assert result.version_name == "1.2.3"
    assert result.base_apk.min_sdk == 24
    assert result.base_apk.target_sdk == 35
    assert result.install_set == [str(base.resolve()), str(split.resolve())]
    assert next(
        item for item in result.artifacts if item.role == "split"
    ).native_abis == ("x86_64",)


def test_inventory_rejects_multiple_base_apks(tmp_path, monkeypatch):
    _apk(tmp_path / "one.apk")
    _apk(tmp_path / "two.apk")
    monkeypatch.setattr(
        acquire,
        "_aapt_badging",
        lambda path: {"name": "com.example.target", "versionCode": "7"},
    )

    with pytest.raises(GolemError, match="expected one base APK") as failure:
        acquire.inventory_download("com.example.target", tmp_path)
    assert failure.value.code == "base_apk_ambiguous"


def test_invalid_package_is_rejected_before_network_access():
    with pytest.raises(GolemError) as failure:
        __import__("asyncio").run(acquire.pull_from_play("../../unsafe"))
    assert failure.value.code == "invalid_package"
