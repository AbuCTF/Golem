"""Google Play acquisition and split-APK inventory.

The module deliberately wraps the public ``gplaydl`` command instead of its
private Python internals. This keeps Golem compatible across gplaydl releases
and gives CLI, MCP, and library users the same behavior.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from golem import config
from golem.errors import GolemError
from golem.runner import executable, run

_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_BADGING_VALUE = re.compile(r"([A-Za-z][A-Za-z0-9]*)='([^']*)'")
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


@dataclass(frozen=True)
class APKArtifact:
    path: str
    filename: str
    role: str
    size: int
    sha256: str
    package_name: str | None = None
    version_code: int | None = None
    version_name: str | None = None
    split_name: str | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    native_abis: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        data = asdict(self)
        data["native_abis"] = list(self.native_abis)
        return data


@dataclass
class AcquisitionResult:
    package_name: str
    requested_arch: str
    requested_locales: list[str]
    output_dir: str
    version_code: int | None = None
    version_name: str | None = None
    artifacts: list[APKArtifact] = field(default_factory=list)
    additional_files: list[str] = field(default_factory=list)
    manifest_path: str | None = None
    acquired_at: float = field(default_factory=time.time)

    @property
    def base_apk(self) -> APKArtifact | None:
        return next((item for item in self.artifacts if item.role == "base"), None)

    @property
    def install_set(self) -> list[str]:
        ordered = sorted(
            self.artifacts, key=lambda item: (item.role != "base", item.filename)
        )
        return [item.path for item in ordered]

    def to_dict(self) -> dict:
        return {
            "ok": True,
            "package_name": self.package_name,
            "version_code": self.version_code,
            "version_name": self.version_name,
            "requested_arch": self.requested_arch,
            "requested_locales": self.requested_locales,
            "output_dir": self.output_dir,
            "base_apk": self.base_apk.path if self.base_apk else None,
            "install_set": self.install_set,
            "artifacts": [item.to_dict() for item in self.artifacts],
            "additional_files": self.additional_files,
            "manifest_path": self.manifest_path,
            "acquired_at": self.acquired_at,
        }

    def summary(self) -> str:
        version = self.version_name or "unknown"
        if self.version_code is not None:
            version += f" ({self.version_code})"
        return (
            f"package: {self.package_name}\n"
            f"version: {version}\n"
            f"APKs: {len(self.artifacts)} (base + {max(0, len(self.artifacts) - 1)} splits)\n"
            f"output: {self.output_dir}"
        )


@dataclass(frozen=True)
class PlayAppInfo:
    package_name: str
    version_code: int
    version_name: str

    def to_dict(self) -> dict:
        return asdict(self)


async def get_play_info(
    package_name: str, *, arch: str = "arm64", timeout: float = 120
) -> PlayAppInfo:
    """Resolve the latest Play version before choosing a versioned workspace."""
    if not _PACKAGE_RE.fullmatch(package_name):
        raise GolemError(
            "invalid_package", f"invalid Android package name: {package_name!r}"
        )
    result = await run(
        ["gplaydl", "info", package_name, "--arch", arch],
        timeout=timeout,
        error_code="play_info_failed",
        hints=["Run 'gplaydl auth' and retry."],
    )
    output = _ANSI.sub("", result.stdout + "\n" + result.stderr)
    version_match = re.search(r"Version\s*│\s*(.*?)\s*\((\d+)\)", output)
    if not version_match:
        raise GolemError(
            "play_info_unrecognized",
            "gplaydl returned app information in an unrecognized format",
            hints=["Upgrade Golem or pass an explicit version code."],
            context={"output_tail": output[-2000:]},
        )
    return PlayAppInfo(
        package_name=package_name,
        version_code=int(version_match.group(2)),
        version_name=version_match.group(1).strip(),
    )


async def pull_from_play(
    package_name: str,
    *,
    output_dir: str | os.PathLike[str] | None = None,
    arch: str = "arm64",
    locales: list[str] | None = None,
    version_code: int | None = None,
    include_splits: bool = True,
    include_extras: bool = True,
    dex_metadata: bool = False,
    email: str | None = None,
    dispenser: str | None = None,
    timeout: float = 900,
) -> AcquisitionResult:
    """Download an app and its install-time splits from Google Play.

    The latest Play version is selected when ``version_code`` is omitted.
    Existing files are inventoried too, which makes retries idempotent.
    """
    if not _PACKAGE_RE.fullmatch(package_name):
        raise GolemError(
            "invalid_package",
            f"invalid Android package name: {package_name!r}",
            hints=["Use a package ID such as com.example.application."],
        )
    if executable("gplaydl") is None:
        raise GolemError(
            "gplaydl_missing",
            "Google Play acquisition requires gplaydl",
            hints=[
                "Install the play extra: pip install 'golem[play]'.",
                "Run gplaydl link once if this machine is not linked yet.",
            ],
        )

    locales = [locale.strip() for locale in (locales or []) if locale.strip()]
    root = (
        Path(output_dir) if output_dir else config.ARTIFACTS_DIR / "play" / package_name
    )
    root = root.expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)

    command = [
        "gplaydl",
        "download",
        package_name,
        "--output",
        str(root),
        "--arch",
        arch,
    ]
    if version_code is not None:
        command.extend(["--version", str(version_code)])
    if locales:
        command.extend(["--locale", ",".join(locales)])
    if not include_splits:
        command.append("--no-splits")
    if not include_extras:
        command.append("--no-extras")
    if dex_metadata:
        command.append("--dm")
    if email:
        command.extend(["--email", email])
    if dispenser:
        command.extend(["--dispenser", dispenser])

    await run(
        command,
        timeout=timeout,
        error_code="play_download_failed",
        hints=[
            "Run 'gplaydl auth' to verify the linked Google account.",
            "Use 'golem doctor --profile acquire' to inspect prerequisites.",
            "If Play does not serve the requested ABI, try arm64, armv7, x86, or x86_64.",
        ],
    )

    result = inventory_download(
        package_name,
        root,
        requested_arch=arch,
        requested_locales=locales,
    )
    manifest_path = root / "acquisition.json"
    result.manifest_path = str(manifest_path)
    _write_json_atomic(manifest_path, result.to_dict())
    return result


def inventory_download(
    package_name: str,
    directory: str | os.PathLike[str],
    *,
    requested_arch: str = "unknown",
    requested_locales: list[str] | None = None,
) -> AcquisitionResult:
    """Inventory and validate downloaded Play artifacts."""
    root = Path(directory).expanduser().resolve()
    # gplaydl writes an install set into one directory. Do not recurse into
    # neighboring version/ABI directories, which may contain another base APK.
    apks = sorted(root.glob("*.apk"))
    if not apks:
        raise GolemError(
            "play_download_empty",
            f"gplaydl completed but no APKs were found under {root}",
            hints=["Inspect the gplaydl account and retry the download."],
            context={"output_dir": str(root)},
        )

    artifacts = [inspect_apk(path) for path in apks]
    matching = [item for item in artifacts if item.package_name in {None, package_name}]
    if not matching:
        raise GolemError(
            "package_mismatch",
            f"downloaded APKs do not belong to {package_name}",
            context={
                "expected": package_name,
                "observed": sorted(
                    {item.package_name for item in artifacts if item.package_name}
                ),
            },
        )

    bases = [item for item in matching if item.role == "base"]
    if len(bases) != 1:
        raise GolemError(
            "base_apk_ambiguous",
            f"expected one base APK for {package_name}, found {len(bases)}",
            hints=[
                "Keep only one downloaded version in the output directory and retry."
            ],
            context={"candidates": [item.path for item in bases]},
        )

    base = bases[0]
    mismatched_versions = [
        item.path
        for item in matching
        if base.version_code is not None
        and item.version_code is not None
        and item.version_code != base.version_code
    ]
    if mismatched_versions:
        raise GolemError(
            "split_version_mismatch",
            "the output directory contains APKs from different app versions",
            hints=["Use a fresh output directory for each version."],
            context={
                "base_version": base.version_code,
                "mismatched": mismatched_versions,
            },
        )

    apk_paths = {Path(item.path) for item in matching}
    extras = [
        str(path)
        for path in sorted(root.rglob("*"))
        if path.is_file() and path not in apk_paths and path.name != "acquisition.json"
    ]
    return AcquisitionResult(
        package_name=package_name,
        version_code=base.version_code,
        version_name=base.version_name,
        requested_arch=requested_arch,
        requested_locales=requested_locales or [],
        output_dir=str(root),
        artifacts=matching,
        additional_files=extras,
    )


def inspect_apk(path: str | os.PathLike[str]) -> APKArtifact:
    """Return package, version, split, digest, and ABI metadata for an APK."""
    path = Path(path).expanduser().resolve()
    metadata = _aapt_badging(path)
    split_name = metadata.get("split")
    filename = path.name
    if split_name is None and ("config." in filename or filename.startswith("split_")):
        split_name = filename.rsplit(".apk", 1)[0]
    role = "split" if split_name else "base"
    abis = tuple(sorted(_native_abis(path)))

    version_code = None
    min_sdk = None
    target_sdk = None
    try:
        if metadata.get("versionCode"):
            version_code = int(metadata["versionCode"])
    except ValueError:
        pass
    try:
        min_sdk = int(metadata["sdkVersion"]) if metadata.get("sdkVersion") else None
        target_sdk = (
            int(metadata["targetSdkVersion"])
            if metadata.get("targetSdkVersion")
            else None
        )
    except ValueError:
        pass

    return APKArtifact(
        path=str(path.resolve()),
        filename=filename,
        role=role,
        size=path.stat().st_size,
        sha256=_sha256(path),
        package_name=metadata.get("name"),
        version_code=version_code,
        version_name=metadata.get("versionName"),
        split_name=split_name,
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        native_abis=abis,
    )


def _aapt_badging(path: Path) -> dict[str, str]:
    aapt = _find_build_tool("aapt2") or _find_build_tool("aapt")
    if not aapt:
        return {}
    completed = __import__("subprocess").run(
        [aapt, "dump", "badging", str(path)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if completed.returncode != 0:
        return {}
    lines = completed.stdout.splitlines()
    first = next((line for line in lines if line.startswith("package:")), "")
    metadata = dict(_BADGING_VALUE.findall(first))
    for key, names in {
        "sdkVersion": ("sdkVersion", "minSdkVersion"),
        "targetSdkVersion": ("targetSdkVersion",),
    }.items():
        match = re.search(
            rf"^(?:{'|'.join(names)}):'([^']+)'",
            completed.stdout,
            re.MULTILINE,
        )
        if match:
            metadata[key] = match.group(1)
    return metadata


def _find_build_tool(name: str) -> str | None:
    found = executable(name)
    if found:
        return found
    build_tools = config.ANDROID_HOME / "build-tools"
    if not build_tools.is_dir():
        return None
    candidates = sorted(build_tools.glob(f"*/{name}"), reverse=True)
    return str(candidates[0]) if candidates else None


def _native_abis(path: Path) -> set[str]:
    import zipfile

    try:
        with zipfile.ZipFile(path) as archive:
            return {
                name.split("/", 2)[1]
                for name in archive.namelist()
                if name.startswith("lib/") and name.count("/") >= 2
            }
    except (OSError, zipfile.BadZipFile):
        return set()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_json_atomic(path: Path, data: dict) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)
