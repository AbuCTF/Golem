"""Native-library extraction and evidence-oriented ELF inspection."""

from __future__ import annotations

import hashlib
import re
import zipfile
from pathlib import Path, PurePosixPath

from golem.runner import executable, run


UNSAFE_MEMORY_IMPORTS = {
    "gets", "strcpy", "strcat", "sprintf", "vsprintf", "scanf", "sscanf", "fscanf",
}


def _readelf() -> str | None:
    return executable("llvm-readelf") or executable("readelf") or executable("greadelf")


def _safe_member(name: str) -> tuple[str, str] | None:
    parts = PurePosixPath(name).parts
    if len(parts) != 3 or parts[0] != "lib" or not parts[2].endswith(".so"):
        return None
    if any(part in {"", ".", ".."} for part in parts):
        return None
    return parts[1], parts[2]


def extract_native_libraries(apks: list[Path], output_dir: Path) -> list[dict]:
    """Extract unique APK libraries into stable ABI/digest paths."""
    root = output_dir / "native"
    root.mkdir(parents=True, exist_ok=True)
    observed: dict[tuple[str, str, str], dict] = {}
    for apk in apks:
        try:
            with zipfile.ZipFile(apk) as archive:
                for info in archive.infolist():
                    identity = _safe_member(info.filename)
                    if not identity:
                        continue
                    abi, filename = identity
                    data = archive.read(info)
                    digest = hashlib.sha256(data).hexdigest()
                    key = (abi, filename, digest)
                    source = f"{apk.name}:{info.filename}"
                    if key in observed:
                        observed[key]["sources"].append(source)
                        continue
                    destination = root / abi / digest[:12] / filename
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(data)
                    observed[key] = {
                        "abi": abi,
                        "name": filename,
                        "sha256": digest,
                        "size": len(data),
                        "path": str(destination.resolve()),
                        "sources": [source],
                    }
        except (OSError, zipfile.BadZipFile):
            continue
    return sorted(observed.values(), key=lambda item: (item["abi"], item["name"], item["sha256"]))


def parse_readelf(text: str) -> dict:
    """Convert combined readelf output into compact security metadata."""
    def header(label: str) -> str | None:
        match = re.search(rf"^\s*{re.escape(label)}:\s*(.+?)\s*$", text, re.MULTILINE)
        return match.group(1) if match else None

    symbols: set[str] = set()
    imports: set[str] = set()
    for line in text.splitlines():
        match = re.match(
            r"\s*\d+:\s+[0-9a-fA-F]+\s+\d+\s+\w+\s+\w+\s+\w+\s+(\w+)\s+([^\s@]+)",
            line,
        )
        if not match:
            continue
        section, symbol = match.groups()
        symbols.add(symbol)
        if section == "UND":
            imports.add(symbol)

    stack_line = next((line for line in text.splitlines() if "GNU_STACK" in line), "")
    stack_flags = "".join(re.findall(r"\b[RWEX]{1,3}\b", stack_line))
    nx_stack = None if not stack_line else "E" not in stack_flags
    has_relro = "GNU_RELRO" in text
    bind_now = bool(re.search(r"\b(?:BIND_NOW|Flags:\s+NOW)\b", text))
    relro = "full" if has_relro and bind_now else "partial" if has_relro else "none"
    return {
        "elf_class": header("Class"),
        "machine": header("Machine"),
        "file_type": header("Type"),
        "nx_stack": nx_stack,
        "stack_flags": stack_flags or None,
        "relro": relro,
        "bind_now": bind_now,
        "stack_canary": "__stack_chk_fail" in imports,
        "fortified_imports": sorted(symbol for symbol in imports if symbol.endswith("_chk")),
        "dangerous_imports": sorted(imports & UNSAFE_MEMORY_IMPORTS),
        "jni_exports": sorted(
            symbol for symbol in symbols if symbol == "JNI_OnLoad" or symbol.startswith("Java_")
        ),
        "dynamic_registration": "RegisterNatives" in text,
        "stripped": "Symbol table '.symtab'" not in text,
    }


async def analyze_native_libraries(apks: list[Path], output_dir: Path) -> tuple[list[dict], dict]:
    libraries = extract_native_libraries(apks, output_dir)
    tool = _readelf()
    if not tool:
        return libraries, {
            "name": "native-analysis",
            "status": "missing",
            "libraries": len(libraries),
            "hint": "Install llvm-readelf or readelf for ELF hardening and symbol analysis.",
        }
    failures = 0
    for library in libraries:
        result = await run(
            [tool, "-W", "-h", "-l", "-d", "-s", library["path"]],
            check=False,
            timeout=30,
        )
        if result.returncode:
            failures += 1
            library["analysis_error"] = (
                result.stderr[-1000:] or f"readelf exited {result.returncode}"
            )
            continue
        library.update(parse_readelf(result.stdout))
    return libraries, {
        "name": "native-analysis",
        "status": "ok" if not failures else "warnings",
        "tool": Path(tool).name,
        "libraries": len(libraries),
        "failures": failures,
    }
