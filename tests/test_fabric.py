from __future__ import annotations

import pytest

from golem.device import create_device
from golem.errors import GolemError
from golem.fabric import RedroidDevice
from golem.runner import CommandResult


def _result(stdout: str = "", returncode: int = 0) -> CommandResult:
    return CommandResult(command=["sh"], returncode=returncode, stdout=stdout, stderr="")


def test_create_device_routes_redroid_specs():
    local = create_device("hunt", "redroid")
    assert isinstance(local, RedroidDevice)
    assert local.host is None
    assert local.name == "golem-hunt"

    remote = create_device("hunt", "redroid:sage")
    assert remote.host == "sage"
    assert remote.name == "golem-hunt"

    named = create_device("hunt", "redroid:sage:box1")
    assert named.host == "sage"
    assert named.name == "box1"


def test_serial_before_boot_is_rejected():
    with pytest.raises(RuntimeError):
        RedroidDevice(name="golem-x").serial()


@pytest.mark.asyncio
async def test_boot_without_binder_raises_structured_error(monkeypatch):
    device = RedroidDevice(name="golem-x")

    async def fake_sh(cmd, *, check=True, timeout=60):
        # modprobe + mount succeed silently; the binder probe reports nothing.
        return _result("")

    monkeypatch.setattr(device, "_sh", fake_sh)

    with pytest.raises(GolemError) as excinfo:
        await device.boot()
    assert excinfo.value.code == "fabric_no_binder"
    assert "binder" in excinfo.value.message.lower()


@pytest.mark.asyncio
async def test_install_apk_failure_raises_structured_error(monkeypatch):
    device = RedroidDevice(name="golem-x")

    async def fake_docker(args, *, check=True, timeout=60):
        return _result("Failure [INSTALL_FAILED]")

    monkeypatch.setattr(device, "_docker", fake_docker)
    monkeypatch.setattr(device, "_exec", fake_docker)

    with pytest.raises(GolemError) as excinfo:
        await device.install_apk(__file__)
    assert excinfo.value.code == "fabric_install"
