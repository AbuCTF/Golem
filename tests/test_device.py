from __future__ import annotations

import pytest

from golem.device import PhysicalDevice, _validate_snapshot_name, create_device
from golem.errors import GolemError


def test_network_adb_serial_preserves_port():
    device = create_device("phone", "physical:127.0.0.1:5555")

    assert isinstance(device, PhysicalDevice)
    assert device.serial() == "127.0.0.1:5555"


@pytest.mark.parametrize("name", ["baseline", "before-login_1", "poc.clean"])
def test_snapshot_name_accepts_safe_values(name):
    _validate_snapshot_name(name)


@pytest.mark.parametrize("name", ["", "has space", "../escape", "x" * 65])
def test_snapshot_name_rejects_unsafe_values(name):
    with pytest.raises(GolemError, match="checkpoint names"):
        _validate_snapshot_name(name)
