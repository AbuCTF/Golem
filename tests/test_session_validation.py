from __future__ import annotations

import pytest

from golem.errors import GolemError
from golem.session import Session


@pytest.mark.parametrize(
    "package", ["com.example.app", "a.b2_c3", "org.example.target_1"]
)
def test_package_validation_accepts_android_ids(package):
    assert Session._validate_package(package) == package


@pytest.mark.parametrize(
    "package", ["", "../escape", "com.example;id", "com example.app", "-bad.app"]
)
def test_package_validation_rejects_shell_syntax(package):
    with pytest.raises(GolemError) as failure:
        Session._validate_package(package)
    assert failure.value.code == "invalid_package"
