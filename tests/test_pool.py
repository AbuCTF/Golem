from __future__ import annotations

import asyncio
import json

from golem import config
from golem.pool import Pool


def test_create_without_launch_persists_a_discoverable_session(monkeypatch, tmp_path):
    profiles = tmp_path / "profiles"
    monkeypatch.setattr(config, "PROFILES_DIR", profiles)

    async def run():
        pool = Pool()
        await pool.create(
            "offline-session",
            device_spec="physical:emulator-5554",
            launch=False,
        )

        meta = json.loads(
            (profiles / "offline-session" / "golem_meta.json").read_text()
        )
        assert meta["state"] == "hibernated"
        assert meta["device_spec"] == "physical:emulator-5554"

        restored = Pool()
        restored._discover_existing()
        session = await restored.get("offline-session")
        assert session.name == "offline-session"

    asyncio.run(run())
