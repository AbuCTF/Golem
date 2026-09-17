"""Golem — agent-driven Android emulation and instrumentation harness."""

__version__ = "0.7.1"

from golem.acquire import pull_from_play
from golem.context import ContextTracker, HealthMonitor
from golem.evidence import EvidenceStore
from golem.experiments import ExperimentStore
from golem.frida_bridge import FridaBridge
from golem.jobs import JobManager
from golem.multi import SessionGroup
from golem.pool import Pool
from golem.session import Session
from golem.static import analyze_apk, analyze_apks
from golem.target import prepare_target

__all__ = [
    "ContextTracker",
    "EvidenceStore",
    "ExperimentStore",
    "FridaBridge",
    "HealthMonitor",
    "JobManager",
    "Pool",
    "Session",
    "SessionGroup",
    "analyze_apk",
    "analyze_apks",
    "prepare_target",
    "pull_from_play",
]
