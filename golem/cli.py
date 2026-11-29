"""Golem CLI — create, control, and inspect Android testing sessions."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys

from golem import __version__


def _parse_stage_timeouts(items: list[str]) -> dict[str, float]:
    """Parse repeated --stage-timeout STAGE=SECONDS flags into a validated override map."""
    from golem.config import STAGE_TIMEOUT_DEFAULTS
    from golem.errors import GolemError

    overrides: dict[str, float] = {}
    for item in items or []:
        stage, sep, raw = item.partition("=")
        stage = stage.strip().lower()
        if not sep or stage not in STAGE_TIMEOUT_DEFAULTS:
            raise GolemError(
                "invalid_stage_timeout",
                f"--stage-timeout expects STAGE=SECONDS with STAGE in "
                f"{sorted(STAGE_TIMEOUT_DEFAULTS)}, got {item!r}",
            )
        try:
            seconds = float(raw)
        except ValueError as exc:
            raise GolemError(
                "invalid_stage_timeout", f"stage timeout for {stage} must be a number, got {raw!r}",
            ) from exc
        if seconds <= 0:
            raise GolemError("invalid_stage_timeout", f"stage timeout for {stage} must be positive")
        overrides[stage] = seconds
    return overrides


HELP_TEXT = """\
usage: golem [options] <command> [<args>]

instrumented android session orchestrator

options:
  -h, --help        show this help message and exit
  --version         show program's version number and exit
  -v, --verbose     enable debug logging

session:
  create          create a new session
  list            list sessions
  status          show session details
  close           hibernate a session (keep device)
  destroy         shut down and remove a session

ui automation:
  observe         dump interactive elements on screen
  tap             tap an element by index, text, or resource id
  type            type text into focused element
  fill            tap a field then type text
  press           press a key (back, home, enter, recent)
  swipe           swipe in a direction
  screenshot      take a screenshot
  screen          show current screen state
  diff            show what changed since last observe

app management:
  install         install an APK
  launch          launch an app by package name
  stop            stop a running app
  app-info        show installed paths, version, and running processes
  app-clear       reset an app's private state
  fixture         stage a bounded synthetic file in Downloads
  deeplink        open a URI through Android's VIEW intent
  logcat          clear or dump a bounded runtime log window
  apps            list installed apps
  shell           run shell command on device

instrumentation:
  cert-install    install mitmproxy CA cert on device
  proxy-on        configure device to use proxy
  proxy-off       remove proxy from device
  intercept       one-command traffic interception (cert + proxy + capture)
  instrument      atomically attach/spawn, load Frida scripts, and resume
  frida-messages  read bounded messages from loaded scripts
  frida-processes list processes visible to Frida
  frida-scripts   list available Frida scripts
  checkpoint      save or restore an emulator checkpoint

analysis:
  doctor          diagnose acquisition, static, emulator, Frida, proxy, and MCP readiness
  pull            download the latest Play Store APK and split set with gplaydl
  target          acquire, analyze, optionally install, and launch a target
  analyze         run static analysis on an APK
  persona         generate a device persona from a seed
  health          show device health status
  evidence        manage evidence items
  experiment      record hypotheses, actions, observations, and conclusions
  research        build an evidence-backed attack and finding graph
  scope           apply or inspect a machine-enforced session scope policy
  ipc             build or run a policy-gated cross-UID IPC probe
  api-diff        validate or run a policy-gated local API differential plan
  atlas           retrieve exploit patterns and validate reproduction manifests
  coverage        inspect static-analysis coverage and bounded source slices
  account-lab     coordinate evidence-backed multi-account testing and operator gates
  ui-map          persist UI states, candidate actions, blockers, and transitions
  benchmark       build, run, validate, verify, collect, or privately score offline benchmarks

daemon:
  daemon          start the Golem daemon (JSON-RPC over Unix socket)
  mcp             start the MCP server (stdio)

other:
  sdk             manage Android SDK
"""


def _capture_duration(value: str) -> float:
    """Parse a bounded Frida message-capture duration for argparse."""
    try:
        duration = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("duration must be a number") from exc
    if not 0 <= duration <= 3600:
        raise argparse.ArgumentTypeError("duration must be between 0 and 3600 seconds")
    return duration


def main():
    parser = argparse.ArgumentParser(
        prog="golem",
        add_help=False,
    )
    parser.add_argument("-h", "--help", action="store_true")
    parser.add_argument("--version", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")

    sub = parser.add_subparsers(dest="command")

    # create
    p = sub.add_parser("create")
    p.add_argument("name")
    p.add_argument("--device", default="avd", help="device spec (avd, avd:pixel_8, physical:SERIAL, usb)")
    p.add_argument("--headed", action="store_true", help="show emulator window")
    p.add_argument("--no-launch", action="store_true", help="create without booting")

    # list
    sub.add_parser("list")

    # status
    p = sub.add_parser("status")
    p.add_argument("name")

    # observe
    p = sub.add_parser("observe")
    p.add_argument("name")
    p.add_argument("--all", action="store_true", help="include non-interactive elements")
    p.add_argument("--json", action="store_true", help="emit structured element state")

    # tap
    p = sub.add_parser("tap")
    p.add_argument("name")
    p.add_argument("target", help="element index, text, id:resource_id, or xy:x,y")

    # type
    p = sub.add_parser("type")
    p.add_argument("name")
    p.add_argument("text")
    p.add_argument("--clear", action="store_true")

    # fill
    p = sub.add_parser("fill")
    p.add_argument("name")
    p.add_argument("target")
    p.add_argument("text")

    # press
    p = sub.add_parser("press")
    p.add_argument("name")
    p.add_argument("key")

    # swipe
    p = sub.add_parser("swipe")
    p.add_argument("name")
    p.add_argument("direction", choices=["up", "down", "left", "right"], default="up", nargs="?")

    # screenshot
    p = sub.add_parser("screenshot")
    p.add_argument("name")
    p.add_argument("output", nargs="?", default="screenshot.png")

    # screen
    p = sub.add_parser("screen")
    p.add_argument("name")

    # install
    p = sub.add_parser("install")
    p.add_argument("name")
    p.add_argument("apk", nargs="+", help="APK file(s) — multiple for split APKs")
    p.add_argument(
        "--bypass-low-target-sdk-block",
        action="store_true",
        help="explicitly allow a legacy low-target-SDK APK on a disposable test device",
    )

    # launch
    p = sub.add_parser("launch")
    p.add_argument("name")
    p.add_argument("package")

    # stop
    p = sub.add_parser("stop")
    p.add_argument("name")
    p.add_argument("package")

    # app-info
    p = sub.add_parser("app-info")
    p.add_argument("name")
    p.add_argument("package")

    # app-clear
    p = sub.add_parser("app-clear")
    p.add_argument("name")
    p.add_argument("package")

    # fixture
    p = sub.add_parser("fixture")
    p.add_argument("name")
    p.add_argument("local_path")
    p.add_argument("--name", dest="remote_name")
    p.add_argument("--json", action="store_true")

    # deeplink
    p = sub.add_parser("deeplink")
    p.add_argument("name")
    p.add_argument("uri")
    p.add_argument("--json", action="store_true")

    # logcat
    p = sub.add_parser("logcat")
    p.add_argument("name")
    p.add_argument("--package")
    p.add_argument("--lines", type=int, default=500)
    p.add_argument("--clear", action="store_true")
    p.add_argument("--json", action="store_true")

    # apps
    p = sub.add_parser("apps")
    p.add_argument("name")

    # shell
    p = sub.add_parser("shell")
    p.add_argument("name")
    p.add_argument("cmd", nargs=argparse.REMAINDER)

    # close
    p = sub.add_parser("close")
    p.add_argument("name")

    # destroy
    p = sub.add_parser("destroy")
    p.add_argument("name")

    # cert-install
    p = sub.add_parser("cert-install")
    p.add_argument("name")
    p.add_argument("--cert", help="path to PEM cert (default: mitmproxy CA)")

    # proxy-on
    p = sub.add_parser("proxy-on")
    p.add_argument("name")
    p.add_argument("--host", default="10.0.2.2", help="proxy host (default: 10.0.2.2 for emulator)")
    p.add_argument("--port", type=int, default=8082)

    # proxy-off
    p = sub.add_parser("proxy-off")
    p.add_argument("name")

    # intercept — one-command traffic interception
    p = sub.add_parser("intercept")
    p.add_argument("name")
    p.add_argument("--host", default="10.0.2.2", help="proxy host (default: 10.0.2.2 for emulator)")
    p.add_argument("--port", type=int, default=8082)
    p.add_argument("--filters", nargs="*", help="host/path filters for traffic capture")
    p.add_argument("--output", help="write captured flows to JSON when capture stops")
    p.add_argument(
        "--include-bodies",
        action="store_true",
        help="include base64 request and response bodies in --output",
    )

    # diff
    p = sub.add_parser("diff")
    p.add_argument("name")

    # health
    p = sub.add_parser("health")
    p.add_argument("name")

    # evidence
    p = sub.add_parser("evidence")
    p.add_argument("name")
    p_ev_sub = p.add_subparsers(dest="evidence_cmd")
    p_ev_sub.add_parser("list")
    p_ev_cap = p_ev_sub.add_parser("capture")
    p_ev_cap.add_argument("--desc", default="", help="description")
    p_ev_sub.add_parser("count")

    # experiment
    p = sub.add_parser("experiment")
    p.add_argument("name", help="session name used for the persistent ledger")
    p_exp_sub = p.add_subparsers(dest="experiment_cmd", required=True)
    p_exp_list = p_exp_sub.add_parser("list")
    p_exp_list.add_argument("--status", choices=["open", "proven", "rejected", "inconclusive", "blocked"])
    p_exp_list.add_argument("--json", action="store_true")
    p_exp_start = p_exp_sub.add_parser("start")
    p_exp_start.add_argument("title")
    p_exp_start.add_argument("hypothesis")
    p_exp_start.add_argument("--scope", default="")
    p_exp_start.add_argument("--json", action="store_true")
    p_exp_record = p_exp_sub.add_parser("record")
    p_exp_record.add_argument("id")
    p_exp_record.add_argument("kind", choices=["precondition", "action", "observation", "reset", "note"])
    p_exp_record.add_argument("text")
    p_exp_record.add_argument("--evidence", action="append", default=[])
    p_exp_record.add_argument("--json", action="store_true")
    p_exp_finish = p_exp_sub.add_parser("finish")
    p_exp_finish.add_argument("id")
    p_exp_finish.add_argument("outcome", choices=["proven", "rejected", "inconclusive", "blocked"])
    p_exp_finish.add_argument("conclusion")
    p_exp_finish.add_argument("--json", action="store_true")

    # research graph
    p = sub.add_parser("research")
    p.add_argument("name", help="session name used for evidence and experiment references")
    p_research = p.add_subparsers(dest="research_cmd", required=True)
    p_research_list = p_research.add_parser("list")
    p_research_list.add_argument("--kind")
    p_research_list.add_argument("--status")
    p_research_list.add_argument("--json", action="store_true")
    p_research_add = p_research.add_parser("add")
    p_research_add.add_argument("kind")
    p_research_add.add_argument("title")
    p_research_add.add_argument("--description", default="")
    p_research_add.add_argument("--evidence", action="append", default=[])
    p_research_add.add_argument("--json", action="store_true")
    p_research_link = p_research.add_parser("link")
    p_research_link.add_argument("source")
    p_research_link.add_argument("relation")
    p_research_link.add_argument("target")
    p_research_link.add_argument("--evidence", action="append", default=[])
    p_research_link.add_argument("--json", action="store_true")
    p_research_validate = p_research.add_parser("validate")
    p_research_validate.add_argument("hypothesis")
    p_research_validate.add_argument("--title")
    p_research_validate.add_argument("--evidence", action="append", required=True)
    p_research_validate.add_argument("--experiment", action="append", required=True)
    p_research_validate.add_argument("--reachable", action="store_true", required=True)
    p_research_validate.add_argument("--attacker-controlled", action="store_true", required=True)
    p_research_validate.add_argument("--boundary-crossing", action="store_true", required=True)
    p_research_validate.add_argument("--reproducible", action="store_true", required=True)
    p_research_validate.add_argument("--json", action="store_true")
    p_research_finding = p_research.add_parser("finding")
    p_research_finding.add_argument("title")
    p_research_finding.add_argument("primitives", nargs="+")
    p_research_finding.add_argument("--impact", required=True)
    p_research_finding.add_argument(
        "--scope", choices=["unknown", "in_scope", "out_of_scope"], default="unknown"
    )
    p_research_finding.add_argument("--evidence", action="append", required=True)
    p_research_finding.add_argument("--json", action="store_true")
    p_research_summary = p_research.add_parser("summary")
    p_research_summary.add_argument("--json", action="store_true")

    # scope policy
    p = sub.add_parser("scope")
    p.add_argument("name", help="session name")
    p_scope = p.add_subparsers(dest="scope_cmd", required=True)
    p_scope_status = p_scope.add_parser("status")
    p_scope_status.add_argument("--json", action="store_true")
    p_scope_apply = p_scope.add_parser("apply")
    p_scope_apply.add_argument("manifest")
    p_scope_apply.add_argument("--json", action="store_true")

    # cross-UID IPC probe
    p = sub.add_parser("ipc")
    p.add_argument("name", help="session name")
    p_ipc = p.add_subparsers(dest="ipc_cmd", required=True)
    p_ipc_build = p_ipc.add_parser("build")
    p_ipc_build.add_argument("--output", help="fixture build directory")
    p_ipc_build.add_argument("--json", action="store_true")
    p_ipc_probe = p_ipc.add_parser("probe")
    p_ipc_probe.add_argument("--spec", required=True, help="IPCProbeRequest JSON file")
    p_ipc_probe.add_argument("--timeout", type=float, default=15)
    p_ipc_probe.add_argument("--experiment", help="open experiment ID to append evidence-backed events")
    p_ipc_probe.add_argument("--json", action="store_true")

    # local API differential
    p = sub.add_parser("api-diff")
    p.add_argument("name", help="session namespace used for policy and evidence")
    p_api_diff = p.add_subparsers(dest="api_diff_cmd", required=True)
    for action in ("validate", "run"):
        p_action = p_api_diff.add_parser(action)
        p_action.add_argument("--plan", required=True, help="versioned differential plan JSON file")
        if action == "run":
            p_action.add_argument("--experiment", help="open experiment ID to append evidence-backed events")
        p_action.add_argument("--json", action="store_true")

    p = sub.add_parser("atlas")
    p.add_argument(
        "--directory",
        help="optional non-recursive directory of strict pattern JSON files",
    )
    p_atlas = p.add_subparsers(dest="atlas_cmd", required=True)
    p_atlas.add_parser("summary")
    p_atlas_search = p_atlas.add_parser("search")
    p_atlas_search.add_argument("query", nargs="?", default="")
    p_atlas_search.add_argument("--surface", action="append", default=[])
    p_atlas_search.add_argument("--attacker")
    p_atlas_search.add_argument("--limit", type=int, default=8)
    p_atlas_show = p_atlas.add_parser("show")
    p_atlas_show.add_argument("pattern_id")
    p_atlas_gaps = p_atlas.add_parser("gaps")
    p_atlas_gaps.add_argument("--capability", action="append")
    p_atlas_gaps.add_argument("--pattern", action="append", default=[])
    p_atlas_validate_pattern = p_atlas.add_parser("validate-pattern")
    p_atlas_validate_pattern.add_argument("document")
    p_atlas_validate_reproduction = p_atlas.add_parser("validate-reproduction")
    p_atlas_validate_reproduction.add_argument("document")

    p = sub.add_parser("coverage")
    p.add_argument("database", help="coverage.sqlite3 from a Golem analysis")
    p_coverage = p.add_subparsers(dest="coverage_cmd", required=True)
    p_coverage.add_parser("summary")
    p_coverage_query = p_coverage.add_parser("query")
    p_coverage_query.add_argument("--kind")
    p_coverage_query.add_argument("--status")
    p_coverage_query.add_argument("--origin")
    p_coverage_query.add_argument("--text")
    p_coverage_query.add_argument("--limit", type=int, default=25)
    p_coverage_query.add_argument("--offset", type=int, default=0)
    p_coverage_gaps = p_coverage.add_parser("gaps")
    p_coverage_gaps.add_argument("--limit", type=int, default=100)
    p_coverage_gaps.add_argument("--offset", type=int, default=0)
    p_coverage_slice = p_coverage.add_parser("slice")
    p_coverage_slice.add_argument("item_id")
    p_coverage_slice.add_argument("--start-line", type=int, default=1)
    p_coverage_slice.add_argument("--lines", type=int, default=120)

    p = sub.add_parser("account-lab")
    p_account_lab = p.add_subparsers(dest="account_lab_cmd", required=True)
    p_account_create = p_account_lab.add_parser("create")
    p_account_create.add_argument("manifest")
    p_account_status = p_account_lab.add_parser("status")
    p_account_status.add_argument("name")
    p_account_state = p_account_lab.add_parser("account-state")
    p_account_state.add_argument("name")
    p_account_state.add_argument("alias")
    p_account_state.add_argument("state")
    p_account_state.add_argument("--evidence", action="append", default=[])
    p_gate_resolve = p_account_lab.add_parser("gate-resolve")
    p_gate_resolve.add_argument("name")
    p_gate_resolve.add_argument("gate_id")
    p_gate_resolve.add_argument("--note", required=True)
    p_account_matrix = p_account_lab.add_parser("matrix")
    p_account_matrix.add_argument("name")

    p = sub.add_parser("ui-map")
    p_ui_map = p.add_subparsers(dest="ui_map_cmd", required=True)
    p_ui_map_create = p_ui_map.add_parser("create")
    p_ui_map_create.add_argument("name")
    p_ui_map_create.add_argument("package")
    p_ui_map_status = p_ui_map.add_parser("status")
    p_ui_map_status.add_argument("name")
    p_ui_map_observe = p_ui_map.add_parser("observe")
    p_ui_map_observe.add_argument("name")
    p_ui_map_observe.add_argument("session")
    p_ui_map_candidates = p_ui_map.add_parser("candidates")
    p_ui_map_candidates.add_argument("name")
    p_ui_map_candidates.add_argument("state_id")
    p_ui_map_candidates.add_argument("--unvisited", action="store_true")
    p_ui_map_record = p_ui_map.add_parser("record")
    p_ui_map_record.add_argument("name")
    p_ui_map_record.add_argument("state_id")
    p_ui_map_record.add_argument("candidate_id")
    p_ui_map_record.add_argument(
        "outcome",
        choices=["reached", "no_change", "blocked", "failed", "operator_required"],
    )
    p_ui_map_record.add_argument("--next-state")
    p_ui_map_record.add_argument("--evidence")
    p_ui_map_record.add_argument("--note", default="")

    # offline benchmark contracts and evaluator
    p = sub.add_parser("benchmark")
    p_benchmark = p.add_subparsers(dest="benchmark_cmd", required=True)
    p_validate_scenario = p_benchmark.add_parser("validate-scenario")
    p_validate_scenario.add_argument("scenario")
    p_validate_submission = p_benchmark.add_parser("validate-submission")
    p_validate_submission.add_argument("submission")
    p_corpus_build = p_benchmark.add_parser("corpus-build")
    p_corpus_build.add_argument("output")
    p_run = p_benchmark.add_parser("run")
    p_run.add_argument("scenario")
    p_run.add_argument("--bundle-root", required=True)
    p_run.add_argument("--root")
    p_run.add_argument("--run-id")
    p_run.add_argument("--expires-in", type=int, default=900)
    p_run.add_argument(
        "--acknowledge-trusted-adapters",
        action="store_true",
        required=True,
        help="explicitly permit repository-owned in-process adapter execution",
    )
    for action in ("status", "verify"):
        p_action = p_benchmark.add_parser(action)
        p_action.add_argument("run_id")
        p_action.add_argument("--root")
    p_collect = p_benchmark.add_parser("collect")
    p_collect.add_argument("run_id")
    p_collect.add_argument("--submission", required=True)
    p_collect.add_argument("--root")
    p_score = p_benchmark.add_parser("score")
    p_score.add_argument("--collected", required=True)
    p_score.add_argument("--truth", required=True)
    p_score.add_argument("--run-id", required=True)
    p_score.add_argument("--root")

    # persona
    p = sub.add_parser("persona")
    p.add_argument("seed", help="seed string for consistent identity")
    p.add_argument("--profile", type=int, help="device profile index (0-5)")

    # frida-scripts
    sub.add_parser("frida-scripts")

    # instrument
    p = sub.add_parser("instrument")
    p.add_argument("name")
    p.add_argument("package")
    p.add_argument("scripts", nargs="+")
    p.add_argument("--attach", action="store_true", help="attach to a running process instead of spawning early")
    p.add_argument(
        "--duration",
        type=_capture_duration,
        default=10,
        help="seconds to collect messages before detaching (default: 10; use 0 for load check only)",
    )
    p.add_argument("--json", action="store_true")

    # frida-messages
    p = sub.add_parser("frida-messages")
    p.add_argument("name")
    p.add_argument("--script")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--json", action="store_true")

    # frida-processes
    p = sub.add_parser("frida-processes")
    p.add_argument("name")
    p.add_argument("--match", default="")
    p.add_argument("--json", action="store_true")

    # checkpoint
    p = sub.add_parser("checkpoint")
    p.add_argument("name")
    p.add_argument("action", choices=["save", "load"])
    p.add_argument("checkpoint_name")
    p.add_argument("--json", action="store_true")

    # analyze
    p = sub.add_parser("analyze")
    p.add_argument("apk", nargs="+", help="base APK followed by any split APKs")
    p.add_argument("--output", "-o", help="output directory")
    p.add_argument(
        "--stage-timeout", action="append", default=[], metavar="STAGE=SECONDS",
        help="override a static stage timeout, e.g. --stage-timeout apktool=1800 (repeatable)",
    )
    p.add_argument(
        "--timeout-scale", type=float,
        help="multiply every size-scaled static-stage timeout (use >1 on a loaded host)",
    )
    p.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    # doctor
    p = sub.add_parser("doctor")
    p.add_argument(
        "--profile",
        choices=["full", "acquire", "static", "install", "dynamic", "ipc", "proxy"],
        default="full",
    )
    p.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    # pull
    p = sub.add_parser("pull")
    p.add_argument("package", help="Google Play package ID")
    p.add_argument("--output", "-o", help="download directory")
    p.add_argument("--arch", default="x86_64", help="arm64, armv7, x86, x86_64, or tv")
    p.add_argument("--locale", action="append", default=[], help="additional locale; repeat as needed")
    p.add_argument("--version-code", type=int, help="specific version code (latest when omitted)")
    p.add_argument("--no-splits", action="store_true")
    p.add_argument("--no-extras", action="store_true")
    p.add_argument("--dm", action="store_true", help="download Play DEX metadata")
    p.add_argument("--email", help="select a linked gplaydl account")
    p.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    # target
    p = sub.add_parser("target")
    p.add_argument("package", help="Google Play package ID")
    p.add_argument("--workspace", "-o", help="versioned target workspace")
    p.add_argument("--arch", default="x86_64", help="ABI requested from Play")
    p.add_argument("--locale", action="append", default=[], help="additional locale; repeat as needed")
    p.add_argument("--version-code", type=int, help="specific version code (latest when omitted)")
    p.add_argument("--no-static", action="store_true", help="acquire only")
    p.add_argument("--no-extras", action="store_true")
    p.add_argument(
        "--stage-timeout", action="append", default=[], metavar="STAGE=SECONDS",
        help="override a static stage timeout, e.g. --stage-timeout apktool=1800 (repeatable)",
    )
    p.add_argument(
        "--timeout-scale", type=float,
        help="multiply every size-scaled static-stage timeout (use >1 on a loaded host)",
    )
    p.add_argument("--session", help="install and launch in this session, creating it when absent")
    p.add_argument("--device", default="avd", help="device spec used when creating --session")
    p.add_argument("--headed", action="store_true", help="show a newly created emulator")
    p.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    # daemon
    sub.add_parser("daemon")

    # mcp
    sub.add_parser("mcp")

    # sdk
    p_sdk = sub.add_parser("sdk")
    sdk_sub = p_sdk.add_subparsers(dest="sdk_cmd")
    sdk_sub.add_parser("status")

    args = parser.parse_args()

    if args.version:
        print(f"golem {__version__}")
        return

    if args.help or not args.command:
        print(HELP_TEXT, end="")
        return

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(message)s",
    )

    if args.command == "daemon":
        from golem.daemon import run_daemon
        asyncio.run(run_daemon())
        return

    if args.command == "mcp":
        from golem.mcp_server import main as mcp_main
        mcp_main()
        return

    try:
        asyncio.run(_run(args))
    except Exception as exc:
        from golem.errors import GolemError

        error = exc if isinstance(exc, GolemError) else GolemError(
            "unexpected_error",
            str(exc) or type(exc).__name__,
            hints=["Retry with --verbose to include the Python traceback."],
            context={"exception_type": type(exc).__name__},
        )
        if getattr(args, "json", False):
            print(json.dumps(error.to_dict(), indent=2), file=sys.stderr)
        else:
            print(f"error: {error}", file=sys.stderr)
        if args.verbose and not isinstance(exc, GolemError):
            raise
        raise SystemExit(2) from exc


async def _run(args):
    from golem.pool import Pool

    if args.command == "sdk":
        await _cmd_sdk(args)
        return

    if args.command == "doctor":
        from golem.doctor import diagnose
        report = await diagnose(profile=args.profile)
        print(json.dumps(report.to_dict(), indent=2) if args.json else report.render())
        return

    if args.command == "experiment":
        from golem.experiments import ExperimentStore
        store = ExperimentStore(args.name)
        if args.experiment_cmd == "list":
            experiments = store.list(status=args.status)
            if args.json:
                print(json.dumps([item.to_dict() for item in experiments], indent=2))
            elif not experiments:
                print("no experiments")
            else:
                for item in experiments:
                    print(f"{item.id}  {item.status:12s}  {item.title}")
        elif args.experiment_cmd == "start":
            experiment = store.start(args.title, args.hypothesis, scope=args.scope)
            print(json.dumps(experiment.to_dict(), indent=2) if args.json else experiment.id)
        elif args.experiment_cmd == "record":
            experiment = store.record(args.id, args.kind, args.text, evidence_ids=args.evidence)
            print(json.dumps(experiment.to_dict(), indent=2) if args.json else f"recorded {args.kind} in {args.id}")
        elif args.experiment_cmd == "finish":
            experiment = store.finish(args.id, args.outcome, args.conclusion)
            print(json.dumps(experiment.to_dict(), indent=2) if args.json else f"{args.id}: {args.outcome}")
        return

    if args.command == "research":
        from golem.evidence import EvidenceStore
        from golem.experiments import ExperimentStore
        from golem.research import ResearchGraph

        graph = ResearchGraph(
            args.name,
            evidence_store=EvidenceStore(args.name),
            experiment_store=ExperimentStore(args.name),
        )
        if args.research_cmd == "list":
            nodes = graph.nodes(kind=args.kind, status=args.status)
            if args.json:
                print(json.dumps([item.to_dict() for item in nodes], indent=2))
            elif not nodes:
                print("no research nodes")
            else:
                for item in nodes:
                    print(f"{item.id}  {item.kind:12s}  {item.status:12s}  {item.title}")
        elif args.research_cmd == "add":
            node = graph.add_node(
                args.kind,
                args.title,
                description=args.description,
                evidence_ids=args.evidence,
            )
            print(json.dumps(node.to_dict(), indent=2) if args.json else node.id)
        elif args.research_cmd == "link":
            edge = graph.link(
                args.source,
                args.relation,
                args.target,
                evidence_ids=args.evidence,
            )
            print(json.dumps(edge.to_dict(), indent=2) if args.json else edge.id)
        elif args.research_cmd == "validate":
            primitive = graph.validate_primitive(
                args.hypothesis,
                assertions={
                    "reachable": args.reachable,
                    "attacker_controlled": args.attacker_controlled,
                    "boundary_crossing": args.boundary_crossing,
                    "reproducible": args.reproducible,
                },
                evidence_ids=args.evidence,
                experiment_ids=args.experiment,
                title=args.title,
            )
            print(json.dumps(primitive.to_dict(), indent=2) if args.json else primitive.id)
        elif args.research_cmd == "finding":
            finding = graph.create_finding(
                args.title,
                args.primitives,
                impact=args.impact,
                scope=args.scope,
                evidence_ids=args.evidence,
            )
            print(json.dumps(finding.to_dict(), indent=2) if args.json else finding.id)
        elif args.research_cmd == "summary":
            summary = graph.summary()
            print(json.dumps(summary, indent=2) if args.json else (
                f"{sum(summary['counts'].values())} nodes, {summary['edges']} edges, "
                f"{summary['counts']['finding']} validated findings"
            ))
        return

    if args.command == "scope":
        from pathlib import Path

        from golem import config
        from golem.policy import PolicyGate

        gate = PolicyGate(config.PROFILES_DIR / args.name)
        if args.scope_cmd == "apply":
            policy = gate.apply(Path(args.manifest))
            payload = {"ok": True, "name": policy.name, **gate.status()}
        else:
            payload = gate.status()
        if args.json:
            print(json.dumps(payload, indent=2))
        elif payload["configured"]:
            print(
                f"scope enforced: {payload['name']} "
                f"(expired={payload['expired']}, path={payload['policy_path']})"
            )
        else:
            print(f"scope not configured: {payload['warning']}")
        return

    if args.command == "api-diff":
        from pathlib import Path

        from golem.api_diff import (
            MAX_PLAN_BYTES,
            DifferentialPlan,
            differential_plan_summary,
            run_api_differential_for_session,
        )
        from golem.errors import GolemError

        path = Path(args.plan).expanduser().resolve()
        if not path.is_file() or path.stat().st_size > MAX_PLAN_BYTES:
            raise GolemError(
                "api_diff_plan_invalid",
                "API differential plan must be a readable JSON file no larger than 256 KiB",
            )
        try:
            plan = DifferentialPlan.from_dict(json.loads(path.read_text()))
        except json.JSONDecodeError as exc:
            raise GolemError("api_diff_plan_invalid", "API differential plan is not valid JSON") from exc
        if args.api_diff_cmd == "validate":
            payload = differential_plan_summary(plan)
        else:
            payload = await run_api_differential_for_session(
                plan,
                session_name=args.name,
                experiment_id=args.experiment,
            )
        print(json.dumps(payload, indent=2) if args.json else (
            f"{plan.id}: validated {len(plan.cases)} case(s), not executed"
            if args.api_diff_cmd == "validate"
            else f"{plan.id}: compared {len(plan.cases)} case(s) "
                 f"(evidence={payload.get('evidence_id', 'none')}, verdict=unassessed)"
        ))
        return

    if args.command == "atlas":
        from pathlib import Path

        from golem.atlas import (
            GOLEM_SUPPORTED_CAPABILITIES,
            MAX_DOCUMENT_BYTES,
            ExploitAtlas,
            ExploitPattern,
            ReproductionManifest,
            load_pattern_directory,
        )
        from golem.atlas_seed import builtin_patterns
        from golem.errors import GolemError

        def read_atlas_document(filename: str) -> bytes:
            supplied = Path(filename).expanduser()
            if supplied.is_symlink():
                raise GolemError(
                    "atlas_document_invalid",
                    "atlas document must be a regular non-symlink JSON file",
                )
            path = supplied.resolve()
            if not path.is_file() or path.stat().st_size > MAX_DOCUMENT_BYTES:
                raise GolemError(
                    "atlas_document_invalid",
                    "atlas document must be a regular JSON file no larger than 256 KiB",
                )
            return path.read_bytes()

        action = args.atlas_cmd
        if action == "validate-pattern":
            pattern = ExploitPattern.parse(read_atlas_document(args.document))
            payload = {
                "validated": True,
                "executed": False,
                "pattern": pattern.card(),
                "verdict": None,
            }
        elif action == "validate-reproduction":
            manifest = ReproductionManifest.parse(read_atlas_document(args.document))
            payload = {
                "validated": True,
                "executed": False,
                "reproduction_id": manifest.id,
                "finding_id": manifest.finding_id,
                "sha256": manifest.digest,
                "patterns": list(manifest.pattern_ids),
                "artifacts": len(manifest.artifacts),
                "verdict": None,
            }
        else:
            patterns = list(builtin_patterns())
            if args.directory:
                patterns.extend(load_pattern_directory(args.directory))
            atlas = ExploitAtlas(patterns)
            if action == "summary":
                payload = atlas.summary()
            elif action == "search":
                payload = atlas.search(
                    args.query,
                    surfaces=args.surface,
                    attacker_model=args.attacker,
                    limit=args.limit,
                )
            elif action == "show":
                payload = atlas.get(args.pattern_id).to_dict()
            elif action == "gaps":
                capabilities = (
                    args.capability
                    if args.capability is not None
                    else GOLEM_SUPPORTED_CAPABILITIES
                )
                payload = atlas.gaps(capabilities, pattern_ids=args.pattern)
            else:
                raise GolemError(
                    "atlas_action_invalid", f"unknown atlas action: {action}"
                )
        print(json.dumps(payload, indent=2))
        return

    if args.command == "coverage":
        from golem.coverage import CoverageLedger
        from golem.errors import GolemError

        with CoverageLedger(args.database) as ledger:
            if args.coverage_cmd == "summary":
                payload = ledger.summary()
            elif args.coverage_cmd == "query":
                payload = ledger.query(
                    kind=args.kind,
                    status=args.status,
                    origin=args.origin,
                    text=args.text,
                    limit=args.limit,
                    offset=args.offset,
                )
            elif args.coverage_cmd == "gaps":
                payload = ledger.gaps(limit=args.limit, offset=args.offset)
            elif args.coverage_cmd == "slice":
                payload = ledger.source_slice(
                    args.item_id,
                    start_line=args.start_line,
                    line_count=args.lines,
                )
            else:
                raise GolemError(
                    "coverage_action_invalid",
                    f"unknown coverage action: {args.coverage_cmd}",
                )
        print(json.dumps(payload, indent=2))
        return

    if args.command == "account-lab":
        from pathlib import Path

        from golem.account_lab import AccountLabStore
        from golem.errors import GolemError

        if args.account_lab_cmd == "create":
            supplied = Path(args.manifest).expanduser()
            if (
                supplied.is_symlink()
                or not supplied.is_file()
                or supplied.stat().st_size > 64 * 1024
            ):
                raise GolemError(
                    "account_lab_manifest_invalid",
                    "account lab manifest must be a regular JSON file no larger than 64 KiB",
                )

            def reject_duplicates(pairs):
                value = {}
                for key, item in pairs:
                    if key in value:
                        raise GolemError(
                            "account_lab_manifest_invalid",
                            f"account lab manifest contains duplicate field: {key}",
                        )
                    value[key] = item
                return value

            try:
                document = json.loads(
                    supplied.read_bytes(), object_pairs_hook=reject_duplicates
                )
            except GolemError:
                raise
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise GolemError(
                    "account_lab_manifest_invalid",
                    "account lab manifest is not valid JSON",
                ) from exc
            store = AccountLabStore.create_from_dict(document)
            payload = store.status()
        else:
            store = AccountLabStore(args.name)
            if args.account_lab_cmd == "status":
                payload = store.status()
            elif args.account_lab_cmd == "account-state":
                payload = store.set_account_state(
                    args.alias, args.state, evidence_ids=args.evidence
                )
            elif args.account_lab_cmd == "gate-resolve":
                payload = store.resolve_gate(args.gate_id, args.note)
            elif args.account_lab_cmd == "matrix":
                payload = store.matrix()
            else:
                raise GolemError(
                    "account_lab_action_invalid",
                    f"unknown account lab action: {args.account_lab_cmd}",
                )
        print(json.dumps(payload, indent=2))
        return

    if args.command == "ui-map" and args.ui_map_cmd != "observe":
        from golem.ui_map import UIMapStore

        if args.ui_map_cmd == "create":
            store = UIMapStore.create(args.name, args.package)
            payload = store.status()
        else:
            store = UIMapStore(args.name)
            if args.ui_map_cmd == "status":
                payload = store.status()
            elif args.ui_map_cmd == "candidates":
                payload = store.candidates(
                    args.state_id, unvisited_only=args.unvisited
                )
            elif args.ui_map_cmd == "record":
                payload = store.record_transition(
                    args.state_id,
                    args.candidate_id,
                    args.outcome,
                    next_state_id=args.next_state,
                    evidence_id=args.evidence,
                    note=args.note,
                )
            else:
                raise RuntimeError(f"unknown UI map action: {args.ui_map_cmd}")
        print(json.dumps(payload, indent=2))
        return

    if args.command == "benchmark":
        from pathlib import Path

        from golem import config
        from golem.benchmark.runner import (
            AdapterRegistry,
            BenchmarkRunBinding,
            BenchmarkRunner,
        )
        from golem.benchmark.schema import BenchmarkScenario, BenchmarkSubmission
        from golem.errors import GolemError

        def read_bytes(filename: str, *, max_bytes: int = 4 * 1024 * 1024):
            supplied = Path(filename).expanduser()
            if supplied.is_symlink():
                raise GolemError(
                    "benchmark_document_invalid",
                    "benchmark document must be a regular JSON file within its byte limit",
                )
            path = supplied.resolve()
            if not path.is_file() or path.stat().st_size > max_bytes:
                raise GolemError(
                    "benchmark_document_invalid",
                    "benchmark document must be a regular JSON file within its byte limit",
                )
            return path.read_bytes()

        def read_document(filename: str, *, max_bytes: int = 4 * 1024 * 1024):
            def reject_duplicates(pairs):
                value = {}
                for key, item in pairs:
                    if key in value:
                        raise GolemError(
                            "benchmark_document_invalid",
                            f"benchmark document contains duplicate field: {key}",
                        )
                    value[key] = item
                return value

            try:
                return json.loads(
                    read_bytes(filename, max_bytes=max_bytes),
                    object_pairs_hook=reject_duplicates,
                )
            except GolemError:
                raise
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise GolemError(
                    "benchmark_document_invalid", "benchmark document is not valid JSON"
                ) from exc

        action = args.benchmark_cmd
        if action == "corpus-build":
            from golem.benchmark.corpus import build_reference_corpus

            cases = build_reference_corpus(args.output)
            payload = {
                "corpus_root": str(Path(args.output).expanduser().resolve()),
                "cases": [item.to_dict() for item in cases],
                "private_truth_included": False,
            }
        elif action == "run":
            import math
            import time

            from golem.benchmark.adapters import trusted_offline_registry

            if not 1 <= args.expires_in <= 86_400:
                raise GolemError(
                    "benchmark_binding_invalid",
                    "--expires-in must be between 1 and 86400 seconds",
                )
            scenario = BenchmarkScenario.parse(
                read_bytes(args.scenario, max_bytes=256 * 1024)
            )
            registry = trusted_offline_registry()
            registry.freeze()
            allowed_adapters = tuple(
                sorted(
                    {
                        resolved[0].id
                        for capability in scenario.capabilities
                        if (
                            resolved := registry.resolve(
                                capability.name, capability.adapter
                            )
                        )
                    }
                )
            )
            binding = BenchmarkRunBinding.from_dict(
                {
                    "schema_version": 1,
                    "scenario_id": scenario.id,
                    "scenario_sha256": scenario.scenario_hash,
                    "bundle_id": scenario.fixture.bundle_id,
                    "bundle_sha256": scenario.fixture.bundle_sha256,
                    "expires_at": math.ceil(time.time()) + args.expires_in,
                    "allowed_adapters": list(allowed_adapters),
                    "acknowledge_trusted_adapter_execution": args.acknowledge_trusted_adapters,
                }
            )
            root = Path(args.root).expanduser().resolve() if args.root else (
                config.ARTIFACTS_DIR / "benchmarks" / "runs"
            )
            runner = BenchmarkRunner(root, registry)
            prepared = runner.prepare(
                scenario,
                bundle_root=Path(args.bundle_root).expanduser().resolve(),
                binding=binding,
                run_id=args.run_id,
            )
            payload = await runner.execute(prepared)
        elif action == "validate-scenario":
            scenario = BenchmarkScenario.parse(read_bytes(args.scenario, max_bytes=256 * 1024))
            payload = {
                "validated": True,
                "executed": False,
                "scenario_id": scenario.id,
                "scenario_sha256": scenario.scenario_hash,
                "track": scenario.track,
                "capabilities": [item.to_dict() for item in scenario.capabilities],
                "verdict": None,
            }
        elif action == "validate-submission":
            submission = BenchmarkSubmission.from_dict(read_document(args.submission))
            payload = {
                "validated": True,
                "executed": False,
                "scenario_id": submission.scenario_id,
                "scenario_sha256": submission.scenario_hash,
                "claims": len(submission.claims),
                "chains": len(submission.chains),
                "verdict": None,
            }
        elif action == "score":
            from golem.benchmark.scoring import GroundTruth, score_collected_run

            truth = GroundTruth.from_dict(read_document(args.truth))
            root = Path(args.root).expanduser().resolve() if args.root else (
                config.ARTIFACTS_DIR / "benchmarks" / "runs"
            )
            runner = BenchmarkRunner(root, AdapterRegistry(), create_root=False)
            collected = runner.verify_collection(
                args.run_id, read_document(args.collected)
            )
            payload = score_collected_run(
                collected,
                truth,
                expected_run_sha256=collected["run_sha256"],
            )
        else:
            root = Path(args.root).expanduser().resolve() if args.root else (
                config.ARTIFACTS_DIR / "benchmarks" / "runs"
            )
            runner = BenchmarkRunner(root, AdapterRegistry(), create_root=False)
            if action == "status":
                payload = runner.status(args.run_id)
            elif action == "verify":
                payload = runner.verify(args.run_id)
            elif action == "collect":
                payload = runner.collect(args.run_id, read_document(args.submission))
            else:
                raise GolemError("benchmark_action_invalid", f"unknown benchmark action: {action}")
        print(json.dumps(payload, indent=2))
        return

    if args.command == "pull":
        from golem.acquire import pull_from_play
        result = await pull_from_play(
            args.package,
            output_dir=args.output,
            arch=args.arch,
            locales=args.locale,
            version_code=args.version_code,
            include_splits=not args.no_splits,
            include_extras=not args.no_extras,
            dex_metadata=args.dm,
            email=args.email,
        )
        print(json.dumps(result.to_dict(), indent=2) if args.json else result.summary())
        return

    if args.command == "target":
        from golem.target import prepare_target
        result = await prepare_target(
            args.package,
            workspace=args.workspace,
            arch=args.arch,
            locales=args.locale,
            version_code=args.version_code,
            run_static=not args.no_static,
            include_extras=not args.no_extras,
            stage_timeouts=_parse_stage_timeouts(args.stage_timeout),
            timeout_scale=args.timeout_scale,
        )
        payload = result.to_dict()
        if args.session:
            async with Pool() as target_pool:
                known = {item["name"] for item in target_pool.list()}
                if args.session in known:
                    session = await target_pool.get(args.session, launch=True)
                else:
                    session = await target_pool.create(
                        args.session,
                        device_spec=args.device,
                        headless=not args.headed,
                    )
                install = await session.app_install(result.acquisition.install_set)
                state = await session.app_start(args.package)
                payload["dynamic"] = {
                    "session": args.session,
                    "install": install,
                    "screen_state": state,
                }
        print(json.dumps(payload, indent=2, default=str) if args.json else result.summary())
        if result.analysis is not None and result.analysis.has_stage_failures():
            raise SystemExit(3)
        return

    if args.command == "ipc" and args.ipc_cmd == "build":
        from golem.ipc import IPCProbeBuilder

        result = await IPCProbeBuilder(args.output).build()
        payload = result.to_dict()
        print(json.dumps(payload, indent=2) if args.json else payload["apk_path"])
        return

    async with Pool() as pool:
        cmd = args.command

        if cmd == "create":
            session = await pool.create(
                args.name,
                device_spec=args.device,
                headless=not args.headed,
                launch=not args.no_launch,
            )
            info = await session.device.info()
            print(f"session '{args.name}' created")
            print(f"  backend: {info.backend}")
            print(f"  serial:  {info.serial}")
            print(f"  model:   {info.model}")
            print(f"  api:     {info.api_level}")
            print(f"  state:   {session.state.value}")

        elif cmd == "list":
            sessions = pool.list()
            if not sessions:
                print("no sessions")
                return
            for s in sessions:
                print(f"  {s['name']:20s}  {s['state']:12s}  {s['profile_dir']}")

        elif cmd == "status":
            session = await pool.get(args.name)
            info = await session.device.info()
            print(f"session:  {session.name}")
            print(f"state:    {session.state.value}")
            print(f"backend:  {info.backend}")
            print(f"serial:   {info.serial}")
            print(f"model:    {info.model}")
            print(f"api:      {info.api_level}")
            print(f"device:   {info.state}")

        elif cmd == "ipc":
            from pathlib import Path

            from golem.errors import GolemError
            from golem.ipc import IPCProbeRequest

            spec = Path(args.spec).expanduser().resolve()
            if not spec.is_file() or spec.stat().st_size > 65536:
                raise GolemError(
                    "ipc_spec_invalid",
                    "IPC probe spec must be a readable JSON file no larger than 64 KiB",
                )
            try:
                request = IPCProbeRequest.from_dict(json.loads(spec.read_text()))
            except json.JSONDecodeError as exc:
                raise GolemError("ipc_spec_invalid", "IPC probe spec is not valid JSON") from exc
            session = await pool.get(args.name, launch=True)
            payload = await session.ipc_probe(
                request,
                timeout=args.timeout,
                experiment_id=args.experiment,
            )
            print(json.dumps(payload, indent=2) if args.json else (
                f"{payload['probe_id']}: {payload['transport_outcome']} "
                f"(evidence={payload.get('evidence_id', 'none')}, verdict=unassessed)"
            ))

        elif cmd == "observe":
            session = await pool.get(args.name, launch=True)
            elements = await session.observe(interactive_only=not args.all)
            from golem.observe import format_elements
            if args.json:
                print(json.dumps([element.to_dict() for element in elements], indent=2))
            else:
                print(format_elements(elements))

        elif cmd == "ui-map":
            from golem.ui_map import UIMapStore

            session = await pool.get(args.session, launch=True)
            elements = await session.observe()
            state = await session.screen_state()
            payload = UIMapStore(args.name).observe(
                state["package"],
                state["activity"],
                state["orientation"],
                elements,
            )
            print(json.dumps(payload, indent=2))

        elif cmd == "tap":
            session = await pool.get(args.name, launch=True)
            target = args.target
            try:
                target = int(target)
            except ValueError:
                pass
            state = await session.tap(target)
            print(f"tapped → {state.get('activity', '?')}")

        elif cmd == "type":
            session = await pool.get(args.name, launch=True)
            await session.type_text(args.text, clear=args.clear)
            print("typed")

        elif cmd == "fill":
            session = await pool.get(args.name, launch=True)
            target = args.target
            try:
                target = int(target)
            except ValueError:
                pass
            await session.fill(target, args.text)
            print("filled")

        elif cmd == "press":
            session = await pool.get(args.name, launch=True)
            await session.press(args.key)
            print(f"pressed {args.key}")

        elif cmd == "swipe":
            session = await pool.get(args.name, launch=True)
            await session.swipe(args.direction)
            print(f"swiped {args.direction}")

        elif cmd == "screenshot":
            session = await pool.get(args.name, launch=True)
            await session.screenshot(args.output)
            print(f"saved to {args.output}")

        elif cmd == "screen":
            session = await pool.get(args.name, launch=True)
            state = await session.screen_state()
            for k, v in state.items():
                print(f"  {k}: {v}")

        elif cmd == "install":
            session = await pool.get(args.name, launch=True)
            if len(args.apk) > 1:
                await session.app_install(
                    args.apk,
                    bypass_low_target_sdk_block=args.bypass_low_target_sdk_block,
                )
            else:
                await session.app_install(
                    args.apk[0],
                    bypass_low_target_sdk_block=args.bypass_low_target_sdk_block,
                )
            print(f"installed {len(args.apk)} APK(s)")

        elif cmd == "launch":
            session = await pool.get(args.name, launch=True)
            state = await session.app_start(args.package)
            print(f"launched → {state.get('activity', '?')}")

        elif cmd == "stop":
            session = await pool.get(args.name, launch=True)
            await session.app_stop(args.package)
            print(f"stopped {args.package}")

        elif cmd == "app-info":
            session = await pool.get(args.name, launch=True)
            print(json.dumps(await session.app_runtime_info(args.package), indent=2))

        elif cmd == "app-clear":
            session = await pool.get(args.name, launch=True)
            await session.app_clear(args.package)
            print(f"cleared {args.package}")

        elif cmd == "fixture":
            session = await pool.get(args.name, launch=True)
            result = await session.fixture_push(args.local_path, name=args.remote_name)
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(f"staged {result['device_path']} ({result['size']} bytes)")

        elif cmd == "deeplink":
            session = await pool.get(args.name, launch=True)
            result = await session.open_uri(args.uri)
            print(json.dumps(result, indent=2) if args.json else result["stdout"].rstrip())

        elif cmd == "logcat":
            session = await pool.get(args.name, launch=True)
            result = await session.logcat(package=args.package, lines=args.lines, clear=args.clear)
            if args.json:
                print(json.dumps(result, indent=2))
            elif result.get("cleared"):
                print("logcat cleared")
            else:
                print("\n".join(result["lines"]))

        elif cmd == "apps":
            session = await pool.get(args.name, launch=True)
            apps = await session.app_list()
            for a in sorted(apps):
                print(f"  {a}")

        elif cmd == "shell":
            if not args.cmd:
                print("error: no command given", file=sys.stderr)
                sys.exit(1)
            session = await pool.get(args.name, launch=True)
            out = await session.shell(" ".join(args.cmd))
            print(out, end="")

        elif cmd == "close":
            await pool.close(args.name)
            print(f"session '{args.name}' hibernated")

        elif cmd == "destroy":
            try:
                await pool.destroy(args.name)
            except KeyError:
                print(f"error: session '{args.name}' not found", file=sys.stderr)
                sys.exit(1)
            print(f"session '{args.name}' destroyed")

        elif cmd == "cert-install":
            from pathlib import Path
            session = await pool.get(args.name, launch=True)
            cert = Path(args.cert) if args.cert else None
            method = await session.proxy_install_cert(cert)
            if method == "remount":
                print("CA cert installed (persistent)")
            else:
                print(f"CA cert installed via {method} overlay (active now, re-run after reboot)")

        elif cmd == "proxy-on":
            session = await pool.get(args.name, launch=True)
            await session.proxy_configure(host=args.host, port=args.port)
            print(f"proxy configured → {args.host}:{args.port}")

        elif cmd == "proxy-off":
            session = await pool.get(args.name, launch=True)
            await session.proxy_clear()
            print("proxy cleared")

        elif cmd == "intercept":
            session = await pool.get(args.name, launch=True)
            method = await session.proxy_install_cert()
            print(f"cert installed ({method})")
            from golem.proxy import ProxyServer
            proxy = ProxyServer(port=args.port)

            def print_flow(flow):
                status = flow.status_code if flow.status_code is not None else "-"
                print(f"{flow.method:7s} {status!s:3s} {flow.url}", flush=True)

            await proxy.start(filters=args.filters, on_flow=print_flow)
            print(f"mitmproxy listening on 127.0.0.1:{args.port}")
            await session.proxy_configure(host=args.host, port=args.port)
            print(f"device proxied → {args.host}:{args.port}")
            print("capturing traffic... (ctrl-c to stop)")
            try:
                await asyncio.Event().wait()
            except (KeyboardInterrupt, asyncio.CancelledError):
                pass
            finally:
                await session.proxy_clear()
                await proxy.stop()
                if args.output:
                    from pathlib import Path
                    output = Path(args.output).expanduser().resolve()
                    output.parent.mkdir(parents=True, exist_ok=True)
                    output.write_text(json.dumps({
                        "flows": [
                            flow.to_dict(include_bodies=args.include_bodies)
                            for flow in proxy.flows
                        ],
                        "websocket_messages": [
                            message.to_dict(include_content=args.include_bodies)
                            for message in proxy.websocket_messages
                        ],
                    }, indent=2))
                    print(
                        f"saved {len(proxy.flows)} flows and "
                        f"{len(proxy.websocket_messages)} WebSocket messages to {output}"
                    )
                print("proxy stopped, device restored")

        elif cmd == "diff":
            session = await pool.get(args.name, launch=True)
            diff = await session.observe_diff()
            if diff is None:
                print("no previous observation to diff against")
            else:
                print(diff.summary())

        elif cmd == "health":
            session = await pool.get(args.name, launch=True)
            status = await session.health_check()
            for k, v in status.items():
                print(f"  {k}: {v}")

        elif cmd == "evidence":
            session = await pool.get(args.name, launch=True)
            sub_cmd = args.evidence_cmd or "list"
            if sub_cmd == "list":
                items = session.evidence.list()
                if not items:
                    print("no evidence items")
                else:
                    for item in items:
                        print(f"  {item.id:20s}  {item.type:12s}  {item.description or '-'}")
            elif sub_cmd == "capture":
                eid = await session.capture_screenshot_evidence(args.desc)
                print(f"captured screenshot evidence: {eid}")
            elif sub_cmd == "count":
                print(f"evidence items: {session.evidence.count}")

        elif cmd == "persona":
            from golem.persona import generate_persona
            persona = generate_persona(args.seed, profile_index=args.profile)
            print(f"  model:      {persona.model}")
            print(f"  brand:      {persona.brand} / {persona.manufacturer}")
            print(f"  device:     {persona.device}")
            print(f"  android_id: {persona.android_id}")
            print(f"  imei:       {persona.imei}")
            print(f"  carrier:    {persona.sim_operator_name}")
            print(f"  serial:     {persona.serial_number}")
            print(f"  build:      {persona.build_display}")
            print(f"  seed:       {persona.seed}")

        elif cmd == "frida-scripts":
            from golem.session import Session
            scripts = Session.frida_scripts_available()
            for s in scripts:
                print(f"  {s}")

        elif cmd == "instrument":
            session = await pool.get(args.name, launch=True)
            result = await session.frida_instrument(
                args.package,
                *args.scripts,
                spawn=not args.attach,
            )
            if args.duration:
                await asyncio.sleep(args.duration)
            result["messages"] = (await session.frida_messages())[-250:]
            result["message_stats"] = session.frida_message_stats()
            detached = next(
                (
                    message["payload"]
                    for message in reversed(result["messages"])
                    if message.get("payload", {}).get("type") == "detached"
                ),
                None,
            )
            if detached:
                result["ok"] = False
                result["detached_reason"] = detached.get("reason")
                result["target_crashed"] = bool(detached.get("crash"))
            if args.json:
                print(json.dumps(result, indent=2, default=str))
            else:
                print(f"loaded {', '.join(args.scripts)} ({result['mode']}); collected {len(result['messages'])} messages")
                for message in result["messages"]:
                    print(json.dumps(message, default=str))

        elif cmd == "frida-messages":
            session = await pool.get(args.name, launch=True)
            messages = await session.frida_messages(args.script)
            messages = messages[-max(1, min(args.limit, 1000)):]
            print(json.dumps(messages, indent=2, default=str) if args.json else "\n".join(json.dumps(item, default=str) for item in messages))

        elif cmd == "frida-processes":
            session = await pool.get(args.name, launch=True)
            processes = await session.frida_processes()
            if args.match:
                processes = [item for item in processes if args.match.lower() in item["name"].lower()]
            if args.json:
                print(json.dumps(processes, indent=2))
            else:
                for process in processes:
                    print(f"{process['pid']:8d}  {process['name']}")

        elif cmd == "checkpoint":
            session = await pool.get(args.name, launch=True)
            result = await session.checkpoint(args.action, args.checkpoint_name)
            print(json.dumps(result, indent=2) if args.json else f"checkpoint {args.checkpoint_name} {args.action}d")

        elif cmd == "analyze":
            from golem.static import analyze_apks
            result = await analyze_apks(
                args.apk,
                output_dir=args.output,
                stage_timeouts=_parse_stage_timeouts(args.stage_timeout),
                timeout_scale=args.timeout_scale,
            )
            print(json.dumps(result.to_dict(), indent=2, default=str) if args.json else result.summary())
            if result.has_stage_failures():
                raise SystemExit(3)


async def _cmd_sdk(args):
    from golem import config
    print(f"ANDROID_HOME: {config.ANDROID_HOME}")
    print(f"  emulator:   {'yes' if config.EMULATOR_BIN.exists() else 'no'}")
    print(f"  sdkmanager: {'yes' if config.SDKMANAGER_BIN.exists() else 'no'}")
    print(f"  avdmanager: {'yes' if config.AVDMANAGER_BIN.exists() else 'no'}")


if __name__ == "__main__":
    main()
