"""pytest plugin loaded (-p attempt_labels_plugin) inside the replay sandbox.

Records every test's markers and outcome in ONE pytest session, so all markers are read from the
same synthesized stack, and writes them to $ATTEMPT_LABELS_OUT as JSON at the end of the session.
Copied into the sandbox by replay.py; it is not a test file and imports nothing from the repo.
"""

import json
import os

_markers: dict[str, list[str]] = {}
_outcome: dict[str, str] = {}
_errors: dict[str, str] = {}
_collect_errors: list[dict] = []


def pytest_collection_modifyitems(session, config, items):
    for item in items:
        _markers[item.nodeid] = sorted({m.name for m in item.iter_markers()})


def pytest_collectreport(report):
    if report.failed:
        _collect_errors.append({"nodeid": report.nodeid, "error": str(report.longrepr)[-1500:]})


def pytest_runtest_logreport(report):
    current = _outcome.get(report.nodeid)
    if report.when == "setup":
        if report.failed:
            _outcome[report.nodeid] = "error"
            _errors[report.nodeid] = str(report.longrepr)[-1500:]
        elif report.skipped:
            _outcome[report.nodeid] = "skipped"
    elif report.when == "call":
        if report.failed:
            _outcome[report.nodeid] = "failed"
            _errors[report.nodeid] = str(report.longrepr)[-600:]
        elif report.skipped:
            _outcome[report.nodeid] = "skipped"
        elif current is None:
            _outcome[report.nodeid] = "passed"
    elif report.when == "teardown" and report.failed and current == "passed":
        _outcome[report.nodeid] = "error"
        _errors[report.nodeid] = str(report.longrepr)[-600:]


def pytest_sessionfinish(session, exitstatus):
    path = os.environ.get("ATTEMPT_LABELS_OUT")
    if not path:
        return
    tests = {nodeid: {"markers": marks, "outcome": _outcome.get(nodeid, "not run"),
                      "error": _errors.get(nodeid)}
             for nodeid, marks in _markers.items()}
    with open(path, "w") as f:
        json.dump({"exitstatus": int(exitstatus), "tests": tests,
                   "collect_errors": _collect_errors}, f, indent=1)
