"""OWASP ZAP adapter (Apache-2.0) - ACTIVE scanning, disabled by default.

Active scanning sends attack payloads. Guardian only builds the command when:
  * the target host is in policy.website.authorized_targets, AND
  * the user passed --active AND --i-am-authorized with a matching host.
Guardian does not start ZAP itself in this version; it returns the exact
baseline command (passive spider + passive rules) for the user to run, since
running ZAP needs a JVM/Docker with network access that the sandbox blocks.
"""
from __future__ import annotations

import shlex


def baseline_command(target_url: str, report: str = "zap-report.json") -> str:
    return ("docker run --rm --network host -v \"$(pwd)\":/zap/wrk:rw ghcr.io/zaproxy/zaproxy:stable "
            f"zap-baseline.py -t {shlex.quote(target_url)} -J {shlex.quote(report)} -m 2 -T 10")
