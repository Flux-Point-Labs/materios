#!/usr/bin/env python3
"""One health check of a validator host, reported to its dead-man check.

    validator_watch.py --state <file> --ping-file <file> [--metrics <url>] [--follower <host:port>]
                       [--stall-seconds 120] [--finality-seconds 180] [--lag-blocks 30] [--min-peers 2]
                       [--author-seconds 600]

A systemd timer runs it once a minute, beside the node. It reads the node's Prometheus page, remembers in --state
when each height and the authored-block counter last moved, and checks that the follower's database answers. A
healthy host pings the URL in --ping-file with a one-line summary; a failing one posts the reasons to that URL's
/log, which records them without pinging, so the check pages once its grace runs out. A blip shorter than the grace
pages nothing, and a host, node or watcher that stops pages the same way a failure does.

The ping URL is a credential: no output and no error names it. Standard library only, so the system python3 runs
it. Exit 0 when the ping or the log entry was delivered, 1 when it was not or the ping file is unusable."""
from __future__ import annotations

import argparse
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

SAMPLE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})? (\S+)$', re.M)
PING_URL = re.compile(r"https?://[!-~]+")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the ping URL's secret path to wherever it points."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(newurl, code, "redirect refused", headers, fp)


def read_metrics(url: str) -> str:
    with urllib.request.build_opener(NoRedirect).open(url, timeout=10) as response:
        return response.read().decode()


def reachable(address: str) -> bool:
    host, _, port = address.rpartition(":")
    try:
        socket.create_connection((host, int(port)), timeout=5).close()
    except OSError:
        return False
    return True


def deliver(url: str, body: str) -> None:
    request = urllib.request.Request(url, data=body.encode(), method="POST",
                                     headers={"User-Agent": "validator-watch/1", "Content-Type": "text/plain"})
    with urllib.request.build_opener(NoRedirect).open(request, timeout=10) as response:
        response.read()


def parse(page: str) -> dict[str, int | None]:
    """The samples the checks read, by name; a missing counter is None."""
    values: dict[str, int | None] = {"best": None, "finalized": None, "round": None, "peers": None, "authored": None}
    for name, labels, value in SAMPLE.findall(page):
        labels = labels or ""
        if name == "substrate_block_height" and 'status="best"' in labels:
            values["best"] = int(float(value))
        elif name == "substrate_block_height" and 'status="finalized"' in labels:
            values["finalized"] = int(float(value))
        elif name == "substrate_finality_grandpa_round":
            values["round"] = int(float(value))
        elif name == "substrate_sub_libp2p_peers_count":
            values["peers"] = int(float(value))
        elif name == "substrate_proposer_block_constructed_count":
            values["authored"] = int(float(value))
    if values["best"] is None or values["finalized"] is None:
        raise ValueError("no substrate_block_height best/finalized")
    return values


def moved(state: dict, key: str, value: int, now: float) -> float:
    """Seconds since ``value`` last changed; any change, a counter reset included, restarts the clock."""
    last = state.get(key)
    if not last or last[0] != value:
        state[key] = [value, now]
        return 0.0
    return now - last[1]


def assess(values: dict[str, int | None], state: dict, now: float, args) -> list[str]:
    reasons = []
    best_still = moved(state, "best", values["best"], now)
    if best_still > args.stall_seconds:
        reasons.append(f"best block {values['best']} unchanged for {best_still:.0f} s (limit {args.stall_seconds} s)")
    final_still = moved(state, "finalized", values["finalized"], now)
    if final_still > args.finality_seconds:
        reasons.append(f"finalized block {values['finalized']} unchanged for {final_still:.0f} s "
                       f"(limit {args.finality_seconds} s)")
    lag = values["best"] - values["finalized"]
    if lag > args.lag_blocks:
        reasons.append(f"finality lag {lag} blocks (limit {args.lag_blocks})")
    if values["peers"] is not None and values["peers"] < args.min_peers:
        reasons.append(f"{values['peers']} peers (minimum {args.min_peers})")
    if values["authored"] is not None:
        idle = moved(state, "authored", values["authored"], now)
        if idle > args.author_seconds:
            reasons.append(f"authored no block for {idle:.0f} s (limit {args.author_seconds} s)")
    return reasons


def summary(values: dict[str, int | None]) -> str:
    return " ".join(f"{k} {'-' if values[k] is None else values[k]}"
                    for k in ("best", "finalized", "round", "peers", "authored"))


def load_state(path: Path) -> dict:
    try:
        state = json.loads(path.read_text())
    except (OSError, ValueError, RecursionError):
        return {}
    return state if isinstance(state, dict) else {}


def save_state(path: Path, state: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state))
    tmp.replace(path)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="validator_watch.py")
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--ping-file", type=Path, required=True)
    parser.add_argument("--metrics", default="http://127.0.0.1:9715/metrics")
    parser.add_argument("--follower")
    parser.add_argument("--stall-seconds", type=int, default=120)
    parser.add_argument("--finality-seconds", type=int, default=180)
    parser.add_argument("--lag-blocks", type=int, default=30)
    parser.add_argument("--min-peers", type=int, default=2)
    parser.add_argument("--author-seconds", type=int, default=600)
    args = parser.parse_args(argv)
    try:
        url = args.ping_file.read_text().strip()
    except OSError as e:
        print(f"validator-watch: {args.ping_file}: {e.strerror}", file=sys.stderr)
        return 1
    if not PING_URL.fullmatch(url):
        print(f"validator-watch: {args.ping_file} holds no http(s) URL", file=sys.stderr)
        return 1

    now = time.time()
    state = load_state(args.state)
    try:
        values = parse(read_metrics(args.metrics))
    except (OSError, ValueError, UnicodeDecodeError) as e:
        detail = str(e) if isinstance(e, ValueError) and not isinstance(e, UnicodeDecodeError) else type(e).__name__
        target, body = url + "/log", f"FAILING: metrics unreadable ({detail})"
    else:
        reasons = assess(values, state, now, args)
        if args.follower and not reachable(args.follower):
            reasons.append(f"follower {args.follower} unreachable")
        save_state(args.state, state)
        if reasons:
            target, body = url + "/log", f"FAILING: {'; '.join(reasons)} | {summary(values)}"
        else:
            target, body = url, summary(values)
    try:
        deliver(target, body)
    except (OSError, urllib.error.HTTPError) as e:
        print(f"validator-watch: dead-man ping not delivered ({type(e).__name__}); {body}", file=sys.stderr)
        return 1
    print(body)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
