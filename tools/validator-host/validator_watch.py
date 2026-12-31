#!/usr/bin/env python3
"""One health check of a validator host, reported to its dead-man check.

    validator_watch.py --metrics <url> --chain <name> --state <file> --ping-file <file> [--follower <host:port>]
                       [--stall-seconds 120] [--finality-seconds 180] [--lag-blocks 30] [--min-peers 2]
                       [--author-seconds 600] [--min-free-gb 20]

A systemd timer runs it once a minute, beside the node. It reads the node's Prometheus page, refuses a page of
another chain or of a node that is not an authority, remembers in --state when each height and the authored-block
counter last moved, checks the free space of the disk that holds --state, and that the follower's database answers
as Postgres. A healthy host pings the URL in --ping-file with a one-line summary; a failing one posts the reasons to
that URL's /log, which records them without pinging, so the check pages once its grace runs out. A host, node or
watcher that stops pages the same way. A check that never had a ping never pages: the host is watched from the first
success.

The ping URL is a credential: no output and no error names it. It must be https, or http to a loopback, RFC 1918
or unique-local address, with a /ping/ path and no query, fragment or user part, so that its /log cannot turn into a ping. Standard
library only, so the system python3 runs it. Exit 0 when the ping or the log entry was delivered, 1 when it was not
or the ping file is unusable."""
from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

SAMPLE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})? (\S+)$', re.M)
LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"')
PING_URL = re.compile(r"(https?)://([A-Za-z0-9.:\[\]-]+)/ping/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)?")
PAGE_LIMIT = 4 * 1024 * 1024
CLEARTEXT_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
AUTHORITY = 4
SSL_REQUEST = struct.pack("!ii", 8, 80877103)
CLOCKS = ("best", "finalized", "authored")
READ = ("substrate_block_height", "substrate_finality_grandpa_round", "substrate_sub_libp2p_peers_count",
        "substrate_node_roles", "substrate_proposer_block_constructed_count")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the ping URL's secret path to wherever it points."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(newurl, code, "redirect refused", headers, fp)


def read_metrics(url: str) -> str:
    with urllib.request.build_opener(NoRedirect).open(url, timeout=10) as response:
        page = response.read(PAGE_LIMIT + 1)
    if len(page) > PAGE_LIMIT:
        raise ValueError(f"page larger than {PAGE_LIMIT} bytes")
    return page.decode()


def reachable(host: str, port: int) -> bool:
    """The follower answers a Postgres SSLRequest with S or N: a bare TCP accept, as an SSH tunnel gives, is not it."""
    try:
        with socket.create_connection((host, port), timeout=5) as conn:
            conn.sendall(SSL_REQUEST)
            return conn.recv(1) in (b"S", b"N")
    except OSError:
        return False


def free_bytes(path: Path) -> int:
    """What a user without root may still write on the disk of ``path``."""
    disk = os.statvfs(path)
    return disk.f_frsize * disk.f_bavail


def deliver(url: str, body: str) -> None:
    request = urllib.request.Request(url, data=body.encode(), method="POST",
                                     headers={"User-Agent": "validator-watch/1", "Content-Type": "text/plain"})
    with urllib.request.build_opener(NoRedirect).open(request, timeout=10) as response:
        response.read()


def usable_ping_url(url: str) -> bool:
    """https to any host, or cleartext http to loopback, RFC 1918 or unique-local addresses alone."""
    match = PING_URL.fullmatch(url)
    if not match:
        return False
    try:
        parts = urllib.parse.urlsplit(url)
        host, _ = parts.hostname, parts.port
        if not host or not host.encode("idna"):
            return False
    except (ValueError, UnicodeError):
        return False
    if match.group(1) == "https":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(address in network for network in CLEARTEXT_NETWORKS)


def follower_address(value: str) -> tuple[str, int]:
    """host:port, or [IPv6]:port."""
    host, _, port = value.rpartition(":")
    bracketed = host.startswith("[") and host.endswith("]")
    host = host[1:-1] if bracketed else host
    try:
        named = bool(host) and (bracketed or ":" not in host) and bool(host.encode("idna"))
    except UnicodeError:
        named = False
    if not named or not port.isdigit() or not 0 < int(port) < 65536:
        raise argparse.ArgumentTypeError("must be host:port, or [IPv6 address]:port")
    return host, int(port)


def number(name: str, value: str) -> float:
    try:
        parsed = float(value)
    except ValueError:
        parsed = math.nan
    if not math.isfinite(parsed):
        raise ValueError(f"{name} is not a finite number")
    return parsed


def parse(page: str, chain: str) -> dict[str, int | None]:
    """The samples the checks read, by name, from a page of ``chain`` alone; a missing sample is None."""
    values: dict[str, int | None] = dict.fromkeys(("best", "finalized", "round", "peers", "roles", "authored"))
    chains = set()
    unlabeled = []
    for name, raw_labels, value in SAMPLE.findall(page):
        labels = dict(LABEL.findall(raw_labels))
        if "chain" in labels:
            chains.add(labels["chain"])
        if name in READ and labels.get("chain") != chain:
            unlabeled.append(name)
        if name == "substrate_block_height" and labels.get("status") in ("best", "finalized"):
            values[labels["status"]] = int(number(name, value))
        elif name == "substrate_finality_grandpa_round":
            values["round"] = int(number(name, value))
        elif name == "substrate_sub_libp2p_peers_count":
            values["peers"] = int(number(name, value))
        elif name == "substrate_node_roles":
            values["roles"] = int(number(name, value))
        elif name == "substrate_proposer_block_constructed_count":
            values["authored"] = int(number(name, value))
    if values["best"] is None or values["finalized"] is None:
        raise ValueError("no substrate_block_height best/finalized")
    if chains != {chain}:
        raise ValueError(f"chain {', '.join(sorted(chains)) or '-'} on the page, expected {chain}")
    if unlabeled:
        raise ValueError(f"{unlabeled[0]} without chain {chain}")
    return values


def still(state: dict, key: str, value: int, now: float) -> float:
    """Seconds since ``value`` last changed. Any change, a counter reset included, restarts the clock, and so does
    a stamp in the future, which a clock stepped back leaves behind."""
    last = state.get(key)
    if not last or last[0] != value or last[1] > now:
        state[key] = [value, now]
        return 0.0
    return now - last[1]


def assess(values: dict[str, int | None], state: dict, now: float, args) -> list[str]:
    reasons = []
    best_still = still(state, "best", values["best"], now)
    if best_still > args.stall_seconds:
        reasons.append(f"best block {values['best']} unchanged for {best_still:.0f} s (limit {args.stall_seconds} s)")
    final_still = still(state, "finalized", values["finalized"], now)
    if final_still > args.finality_seconds:
        reasons.append(f"finalized block {values['finalized']} unchanged for {final_still:.0f} s "
                       f"(limit {args.finality_seconds} s)")
    lag = values["best"] - values["finalized"]
    if lag > args.lag_blocks:
        reasons.append(f"finality lag {lag} blocks (limit {args.lag_blocks})")
    if values["peers"] is None:
        reasons.append("no peer count")
    elif values["peers"] < args.min_peers:
        reasons.append(f"{values['peers']} peers (minimum {args.min_peers})")
    if values["roles"] != AUTHORITY:
        reasons.append(f"node role {'-' if values['roles'] is None else values['roles']}, "
                       f"not an authority ({AUTHORITY})")
    if values["authored"] is None:
        reasons.append("no authored-block counter")
    else:
        idle = still(state, "authored", values["authored"], now)
        if idle > args.author_seconds:
            reasons.append(f"authored no block for {idle:.0f} s (limit {args.author_seconds} s)")
    return reasons


def summary(values: dict[str, int | None]) -> str:
    return " ".join(f"{k} {'-' if values[k] is None else values[k]}"
                    for k in ("best", "finalized", "round", "peers", "authored"))


def load_state(path: Path) -> dict:
    """The clocks of the last run; an entry of any other shape is dropped, so its clock starts again."""
    try:
        state = json.loads(path.read_text())
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(state, dict):
        return {}
    return {key: entry for key, entry in state.items()
            if key in CLOCKS and isinstance(entry, list) and len(entry) == 2 and type(entry[0]) is int
            and type(entry[1]) is float and math.isfinite(entry[1])}


def save_state(path: Path, state: dict) -> None:
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(json.dumps(state))
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="validator_watch.py")
    parser.add_argument("--metrics", required=True)
    parser.add_argument("--chain", required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--ping-file", type=Path, required=True)
    parser.add_argument("--follower", type=follower_address)
    parser.add_argument("--stall-seconds", type=int, default=120)
    parser.add_argument("--finality-seconds", type=int, default=180)
    parser.add_argument("--lag-blocks", type=int, default=30)
    parser.add_argument("--min-peers", type=int, default=2)
    parser.add_argument("--author-seconds", type=int, default=600)
    parser.add_argument("--min-free-gb", type=int, default=20)
    args = parser.parse_args(argv)
    try:
        url = args.ping_file.read_text().strip()
    except OSError as e:
        print(f"validator-watch: {args.ping_file}: {e.strerror}", file=sys.stderr)
        return 1
    except UnicodeDecodeError:
        url = ""
    if not usable_ping_url(url):
        print(f"validator-watch: {args.ping_file} is no usable ping URL", file=sys.stderr)
        return 1

    now = time.time()
    state = load_state(args.state)
    try:
        values = parse(read_metrics(args.metrics), args.chain)
    except (OSError, ValueError, http.client.HTTPException) as e:
        plain = isinstance(e, ValueError) and not isinstance(e, UnicodeDecodeError)
        target, body = url + "/log", f"FAILING: metrics unreadable ({e if plain else type(e).__name__})"
    else:
        reasons = assess(values, state, now, args)
        if args.follower and not reachable(*args.follower):
            reasons.append(f"follower {args.follower[0]}:{args.follower[1]} does not answer as Postgres")
        try:
            save_state(args.state, state)
            free = free_bytes(args.state.parent)
        except OSError as e:
            reasons.append(f"state not saved ({type(e).__name__})")
        else:
            if free < args.min_free_gb * 10**9:
                reasons.append(f"{free // 10**8 / 10} GB free on the disk of {args.state.parent} "
                               f"(minimum {args.min_free_gb} GB)")
        if reasons:
            target, body = url + "/log", f"FAILING: {'; '.join(reasons)} | {summary(values)}"
        else:
            target, body = url, summary(values)
    try:
        deliver(target, body)
    except (OSError, http.client.HTTPException) as e:
        print(f"validator-watch: dead-man ping not delivered ({type(e).__name__}); {body}", file=sys.stderr)
        return 1
    print(body)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
