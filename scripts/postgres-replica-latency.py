#!/usr/bin/env python3
"""Update a Patroni member's sync preference from its live replication path."""

import argparse
import dataclasses
import fcntl
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import stat
import statistics
import subprocess
import tempfile
import time

import yaml


CONFIG = Path("/etc/heteronetwork/postgres-ha/patroni.yml")
POLICY = CONFIG.with_name("latency-policy.json")
CA = "/etc/ssl/certs/heteronetwork-postgres-ha-ca.crt"
STATE = Path("/run/heteronetwork-postgres-latency/state.json")
SERVICE_NAME = "postgres.heteronetwork.internal"
DB_SERVICE = "heteronetwork-db.service"


class Unavailable(Exception):
    """A current, trustworthy measurement could not be collected."""


@dataclasses.dataclass(frozen=True)
class Policy:
    admission_ms: int
    exit_ms: int
    bucket_ms: int
    samples: int
    max_sample_gap_seconds: int
    max_replay_lag_bytes: int
    min_change_seconds: int

    def __post_init__(self):
        if (
            any(type(value) is not int or value <= 0 for value in dataclasses.astuple(self))
            or not self.bucket_ms <= self.admission_ms < self.exit_ms <= 500
            or not 3 <= self.samples <= 12
            or self.min_change_seconds < self.max_sample_gap_seconds
        ):
            raise ValueError("invalid PostgreSQL latency thresholds")


def get_json(address, source, port, ca, path):
    """Measure TCP connect time on the same underlay that carries PostgreSQL WAL."""
    endpoint = f"{SERVICE_NAME}:{port}"
    result = subprocess.run(
        ["curl", "-q", "--noproxy", "*", "--fail", "--silent",
         "--connect-timeout", "2", "--max-time", "3", "--max-filesize", "262144",
         "--cacert", ca, "--interface", source,
         "--connect-to", f"{endpoint}:{address}:{port}",
         "--write-out", "\n%{time_connect}", f"https://{endpoint}{path}"],
        capture_output=True, text=True, timeout=4, check=True,
    )
    body, elapsed = result.stdout.rsplit("\n", 1)
    rtt = float(elapsed) * 1000
    if not math.isfinite(rtt) or rtt < 0:
        raise Unavailable("invalid RTT")
    return json.loads(body), rtt


def sample(local, members, get):
    cluster, _ = get(members[local], "/cluster")
    leaders = [
        member for member in cluster["members"]
        if member["role"] == "leader" and member["state"] == "running"
    ]
    if cluster.get("pause") or len(leaders) != 1:
        raise Unavailable("no unique active primary")
    leader = leaders[0]["name"]
    if members.get(leader) != leaders[0].get("host"):
        raise Unavailable("primary outside the declared replication underlay")
    primary, rtt = get(members[leader], "/primary")
    if primary["patroni"]["name"] != leader or primary["role"] != "primary":
        raise Unavailable("primary changed during measurement")
    identity = [primary["database_system_identifier"], leader, primary["timeline"]]
    if leader == local:
        return identity, None

    rows = [
        row for row in primary["replication"]
        if row["application_name"] == local and row["state"] == "streaming"
        and row["client_addr"] == members[local]
    ]
    if len(rows) != 1:
        raise Unavailable("replica is not streaming directly from the primary")
    standby, _ = get(members[local], "/patroni")
    if (standby["patroni"]["name"] != local or standby["state"] != "running"
            or standby["role"] != "replica" or standby["xlog"].get("paused")
            or standby["database_system_identifier"] != identity[0]
            or standby["timeline"] != identity[2]):
        raise Unavailable("replica is not in recovery on the current timeline")
    current = primary["xlog"]["location"]
    replayed = standby["xlog"]["replayed_location"]
    if type(current) is not int or type(replayed) is not int or min(current, replayed) <= 0:
        raise Unavailable("invalid WAL positions")
    return identity, (rtt, max(0, current - replayed), rows[0]["sync_state"])


def preferences(policy, previous, identity, measurement, now, fallback):
    same_primary = previous.get("identity") == identity
    contiguous = same_primary and 0 <= now - previous.get("observed_at", 0) <= policy.max_sample_gap_seconds
    history = list(previous.get("history", [])) if contiguous else []
    history.append(list(measurement[:2]))
    history = history[-policy.samples:]
    priority = previous.get("priority") if same_primary else None
    changed_at = previous.get("changed_at", 0)
    band = previous.get("band", "warming") if same_primary else "warming"

    if len(history) == policy.samples:
        fast = all(rtt <= policy.admission_ms and lag <= policy.max_replay_lag_bytes for rtt, lag in history)
        slow = all(rtt >= policy.exit_ms or lag > policy.max_replay_lag_bytes for rtt, lag in history)
        if fast:
            band = "fast"
        elif slow or band == "warming":
            band = "fallback"
        if band == "fast":
            bucket = int(statistics.median(rtt for rtt, _ in history) // policy.bucket_ms)
            wanted = 100_000 - bucket * 100 + fallback
        else:
            wanted = fallback
        # A replacement leader gets its own latency history. In steady state,
        # small RTT changes leave the existing synchronous preference in place.
        if priority is None or abs(wanted - priority) >= 200:
            if priority is None or now - changed_at >= policy.min_change_seconds or slow:
                priority, changed_at = wanted, now

    return {
        "identity": identity, "observed_at": now, "history": history,
        "rtt_ms": round(measurement[0], 3), "replay_lag_bytes": measurement[1],
        "sync_state": measurement[2], "band": band, "priority": priority, "changed_at": changed_at,
    }


def strict_sync(config):
    return (
        config.get("synchronous_mode") in (True, "on")
        and config.get("synchronous_mode_strict") is True
        and config.get("synchronous_node_count", 1) >= 1
        and not config.get("pause")
        and config["postgresql"]["parameters"]["synchronous_commit"] in ("on", "remote_apply")
    )


def atomic_write(path, data, mode, owner=None):
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            if owner is not None:
                os.fchown(output.fileno(), owner.st_uid, owner.st_gid)
            os.fchmod(output.fileno(), mode)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def install_preference(path, original, document, state, promotion, reload_service):
    tags = document.setdefault("tags", {})
    if tags.get("nosync") or tags.get("nofailover"):
        return False
    wanted = {"sync_priority": state["priority"], "failover_priority": promotion}
    if all(tags.get(key) == value for key, value in wanted.items()):
        return False
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise Unavailable("untrusted Patroni configuration")
    if path.read_bytes() != original:
        raise Unavailable("Patroni configuration changed during measurement")
    tags.update(wanted)
    updated = yaml.safe_dump(document, sort_keys=False).encode()
    mode = stat.S_IMODE(info.st_mode)
    atomic_write(path, updated, mode, info)
    try:
        reload_service()
    except (OSError, subprocess.SubprocessError):
        if path.read_bytes() == updated:
            atomic_write(path, original, mode, info)
        raise
    return True


def reload_patroni():
    subprocess.run(["systemctl", "reload", DB_SERVICE], check=True, timeout=6)


def run(args, previous, reload_service=reload_patroni):
    deployment = json.loads(args.policy.read_text())
    policy = Policy(**deployment["thresholds"])
    local = deployment["local"]
    members = {name: str(ipaddress.IPv4Address(value["address"]))
               for name, value in deployment["members"].items()}
    source = members[local]
    if (len(members) != len(set(members.values()))
            or any(not re.fullmatch("[a-z0-9-]{1,64}", name) for name in members)):
        raise ValueError("invalid PostgreSQL membership")
    profile = deployment["members"][local]
    fallback, promotion = profile["fallback_priority"], profile["failover_priority"]
    mode = deployment["mode"]
    if (mode not in ("observe", "apply") or type(fallback) is not int or type(promotion) is not int
            or not 1 <= fallback <= 99 or not 1 <= promotion <= 99):
        raise ValueError("invalid PostgreSQL member preference")
    original = args.config.read_bytes()
    config = yaml.safe_load(original)
    if (config["name"] != local
            or config["restapi"]["connect_address"] != f"{source}:{args.port}"):
        raise Unavailable("local PostgreSQL identity differs from the declared member")

    def get(address, path):
        return get_json(address, source, args.port, args.ca, path)

    identity, measurement = sample(local, members, get)
    now = int(time.time())
    if measurement is None:
        return {"identity": identity, "mode": mode, "band": "primary", "observed_at": now}
    current = preferences(policy, previous, identity, measurement, now, fallback)
    current["mode"] = mode
    if mode == "apply" and current["priority"] is not None:
        dynamic, _ = get(source, "/config")
        if not strict_sync(dynamic):
            raise Unavailable("strict synchronous durability is required")
        if install_preference(args.config, original, config, current, promotion, reload_service):
            print(f'PostgreSQL {local}: sync preference {current["priority"]}, '
                  f'RTT {current["rtt_ms"]} ms, WAL lag {current["replay_lag_bytes"]} bytes')
    return current


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--policy", type=Path, default=POLICY)
    parser.add_argument("--state", type=Path, default=STATE)
    parser.add_argument("--ca", default=CA)
    parser.add_argument("--port", type=int, default=18008)
    args = parser.parse_args()
    with args.state.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            previous = json.loads(args.state.read_text())
        except (FileNotFoundError, ValueError):
            previous = {}
        try:
            current = run(args, previous)
        except Unavailable as error:
            current = {**previous, "history": [], "error": str(error)}
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, yaml.YAMLError):
            current = {**previous, "history": [], "error": "measurement or configuration unavailable"}
        atomic_write(args.state, (json.dumps(current) + "\n").encode(), 0o644)


if __name__ == "__main__":
    main()
