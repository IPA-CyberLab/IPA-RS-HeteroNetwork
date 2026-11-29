#!/usr/bin/env python3
"""Preserve the old authority and issue a protected payload for each new member."""

import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


spec = importlib.util.spec_from_file_location(
    "database_authority", Path(__file__).with_name("recover-database-authority.py")
)
authority = importlib.util.module_from_spec(spec)
spec.loader.exec_module(authority)

AUTOPILOT = Path("/etc/heteronetwork/postgres-autopilot")
DCS_SOURCE = Path("/var/lib/heteronetwork-postgres-ha-dcs/member/snap/db")
HELPER = Path("/opt/heteronetwork/libexec/postgres-ha-node.sh")
REPLICA_SECRETS = ("superuser", "replication", "rewind", "rest-api")
PREFIX = "HETERONETWORK_DB_"


def csv(mapping):
    return ",".join(f"{key}={value}" for key, value in mapping.items())


def prepare(work):
    authority.secure_directory(work)
    plan = json.loads((work / "plan.json").read_text())
    sealed = work / "sealed"
    if sealed.is_dir():
        authority.require((sealed / "plan.json").read_bytes() == (work / "plan.json").read_bytes(),
                          "recovery plan changed after preparation")
        return

    source = plan["nodes"][plan["source"]]
    retired = plan["retired"]
    old = authority.inspect_authority(AUTOPILOT / "bundle", AUTOPILOT / "bundle.tar.gz")
    required_old = {node["postgres_name"]: node["tailscale_ip"] for node in (source, retired)}
    authority.require(old["members"] == old["dcs"] == required_old and not old["retired"],
                      "the source authority is outside the reviewed two-voter topology")
    authority.require(old["identities"][source["postgres_name"]] == source["identity"],
                      "recovery source identity differs from the authoritative bundle")
    members = {node["postgres_name"]: node["tailscale_ip"] for node in plan["nodes"].values()}
    identities = {node["postgres_name"]: node["identity"] for node in plan["nodes"].values()}
    voters = {plan["nodes"][host]["postgres_name"]: plan["nodes"][host]["tailscale_ip"]
              for host in plan["voters"]}
    authority.require(len(members) == len(identities) == 4 and len(voters) == 3,
                      "the recovery plan must contain four data members and three voters")
    for address in members.values():
        ipaddress.IPv4Address(address)
    authority.require(len(set(members.values())) == len(members), "duplicate underlay address")
    authority.require(len(set(identities.values())) == len(identities), "duplicate node identity")
    retired_addresses = {retired["tailscale_ip"], retired["vpn_ip"]}
    values = dict(old["values"])
    values[PREFIX + "MEMBERS"] = csv({**members, retired["postgres_name"]: retired["tailscale_ip"]})
    values[PREFIX + "MEMBER_IDENTITIES"] = csv({**identities, retired["postgres_name"]:
                                               old["identities"][retired["postgres_name"]]})
    values[PREFIX + "DCS_MEMBERS"] = csv(voters)
    values[PREFIX + "DCS_BOOTSTRAP_MEMBERS"] = csv(voters)
    values[PREFIX + "TOPOLOGY_REVISION"] = str(old["revision"] + 1)
    for key in ("CLIENT_CIDRS", "EXTRA_HBA_ENTRIES"):
        values[PREFIX + key] = ",".join(
            entry for entry in values[PREFIX + key].split(",")
            if entry.split(":")[-1].split("/")[0] not in retired_addresses
        )

    stage = Path(tempfile.mkdtemp(prefix=".authority-", dir=work))
    try:
        shutil.copy2(work / "plan.json", stage / "plan.json")
        shutil.copy2(AUTOPILOT / "bundle.tar.gz", stage / "original-bundle.tar.gz")
        full = stage / "bundle"
        shutil.copytree(AUTOPILOT / "bundle", full)
        env = {**os.environ, **values, PREFIX + "DCS_INITIAL_CLUSTER_STATE": "new"}
        subprocess.run([HELPER, "extend-bundle", full], env=env, check=True,
                       stdout=subprocess.DEVNULL, timeout=90)
        authority.require(0 < DCS_SOURCE.stat().st_size <= 32 * 1024 * 1024,
                          "local DCS snapshot is outside the expected size")
        shutil.copyfile(DCS_SOURCE, stage / "snapshot.db")
        values[PREFIX + "MEMBERS"] = csv(members)
        values[PREFIX + "MEMBER_IDENTITIES"] = csv(identities)
        authority.atomic_write(full / "manifest.env", "".join(
            f"{key}={values[key]}\n" for key in old["order"]
        ).encode(), 0o600)
        active_names = set(members)
        for path in (full / "nodes").iterdir():
            if path.name not in active_names:
                shutil.rmtree(path)
        authority.validate_credentials(full, members)
        authority.pack_bundle(full, stage / "bundle.tar.gz")
        payloads = stage / "payloads"
        payloads.mkdir(mode=0o700)
        for node in plan["nodes"].values():
            name = node["postgres_name"]
            payload = stage / f"payload-{name}"
            payload.mkdir(mode=0o700)
            (payload / "nodes").mkdir(mode=0o700)
            (payload / "secrets").mkdir(mode=0o700)
            shutil.copy2(full / "manifest.env", payload / "manifest.env")
            shutil.copytree(full / "nodes" / name, payload / "nodes" / name)
            for secret in REPLICA_SECRETS:
                relative = f"secrets/{secret}.password"
                shutil.copy2(full / relative, payload / relative)
            if name in voters:
                shutil.copyfile(stage / "snapshot.db", payload / "snapshot.db")
            authority.pack_bundle(payload, payloads / f"{name}.tar.gz")
            shutil.rmtree(payload)
        os.replace(stage, sealed)
        authority.fsync_directory(work)
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def publish(work):
    staged = work / "sealed"
    authority.secure_directory(staged)
    new_bundle = staged / "bundle"
    original = AUTOPILOT / "bundle"
    previous = work / "original-authority"
    if not previous.exists():
        candidate = Path(tempfile.mkdtemp(prefix=".authority-next-", dir=AUTOPILOT))
        candidate.rmdir()
        shutil.copytree(new_bundle, candidate)
        os.replace(original, previous)
        try:
            os.replace(candidate, original)
        except OSError:
            os.replace(previous, original)
            raise
    authority.require(authority.tree_digest(original) == authority.tree_digest(new_bundle),
                      "published authority does not match the recovery bundle")
    authority.replace_archive(AUTOPILOT / "bundle.tar.gz", staged / "bundle.tar.gz")
    authority.publish_proxy_archive(original, AUTOPILOT / "proxy-bundle.tar.gz")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        verb, directory = sys.argv[1:]
        if verb not in ("prepare", "publish") or not re.fullmatch(r"/var/backups/heteronetwork/postgres-p5-[0-9]{8}", directory):
            raise ValueError("unexpected recovery operation")
        (prepare if verb == "prepare" else publish)(Path(directory))
        print(f"database authority {verb} completed")
    except (authority.RecoveryError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        if isinstance(error, authority.RecoveryError):
            print(str(error), file=sys.stderr)
        sys.exit("protected database authority operation failed")
