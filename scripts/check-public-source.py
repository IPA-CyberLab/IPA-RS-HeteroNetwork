#!/usr/bin/env python3
"""Check the public tree for deployment-specific paths and credential files."""

import argparse
from pathlib import Path
import re
import subprocess
import sys


PRIVATE_DIRECTORIES = (
    "deployment/",
    "private/",
    "deploy/ansible/",
    "deploy/coder/",
    "deploy/environments/",
    "deploy/monitoring/",
    "deploy/terraform/",
    "docs/incidents/",
    "docs/verification/",
)
PUBLIC_SCHEDULER = "deploy/gitops/latency-scheduler"
SECRET_FILE = re.compile(
    r"(?:^|/)(?:\.key|known_hosts|terraform\.tfstate(?:\..*)?|"
    r"\.env(?:\.(?!example$).*)?|[^/]+\.(?:tfvars|kubeconfig|p12|key))$",
    re.IGNORECASE,
)
SECRET_VALUE = re.compile(
    rb"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----\s+[A-Za-z0-9+/]{45,}|"
    rb"(?:gh[pousr]_[A-Za-z0-9]{32,}|github_pat_[A-Za-z0-9_]{60,}|AKIA[A-Z0-9]{16})"
)


def is_private(path):
    return (
        path.startswith(PRIVATE_DIRECTORIES)
        or (
            path.startswith("deploy/gitops/")
            and path != PUBLIC_SCHEDULER
            and not path.startswith(PUBLIC_SCHEDULER + "/")
        )
        or SECRET_FILE.search(path)
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history", action="store_true")
    args = parser.parse_args()
    names = subprocess.check_output(["git", "ls-files", "-z"]).split(b"\0")
    paths = [Path(name.decode("utf-8", "surrogateescape")) for name in names if name]
    findings = sum(
        bool(is_private(path.as_posix()))
        or (path.is_file() and not path.is_symlink() and bool(SECRET_VALUE.search(path.read_bytes())))
        for path in paths
    )
    if args.history:
        history = subprocess.check_output(["git", "rev-list", "--objects", "HEAD"])
        historical_paths = {
            line.partition(b" ")[2].decode("utf-8", "surrogateescape")
            for line in history.splitlines()
            if b" " in line
        }
        findings += sum(bool(is_private(path)) for path in historical_paths)
    if findings:
        print(f"Public source contains {findings} deployment or credential files.", file=sys.stderr)
        print("Inspect the staged changes locally and move runtime inputs to the private deployment workspace.",
              file=sys.stderr)
        return 1
    print("Public source layout and credential checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
