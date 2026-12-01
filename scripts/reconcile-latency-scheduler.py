#!/usr/bin/env python3
"""Attach the latency extender to a kubeadm-managed scheduler."""

import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

import yaml


KUBE_DIR = Path("/etc/kubernetes")
DIRECTORY = "heteronetwork-latency-scheduler"
MOUNT = KUBE_DIR / DIRECTORY
MANIFEST = Path("manifests/kube-scheduler.yaml")
RESOURCE = "scheduling.heteronetwork.io/latency-ms"
REVISION = "scheduling.heteronetwork.io/config-revision"
EXTENDER_PROXY = "/api/v1/namespaces/kube-system/services/heteronetwork-latency-extender/proxy"


def write_atomic(destination, content, mode=0o600):
    if destination.exists() and destination.read_bytes() == content:
        return
    descriptor, filename = tempfile.mkstemp(prefix="." + destination.name + ".", dir=destination.parent)
    temporary = Path(filename)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.chmod(mode)
        temporary.replace(destination)
    finally:
        temporary.unlink(missing_ok=True)


def credentials(kube_dir):
    kubeconfig = yaml.safe_load((kube_dir / "scheduler.conf").read_bytes())
    context = next(entry["context"] for entry in kubeconfig["contexts"] if entry["name"] == kubeconfig["current-context"])
    cluster = next(entry["cluster"] for entry in kubeconfig["clusters"] if entry["name"] == context["cluster"])
    user = next(entry["user"] for entry in kubeconfig["users"] if entry["name"] == context["user"])
    server = urlsplit(cluster["server"])
    if server.scheme != "https" or not server.hostname or server.username or server.path.rstrip("/") or server.query:
        raise ValueError("scheduler.conf needs a direct HTTPS API endpoint")
    files = {
        "ca.pem": base64.b64decode(cluster["certificate-authority-data"], validate=True),
        "client.pem": base64.b64decode(user["client-certificate-data"], validate=True),
        "client-key.pem": base64.b64decode(user["client-key-data"], validate=True),
    }
    return cluster["server"].rstrip("/") + EXTENDER_PROXY, files


def configuration(api_proxy_url, credentials_dir):
    return {
        "apiVersion": "kubescheduler.config.k8s.io/v1",
        "kind": "KubeSchedulerConfiguration",
        "clientConnection": {"kubeconfig": str(KUBE_DIR / "scheduler.conf")},
        "leaderElection": {"leaderElect": True, "resourceNamespace": "kube-system", "resourceName": "kube-scheduler"},
        "profiles": [
            {"schedulerName": "default-scheduler"},
            {"schedulerName": "heteronetwork-latency", "percentageOfNodesToScore": 100},
        ],
        "extenders": [{
            "urlPrefix": api_proxy_url,
            "filterVerb": "filter",
            "prioritizeVerb": "prioritize",
            "weight": 4,
            "enableHTTPS": True,
            "tlsConfig": {
                "caFile": str(credentials_dir / "ca.pem"),
                "certFile": str(credentials_dir / "client.pem"),
                "keyFile": str(credentials_dir / "client-key.pem"),
            },
            "httpTimeout": "3s",
            "nodeCacheCapable": True,
            "managedResources": [{"name": RESOURCE, "ignoredByScheduler": True}],
            "ignorable": False,
        }],
    }


def update_manifest(original, revision):
    pod = yaml.safe_load(original)
    if pod.get("kind") != "Pod" or pod["metadata"]["name"] != "kube-scheduler":
        raise ValueError("expected a kubeadm scheduler static Pod manifest")
    container = next(item for item in pod["spec"]["containers"] if item["name"] == "kube-scheduler")
    command = container["command"]
    if any(flag == "--config" or (flag.startswith("--config=") and not flag.startswith(f"--config={MOUNT}/"))
           for flag in command):
        raise ValueError("the scheduler already uses an operator-provided configuration")
    pod["metadata"].setdefault("annotations", {})[REVISION] = revision
    flags = [flag for flag in command if not flag.startswith(("--config=", "--pod-max-in-unschedulable-pods-duration="))]
    config_path = MOUNT / revision / "config.json"
    container["command"] = flags + [f"--config={config_path}", "--pod-max-in-unschedulable-pods-duration=20s"]
    volume = {"name": DIRECTORY, "hostPath": {"path": str(MOUNT), "type": "Directory"}}
    volume_mount = {"name": DIRECTORY, "mountPath": str(MOUNT), "readOnly": True}
    pod["spec"]["volumes"] = [item for item in pod["spec"].get("volumes", []) if item["name"] != DIRECTORY] + [volume]
    container["volumeMounts"] = [item for item in container.get("volumeMounts", []) if item["name"] != DIRECTORY] + [volume_mount]
    return yaml.safe_dump(pod, sort_keys=False).encode()


def reconcile(kube_dir):
    manifest = kube_dir / MANIFEST
    original = manifest.read_bytes()
    url, files = credentials(kube_dir)
    fingerprint = json.dumps(configuration(url, MOUNT), sort_keys=True).encode()
    revision = hashlib.sha256(fingerprint + b"".join(files.values())).hexdigest()
    files["config.json"] = (json.dumps(configuration(url, MOUNT / revision), indent=2) + "\n").encode()
    updated = update_manifest(original, revision)
    runtime = kube_dir / DIRECTORY
    runtime.mkdir(mode=0o700, exist_ok=True)
    version_dir = runtime / revision
    version_dir.mkdir(mode=0o700, exist_ok=True)
    for name, content in files.items():
        write_atomic(version_dir / name, content)
    if original != updated:
        # A backup outside the manifests directory cannot be interpreted as a static Pod.
        write_atomic(runtime / "previous-manifest.yaml", original)
        write_atomic(manifest, updated)
    return {"revision": revision, "changed": original != updated}


def rollback(kube_dir):
    previous = kube_dir / DIRECTORY / "previous-manifest.yaml"
    if previous.is_file():
        write_atomic(kube_dir / MANIFEST, previous.read_bytes())


def verify(kube_dir, node, revision):
    command = ["kubectl", "--kubeconfig", str(kube_dir / "admin.conf"), "--request-timeout=5s",
               "-n", "kube-system", "get", "pod", f"kube-scheduler-{node}", "-o", "json"]
    deadline = time.monotonic() + 100
    while time.monotonic() < deadline:
        try:
            pod = json.loads(subprocess.check_output(command, stderr=subprocess.DEVNULL, timeout=7))
            if (pod["metadata"].get("annotations", {}).get(REVISION) == revision and
                    any(condition["type"] == "Ready" and condition["status"] == "True"
                        for condition in pod.get("status", {}).get("conditions", []))):
                return True
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass
        time.sleep(2)
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubernetes-directory", default=KUBE_DIR, type=Path)
    parser.add_argument("--rollback", action="store_true")
    parser.add_argument("--wait-node")
    args = parser.parse_args()
    runtime = args.kubernetes_directory / DIRECTORY
    runtime.mkdir(mode=0o700, exist_ok=True)
    with (runtime / ".reconcile.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.rollback:
            rollback(args.kubernetes_directory)
            return
        result = reconcile(args.kubernetes_directory)
        if args.wait_node and result["changed"] and not verify(args.kubernetes_directory, args.wait_node, result["revision"]):
            rollback(args.kubernetes_directory)
            raise SystemExit("The updated scheduler did not become ready. Restored its previous manifest.")
        print(json.dumps(result))


if __name__ == "__main__":
    main()
