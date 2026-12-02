#!/usr/bin/env python3
"""Exercise resource fit and real TCP latency on a disposable kind cluster."""

import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import time


ROOT = Path(__file__).resolve().parents[1]
CLUSTER = "hnn-latency-e2e"
NAMESPACE = "latency-scheduler-e2e"
PROFILE = "heteronetwork-latency"
RESOURCE = "scheduling.heteronetwork.io/latency-ms"
IMAGE = "python:3.13.7-bookworm@sha256:c900d35aba5fe4c1dc1cd358408baae2902ff2a2926a1d15cc5002c6061ddb2e"
CONTROL, FAST, SLOW = [f"{CLUSTER}-{suffix}" for suffix in ("control-plane", "worker", "worker2")]
EXTENDER_LABEL = "app.kubernetes.io/name=heteronetwork-latency-extender"
EXTENDER_PODS = "/api/v1/namespaces/kube-system/pods"


def run(*args, **kwargs):
    return subprocess.check_output(args, text=True, timeout=180, **kwargs)


def kubectl(*args, **kwargs):
    return run("kubectl", "--context", f"kind-{CLUSTER}", "--request-timeout=125s", *args, **kwargs)


def apply(*objects):
    kubectl("apply", "-f", "-", input=json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}))


def eventually(description, probe, seconds=115):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            result = probe()
            if result:
                print(description, flush=True)
                return result
        except subprocess.CalledProcessError:
            pass
        time.sleep(2)
    raise RuntimeError("timed out: " + description)


def enable_scheduler():
    with TemporaryDirectory() as scratch:
        staging = Path(scratch)
        (staging / "manifests").mkdir()
        for name in ("manifests/kube-scheduler.yaml", "scheduler.conf"):
            run("docker", "cp", f"{CONTROL}:/etc/kubernetes/{name}", str(staging / name))
        result = json.loads(run(
            sys.executable, "-B", str(ROOT / "scripts/reconcile-latency-scheduler.py"),
            "--kubernetes-directory", str(staging),
        ))
        run("docker", "cp", str(staging / "heteronetwork-latency-scheduler"), f"{CONTROL}:/etc/kubernetes/")
        run("docker", "cp", str(staging / "manifests/kube-scheduler.yaml"), f"{CONTROL}:/etc/kubernetes/scheduler-next.yaml")
        run("docker", "exec", CONTROL, "mv", "/etc/kubernetes/scheduler-next.yaml", "/etc/kubernetes/manifests/kube-scheduler.yaml")

    mirror = f"kube-scheduler-{CONTROL}"
    def ready():
        pod = json.loads(kubectl("-n", "kube-system", "get", "pod", mirror, "-o", "json"))
        return (pod["metadata"].get("annotations", {}).get("scheduling.heteronetwork.io/config-revision") == result["revision"]
                and any(condition["type"] == "Ready" and condition["status"] == "True"
                        for condition in pod.get("status", {}).get("conditions", [])))

    eventually("The in-tree kube-scheduler loaded the RTT profile", ready)


def pod(name, limit=None, node=None, resource_pressure=False):
    result = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": NAMESPACE},
        "spec": {
            "automountServiceAccountToken": False,
            "restartPolicy": "Never",
            "containers": [{
                "name": "test",
                "image": IMAGE,
                "command": ["python3", "-c", "import time; time.sleep(600)"],
                "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}},
            }],
        },
    }
    if node:
        result["spec"]["nodeSelector"] = {"kubernetes.io/hostname": node}
    resources = result["spec"]["containers"][0]["resources"]
    if limit is not None:
        result["metadata"]["annotations"] = {"scheduling.heteronetwork.io/latency-target": "fixture:app"}
        resources["requests"][RESOURCE] = str(limit)
        resources["limits"] = {RESOURCE: str(limit)}
    if resource_pressure:
        resources["requests"].update(cpu="100000", memory="1Pi")
    return result


def get_pod(name):
    return json.loads(kubectl("-n", NAMESPACE, "get", "pod", name, "-o", "json"))


def node_of(name):
    return get_pod(name)["spec"].get("nodeName")


def pending_for(name, *reasons):
    state = get_pod(name)
    for condition in state.get("status", {}).get("conditions", []):
        if (condition["type"] == "PodScheduled" and condition["status"] == "False"
                and all(reason in condition.get("message", "") for reason in reasons)):
            print(condition["message"], flush=True)
            return not state["spec"].get("nodeName")
    return False


def measurements():
    pattern = re.compile(
        r'^heteronetwork_scheduler_service_rtt_seconds\{node="([^"]+)",target="'
        + NAMESPACE + r'/fixture:app"\} ([\d.eE+-]+)$',
        re.MULTILINE,
    )
    pods = json.loads(kubectl("-n", "kube-system", "get", "pods", "-l", EXTENDER_LABEL, "-o", "json"))["items"]
    snapshots = {}
    for pod in pods:
        metadata = pod["metadata"]
        if metadata.get("deletionTimestamp") or not any(
            condition["type"] == "Ready" and condition["status"] == "True"
            for condition in pod.get("status", {}).get("conditions", [])
        ):
            continue
        name = metadata["name"]
        metrics = kubectl("get", "--raw", f"{EXTENDER_PODS}/{name}:8080/proxy/metrics")
        snapshots[name] = {node: float(seconds) for node, seconds in pattern.findall(metrics)}
    return snapshots


def tc(*args):
    pid = run("docker", "inspect", "-f", "{{.State.Pid}}", SLOW).strip()
    return run("sudo", "nsenter", "--target", pid, "--net", "tc", *args)


def main():
    observed = kubectl("get", "nodes", "-o", "json")
    assert {item["metadata"]["name"] for item in json.loads(observed)["items"]} == {CONTROL, FAST, SLOW}
    apply({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NAMESPACE}})
    target = pod("fixture", node=CONTROL)
    target["metadata"]["labels"] = {"app": "latency-e2e"}
    target["spec"]["tolerations"] = [{"key": "node-role.kubernetes.io/control-plane", "operator": "Exists"}]
    target["spec"]["containers"][0]["command"] = ["python3", "-m", "http.server", "8080"]
    service = {
        "apiVersion": "v1", "kind": "Service",
        "metadata": {
            "name": "fixture", "namespace": NAMESPACE,
            "labels": {"scheduling.heteronetwork.io/probe": "true"},
            "annotations": {"scheduling.heteronetwork.io/probe-ports": "app"},
        },
        "spec": {"selector": {"app": "latency-e2e"},
                 "ports": [{"name": "app", "port": 8080, "targetPort": 8080}]},
    }
    apply(target, service)
    kubectl("apply", "--server-side", "-k", str(ROOT / "deploy/gitops/latency-scheduler"))
    for kind, name in (("deployment", "extender"), ("daemonset", "probe")):
        kubectl("-n", "kube-system", "rollout", "status", f"{kind}/heteronetwork-latency-{name}", "--timeout=120s")
    enable_scheduler()

    dry_run = json.loads(kubectl("create", "--dry-run=server", "-o", "json", "-f", "-", input=json.dumps(pod("dry-run", 40))))
    assert dry_run["spec"]["schedulerName"] == PROFILE
    assert dry_run["spec"]["containers"][0]["resources"]["requests"][RESOURCE] == "40"
    default = json.loads(kubectl("create", "--dry-run=server", "-o", "json", "-f", "-", input=json.dumps(pod("ordinary"))))
    assert default["spec"]["schedulerName"] == "default-scheduler"

    tc("qdisc", "add", "dev", "eth0", "root", "netem", "delay", "160ms")
    try:
        def asymmetric():
            current = measurements()
            both_updated = len(current) == 2 and all(
                samples.get(FAST, 1) < 0.040 and samples.get(SLOW, 0) >= 0.140
                for samples in current.values()
            )
            return current if both_updated else None

        print(eventually("Both extenders observed the RTT difference between workers", asymmetric), flush=True)
        apply(pod("strict", 40), pod("scored", 700), pod("wait-for-link", 40, SLOW),
              pod("resource-blocked", 40, resource_pressure=True))
        eventually("The 40 ms bound selected the fast worker", lambda: node_of("strict") == FAST)
        eventually("The score preferred the fast worker when both RTTs met 700 ms", lambda: node_of("scored") == FAST)
        eventually("An over-budget worker left its Pod Pending", lambda: pending_for("wait-for-link", "exceeds 40 ms"))
        uid = get_pod("wait-for-link")["metadata"]["uid"]
        eventually("CPU and memory remained mandatory", lambda: pending_for("resource-blocked", "Insufficient cpu", "Insufficient memory"))
        kubectl("-n", NAMESPACE, "wait", "pod/strict", "pod/scored", "--for=condition=Ready", "--timeout=60s")
    finally:
        tc("qdisc", "del", "dev", "eth0", "root")

    eventually("The same Pending Pod was scheduled after the measured RTT recovered",
               lambda: node_of("wait-for-link") == SLOW)
    kubectl("-n", NAMESPACE, "wait", "pod/wait-for-link", "--for=condition=Ready", "--timeout=60s")
    assert get_pod("wait-for-link")["metadata"]["uid"] == uid

    kubectl("-n", "kube-system", "scale", "deployment/heteronetwork-latency-extender", "--replicas=0")
    kubectl("-n", "kube-system", "rollout", "status", "deployment/heteronetwork-latency-extender", "--timeout=30s")
    apply(pod("native-without-extender"), pod("strict-without-extender", 40))
    kubectl("-n", NAMESPACE, "wait", "pod/native-without-extender", "--for=condition=Ready", "--timeout=60s")
    eventually("Extender loss kept an opted-in Pod Pending and ordinary placement available",
               lambda: pending_for("strict-without-extender", "extender"))


if __name__ == "__main__":
    main()
