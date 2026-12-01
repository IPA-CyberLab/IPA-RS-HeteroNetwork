#!/usr/bin/env python3
"""Check the production Kubernetes PostgreSQL service using read-only queries."""

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import syslog
import time


def execute(label, argv, timeout, env=None):
    try:
        return subprocess.run(argv, env=env, check=True, capture_output=True, text=True, timeout=timeout)
    except subprocess.CalledProcessError as error:
        stderr = error.stderr.lower()
        hints = ("no such file", "forbidden", "unauthorized", "password authentication failed",
                 "connection refused", "timeout expired", "context deadline exceeded",
                 "certificate verify failed", "server closed the connection")
        reason = next((hint for hint in hints if hint in stderr), "command failed")
        syslog.syslog(syslog.LOG_ERR, f"{label}: {reason} ({error.returncode})")
        raise
    except (subprocess.TimeoutExpired, OSError) as error:
        syslog.syslog(syslog.LOG_ERR, f"{label}: {type(error).__name__}")
        raise


def main():
    syslog.openlog("heteronetwork-postgres-latency-e2e")
    kubectl = ["kubectl", "--kubeconfig", "/etc/kubernetes/admin.conf", "--request-timeout=5s",
               "-n", "kube-system"]
    service_lookup = [*kubectl, "get", "service", "postgres-ha-connector", "-o", "jsonpath={.spec.clusterIP}"]
    for attempt in range(3):
        try:
            result = execute("Kubernetes Service lookup", service_lookup, 7)
            break
        except (subprocess.SubprocessError, OSError):
            if attempt == 2:
                raise
            time.sleep(1)
    address = str(ipaddress.IPv4Address(result.stdout))
    # Use the network namespace of the local connector to exercise normal Pod
    # Service routing. The client and the credential stay on the database host.
    pods = execute(
        "verification Pod lookup",
        [*kubectl, "get", "pods", "-l", "heteronetwork.io/identity-connector=dedicated-ha",
         "--field-selector", f"spec.nodeName={socket.gethostname()}", "-o", "json"], 7,
    )
    containers = [
        container["containerID"].removeprefix("containerd://")
        for pod in json.loads(pods.stdout)["items"]
        if not pod["metadata"].get("deletionTimestamp") and not pod["spec"].get("hostNetwork")
        for container in pod["status"].get("containerStatuses", []) if container.get("ready")
    ]
    if not containers or not re.fullmatch("[0-9a-f]{64}", containers[0]):
        raise RuntimeError("a ready non-host-network verification Pod is required")
    inspection = execute(
        "verification Pod namespace",
        ["crictl", "--runtime-endpoint", "unix:///run/containerd/containerd.sock", "inspect", containers[0]], 5,
    )
    pid = json.loads(inspection.stdout)["info"]["pid"]
    if type(pid) is not int or pid < 2:
        raise RuntimeError("invalid verification Pod PID")
    pod_network = ["nsenter", "--target", str(pid), "--net", "--"]
    dns = execute(
        "PostgreSQL DNS lookup",
        [*pod_network, "dig", "+short", "+time=2", "+tries=1",
         "@10.96.0.10", "postgres.heteronetwork.internal.", "A"], 4,
    )
    if dns.stdout.splitlines() != [address]:
        raise RuntimeError("PostgreSQL hostname did not resolve to the Kubernetes Service")

    credentials = Path("/etc/heteronetwork/postgres-ha/secrets/keycloak.password")
    env = {
        **os.environ,
        "PGHOSTADDR": address,
        "PGHOST": "postgres.heteronetwork.internal",
        "PGDATABASE": "keycloak",
        "PGUSER": "keycloak",
        "PGPASSWORD": credentials.read_text().strip(),
        "PGCONNECT_TIMEOUT": "4",
        "PGSSLMODE": "verify-full",
        "PGSSLROOTCERT": "/etc/ssl/certs/heteronetwork-postgres-ha-ca.crt",
        "PGOPTIONS": "-c statement_timeout=2500 -c default_transaction_read_only=on",
    }

    def query(port):
        response = execute(
            f"SQL on port {port}",
            [*pod_network, "psql", "-XAtw", "-v", "ON_ERROR_STOP=1", "-c",
             "SELECT pg_is_in_recovery(), host(inet_server_addr()) FROM pg_sleep(0.25)"],
            timeout=8, env={**env, "PGPORT": str(port)},
        )
        recovery, server = response.stdout.strip().split("|")
        return recovery, ipaddress.IPv4Address(server)

    writable, primary = query(25432)
    with ThreadPoolExecutor(max_workers=6) as executor:
        readers = list(executor.map(query, [25434] * 6))
    replicas = {server for _, server in readers}
    if writable != "f" or any(recovery != "t" for recovery, _ in readers) or primary in replicas:
        raise RuntimeError("the primary and replica routes did not return their advertised roles")
    if len(replicas) < 2:
        raise RuntimeError("the Kubernetes reader port did not distribute queries over multiple replicas")
    syslog.syslog(f"Kubernetes service primary {primary}; read replicas {', '.join(map(str, sorted(replicas)))}")


if __name__ == "__main__":
    main()
