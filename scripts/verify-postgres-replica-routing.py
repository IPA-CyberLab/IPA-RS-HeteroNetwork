#!/usr/bin/env python3
"""Check the production Kubernetes PostgreSQL service using read-only queries."""

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import os
from pathlib import Path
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
    service_lookup = ["kubectl", "--kubeconfig", "/etc/kubernetes/admin.conf", "--request-timeout=5s",
                      "-n", "kube-system", "get", "service", "postgres-ha-connector",
                      "-o", "jsonpath={.spec.clusterIP}"]
    for attempt in range(3):
        try:
            result = execute("Kubernetes Service lookup", service_lookup, 7)
            break
        except (subprocess.SubprocessError, OSError):
            if attempt == 2:
                raise
            time.sleep(1)
    address = str(ipaddress.IPv4Address(result.stdout))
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
            ["psql", "-XAtw", "-v", "ON_ERROR_STOP=1", "-c",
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
