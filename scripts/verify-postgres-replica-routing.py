#!/usr/bin/env python3
"""Check the production Kubernetes PostgreSQL service using read-only queries."""

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import os
from pathlib import Path
import subprocess
import syslog


def main():
    result = subprocess.run(
        ["kubectl", "--kubeconfig", "/etc/kubernetes/admin.conf", "--request-timeout=8s",
         "-n", "kube-system", "get", "service", "postgres-ha-connector",
         "-o", "jsonpath={.spec.clusterIP}"],
        check=True, capture_output=True, text=True, timeout=10,
    )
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
        response = subprocess.run(
            ["psql", "-XAtw", "-v", "ON_ERROR_STOP=1", "-c",
             "SELECT pg_is_in_recovery(), host(inet_server_addr()) FROM pg_sleep(0.25)"],
            env={**env, "PGPORT": str(port)}, check=True, capture_output=True, text=True, timeout=8,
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
    syslog.openlog("heteronetwork-postgres-latency-e2e")
    syslog.syslog(f"Kubernetes service primary {primary}; read replicas {', '.join(map(str, sorted(replicas)))}")


if __name__ == "__main__":
    main()
