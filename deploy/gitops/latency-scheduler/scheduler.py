"""Measure TCP connection latency from worker Pods and extend kube-scheduler."""

from collections import deque
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection, HTTPSConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address, ip_network
import json
import logging
import os
from pathlib import Path
import re
import socket
import ssl
from threading import BoundedSemaphore, Thread
import time
from urllib.parse import urlencode, urlsplit


RESOURCE = "scheduling.heteronetwork.io/latency-ms"
TARGET = "scheduling.heteronetwork.io/latency-target"
PORTS = "scheduling.heteronetwork.io/probe-ports"
PROBE = "heteronetwork-latency-probe"
TOKEN_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
TARGET_SYNTAX = re.compile(rf"(?:(?P<namespace>{DNS_LABEL})/)?(?P<service>{DNS_LABEL}):(?P<port>{DNS_LABEL})")
SAMPLE_INTERVAL = 5
SAMPLE_FRESHNESS = 22
API_TIMEOUT = 3
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_TARGETS = 256


class KubeAPI:
    def __init__(self):
        self.host = os.environ["KUBERNETES_SERVICE_HOST"]
        self.port = int(os.environ["KUBERNETES_SERVICE_PORT_HTTPS"])
        self.tls = ssl.create_default_context(cafile=str(TOKEN_DIR / "ca.crt"))

    def list(self, path, selector):
        params = {"limit": 200, "labelSelector": selector}
        for _ in range(50):
            connection = HTTPSConnection(self.host, self.port, timeout=API_TIMEOUT, context=self.tls)
            try:
                token = (TOKEN_DIR / "token").read_text().strip()
                connection.request("GET", path + "?" + urlencode(params), headers={"Authorization": "Bearer " + token})
                page = read_json(connection)
            finally:
                connection.close()
            yield from page["items"]
            if not page["metadata"].get("continue"):
                return
            params["continue"] = page["metadata"]["continue"]
        raise ValueError("Kubernetes list exceeded the supported page count")


def read_json(connection):
    with connection.getresponse() as response:
        if response.status != 200:
            raise OSError(f"HTTP {response.status}")
        body = response.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise ValueError("response too large")
    return json.loads(body)


def discover_targets(api, networks):
    targets = {}
    for service in api.list("/api/v1/services", "scheduling.heteronetwork.io/probe=true"):
        metadata, spec = service["metadata"], service["spec"]
        address = spec.get("clusterIP")
        if not address or address == "None" or not spec.get("selector") or spec.get("type") == "ExternalName":
            continue
        if not any(ip_address(address) in network for network in networks):
            continue
        enabled_ports = set(metadata.get("annotations", {}).get(PORTS, "").split(","))
        for port in spec.get("ports", []):
            name = port.get("name")
            if name not in enabled_ports or port.get("protocol", "TCP") != "TCP":
                continue
            target = f"{metadata['namespace']}/{metadata['name']}:{name}"
            # A recreated Service or changed VIP/port invalidates old measurements.
            targets[target] = (metadata["uid"], address, port["port"])
            if len(targets) > MAX_TARGETS:
                raise ValueError("too many registered Service ports")
    return targets


def measure_tcp_us(endpoint):
    _, address, port = endpoint
    started = time.monotonic_ns()
    try:
        with socket.create_connection((address, port), timeout=1.2):
            finished = time.monotonic_ns()
            return (finished / 1_000_000_000, (finished - started + 999) // 1000)
    except OSError:
        return None


class Probe:
    def __init__(self, node, api, service_networks):
        self.node = node
        self.api = api
        self.service_networks = service_networks
        self.windows = {}
        self.snapshot = {}
        self.pool = ThreadPoolExecutor(max_workers=64)

    def refresh(self):
        targets = discover_targets(self.api, self.service_networks)
        windows = {}
        snapshot = {}
        measurements = self.pool.map(measure_tcp_us, targets.values())
        for (target, endpoint), measurement in zip(targets.items(), measurements):
            if measurement is None:
                continue
            now, micros = measurement
            previous_endpoint, window = self.windows.get(target, (None, None))
            if previous_endpoint != endpoint:
                window = deque(maxlen=3)
            while window and now - window[0][0] >= SAMPLE_FRESHNESS:
                window.popleft()
            window.append((now, micros))
            windows[target] = (endpoint, window)
            if len(window) == 3:
                snapshot[target] = (endpoint, window[0][0], max(value for _, value in window))
        self.windows = windows
        self.snapshot = snapshot

    def samples(self):
        now = time.monotonic()
        return {"node": self.node, "targets": {
            target: [endpoint, round(SAMPLE_FRESHNESS - (now - oldest), 3), micros]
            for target, (endpoint, oldest, micros) in self.snapshot.items()
            if now - oldest < SAMPLE_FRESHNESS
        }}


def discover_probes(api, namespace):
    path = f"/apis/discovery.k8s.io/v1/namespaces/{namespace}/endpointslices"
    nodes = {}
    for page in api.list(path, "kubernetes.io/service-name=" + PROBE):
        for entry in page["endpoints"]:
            conditions = entry.get("conditions", {})
            node = entry.get("nodeName")
            if node and conditions.get("ready") and not conditions.get("terminating"):
                nodes[node] = str(ip_address(entry["addresses"][0]))
    return nodes


def collect_probe(entry):
    node, address = entry
    connection = HTTPConnection(address, 8080, timeout=1.5)
    started = time.monotonic()
    try:
        connection.request("GET", "/samples")
        data = read_json(connection)
        if data["node"] == node:
            return node, started, data["targets"]
    except (OSError, ValueError, KeyError, HTTPException):
        pass
    finally:
        connection.close()
    return node, started, {}


def pod_constraint(pod):
    spec = pod["spec"]
    values = [
        container["resources"]["requests"][RESOURCE]
        for container in spec["containers"]
        if RESOURCE in container.get("resources", {}).get("requests", {})
    ]
    target = pod["metadata"].get("annotations", {}).get(TARGET, "")
    match = TARGET_SYNTAX.fullmatch(target)
    if not match or len(values) != 1 or not re.fullmatch(r"[1-9][0-9]{0,2}", values[0]):
        raise ValueError("latency requires one latency-ms request (1–999) and a [namespace/]service:port target")
    namespace = match["namespace"] or pod["metadata"].get("namespace") or "default"
    return f"{namespace}/{match['service']}:{match['port']}", int(values[0]) * 1000


class Extender:
    def __init__(self, api, namespace, service_networks):
        self.api = api
        self.namespace = namespace
        self.service_networks = service_networks
        self.snapshot = ({}, {})
        self.pool = ThreadPoolExecutor(max_workers=64)

    def refresh(self):
        targets = discover_targets(self.api, self.service_networks)
        nodes = discover_probes(self.api, self.namespace)
        measurements = {}
        for node, started, samples in self.pool.map(collect_probe, nodes.items()):
            observed = {}
            for target, sample in samples.items():
                if not isinstance(sample, list) or len(sample) != 3:
                    continue
                endpoint, ttl, micros = sample
                if (target in targets and endpoint == list(targets[target])
                        and type(ttl) in (int, float) and 0 < ttl <= SAMPLE_FRESHNESS
                        and type(micros) is int and 0 < micros <= 1_500_000):
                    observed[target] = (started + ttl, micros)
            measurements[node] = observed
        self.snapshot = (targets, measurements)

    def evaluate(self, request, score):
        nodes = request["NodeNames"]
        target, limit = pod_constraint(request["Pod"])
        targets, measurements = self.snapshot
        eligible, failures = {}, {}
        now = time.monotonic()
        for node in nodes:
            expires, micros = measurements.get(node, {}).get(target, (0, 0))
            if target not in targets:
                failures[node] = "latency target is not a registered TCP Service port"
            elif expires <= now:
                failures[node] = "no fresh TCP latency samples for " + target
            elif micros > limit:
                failures[node] = f"TCP RTT {micros / 1000:.2f} ms exceeds {limit // 1000} ms for {target}"
            else:
                eligible[node] = micros
        if not score:
            return {"NodeNames": list(eligible), "FailedAndUnresolvableNodes": failures}
        if not eligible:
            return []
        best, worst = min(eligible.values()), max(eligible.values())
        return [{"Host": node, "Score": round(10 * (worst - micros) / (worst - best)) if worst > best else 10}
                for node, micros in eligible.items()]

    def metrics(self):
        _, measurements = self.snapshot
        now = time.monotonic()
        lines = ["# TYPE heteronetwork_scheduler_service_rtt_seconds gauge"]
        for node, targets in measurements.items():
            for target, (expires, micros) in targets.items():
                if expires > now:
                    lines.append(f'heteronetwork_scheduler_service_rtt_seconds{{node="{node}",target="{target}"}} {micros / 1_000_000}')
        return "\n".join(lines) + "\n"


class BoundedServer(ThreadingHTTPServer):
    requests = BoundedSemaphore(32)

    def process_request(self, request, client_address):
        if not self.requests.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.requests.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(2)
            super().process_request_thread(request, client_address)
        finally:
            self.requests.release()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def send_response_body(self, status, body, content_type="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, data):
        self.send_response_body(status, json.dumps(data, separators=(",", ":")).encode())

    def request_body(self):
        encoding = self.headers.get("Transfer-Encoding")
        if not encoding:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_RESPONSE_BYTES:
                raise ValueError("invalid request size")
            return self.rfile.read(length)
        if encoding.lower() != "chunked":
            raise ValueError("unsupported request encoding")
        # The Kubernetes API proxy can forward a streamed POST as chunked HTTP.
        body = bytearray()
        while True:
            line = self.rfile.readline(32)
            if not re.fullmatch(rb"[0-9a-fA-F]{1,8}\r\n", line):
                raise ValueError("invalid HTTP chunk size")
            size = int(line, 16)
            if not size:
                return body
            if size > MAX_RESPONSE_BYTES - len(body):
                raise ValueError("invalid request size")
            body.extend(self.rfile.read(size))
            if self.rfile.read(2) != b"\r\n":
                raise ValueError("invalid HTTP chunk terminator")

    def do_GET(self):
        app = self.server.app
        path = urlsplit(self.path).path.rstrip("/")
        if path == "/healthz":
            self.send_json(200, {"ok": True})
        elif path == "/samples" and isinstance(app, Probe):
            self.send_json(200, app.samples())
        elif path == "/metrics" and isinstance(app, Extender):
            self.send_response_body(200, app.metrics().encode(), "text/plain; version=0.0.4")
        else:
            self.send_error(404)

    def do_POST(self):
        path = urlsplit(self.path).path.rstrip("/")
        if not isinstance(self.server.app, Extender) or path not in ("/filter", "/prioritize"):
            self.send_error(404)
            return
        try:
            request = json.loads(self.request_body())
            self.send_json(200, self.server.app.evaluate(request, path == "/prioritize"))
        except (ValueError, TypeError, KeyError) as error:
            if path == "/filter":
                self.send_json(200, {"Error": str(error)})
            else:
                self.send_json(400, {"error": "invalid latency constraint"})


def refresh_loop(app):
    while True:
        started = time.monotonic()
        try:
            app.refresh()
        except (OSError, ValueError, KeyError, HTTPException) as error:
            logging.warning("Latency snapshot refresh failed: %s", error)
        time.sleep(max(1, SAMPLE_INTERVAL - (time.monotonic() - started)))


def main():
    service_networks = [ip_network(cidr) for cidr in os.environ["SERVICE_NETWORKS"].split(",")]
    api = KubeAPI()
    if os.environ["ROLE"] == "probe":
        app = Probe(os.environ["NODE_NAME"], api, service_networks)
    else:
        app = Extender(api, os.environ["POD_NAMESPACE"], service_networks)
    Thread(target=refresh_loop, args=(app,), daemon=True).start()
    with BoundedServer(("0.0.0.0", 8080), Handler) as server:
        server.app = app
        server.serve_forever()


if __name__ == "__main__":
    main()
