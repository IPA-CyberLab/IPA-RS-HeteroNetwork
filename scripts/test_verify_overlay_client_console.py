#!/usr/bin/env python3
"""Unit checks for the live overlay console convergence gate."""

import importlib.util
import io
import ipaddress
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


MODULE_PATH = Path(__file__).with_name("verify-overlay-client-console.py")
SPEC = importlib.util.spec_from_file_location("verify_overlay_client_console", MODULE_PATH)
assert SPEC and SPEC.loader
verify = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = verify
SPEC.loader.exec_module(verify)


def dns_response(query, address, *, flags=0x8180, response_id=None):
    query_id = struct.unpack("!H", query[:2])[0]
    response_id = query_id if response_id is None else response_id
    question = query[12:]
    answer = (
        b"\xc0\x0c"
        + struct.pack("!HHIH", 1, 1, 5, 4)
        + ipaddress.ip_address(address).packed
    )
    return struct.pack("!HHHHHH", response_id, flags, 1, 1, 0, 0) + question + answer


class OverlayConsoleConvergenceTests(unittest.TestCase):
    def test_peer_map_failure_is_reported_without_retry_or_exposing_response(self):
        identity = type("Identity", (), {"sign": lambda _, body: b"s" * 64})()
        opener = unittest.mock.Mock()
        body = b'{"error":"management proxy request failed: secret-value"}'
        opener.open.side_effect = verify.urllib.error.HTTPError(
            "http://10.250.0.5/v1/clients/peers/query", 503, "Unavailable", {}, io.BytesIO(body))
        with (patch.object(verify.urllib.request, "build_opener", return_value=opener),
              self.assertRaisesRegex(RuntimeError, r"HTTP 503 \(proxy_transport\)") as raised):
            verify.refresh_client_peers(identity, "node-a", {"node_id": "node-b", "vpn_ip": "10.250.0.5"})
        self.assertNotIn("secret-value", str(raised.exception))
        self.assertEqual(opener.open.call_count, 1)

    def test_peer_map_failure_reports_unreachable_cached_control_planes(self):
        identity = type("Identity", (), {"sign": lambda _, body: b"s" * 64})()
        opener = unittest.mock.Mock()
        body = b'{"error":"control-plane client error: no cached Web UI endpoint is reachable: secret-value"}'
        opener.open.side_effect = verify.urllib.error.HTTPError(
            "http://10.250.0.5/v1/clients/peers/query", 503, "Unavailable", {}, io.BytesIO(body))
        with (patch.object(verify.urllib.request, "build_opener", return_value=opener),
              self.assertRaisesRegex(RuntimeError, "cached_endpoints_unreachable") as raised):
            verify.refresh_client_peers(identity, "node-a", {"node_id": "node-b", "vpn_ip": "10.250.0.5"})
        self.assertNotIn("secret-value", str(raised.exception))

    def test_generated_identity_exercises_a_non_sponsor_gateway(self):
        gateways = ["node-a", "node-b", "node-c", "node-d"]
        _, _, _, client_id = verify.generate_registration("node-a", gateways)
        sponsor_score = verify.gateway_rendezvous_score(client_id, "node-a")
        self.assertTrue(all(sponsor_score < verify.gateway_rendezvous_score(client_id, gateway)
                            for gateway in gateways[1:]))
        with self.assertRaises(ValueError):
            verify.generate_registration("node-a", ["node-a"])

    def test_generated_identity_exercises_the_requested_gateway(self):
        gateways = ["node-a", "node-b", "node-c", "node-d"]
        _, _, _, client_id = verify.generate_registration("node-a", gateways, "node-c")
        scores = {gateway: verify.gateway_rendezvous_score(client_id, gateway) for gateway in gateways}
        self.assertEqual(max(scores, key=scores.get), "node-c")
        self.assertLess(scores["node-a"], scores["node-c"])
        for required in ("node-a", "node-missing"):
            with self.assertRaises(ValueError):
                verify.generate_registration("node-a", gateways, required)

    def test_initial_connection_uses_the_control_plane_selected_gateway(self):
        selected = {"node_id": "selected", "endpoint_candidates": [
            {"kind": "public_udp", "cost": 20, "priority": 1, "addr": "192.0.2.1:51820"},
            {"kind": "public_udp", "cost": 10, "priority": 1, "addr": "192.0.2.2:51820"},
        ]}
        alternate = {"node_id": "alternate", "endpoint_candidates": [
            {"kind": "public_udp", "cost": 0, "priority": 10, "addr": "192.0.2.3:51820"},
        ]}
        profile = {"registration": {"peer_map": {"peers": [selected, alternate]}}}
        self.assertEqual(verify.select_gateway(profile), (selected, "192.0.2.2:51820"))

    def test_initial_connection_does_not_silently_choose_an_unassigned_gateway(self):
        selected = {"node_id": "selected", "endpoint_candidates": []}
        alternate = {"node_id": "alternate", "endpoint_candidates": [
            {"kind": "public_udp", "cost": 0, "priority": 1, "addr": "192.0.2.1:51820"},
        ]}
        profile = {"registration": {"peer_map": {"peers": [selected, alternate]}}}
        with self.assertRaisesRegex(RuntimeError, "selected gateway"):
            verify.select_gateway(profile)

    def test_authenticated_browser_requires_acl_and_palette_evidence(self):
        checks = [{"check": name, "status": 200} for name in (
            "Authenticated overview", "Overview after reload",
            "Refresh cookie in new tab", "Authenticated overview in new tab")]
        for acl_verified, palette_verified in ((False, True), (True, False), (True, True)):
            with self.subTest(acl_verified=acl_verified, palette_verified=palette_verified), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                credential = work / "credentials.json"
                credential.write_text("{}\n")
                credential.chmod(0o600)

                def browser(*_args, env, **_kwargs):
                    directory = Path(env["HETERONETWORK_CONSOLE_BROWSER_E2E_ARTIFACT_DIR"]) / "console-browser-test"
                    directory.mkdir()
                    report = {"result": "passed", "checks": checks, "authenticated": True,
                              "sessionRestored": True, "httpOnlyRefreshCookie": True,
                              "aclEditorVerified": acl_verified, "paletteVerified": palette_verified}
                    (directory / "report.json").write_text(json.dumps(report))
                    return subprocess.CompletedProcess([], 0, "", "")

                with patch.object(verify.subprocess, "run", side_effect=browser):
                    if acl_verified and palette_verified:
                        result = verify.authenticated_browser_check(work, "10.250.0.2", credential)
                        self.assertTrue(result["acl_editor_verified"])
                        self.assertTrue(result["palette_verified"])
                    else:
                        with self.assertRaisesRegex(RuntimeError, "ACL editor"):
                            verify.authenticated_browser_check(work, "10.250.0.2", credential)

    def test_client_cleanup_uses_sponsor_after_vpn_route_disappears(self):
        inventory = {"all": {
            "vars": {"ansible_ssh_private_key_file": "/private/key",
                     "ansible_ssh_common_args": "-o UserKnownHostsFile=/private/known_hosts",
                     "ansible_user": "example-operator"},
            "children": {"bootstrap": {"hosts": {
                "example-node-88d3b": {"ansible_host": "192.0.2.45"}}}},
        }}
        identity = type("Identity", (), {"sign": lambda _, body: b"s" * 64})()
        client_id = "node-" + "a" * 32
        peer = {"vpn_ip": "10.250.0.2"}
        with patch.object(verify.subprocess, "run", side_effect=[
            subprocess.TimeoutExpired("ssh", 35),
            subprocess.CompletedProcess([], 0, b'{"status":404,"not_found":true}', b""),
        ]) as remote, patch.object(verify.time, "sleep") as pause:
            self.assertTrue(verify.remove_client(identity, client_id, peer, inventory))
        self.assertEqual(remote.call_count, 2)
        self.assertEqual(remote.call_args_list[0].args[0][0], "ssh")
        self.assertIn("example-operator@192.0.2.45", remote.call_args_list[0].args[0])
        self.assertIn(b'"request_signature"', remote.call_args_list[0].kwargs["input"])
        pause.assert_called_once_with(2)

    def test_client_cleanup_rejects_unconfirmed_http_error(self):
        inventory = {"all": {
            "vars": {"ansible_ssh_private_key_file": "/private/key",
                     "ansible_ssh_common_args": "-o UserKnownHostsFile=/private/known_hosts",
                     "ansible_user": "example-operator"},
            "children": {"bootstrap": {"hosts": {
                "example-node-88d3b": {"ansible_host": "192.0.2.45"}}}},
        }}
        identity = type("Identity", (), {"sign": lambda _, body: b"s" * 64})()
        with patch.object(verify.subprocess, "run", return_value=
                          subprocess.CompletedProcess([], 0, b'{"status":401}', b"")):
            with self.assertRaisesRegex(RuntimeError, "HTTP 401"):
                verify.remove_client(identity, "node-" + "a" * 32,
                                     {"vpn_ip": "10.250.0.2"}, inventory)

    def test_client_cleanup_falls_back_to_another_gateway(self):
        inventory = {"all": {
            "vars": {"ansible_ssh_private_key_file": "/private/key",
                     "ansible_ssh_common_args": "-o UserKnownHostsFile=/private/known_hosts",
                     "ansible_user": "example-operator"},
            "children": {"bootstrap": {"hosts": {
                "example-node-88d3b": {"ansible_host": "192.0.2.45"}}}},
        }}
        identity = type("Identity", (), {"sign": lambda _, body: b"s" * 64})()
        with patch.object(verify.subprocess, "run", side_effect=[
            subprocess.CompletedProcess([], 0, b'{"status":404,"not_found":false}', b""),
            subprocess.CompletedProcess([], 0, b'{"status":200}', b""),
        ]) as remote, patch.object(verify.time, "sleep"):
            self.assertTrue(verify.remove_client(
                identity, "node-" + "a" * 32, {"vpn_ip": "10.250.0.2"},
                inventory, ["10.250.0.2", "10.250.0.10"]))
        self.assertTrue(remote.call_args_list[0].args[0][-1].endswith("10.250.0.2"))
        self.assertTrue(remote.call_args_list[1].args[0][-1].endswith("10.250.0.10"))

    def test_sponsor_timeout_still_cleans_up_even_before_a_tunnel_exists(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "inventory.json").write_text("{}")
            identity = object()
            client_id = "node-" + "a" * 32
            argv = ["verify-overlay-client-console.py", "--work-dir", str(work),
                    "--gateways", "10.250.0.2,10.250.0.10"]
            with (patch.object(sys, "argv", argv),
                  patch.object(verify, "generate_registration", return_value=("uri", identity, "key", client_id)),
                  patch.object(verify, "sponsor", side_effect=TimeoutError("sponsor timed out")),
                  patch.object(verify, "remove_client", return_value=True) as cleanup,
                  patch("builtins.print")):
                with self.assertRaises(SystemExit) as result:
                    verify.main()
            self.assertEqual(result.exception.code, 1)
            cleanup.assert_called_once_with(identity, client_id, None, {},
                                            ["10.250.0.2", "10.250.0.10"])

    def test_dns_answer_must_match_query_and_gateway(self):
        query = verify.dns_a_query(verify.CONSOLE_DNS_NAME, 0x1234)
        self.assertEqual(
            verify.dns_a_answers(dns_response(query, "10.250.0.5"), 0x1234),
            ["10.250.0.5"],
        )
        with self.assertRaisesRegex(ValueError, "invalid DNS response"):
            verify.dns_a_answers(
                dns_response(query, "10.250.0.5", response_id=0x5678), 0x1234)
        with self.assertRaisesRegex(ValueError, "invalid DNS response"):
            verify.dns_a_answers(
                dns_response(query, "10.250.0.5", flags=0x8380), 0x1234)

    def test_gateway_readiness_requires_client_probe_dns_and_direct_console(self):
        with (
            patch.object(verify, "gateway_client_probe_is_ready", return_value=True) as health,
            patch.object(verify, "overlay_dns_resolves_to_gateway", return_value=True) as dns,
            patch.object(verify, "gateway_console_ui_is_ready", return_value=True) as console,
        ):
            self.assertTrue(verify.gateway_route_is_ready("10.250.0.5"))
        health.assert_called_once_with("10.250.0.5")
        dns.assert_called_once_with("10.250.0.5")
        console.assert_called_once_with("10.250.0.5")

        with (
            patch.object(verify, "gateway_client_probe_is_ready", return_value=True),
            patch.object(verify, "overlay_dns_resolves_to_gateway", return_value=False),
            patch.object(verify, "gateway_console_ui_is_ready", return_value=True) as console,
        ):
            self.assertFalse(verify.gateway_route_is_ready("10.250.0.5"))
        console.assert_not_called()

    def test_console_readiness_checks_direct_port_ui_and_auth_config(self):
        class Response:
            status = 200

            def __init__(self, body):
                self.body = body

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self, _size=-1):
                return self.body

        class Opener:
            def __init__(self):
                self.calls = []
                self.responses = iter([
                    Response(b'<div id="root"></div><script src="/ui/app.js" async></script>'),
                    Response(b'{"auth_enabled":true,"provider":"keycloak"}'),
                ])

            def open(self, request, timeout):
                self.calls.append((request.full_url, request.get_header("Host"), timeout))
                return next(self.responses)

        opener = Opener()
        with patch.object(verify.urllib.request, "build_opener", return_value=opener):
            self.assertTrue(verify.gateway_console_ui_is_ready("10.250.0.5"))
        self.assertEqual(opener.calls, [
            ("http://10.250.0.5:9781/ui/", "console.heteronetwork.internal:9781", 1),
            ("http://10.250.0.5:9781/ui/config", "console.heteronetwork.internal:9781", 1),
        ])

    def test_convergence_requires_two_consecutive_complete_probes(self):
        probes = iter([False, True, True])
        with (
            patch.object(verify, "gateway_route_is_ready", side_effect=lambda _: next(probes)) as ready,
            patch.object(verify.time, "sleep"),
        ):
            elapsed = verify.wait_for_gateway_routes("10.250.0.5")
        self.assertEqual(ready.call_count, 3)
        self.assertGreaterEqual(elapsed, 0)

    def test_gateway_timeout_diagnostics_check_all_components(self):
        with (
            patch.object(verify, "gateway_client_probe_is_ready", return_value=False),
            patch.object(verify, "overlay_dns_resolves_to_gateway", return_value=True),
            patch.object(verify, "gateway_console_ui_is_ready", return_value=False),
        ):
            self.assertEqual(verify.gateway_route_diagnostics("10.250.0.5"), {
                "health": False, "dns": True, "console": False,
            })

    def test_monitoring_requires_consistent_healthy_overlay_endpoints(self):
        endpoints = ["10.250.0.2", "10.250.0.10", "10.250.0.11"]
        with (
            patch.object(verify, "overlay_dns_answers", return_value=endpoints) as dns,
            patch.object(
                verify,
                "monitoring_endpoint_health",
                side_effect=lambda name, address, _: {
                    "address": address, "http": 200, "open_ms": 5,
                },
            ) as health,
        ):
            report = verify.verify_monitoring_gateways("10.250.0.2,10.250.0.4")
        self.assertEqual(dns.call_count, 4)
        self.assertEqual(health.call_count, 6)
        self.assertEqual(
            {item["address"] for item in report["services"]
             ["grafana.heteronetwork.internal"]},
            set(endpoints),
        )

    def test_monitoring_rejects_gateway_dns_disagreement(self):
        def answers(gateway, _):
            return ["10.250.0.2"] if gateway == "10.250.0.2" else ["10.250.0.10"]

        with (
            patch.object(verify, "overlay_dns_answers", side_effect=answers),
            patch.object(verify, "monitoring_endpoint_health") as health,
            self.assertRaisesRegex(RuntimeError, "differ between gateways"),
        ):
            verify.verify_monitoring_gateways("10.250.0.2,10.250.0.4")
        health.assert_not_called()

    def test_monitoring_dns_failure_identifies_service_and_gateway(self):
        with (
            patch.object(verify, "overlay_dns_answers", side_effect=TimeoutError()),
            self.assertRaisesRegex(
                RuntimeError,
                r"grafana\.heteronetwork\.internal DNS probe failed at 10\.250\.0\.2 \(TimeoutError\)",
            ),
        ):
            verify.verify_monitoring_gateways("10.250.0.2")

    def test_later_dns_recovery_does_not_hide_the_first_failure(self):
        with (
            patch.object(verify, "overlay_dns_answers", side_effect=[
                TimeoutError(), ["10.250.0.2"], ["10.250.0.2"], ["10.250.0.2"],
            ]) as dns,
            self.assertRaisesRegex(RuntimeError, r"DNS probe failed.*follow-up diagnostics"),
        ):
            verify.verify_monitoring_gateways("10.250.0.2")
        self.assertEqual(dns.call_count, 4)

    def test_monitoring_http_failure_identifies_endpoint(self):
        opener = unittest.mock.Mock()
        opener.open.side_effect = TimeoutError()
        with (
            patch.object(verify.urllib.request, "build_opener", return_value=opener),
            self.assertRaisesRegex(
                RuntimeError,
                r"grafana\.heteronetwork\.internal HTTP probe failed at 10\.250\.0\.10:13000 \(TimeoutError\)",
            ),
        ):
            verify.monitoring_endpoint_health(
                "grafana.heteronetwork.internal", "10.250.0.10",
                verify.MONITORING_SERVICES["grafana.heteronetwork.internal"],
            )

    def test_slow_monitoring_response_reports_endpoint_and_elapsed_time(self):
        response = unittest.mock.MagicMock()
        response.status = 200
        response.read.return_value = b"Grafana"
        opener = unittest.mock.Mock()
        context = unittest.mock.MagicMock()
        context.__enter__.return_value = response
        opener.open.return_value = context
        with (
            patch.object(verify.urllib.request, "build_opener", return_value=opener),
            patch.object(verify.time, "monotonic", side_effect=[1.0, 4.125]),
            self.assertRaisesRegex(
                RuntimeError,
                r"grafana\.heteronetwork\.internal at 10\.250\.0\.10:13000 .* \(3125 ms\)",
            ),
        ):
            verify.monitoring_endpoint_health(
                "grafana.heteronetwork.internal", "10.250.0.10",
                verify.MONITORING_SERVICES["grafana.heteronetwork.internal"],
            )


if __name__ == "__main__":
    unittest.main()
