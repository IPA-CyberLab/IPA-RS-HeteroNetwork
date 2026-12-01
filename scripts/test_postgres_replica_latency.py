import runpy
import unittest
from pathlib import Path

from types import SimpleNamespace


LATENCY = SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name("postgres-replica-latency.py"))))
POLICY = LATENCY.Policy(12, 25, 4, 3, 35, 1048576, 60)
PRIMARY = ["test-system", "db-b", 622]


def sequence(samples, previous=None, start=100, identity=PRIMARY, fallback=10):
    current = previous or {}
    for index, (rtt, wal_lag) in enumerate(samples):
        current = LATENCY.preferences(
            POLICY, current, identity, (rtt, wal_lag, "async"), start + 12 * index, fallback,
        )
    return current


class LatencyTests(unittest.TestCase):
    def test_low_latency_is_preferred_over_a_slow_fallback(self):
        fast = sequence([(2, 0)] * 3)
        slow = sequence([(60, 0)] * 3, fallback=30)
        self.assertGreater(fast["priority"], slow["priority"])
        self.assertEqual("fast", fast["band"])
        self.assertEqual(("fallback", 30), (slow["band"], slow["priority"]))

    def test_only_sustained_latency_or_replication_lag_reduces_priority(self):
        fast = sequence([(3, 0)] * 3)
        single_spike = sequence([(80, 0)], fast, start=136)
        self.assertEqual(fast["priority"], single_spike["priority"])
        self.assertEqual("fast", single_spike["band"])
        slow = sequence([(80, 0)] * 2, single_spike, start=148)
        self.assertEqual(("fallback", 10), (slow["band"], slow["priority"]))
        lagged = sequence([(2, 2097152)] * 3, fast, start=136)
        self.assertEqual(("fallback", 10), (lagged["band"], lagged["priority"]))

    def test_new_primary_and_stale_samples_get_a_fresh_measurement_window(self):
        fast = sequence([(3, 0)] * 3)
        different_primary = sequence([(3, 0)], fast, start=136, identity=["test-system", "db-p3", 623])
        expired_window = sequence([(3, 0)], fast, start=170)
        self.assertIsNone(different_primary["priority"])
        self.assertEqual(1, len(different_primary["history"]))
        self.assertEqual(1, len(expired_window["history"]))

    def test_transient_improvement_does_not_immediately_replace_the_sync_preference(self):
        slow = sequence([(70, 0)] * 3)
        self.assertEqual(10, sequence([(3, 0)] * 3, slow, start=136)["priority"])
        self.assertGreater(sequence([(3, 0)] * 3, slow, start=184)["priority"], 10)

    def test_apply_requires_durable_sync_and_a_running_cluster(self):
        config = {
            "synchronous_mode": True, "synchronous_mode_strict": True, "synchronous_node_count": 1,
            "postgresql": {"parameters": {"synchronous_commit": "on"}},
        }
        self.assertTrue(LATENCY.strict_sync(config))
        self.assertFalse(LATENCY.strict_sync({**config, "synchronous_mode_strict": False}))
        self.assertFalse(LATENCY.strict_sync({**config, "pause": True}))
        self.assertFalse(LATENCY.strict_sync({**config, "postgresql": {
            "parameters": {"synchronous_commit": "off"},
        }}))

    def test_primary_and_replica_need_matching_identity_and_timeline(self):
        members = {"db-b": "100.64.0.2", "db-p1": "100.64.0.3"}
        leader = {
            "patroni": {"name": "db-b"}, "role": "primary", "timeline": 622,
            "database_system_identifier": "test-system", "xlog": {"location": 7000},
            "replication": [{
                "application_name": "db-p1", "state": "streaming", "client_addr": members["db-p1"],
                "sync_state": "async",
            }],
        }
        replicas = {
            (members["db-p1"], "/cluster"): {
                "members": [{"name": "db-b", "role": "leader", "state": "running", "host": members["db-b"]}],
            },
            (members["db-b"], "/primary"): leader,
            (members["db-p1"], "/patroni"): {
                "patroni": {"name": "db-p1"}, "role": "replica", "state": "running", "timeline": 622,
                "database_system_identifier": "test-system", "xlog": {"replayed_location": 6500},
            },
        }

        def get(address, path):
            return replicas[address, path], 2

        self.assertEqual((PRIMARY, (2, 500, "async")), LATENCY.sample("db-p1", members, get))
        replicas[members["db-p1"], "/patroni"]["timeline"] = 621
        with self.assertRaisesRegex(LATENCY.Unavailable, "current timeline"):
            LATENCY.sample("db-p1", members, get)
