"""Regression tests for topology security alert associations."""

import unittest

import networkx as nx

from topology.security_overlay import SecurityOverlayEngine


class SecurityOverlayTests(unittest.TestCase):

    def setUp(self):

        self.engine = SecurityOverlayEngine()

        self.graph = nx.DiGraph()

        self.a = "192.0.2.1"
        self.b = "192.0.2.2"
        self.c = "2001:db8::1"

        self.graph.add_nodes_from([
            self.a, self.b, self.c
        ])

        self.graph.graph["run_id"] = 1

    def alert(
        self,
        alert_id=1,
        severity="low",
        source=None,
        destination=None,
        run_id=1
    ):

        return {
            "alert_id": alert_id,
            "run_id": run_id,
            "severity": severity,
            "source": source,
            "destination": destination,
            "title": "Synthetic test alert",
            "rule_id": "TEST-001"
        }

    def build(self, alerts):

        return self.engine.build(
            self.graph,
            alerts,
            run_id=1
        )

    def test_empty_alerts(self):

        result = self.build([])

        self.assertEqual(result["session_alerts"], 0)
        self.assertEqual(result["endpoints"], {})

    def test_source_association(self):

        result = self.build([
            self.alert(source=self.a)
        ])

        self.assertEqual(
            result["endpoints"][self.a]["alert_count"],
            1
        )

    def test_destination_association(self):

        result = self.build([
            self.alert(destination=self.b)
        ])

        self.assertIn(self.b, result["endpoints"])

    def test_both_endpoints(self):

        result = self.build([
            self.alert(
                source=self.a,
                destination=self.b
            )
        ])

        self.assertEqual(
            result["associated_endpoints"], 2
        )

        self.assertEqual(
            result["associated_alerts"], 1
        )

    def test_unattributed_alert(self):

        result = self.build([self.alert()])

        self.assertEqual(
            result["unattributed_alerts"], 1
        )

        self.assertEqual(result["endpoints"], {})

    def test_outside_graph(self):

        result = self.build([
            self.alert(source="198.51.100.1")
        ])

        self.assertEqual(
            result["outside_graph_alerts"], 1
        )

    def test_session_isolation(self):

        result = self.build([
            self.alert(source=self.a, run_id=2)
        ])

        self.assertEqual(result["session_alerts"], 0)

    def test_highest_severity(self):

        result = self.build([
            self.alert(1, "low", self.a),
            self.alert(2, "high", self.a),
            self.alert(3, "medium", self.a)
        ])

        self.assertEqual(
            result["endpoints"][self.a]["highest_severity"],
            "high"
        )

    def test_multiple_alerts(self):

        result = self.build([
            self.alert(1, "low", self.a),
            self.alert(2, "medium", self.a)
        ])

        self.assertEqual(
            result["endpoints"][self.a]["alert_count"],
            2
        )

    def test_duplicate_alert(self):

        alert = self.alert(source=self.a)

        result = self.build([alert, alert])

        self.assertEqual(result["session_alerts"], 1)

    def test_self_association(self):

        result = self.build([
            self.alert(
                source=self.a,
                destination=self.a
            )
        ])

        self.assertEqual(
            result["endpoints"][self.a]["alert_count"],
            1
        )

    def test_ipv6_normalization(self):

        result = self.build([
            self.alert(source="2001:0db8:0:0:0:0:0:1")
        ])

        self.assertIn(self.c, result["endpoints"])

    def test_invalid_address(self):

        result = self.build([
            self.alert(source="invalid-address")
        ])

        self.assertEqual(
            result["unattributed_alerts"], 1
        )

    def test_invalid_severity(self):

        result = self.build([
            self.alert(severity="unknown", source=self.a)
        ])

        self.assertEqual(result["ignored_alerts"], 1)

    def test_critical_severity(self):

        result = self.build([
            self.alert(1, "high", self.a),
            self.alert(2, "critical", self.a)
        ])

        self.assertEqual(
            result["endpoints"][self.a]["highest_severity"],
            "critical"
        )

    def test_graph_preservation(self):

        before = list(self.graph.nodes(data=True))

        self.build([self.alert(source=self.a)])

        self.assertEqual(
            list(self.graph.nodes(data=True)),
            before
        )

    def test_filtered_graph(self):

        filtered = self.graph.subgraph([self.a])

        result = self.engine.build(
            filtered,
            [self.alert(source=self.b)],
            run_id=1
        )

        self.assertEqual(
            result["outside_graph_alerts"], 1
        )

    def test_invalid_graph(self):

        with self.assertRaises(TypeError):

            self.engine.build(nx.Graph(), [], 1)

    def test_invalid_session(self):

        with self.assertRaises(ValueError):

            self.engine.build(self.graph, [], 0)

    def test_alert_evidence_preserved(self):

        result = self.build([
            self.alert(source=self.a)
        ])

        record = result["endpoints"][self.a]

        self.assertEqual(record["alert_ids"], [1])

        self.assertEqual(
            record["alerts"][0]["rule_id"],
            "TEST-001"
        )

    def test_graph_session_mismatch(self):

        with self.assertRaises(ValueError):

            self.engine.build(self.graph, [], 2)


if __name__ == "__main__":
    unittest.main()
