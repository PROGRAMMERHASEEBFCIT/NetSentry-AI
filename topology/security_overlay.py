"""Associate recorded security evidence with observed endpoints."""

from ipaddress import ip_address

import networkx as nx


class SecurityOverlayEngine:

    SEVERITY_RANK = {
        "informational": 0,
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4
    }

    @staticmethod
    def normalize_address(value):

        if not isinstance(value, str):
            return None

        try:
            return str(ip_address(value.strip()))
        except ValueError:
            return None

    def build(self, graph, alerts, run_id):

        if not isinstance(graph, nx.DiGraph):
            raise TypeError("Expected a directed graph.")

        if graph.is_multigraph():
            raise TypeError("Multigraphs are not supported.")

        if type(run_id) is not int or run_id < 1:
            raise ValueError("Invalid session ID.")

        graph_run = graph.graph.get("run_id")

        if graph_run is not None and graph_run != run_id:
            raise ValueError("Graph session mismatch.")

        endpoints = {}

        session_alerts = 0
        unattributed_alerts = 0
        outside_graph_alerts = 0
        associated_alerts = 0
        ignored_alerts = 0

        seen_ids = set()

        for alert in alerts:

            if alert["run_id"] != run_id:
                continue

            severity = str(alert["severity"]).lower()

            if severity not in self.SEVERITY_RANK:

                ignored_alerts += 1
                continue

            alert_id = alert["alert_id"]

            if alert_id in seen_ids:
                continue

            seen_ids.add(alert_id)

            session_alerts += 1

            addresses = {
                self.normalize_address(alert.get("source")),
                self.normalize_address(alert.get("destination"))
            }

            addresses.discard(None)

            if not addresses:

                unattributed_alerts += 1
                continue

            matched = addresses.intersection(graph.nodes)

            if not matched:

                outside_graph_alerts += 1
                continue

            associated_alerts += 1

            for address in matched:

                record = endpoints.setdefault(
                    address,
                    {
                        "alert_count": 0,
                        "highest_severity": None,
                        "alert_ids": [],
                        "alerts": []
                    }
                )

                record["alert_count"] += 1
                record["alert_ids"].append(alert_id)

                record["alerts"].append({
                    "alert_id": alert_id,
                    "severity": severity,
                    "title": str(
                        alert.get("title", "Recorded alert")
                    ),
                    "rule_id": alert.get("rule_id")
                })

                previous = record["highest_severity"]

                if (
                    previous is None
                    or self.SEVERITY_RANK[severity]
                    > self.SEVERITY_RANK[previous]
                ):

                    record["highest_severity"] = severity

        return {
            "run_id": run_id,
            "session_alerts": session_alerts,
            "unattributed_alerts": unattributed_alerts,
            "outside_graph_alerts": outside_graph_alerts,
            "associated_alerts": associated_alerts,
            "ignored_alerts": ignored_alerts,
            "associated_endpoints": len(endpoints),
            "endpoints": endpoints
        }
