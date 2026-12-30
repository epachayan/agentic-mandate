"""Every connection a NetworkPolicy lets in must also be let out (deploy/k8s/base).

The namespace denies both directions by default, so a rule on one side only is a connection that never
happens. The operator's kill switch was cut off that way until a trial in a cluster (2026-12-30).

    python -m unittest tools/test_network_policies.py
"""

from __future__ import annotations

import unittest
from pathlib import Path
from typing import Any

import yaml

POLICIES = Path(__file__).resolve().parents[1] / "deploy" / "k8s" / "base" / "network-policies.yaml"
NAME = "app.kubernetes.io/name"
Edge = tuple[str, str, int]


def edges(policies: list[dict[str, Any]], direction: str) -> set[Edge]:
    """(from, to, port) between workloads of the namespace that the rules of one direction allow."""
    peers = {"ingress": "from", "egress": "to"}[direction]
    found = set()
    for policy in policies:
        own = policy["spec"]["podSelector"].get("matchLabels", {}).get(NAME)
        for rule in policy["spec"].get(direction, []) if own else []:
            for peer in rule[peers]:
                other = peer.get("podSelector", {}).get("matchLabels", {}).get(NAME)
                if other and "namespaceSelector" not in peer:
                    pair = (other, own) if direction == "ingress" else (own, other)
                    found |= {(*pair, port["port"]) for port in rule["ports"]}
    return found


class NetworkPolicyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.policies = list(yaml.safe_load_all(POLICIES.read_text(encoding="utf-8")))

    def test_both_sides_allow_each_connection(self) -> None:
        let_in, let_out = edges(self.policies, "ingress"), edges(self.policies, "egress")
        self.assertIn(("audit-monitor", "trust-authority", 8443), let_in)
        self.assertEqual(let_in, let_out)

    def test_a_missing_side_is_noticed(self) -> None:
        for name in ("trust-operator", "audit-monitor", "orchestrator"):
            with self.subTest(name):
                rest = [p for p in self.policies if p["metadata"]["name"] != name]
                self.assertNotEqual(edges(rest, "ingress"), edges(rest, "egress"))

    def test_the_trust_authority_cannot_reach_the_bank_agent(self) -> None:
        """Invariant 5: the trust authority must not be able to pay."""
        self.assertNotIn(("trust-authority", "bank-agent"), {edge[:2] for edge in edges(self.policies, "egress")})

    def test_the_mcp_server_reaches_the_bank_agent_only(self) -> None:
        """ADR D39: a public service that can only read payment status."""
        self.assertEqual({to for source, to, _ in edges(self.policies, "egress") if source == "mcp-server"}, {"bank-agent"})


if __name__ == "__main__":
    unittest.main()
