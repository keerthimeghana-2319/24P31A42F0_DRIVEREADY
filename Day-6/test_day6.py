"""
Day-6 Unit Tests
Tests SOCState/Intent schemas, conditional routing logic, fixed `other` node,
and mocked end-to-end graph execution across all 4 branches without requiring
network access.
Run with: python -m unittest test_day6.py -v
"""

import unittest
from unittest.mock import MagicMock, patch

from pydantic import ValidationError

from state import Intent
from workflow import graph, other_node, route


class TestDay6WorkflowRouter(unittest.TestCase):
    def test_intent_schema_accepts_valid_and_rejects_invalid(self) -> None:
        for val in ("log_query", "policy_faq", "incident_log", "other"):
            obj = Intent(intent=val)
            self.assertEqual(obj.intent, val)
        with self.assertRaises(ValidationError):
            Intent(intent="unknown_route")

    def test_route_function_returns_state_intent(self) -> None:
        self.assertEqual(
            route({"message": "hi", "intent": "policy_faq", "reply": ""}),
            "policy_faq",
        )

    def test_other_node_returns_fixed_polite_reply(self) -> None:
        res = other_node({"message": "Good morning!", "intent": "other", "reply": ""})
        self.assertIn("AI Security Log Analyzer Agent", res["reply"])

    def test_graph_streams_all_four_branches_with_mocks(self) -> None:
        mock_agent = MagicMock()
        mock_agent.invoke.return_value = {
            "messages": [MagicMock(content="Mocked specialist response.")]
        }

        branch_cases = [
            ("What CRITICAL alerts do we have?", "log_query", "workflow.build_log_agent"),
            ("What is our SLA for HIGH alerts?", "policy_faq", "workflow.build_policy_agent"),
            ("Log INC-001 as CRITICAL.", "incident_log", "workflow.build_incident_agent"),
            ("Good morning!", "other", None),
        ]

        for msg, expected_intent, patch_target in branch_cases:
            mock_classifier = MagicMock()
            mock_classifier.invoke.return_value = Intent(intent=expected_intent)
            mock_llm = MagicMock()
            mock_llm.with_structured_output.return_value = mock_classifier

            with patch("workflow.get_groq_llm", return_value=mock_llm):
                if patch_target:
                    with patch(patch_target, return_value=mock_agent):
                        updates = list(graph.stream({"message": msg}, stream_mode="updates"))
                else:
                    updates = list(graph.stream({"message": msg}, stream_mode="updates"))

            nodes_seen = [list(u.keys())[0] for u in updates]
            self.assertEqual(nodes_seen, ["classify", expected_intent])

    def test_mermaid_text_generation(self) -> None:
        mermaid = graph.get_graph().draw_mermaid()
        self.assertIn("classify", mermaid)
        self.assertIn("log_query", mermaid)
        self.assertIn("policy_faq", mermaid)
        self.assertIn("incident_log", mermaid)


if __name__ == "__main__":
    unittest.main()
