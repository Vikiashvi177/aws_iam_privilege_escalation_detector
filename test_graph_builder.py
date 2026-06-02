# test_graph_builder.py
#
# Unit tests for graph_builder and escalation_detector using
# a controlled sample IAM dataset with known escalation paths.
# Run with: python test_graph_builder.py

from graph_builder import build_iam_graph, visualize_graph
from escalation_detector import find_escalation_paths
from risk_scorer import generate_risk_report

SAMPLE_IAM_DATA = {
    "users": [
        {
            "name": "alice",
            "permissions": ["iam:CreatePolicyVersion", "s3:GetObject"],
            "groups": ["dev-team"],
        },
        {
            "name": "bob",
            "permissions": ["sts:AssumeRole", "iam:AttachRolePolicy"],
            "groups": [],
        },
    ],
    "groups": [
        {"name": "dev-team", "permissions": ["ec2:DescribeInstances"]},
    ],
    "roles": [
        {"name": "admin-role", "permissions": ["*"], "assumable_by": ["alice", "bob"]},
    ],
}

G = build_iam_graph(SAMPLE_IAM_DATA)

# Node assertions
assert G.nodes["alice"]["type"] == "user",         "alice should be a user node"
assert G.nodes["dev-team"]["type"] == "group",     "dev-team should be a group node"
assert G.nodes["admin-role"]["type"] == "role",    "admin-role should be a role node"
assert "admin_target" in G.nodes,                  "admin_target node should always exist"

# Edge assertions
assert G.edges["alice", "dev-team"]["type"] == "member_of",       "alice → dev-team should be member_of"
assert G.edges["bob", "admin-role"]["type"] == "can_assume",      "bob → admin-role should be can_assume"
assert G.edges["alice", "admin_target"]["type"] == "can_escalate_to", "alice → admin_target should be can_escalate_to"

# alice does not have sts:AssumeRole so she should NOT have a can_assume edge to admin-role
assert ("alice", "admin-role") not in G.edges,    "alice should not be able to assume admin-role (no sts:AssumeRole)"

print("All assertions passed!")

# BFS path detection
bob_paths = find_escalation_paths(G, "bob")
assert len(bob_paths) > 0, "bob should have at least one escalation path"
print(f"Bob's escalation paths: {bob_paths}")

alice_paths = find_escalation_paths(G, "alice")
assert len(alice_paths) > 0, "alice should have at least one escalation path"
print(f"Alice's escalation paths: {alice_paths}")

# Risk report
report = generate_risk_report(G, SAMPLE_IAM_DATA)
assert len(report) == 2, "both alice and bob should appear in the risk report"
print("\nRisk report:")
for entry in report:
    print(f"  {entry['user']} — score: {entry['score']} — primitives: {entry['primitives']}")

# Visualize
visualize_graph(G)
