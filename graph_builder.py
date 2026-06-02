# graph_builder.py
#
# Builds a directed NetworkX graph from parsed IAM policy data.
# Nodes represent users, groups, roles, and a synthetic admin_target.
# Edges represent IAM relationships and computed escalation paths.

import networkx as nx
import matplotlib.pyplot as plt
from escalation_primitives import check_escalation_paths


def build_iam_graph(iam_data: dict) -> nx.DiGraph:
    """
    Build a directed graph from iam_data.

    Expected iam_data shape:
    {
        "users": [{"name": str, "permissions": [str], "groups": [str]}],
        "groups": [{"name": str, "permissions": [str]}],
        "roles":  [{"name": str, "permissions": [str], "assumable_by": [str]}]
    }

    Returns a nx.DiGraph with typed nodes and edges.
    """
    G = nx.DiGraph()

    # Step 1: Add the synthetic admin_target node — destination of all escalation paths
    G.add_node("admin_target", type="admin_target")

    # Step 2: Add user nodes
    for user in iam_data["users"]:
        G.add_node(user["name"], type="user", permissions=user["permissions"])

    # Step 3: Add group nodes and member_of edges
    for group in iam_data["groups"]:
        G.add_node(group["name"], type="group")
        for user in iam_data["users"]:
            if group["name"] in user["groups"]:
                G.add_edge(user["name"], group["name"], type="member_of")

    # Step 4: Add role nodes and can_assume edges
    # Only add a can_assume edge if the principal actually has sts:AssumeRole
    for role in iam_data["roles"]:
        G.add_node(role["name"], type="role")
        for principal in role["assumable_by"]:
            for user in iam_data["users"]:
                if user["name"] == principal:
                    if "sts:AssumeRole" in user["permissions"]:
                        G.add_edge(principal, role["name"], type="can_assume")

    # Step 5: Check each user for direct escalation paths
    for user in iam_data["users"]:
        user_perms = set(user["permissions"])
        matched = check_escalation_paths(user_perms)
        if matched:
            G.add_edge(user["name"], "admin_target", type="can_escalate_to", via=matched)

    # Step 6: Check each role for escalation paths
    # Roles with wildcard (*) permissions are immediately admin-equivalent
    for role in iam_data["roles"]:
        role_perms = set(role["permissions"])
        if "*" in role_perms:
            G.add_edge(role["name"], "admin_target", type="can_escalate_to", via=["wildcard_admin"])
            continue
        matched = check_escalation_paths(role_perms)
        if matched:
            G.add_edge(role["name"], "admin_target", type="can_escalate_to", via=matched)

    return G


def visualize_graph(G: nx.DiGraph):
    """Render the IAM graph with color-coded nodes by entity type."""
    color_map = {
        "user":         "blue",
        "group":        "red",
        "role":         "green",
        "policy":       "purple",
        "permission":   "black",
        "admin_target": "orange",
    }

    node_colors = [color_map[G.nodes[n]["type"]] for n in G.nodes]
    pos = nx.spring_layout(G, seed=42)

    nx.draw(
        G, pos,
        with_labels=True,
        node_color=node_colors,
        arrows=True,
        node_size=2000,
        font_size=8,
    )

    plt.title("IAM Privilege Escalation Graph")
    plt.show()
