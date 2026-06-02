# escalation_detector.py
#
# BFS-based escalation path finder.
# Traverses the IAM graph from a starting node and returns
# all paths that reach the synthetic admin_target node.

from collections import deque
import networkx as nx


def find_escalation_paths(G: nx.DiGraph, start_node: str) -> list:
    """
    Run BFS from start_node and return all paths that reach admin_target.

    Each item in the queue is the full path traversed so far, allowing
    the algorithm to record every distinct route rather than just whether
    admin_target is reachable.

    Args:
        G:          Directed IAM graph built by graph_builder.build_iam_graph()
        start_node: Name of the user node to start from

    Returns:
        List of paths, where each path is a list of node names.
        e.g. [["alice", "admin_target"],
               ["alice", "some-role", "admin_target"]]
    """
    if start_node not in G.nodes:
        return []

    paths = []
    queue = deque([[start_node]])

    while queue:
        current_path = queue.popleft()
        current_node = current_path[-1]

        if current_node == "admin_target":
            paths.append(current_path)
            continue

        for neighbor in G.neighbors(current_node):
            if neighbor not in current_path:  # avoid cycles
                queue.append(current_path + [neighbor])

    return paths
