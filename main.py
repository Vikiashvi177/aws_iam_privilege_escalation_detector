# main.py
#
# End-to-end pipeline:
#   1. Pull live IAM data from AWS via boto3
#   2. Build a directed privilege escalation graph
#   3. Run BFS to find all paths to admin_target
#   4. Score and rank users by escalation risk
#   5. Print ranked risk report with remediation suggestions
#   6. Visualize the graph

from aws_ingestor import fetch_iam_data
from graph_builder import build_iam_graph, visualize_graph
from risk_scorer import generate_risk_report


def main():
    # Step 1: Pull live IAM data from AWS
    print("Fetching IAM data from AWS...")
    iam_data = fetch_iam_data()
    print(f"Fetched {len(iam_data['users'])} users\n")

    # Step 2: Build the graph
    G = build_iam_graph(iam_data)
    print(f"Graph built — {G.number_of_nodes()} nodes, {G.number_of_edges()} edges\n")

    # Step 3: Generate risk report
    report = generate_risk_report(G, iam_data)

    # Step 4: Print results
    if not report:
        print("No escalation paths detected. Environment looks clean.")
    else:
        print(f"=== RISK REPORT — {len(report)} user(s) at risk ===\n")
        for i, entry in enumerate(report, 1):
            print(f"#{i}  User:        {entry['user']}")
            print(f"    Risk Score:  {entry['score']}")
            print(f"    Paths:       {entry['paths']}")
            print(f"    Primitives:  {entry['primitives']}")
            print(f"    Remediation: {entry['remediation']}")
            print()

    # Step 5: Visualize
    visualize_graph(G)


if __name__ == "__main__":
    main()
