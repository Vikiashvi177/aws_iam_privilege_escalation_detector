# AWS IAM Privilege Escalation Path Detector

A security tool that ingests AWS IAM policies, builds a directed graph of all users, roles, groups, and permissions using NetworkX, then uses BFS to find all paths from any user to admin-equivalent access — identifying privilege escalation risks.

Built as part of a Google PRISM team application portfolio (Project 2 of 3).

---

## What it does

1. **Ingests** AWS IAM policies via boto3 (live) or a local dict (testing)
2. **Builds** a directed graph — users, groups, roles, and a synthetic `admin_target` node
3. **Detects** escalation paths using BFS — both direct (1-hop) and multi-hop via role assumption
4. **Scores** each user by risk — shorter paths and single-permission primitives score higher
5. **Reports** ranked findings with remediation suggestions for each escalation primitive
6. **Visualizes** the graph with color-coded nodes using matplotlib

---

## Escalation primitives covered

All 21 known AWS IAM privilege escalation techniques documented by Spencer Gietzen (Rhino Security Labs), including:

- Policy manipulation (`iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion`)
- Direct permission grants (`iam:AttachUserPolicy`, `iam:PutUserPolicy`, etc.)
- Credential theft (`iam:CreateAccessKey`, `iam:CreateLoginProfile`)
- PassRole-based service abuse (Lambda, EC2, Glue, CloudFormation, Data Pipeline)
- Role assumption chains (`sts:AssumeRole` + `iam:AttachRolePolicy`)

---

## Tech stack

- Python 3.10+
- [boto3](https://boto3.amazonaws.com/v1/documentation/api/latest/index.html) — AWS SDK
- [NetworkX](https://networkx.org/) — directed graph construction and BFS traversal
- [matplotlib](https://matplotlib.org/) — graph visualization

---

## Setup

### 1. Install dependencies

```bash
pip install boto3 networkx matplotlib
```

### 2. Configure AWS credentials

```bash
aws configure
```

Enter your AWS Access Key ID and Secret Access Key when prompted. The IAM user running this tool needs the `SecurityAudit` managed policy (read-only).

### 3. Run against live AWS

```bash
python main.py
```

### 4. Run tests against sample data

```bash
python test_graph_builder.py
```

---

## Project structure

```
iam_privilege_escalation_detector/
├── main.py                    # End-to-end pipeline entry point
├── aws_ingestor.py            # boto3 IAM data fetcher
├── graph_builder.py           # Directed graph construction
├── escalation_detector.py     # BFS escalation path finder
├── escalation_primitives.py   # Registry of 21 escalation primitives + checker
├── risk_scorer.py             # Risk scoring formula and ranked report generator
├── test_graph_builder.py      # Unit tests with sample data
└── README.md
```

---

## Risk scoring formula

For each escalation path found for a user:

```
score += 10 - (path_length - 1) * 2
```

If any matched primitive requires only a single permission:

```
score += 5
```

Shorter paths score higher (less effort for attacker). Single-permission primitives score higher (easier to exploit). Users are ranked highest score first.

---

## Example output

```
=== RISK REPORT — 2 user(s) at risk ===

#1  User:        vuln-user-bob
    Risk Score:  14
    Paths:       [['vuln-user-bob', 'admin_target'], ['vuln-user-bob', 'admin-role', 'admin_target']]
    Primitives:  ['attaching_policy_to_role']
    Remediation: ['Remove iam:AttachRolePolicy or restrict to specific role ARNs']

#2  User:        vuln-user-alice
    Risk Score:  13
    Paths:       [['vuln-user-alice', 'admin_target']]
    Primitives:  ['create_policy_version']
    Remediation: ['Remove iam:CreatePolicyVersion or restrict it using IAM condition keys']
```

---

## Security note

This tool is read-only — it only calls `List*` and `Get*` IAM APIs. It does not modify any AWS resources. The deliberately misconfigured sandbox users created for testing should be deleted after use.

---

## Related projects

- **Project 1:** [RBAC Policy Engine with ABAC conditions](https://github.com/Vikiashvi177/rbac_engine)
- **Project 3:** Zero Trust Access Proxy (JWT, OPA, mTLS) — in progress
