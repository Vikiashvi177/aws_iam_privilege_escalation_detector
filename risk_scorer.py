# risk_scorer.py
#
# Scores each user's privilege escalation risk and produces a ranked report.
#
# Scoring formula:
#   For each escalation path:     base_score(10) - path_length_penalty((hops-1) * 2)
#   If any matched primitive is   type "single": +5 bonus (single-permission = easier to exploit)
#
# Shorter paths and single-permission primitives increase risk score.

from escalation_primitives import check_escalation_paths
from escalation_detector import find_escalation_paths


REMEDIATION = {
    "create_policy_version":            "Remove iam:CreatePolicyVersion or restrict it using IAM condition keys",
    "set_default_policy_version":       "Remove iam:SetDefaultPolicyVersion or audit inactive policy versions",
    "ec2_instance_with_instance_profile": "Remove iam:PassRole or restrict it to specific instance profile ARNs",
    "create_new_access_key":            "Remove iam:CreateAccessKey or restrict it to the user's own account only",
    "create_login_profile":             "Remove iam:CreateLoginProfile or restrict it to the user's own account only",
    "update_login_profile":             "Remove iam:UpdateLoginProfile or restrict it to the user's own account only",
    "attach_policy_to_user":            "Remove iam:AttachUserPolicy or restrict to specific policy ARNs",
    "attach_policy_to_group":           "Remove iam:AttachGroupPolicy or restrict to specific policy ARNs",
    "attaching_policy_to_role":         "Remove iam:AttachRolePolicy or restrict to specific role ARNs",
    "put_user_policy":                  "Remove iam:PutUserPolicy — inline policies bypass policy boundaries",
    "put_group_policy":                 "Remove iam:PutGroupPolicy — inline policies bypass policy boundaries",
    "put_role_policy":                  "Remove iam:PutRolePolicy — inline policies bypass policy boundaries",
    "add_user_to_group":                "Remove iam:AddUserToGroup or restrict to specific group ARNs",
    "update_assume_role_policy":        "Remove iam:UpdateAssumeRolePolicy or restrict to specific role ARNs",
    "pass_role_to_lambda_invoke":       "Remove iam:PassRole or restrict lambda:CreateFunction to specific roles",
    "pass_role_to_lambda_dynamodb":     "Remove iam:PassRole or restrict lambda:CreateEventSourceMapping",
    "update_lambda_function_code":      "Remove lambda:UpdateFunctionCode or restrict to specific function ARNs",
    "pass_role_to_glue":                "Remove iam:PassRole or restrict glue:CreateDevEndpoint to specific roles",
    "update_glue_endpoint":             "Remove glue:UpdateDevEndpoint or restrict to specific endpoint ARNs",
    "pass_role_to_cloudformation":      "Remove iam:PassRole or restrict cloudformation:CreateStack to specific roles",
    "pass_role_to_datapipeline":        "Remove iam:PassRole or restrict datapipeline:CreatePipeline to specific roles",
}


def get_remediation(primitive_ids: list) -> list:
    """Return remediation advice for each matched primitive id."""
    return [
        REMEDIATION.get(pid, "Review and restrict this permission combination")
        for pid in primitive_ids
    ]


def score_user(user_name: str, paths: list, matched_primitives: list) -> dict:
    """
    Score a single user based on their escalation paths and matched primitives.

    Args:
        user_name:          IAM username
        paths:              Output of find_escalation_paths()
        matched_primitives: Output of check_escalation_paths()

    Returns:
        Dict with user, score, paths, primitives, and remediation.
    """
    score = 0

    for path in paths:
        base_score = 10
        length_penalty = (len(path) - 1) * 2
        score += base_score - length_penalty

    # Single-permission primitives are easier to exploit — higher risk
    has_single = any(p["type"] == "single" for p in matched_primitives)
    if has_single:
        score += 5

    primitive_ids = [p["id"] for p in matched_primitives]

    return {
        "user":        user_name,
        "score":       score,
        "paths":       paths,
        "primitives":  primitive_ids,
        "remediation": get_remediation(primitive_ids),
    }


def generate_risk_report(G, iam_data: dict) -> list:
    """
    Score all users in iam_data and return a list sorted by risk score descending.

    Args:
        G:        IAM graph built by graph_builder.build_iam_graph()
        iam_data: Parsed IAM data dict

    Returns:
        List of score dicts, highest risk first.
    """
    report = []

    for user in iam_data["users"]:
        user_perms = set(user["permissions"])
        matched = check_escalation_paths(user_perms)
        paths = find_escalation_paths(G, user["name"])

        if paths:
            result = score_user(user["name"], paths, matched)
            report.append(result)

    return sorted(report, key=lambda x: x["score"], reverse=True)
