# aws_ingestor.py
#
# Pulls live IAM data from AWS via boto3 and shapes it into the
# iam_data dict format expected by graph_builder.build_iam_graph().
#
# Prerequisites:
#   - AWS CLI configured: run `aws configure` with your access keys
#   - IAM user must have the SecurityAudit managed policy attached
#   - Install boto3: pip install boto3

import boto3


def fetch_iam_data() -> dict:
    """
    Query AWS IAM API and return users, groups, and roles
    in the format expected by build_iam_graph().

    Returns:
        {
            "users":  [{"name": str, "permissions": [str], "groups": [str]}],
            "groups": [{"name": str, "permissions": [str]}],
            "roles":  [{"name": str, "permissions": [str], "assumable_by": [str]}]
        }
    """
    client = boto3.client("iam")

    iam_data = {"users": [], "groups": [], "roles": []}

    # Fetch all users, their attached policies, and their group memberships
    users_response = client.list_users()
    for user in users_response["Users"]:
        user_name = user["UserName"]

        # Resolve permissions from each attached managed policy
        attached = client.list_attached_user_policies(UserName=user_name)
        permissions = []
        for policy in attached["AttachedPolicies"]:
            perms = get_permissions_from_policy(client, policy["PolicyArn"])
            permissions.extend(perms)

        # Fetch group memberships
        groups_response = client.list_groups_for_user(UserName=user_name)
        groups = [g["GroupName"] for g in groups_response["Groups"]]

        iam_data["users"].append({
            "name":        user_name,
            "permissions": permissions,
            "groups":      groups,
        })

    return iam_data


def get_permissions_from_policy(client, policy_arn: str) -> list:
    """
    Resolve the list of Allow actions from a managed policy's active version.

    Args:
        client:     boto3 IAM client
        policy_arn: ARN of the managed policy

    Returns:
        List of action strings (e.g. ["iam:CreatePolicyVersion", "s3:GetObject"])
    """
    policy = client.get_policy(PolicyArn=policy_arn)
    version_id = policy["Policy"]["DefaultVersionId"]

    version = client.get_policy_version(
        PolicyArn=policy_arn,
        VersionId=version_id,
    )

    statements = version["PolicyVersion"]["Document"]["Statement"]
    permissions = []

    for statement in statements:
        if statement["Effect"] == "Allow":
            actions = statement["Action"]
            if isinstance(actions, str):
                permissions.append(actions)
            else:
                permissions.extend(actions)

    return permissions
