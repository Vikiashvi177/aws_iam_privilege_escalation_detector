# escalation_primitives.py
#
# Registry of all 21 known AWS IAM privilege escalation primitives.
# Based on research by Spencer Gietzen (Rhino Security Labs).
# Each primitive defines the minimum set of permissions required
# to execute that escalation path.

ESCALATION_PRIMITIVES = [
    {
        "id": "create_policy_version",
        "permissions": ["iam:CreatePolicyVersion"],
        "type": "single",
        "description": "Create a new policy version with admin permissions using the --set-as-default flag"
    },
    {
        "id": "set_default_policy_version",
        "permissions": ["iam:SetDefaultPolicyVersion"],
        "type": "single",
        "description": "Switch the active policy version to an older version that had broader permissions"
    },
    {
        "id": "ec2_instance_with_instance_profile",
        "permissions": ["iam:PassRole", "ec2:RunInstances"],
        "type": "conjunction",
        "description": "Launch an EC2 instance with a powerful instance profile, then query the metadata service for credentials"
    },
    {
        "id": "create_new_access_key",
        "permissions": ["iam:CreateAccessKey"],
        "type": "single",
        "description": "Create a new access key for a higher-privileged user and use those credentials"
    },
    {
        "id": "create_login_profile",
        "permissions": ["iam:CreateLoginProfile"],
        "type": "single",
        "description": "Set a console password for a user that has no login profile, then log in as that user"
    },
    {
        "id": "update_login_profile",
        "permissions": ["iam:UpdateLoginProfile"],
        "type": "single",
        "description": "Reset the console password of a higher-privileged user and log in as that user"
    },
    {
        "id": "attach_policy_to_user",
        "permissions": ["iam:AttachUserPolicy"],
        "type": "single",
        "description": "Attach AdministratorAccess or another powerful managed policy directly to your own user"
    },
    {
        "id": "attach_policy_to_group",
        "permissions": ["iam:AttachGroupPolicy"],
        "type": "single",
        "description": "Attach a powerful policy to a group you are a member of"
    },
    {
        "id": "attaching_policy_to_role",
        "permissions": ["iam:AttachRolePolicy", "sts:AssumeRole"],
        "type": "conjunction",
        "description": "Attach a powerful policy to a role you can assume, then assume that role"
    },
    {
        "id": "put_user_policy",
        "permissions": ["iam:PutUserPolicy"],
        "type": "single",
        "description": "Create or update an inline policy on your own user granting arbitrary permissions"
    },
    {
        "id": "put_group_policy",
        "permissions": ["iam:PutGroupPolicy"],
        "type": "single",
        "description": "Create or update an inline policy on a group you belong to"
    },
    {
        "id": "put_role_policy",
        "permissions": ["iam:PutRolePolicy", "sts:AssumeRole"],
        "type": "conjunction",
        "description": "Create or update an inline policy on a role you can assume, then assume that role"
    },
    {
        "id": "add_user_to_group",
        "permissions": ["iam:AddUserToGroup"],
        "type": "single",
        "description": "Add yourself to a group that already has elevated permissions"
    },
    {
        "id": "update_assume_role_policy",
        "permissions": ["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"],
        "type": "conjunction",
        "description": "Modify a role's trust policy to allow your user to assume it, then assume that role"
    },
    {
        "id": "pass_role_to_lambda_invoke",
        "permissions": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
        "type": "conjunction",
        "description": "Create a Lambda function with a powerful role attached, then invoke it to run code as that role"
    },
    {
        "id": "pass_role_to_lambda_dynamodb",
        "permissions": ["iam:PassRole", "lambda:CreateFunction", "lambda:CreateEventSourceMapping", "dynamodb:PutItem", "dynamodb:CreateTable"],
        "type": "conjunction",
        "description": "Create a Lambda function with a powerful role, trigger it via a DynamoDB stream without needing direct invoke permissions"
    },
    {
        "id": "update_lambda_function_code",
        "permissions": ["lambda:UpdateFunctionCode"],
        "type": "single",
        "description": "Replace the code of an existing Lambda function that has a powerful role attached"
    },
    {
        "id": "pass_role_to_glue",
        "permissions": ["iam:PassRole", "glue:CreateDevEndpoint"],
        "type": "conjunction",
        "description": "Create a Glue development endpoint with a powerful service role, then SSH in to access those credentials"
    },
    {
        "id": "update_glue_endpoint",
        "permissions": ["glue:UpdateDevEndpoint"],
        "type": "single",
        "description": "Replace the SSH public key on an existing Glue endpoint to gain access to its attached role"
    },
    {
        "id": "pass_role_to_cloudformation",
        "permissions": ["iam:PassRole", "cloudformation:CreateStack"],
        "type": "conjunction",
        "description": "Deploy a CloudFormation stack with a powerful service role that provisions admin resources"
    },
    {
        "id": "pass_role_to_datapipeline",
        "permissions": ["iam:PassRole", "datapipeline:CreatePipeline", "datapipeline:PutPipelineDefinition"],
        "type": "conjunction",
        "description": "Create a Data Pipeline with a powerful role and define it to run arbitrary AWS CLI commands"
    },
]


def check_escalation_paths(user_permissions: set) -> list:
    """
    Given a set of permissions a user has, return all primitives they can exploit.
    A primitive is exploitable if the user holds every permission it requires.
    """
    matched = []
    for primitive in ESCALATION_PRIMITIVES:
        required = set(primitive["permissions"])
        if required.issubset(user_permissions):
            matched.append(primitive)
    return matched


# Node and edge type definitions used by graph_builder.py and visualize_graph()
NODE_TYPES = {
    "user":         {"color": "blue",   "description": "IAM user (human or service account)"},
    "group":        {"color": "red",    "description": "IAM group — collection of users sharing policies"},
    "role":         {"color": "green",  "description": "IAM role — assumable identity with its own permissions"},
    "policy":       {"color": "purple", "description": "IAM policy document containing permission statements"},
    "permission":   {"color": "black",  "description": "Individual IAM action (e.g. iam:CreatePolicyVersion)"},
    "admin_target": {"color": "orange", "description": "Synthetic node representing full administrator access"},
}

EDGE_TYPES = {
    "member_of":       {"description": "User belongs to this group"},
    "has_policy":      {"description": "Entity has this policy attached"},
    "has_permission":  {"description": "Entity can perform this action"},
    "can_assume":      {"description": "User can assume this role via sts:AssumeRole"},
    "can_escalate_to": {"description": "Entity can reach admin_target via a known escalation primitive",
                        "inferred": True},
}
