"""Costruzione di account finti nel formato di get-account-authorization-details."""

from iam_paths.graph import analyse
from iam_paths.loader import parse

A = "123456789012"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"


def doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action, resource="*", **extra):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def deny(action, resource="*", **extra):
    return {"Effect": "Deny", "Action": action, "Resource": resource, **extra}


def arn(kind, name):
    return f"arn:aws:iam::{A}:{kind}/{name}"


def user(name, *statements, managed=(), groups=(), boundary=None):
    u = {"UserName": name, "Arn": arn("user", name), "GroupList": list(groups),
         "UserPolicyList": [{"PolicyName": "p", "PolicyDocument": doc(*statements)}] if statements else [],
         "AttachedManagedPolicies": [{"PolicyArn": m} for m in managed]}
    if boundary:
        u["PermissionsBoundary"] = {"PermissionsBoundaryArn": boundary}
    return u


def role(name, trust, *statements, managed=(), profile=False, boundary=None):
    r = {"RoleName": name, "Arn": arn("role", name), "AssumeRolePolicyDocument": trust,
         "RolePolicyList": [{"PolicyName": "p", "PolicyDocument": doc(*statements)}] if statements else [],
         "AttachedManagedPolicies": [{"PolicyArn": m} for m in managed],
         "InstanceProfileList": [{"InstanceProfileName": name}] if profile else []}
    if boundary:
        r["PermissionsBoundary"] = {"PermissionsBoundaryArn": boundary}
    return r


def trust(principal, condition=None, action="sts:AssumeRole"):
    st = {"Effect": "Allow", "Principal": principal, "Action": action}
    if condition:
        st["Condition"] = condition
    return doc(st)


def group(name, *statements, managed=()):
    return {"GroupName": name, "Arn": arn("group", name),
            "GroupPolicyList": [{"PolicyName": "g", "PolicyDocument": doc(*statements)}] if statements else [],
            "AttachedManagedPolicies": [{"PolicyArn": m} for m in managed]}


def policy(name, versions, default="v1"):
    """versions: dict id -> documento."""
    return {"PolicyName": name, "Arn": arn("policy", name), "DefaultVersionId": default,
            "PolicyVersionList": [{"VersionId": v, "Document": d, "IsDefaultVersion": v == default}
                                  for v, d in versions.items()]}


def account(users=(), roles=(), groups=(), policies=()):
    return {"UserDetailList": list(users), "RoleDetailList": list(roles),
            "GroupDetailList": list(groups), "Policies": list(policies)}


def run(**kwargs):
    return analyse(parse(account(**kwargs)))


def techniques(analysis, name, kind="user"):
    """Le tecniche del percorso trovato per un principal (lista vuota se nessuno)."""
    return [s.technique for s in analysis.paths.get(arn(kind, name), [])]
