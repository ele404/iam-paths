# How it works

## Input

Everything comes from one API call, `GetAccountAuthorizationDetails`. It returns every user, group and role with their inline policies, attached managed policies, permissions boundaries, trust policies and instance profiles, plus the managed policies with all their versions. Two ways to get it:

```
aws iam get-account-authorization-details > auth.json   # AWS CLI, merges all pages
python -m iam_paths --input auth.json
```

or let the tool call it with boto3 (`--aws`, optionally `--profile`), and `--save-input` to keep the data for later. The only permission needed is in [iam-policy.md](iam-policy.md). Policy documents are accepted as JSON objects (CLI, boto3) or as URL-encoded strings (the raw API).

`AdministratorAccess` is built in, because the CLI output does not always list AWS managed policies. Any other managed policy that is attached but missing from the input is listed as a warning and not counted.

## Policy evaluation

For every question ("can `user/dev` do `iam:PassRole` on `role/deployer`?") the tool collects the user's statements (inline, attached managed policies at their default version, the same for each of its groups) and applies AWS's rules:

1. an explicit `Deny` that matches wins;
2. otherwise an `Allow` that matches is needed;
3. if the principal has a permissions boundary, the boundary must allow the request too.

Matching supports `Action` and `NotAction`, `Resource` and `NotResource`, the `*` and `?` wildcards (actions ignore case, ARNs do not), and policy variables in resources. `${aws:username}` is the user's name, and does not exist for roles, so `user/${aws:username}` matches nothing for a role; any other variable is treated as `*` and marks the result as uncertain.

**Conditions are not evaluated**: offline there is no request to evaluate them against. An `Allow` with a `Condition` counts as allowed but marks the step as conditional; a `Deny` with a `Condition` does not block but also marks it. So no possible path is lost, and every path that depends on a condition (MFA, source IP, `iam:PassedToService`, tags...) says so. When two paths exist, the one without conditions is shown.

For actions that create something (`ec2:RunInstances`, `lambda:CreateFunction`...), only the action matters, not the exact resource: a `Deny` blocks only if it covers every resource.

## Who counts as admin

A principal is admin if twelve sensitive actions across IAM, STS, EC2, S3, Lambda, KMS, Secrets Manager, CloudTrail and Organizations are all allowed on `*` without conditions. `AdministratorAccess` passes; `PowerUserAccess` does not, because it excludes IAM and Organizations; a policy with `"Action": "*"` and a `Deny` on one of those services does not either. Being admin is a starting point, not a finding: the list shows who already holds every permission.

## The graph

Nodes are users and roles. An edge `A -> B` means A can obtain B's permissions (IP07 to IP17); an edge `A -> admin` means A can grant itself everything (IP01 to IP06). For every principal that is not already admin, a breadth-first search finds the shortest path to an admin, first using only unconditional edges, then all of them. Paths are limited to six steps. Each step records the policy that grants the permissions it uses, which is the place to fix.

Groups are not nodes: nobody can "become" a group, but joining one (IP04) or writing its policies (IP03) is a step.

## Not covered

The tool sees IAM, not the whole account. It does not know about:

- **Service and resource control policies** from AWS Organizations, which can deny what IAM allows. A path reported here may be blocked by an SCP.
- **Session policies** and session tags used when roles are assumed.
- **Resource-based policies** other than role trust policies (S3 bucket policies, KMS key policies, Lambda function policies).
- **Existing resources**: a principal that can change the code of an existing Lambda function (`lambda:UpdateFunctionCode`) or connect to an existing instance gets that function's or instance's role. The input does not list Lambda functions or instances.
- **Cross-account paths**: roles in other accounts that a principal here can assume.
- **Limits**: five versions per policy (IP05), two access keys per user (IP07).

So "nobody can become admin" means: not with these techniques and this data.
