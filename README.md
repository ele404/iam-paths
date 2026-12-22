# iam-paths

Finds who can become administrator in an AWS account, and shows how, step by step: the IAM privilege escalation paths hidden in users, roles, groups and policies.

A user with only `iam:PassRole` and `lambda:CreateFunction` does not look like an admin. But if some role trusts Lambda and has `AdministratorAccess`, that user can create a function that runs as the role, and then does anything the role can. Permissions combine, across policies and across principals, and the dangerous combinations are hard to see by reading policies one at a time. I wrote this tool to learn how those combinations work while studying for AWS, and to check my own lab accounts.

## What it does

- Reads the IAM configuration of an account: a file exported with the AWS CLI, or directly from AWS with boto3 (one read-only API call).
- Evaluates permissions the way AWS does for these cases: explicit deny, `NotAction` and `NotResource`, wildcards, `${aws:username}`, groups, permissions boundaries, role trust policies.
- Checks 17 escalation techniques: writing policies on itself, old policy versions, joining an admin group, creating access keys or passwords for other users, assuming or rewriting the trust of roles, and passing roles to EC2, Lambda, CloudFormation, Glue, ECS, CodeBuild and SageMaker. Each one is explained, with the fix, in [docs/techniques.md](docs/techniques.md).
- Chains them: finds the shortest path from every user and role to an admin, and names the policy that grants each step.
- Says when a path depends on policy conditions (MFA, `iam:PassedToService`...) that cannot be checked offline.
- Flags roles that any AWS account can assume, and lists roles trusted by other accounts.
- Writes JSON and a Markdown report with a graph of the paths (Mermaid, rendered by GitHub).

## Requirements

- Python 3.9 or newer (CI runs 3.9 and 3.13)
- boto3, only to read from AWS directly (`--aws`)

```
git clone https://github.com/ele404/iam-paths.git
cd iam-paths
pip install -r requirements.txt
```

## Usage

From a file (no AWS access needed on the machine that analyses it):

```
aws iam get-account-authorization-details > auth.json
python -m iam_paths --input auth.json
```

Directly from AWS, saving the data for later:

```
python -m iam_paths --aws --profile lab --save-input auth.json
```

The only permission needed is `iam:GetAccountAuthorizationDetails` ([docs/iam-policy.md](docs/iam-policy.md)).

| Option | Meaning |
|---|---|
| `--input FILE` / `--aws` | where the data comes from (one of the two) |
| `--profile NAME` | AWS CLI profile, with `--aws` |
| `--save-input FILE` | with `--aws`, also save the raw data |
| `--principal NAME` | only show paths for this user or role (repeatable) |
| `-o FILE`, `--markdown FILE` | write JSON, or a Markdown report with a graph |

Exit codes: 0 nobody can become admin, 1 at least one path (or a role open to any AWS account), 2 error.

## Example

[examples/lab-account.json](examples/lab-account.json) is a fictional account with fifteen users and roles, built to contain the classic mistakes: a help-desk policy that can create access keys for anyone, a developer who can pass an admin role to Lambda, an old policy version with `"Action": "*"` that was never deleted, a role open to the whole internet. Output for two of its users:

```
$ python -m iam_paths --input examples/lab-account.json --principal hannah --principal intern-carol
Account 123456789012: 9 users, 6 roles, 1 group.

Admins (3):
  role/break-glass                         managed policy 'AdministratorAccess'
  role/lambda-deployer                     managed policy 'AdministratorAccess'
  user/alice                               managed policy 'AdministratorAccess'

Can become admin (2):
  user/hannah in 3 steps
    1. [IP09] Assumes a role that trusts it -> role/helpdesk
       needs: sts:AssumeRole
       granted by: trust policy of role/helpdesk
    2. [IP08] Sets the console password of another user -> user/dev-bob
       needs: iam:CreateLoginProfile
       granted by: inline policy 'password-resets' of role/helpdesk
    3. [IP12] Creates a Lambda function that runs as the role, and triggers it -> role/lambda-deployer (admin)
       needs: iam:PassRole, lambda:CreateFunction, lambda:InvokeFunction
       granted by: inline policy 'deploy' of user/dev-bob
  user/intern-carol in 1 step
    1. [IP06] Switches a policy attached to it back to an older, broader version -> admin
       Policy: dev-tools, version v1 grants every permission.
       needs: iam:SetDefaultPolicyVersion
       granted by: inline policy 'policy-maintenance' of user/intern-carol

Other findings:
  CRITICAL role/legacy-partner: Role can be assumed by any AWS account. The trust policy allows Principal "*" with no condition: anyone with an AWS account can use this role.
  INFO     role/vendor-readonly: Role trusted by another AWS account. Account 999988887777 can assume this role (with conditions).
```

Hannah has no permissions at all, yet she is three steps from admin. The full report for the account, with the graph, is in [examples/report.md](examples/report.md). The same account also shows what stops escalation: `ops-frank` can write policies on himself, but a permissions boundary caps what any of them can grant, so he is not on the list.

## Tests

```
pip install -r requirements-dev.txt
python -m unittest discover -v
```

The tests cover the policy evaluation rules one by one, every technique with a case that must be found and cases that must not (missing permission, boundary, explicit deny, wrong service), multi-step paths, the expected result for the example account, the reports, and the exit codes. One test builds an account in [moto](https://github.com/getmoto/moto), an AWS emulator, and runs `--aws` against it: real boto3 calls, no real AWS. Running the example account through moto gives the same result as the file, except for permissions boundaries, which moto does not return.

## Layout

```
iam_paths/
  loader.py      reading the CLI/boto3 data into users, roles, groups, policies
  policy.py      policy evaluation (deny, wildcards, variables, conditions, boundaries)
  graph.py       the 17 techniques, admin detection, shortest paths
  report.py      terminal, JSON, Markdown with Mermaid graph
  cli.py         options and exit codes
docs/            techniques, how it works, permissions, responsible use
examples/        the fictional lab account and its reports
tests/
```

## Limitations

- IAM only: service control policies from AWS Organizations, session policies and resource policies other than role trust policies are not considered. A path found here can still be blocked by an SCP.
- Conditions are not evaluated, only reported.
- Existing resources are not in the input: a principal that can update the code of an existing Lambda function gets that function's role, and the tool cannot see it.
- No cross-account paths.
- Every pair of users and roles is checked, so time grows with the square of their number: a few seconds for 800 of them in my tests.

Details in [docs/how-it-works.md](docs/how-it-works.md).

## Responsible use

The tool only reads, but its input and reports are a map of who can take over an account. Use it on accounts you own or administer, or with written permission, keep the data out of git, and do not try the paths on accounts that are not yours. See [docs/responsible-use.md](docs/responsible-use.md). Built for study; the author takes no responsibility for misuse.

## License

MIT, see [LICENSE](LICENSE). Provided as is, without warranty.
