# Techniques

Each technique is one way for a user or role to gain more permissions than it was given. Most come from Rhino Security Labs' research on AWS privilege escalation, and they are the same ones checked by tools like PMapper and Cloudsplaining. The IDs appear in every report.

**Admin** below means: allowed to do everything on everything, with no condition. The tool checks it with a set of sensitive actions across services (see [how-it-works.md](how-it-works.md#who-counts-as-admin)).

| ID | Name | Permissions needed | Gets |
|---|---|---|---|
| IP01 | inline-policy-on-self | `iam:PutUserPolicy` / `iam:PutRolePolicy` on itself | admin |
| IP02 | attach-policy-to-self | `iam:AttachUserPolicy` / `iam:AttachRolePolicy` on itself | admin |
| IP03 | policy-on-own-group | `iam:PutGroupPolicy` or `iam:AttachGroupPolicy` on a group it is in | admin |
| IP04 | join-admin-group | `iam:AddUserToGroup` on an admin group | admin |
| IP05 | new-policy-version | `iam:CreatePolicyVersion` on a customer managed policy attached to it | admin |
| IP06 | old-policy-version | `iam:SetDefaultPolicyVersion` on an attached policy that has a broader old version | admin |
| IP07 | access-key-of-user | `iam:CreateAccessKey` on another user | that user |
| IP08 | password-of-user | `iam:CreateLoginProfile` or `iam:UpdateLoginProfile` on another user | that user |
| IP09 | assume-role | a role whose trust policy allows it | that role |
| IP10 | rewrite-trust-policy | `iam:UpdateAssumeRolePolicy` on a role | that role |
| IP11 | passrole-ec2 | `iam:PassRole` + `ec2:RunInstances` | the role |
| IP12 | passrole-lambda | `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction` (or `lambda:CreateEventSourceMapping`) | the role |
| IP13 | passrole-cloudformation | `iam:PassRole` + `cloudformation:CreateStack` | the role |
| IP14 | passrole-glue | `iam:PassRole` + `glue:CreateJob` + `glue:StartJobRun` (or `glue:CreateDevEndpoint`) | the role |
| IP15 | passrole-ecs | `iam:PassRole` + `ecs:RegisterTaskDefinition` + `ecs:RunTask` | the role |
| IP16 | passrole-codebuild | `iam:PassRole` + `codebuild:CreateProject` + `codebuild:StartBuild` | the role |
| IP17 | passrole-sagemaker | `iam:PassRole` + `sagemaker:CreateNotebookInstance` + `sagemaker:CreatePresignedNotebookInstanceUrl` | the role |

Steps chain: a user who can assume role A, where role A can reset the password of user B, where user B can pass an admin role to Lambda, is reported as a three-step path.

---

## Writing its own permissions (IP01 to IP06)

These need no other principal. A user who can write policies on itself is an admin that has not noticed yet.

- **IP01, IP02:** `PutUserPolicy` writes any inline policy, `AttachUserPolicy` attaches any managed policy, including AWS's own `AdministratorAccess`. Often granted by accident with `iam:*Policy*` or with a self-service statement on `user/${aws:username}`.
- **IP03:** the same, through a group the user belongs to.
- **IP04:** `AddUserToGroup` on `*` lets a user join any group, including the administrators.
- **IP05:** a customer managed policy can have up to five versions. With `CreatePolicyVersion` the principal publishes a new version with `"Action": "*"` and makes it the default in the same call (`--set-as-default`), without needing `SetDefaultPolicyVersion`. If five versions already exist it also needs `iam:DeletePolicyVersion`; the tool does not check the count.
- **IP06:** old versions stay stored. If one of them was broader (a first draft with `*`, never deleted), `SetDefaultPolicyVersion` brings it back. The tool reads every version of the attached policies and reports this only if an old version really grants everything. This is the CloudGoat scenario "iam_privesc_by_rollback".

**Permissions boundaries stop all six.** A boundary caps what a principal can do whatever its policies say, so writing a new policy does not help, unless the principal can also remove or replace its own boundary (`iam:DeleteUserPermissionsBoundary`, `iam:PutUserPermissionsBoundary`, and the role versions). The tool checks that, and then shows the boundary removal as part of the step.

**Fix:** never grant `iam:Put*Policy`, `iam:Attach*Policy`, `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion` or `iam:AddUserToGroup` to principals that are not meant to be admins. Delete old policy versions you no longer use. If people need to manage their own access, give them a permissions boundary and deny changing it.

## Becoming another user (IP07, IP08)

- **IP07:** an access key is a username and password for the API. Whoever creates one for Alice acts as Alice. Help-desk policies like `iam:CreateAccessKey` on `user/*` are the usual cause.
- **IP08:** creating or resetting someone's console password does the same through the web console.

**Fix:** limit these actions to `user/${aws:username}`, so people can manage only their own credentials.

## Roles (IP09, IP10)

- **IP09:** a role's trust policy says who can assume it. If it names a user or role directly, that is enough in the same account: no `sts:AssumeRole` permission is needed in the user's own policies. If it names the account (`arn:aws:iam::123456789012:root`), the user also needs `sts:AssumeRole` on the role. In both cases a permissions boundary on the user must allow `sts:AssumeRole`. Conditions in the trust policy (MFA, external ID, source IP) make the step "conditional".
- **IP10:** `UpdateAssumeRolePolicy` rewrites the trust policy itself: the principal adds its own ARN and then assumes the role.

**Fix:** trust specific principals, require MFA for human roles, and treat `iam:UpdateAssumeRolePolicy` as an admin permission.

## Passing a role to a service (IP11 to IP17)

`iam:PassRole` lets a principal hand a role to an AWS service. If the principal can also create something in that service (an EC2 instance, a Lambda function, a CloudFormation stack...), the code it writes runs with the role's permissions:

```json
{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
{"Effect": "Allow", "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"], "Resource": "*"}
```

With these two statements a developer creates a function that runs as any role trusting `lambda.amazonaws.com`, including an admin one, and the function can do whatever the role can. For EC2 the role must be in an instance profile; without one, the principal also needs `iam:CreateInstanceProfile` and `iam:AddRoleToInstanceProfile`. The tool only reports a technique when the role's trust policy accepts that service, since a role that trusts only Lambda cannot be passed to EC2.

**Fix:** never `iam:PassRole` on `*`. List the roles that can be passed and add the condition `iam:PassedToService`; the tool then marks the step "conditional" so you can check the condition says what you meant.

## Other findings

- **Role can be assumed by any AWS account** (critical): a trust policy with `"Principal": {"AWS": "*"}` and no condition lets anyone with an AWS account use the role. With a condition it is reported as medium, to check.
- **Role trusted by another AWS account** (info): a list of cross-account trust, to compare with the vendors and accounts you expect.
