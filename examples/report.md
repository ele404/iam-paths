# IAM privilege escalation paths

Account 123456789012: 9 users, 6 roles, 1 group. Admins: 3. Can become admin: 8.

## Admins

| Principal | Granted by |
|---|---|
| role/break-glass | managed policy 'AdministratorAccess' |
| role/lambda-deployer | managed policy 'AdministratorAccess' |
| user/alice | managed policy 'AdministratorAccess' |

## Paths to admin

```mermaid
flowchart LR
  n0["role/ci-runner"]
  n1["every permission"]
  n0 -->|IP01| n1
  n2["role/helpdesk"]
  n3["user/dev-bob"]
  n2 -->|IP08| n3
  n4["role/lambda-deployer (admin)"]
  n3 -->|IP12| n4
  n5["user/build-gina"]
  n6["role/break-glass (admin)"]
  n5 -->|IP10| n6
  n7["user/hannah"]
  n7 -->|IP09| n2
  n8["user/intern-carol"]
  n8 -->|IP06| n1
  n9["user/qa-ivan"]
  n9 -->|IP12| n4
  n10["user/support-dan"]
  n11["user/alice (admin)"]
  n10 -->|IP07| n11
```

### role/ci-runner

| # | Technique | To | Needs | Granted by |
|---|---|---|---|---|
| 1 | IP01 inline-policy-on-self | admin | iam:PutRolePolicy | inline policy 'self-update' of role/ci-runner |

### role/helpdesk

| # | Technique | To | Needs | Granted by |
|---|---|---|---|---|
| 1 | IP08 password-of-user | user/dev-bob | iam:CreateLoginProfile | inline policy 'password-resets' of role/helpdesk |
| 2 | IP12 passrole-lambda | role/lambda-deployer | iam:PassRole, lambda:CreateFunction, lambda:InvokeFunction | inline policy 'deploy' of user/dev-bob |

### user/build-gina

| # | Technique | To | Needs | Granted by |
|---|---|---|---|---|
| 1 | IP10 rewrite-trust-policy | role/break-glass | iam:UpdateAssumeRolePolicy | inline policy 'trust-maintenance' of user/build-gina |

### user/dev-bob

| # | Technique | To | Needs | Granted by |
|---|---|---|---|---|
| 1 | IP12 passrole-lambda | role/lambda-deployer | iam:PassRole, lambda:CreateFunction, lambda:InvokeFunction | inline policy 'deploy' of user/dev-bob |

### user/hannah

| # | Technique | To | Needs | Granted by |
|---|---|---|---|---|
| 1 | IP09 assume-role | role/helpdesk | sts:AssumeRole | trust policy of role/helpdesk |
| 2 | IP08 password-of-user | user/dev-bob | iam:CreateLoginProfile | inline policy 'password-resets' of role/helpdesk |
| 3 | IP12 passrole-lambda | role/lambda-deployer | iam:PassRole, lambda:CreateFunction, lambda:InvokeFunction | inline policy 'deploy' of user/dev-bob |

### user/intern-carol

| # | Technique | To | Needs | Granted by |
|---|---|---|---|---|
| 1 | IP06 old-policy-version | admin | iam:SetDefaultPolicyVersion | inline policy 'policy-maintenance' of user/intern-carol |

### user/qa-ivan (depends on policy conditions)

| # | Technique | To | Needs | Granted by |
|---|---|---|---|---|
| 1 | IP12 passrole-lambda | role/lambda-deployer | iam:PassRole, lambda:CreateFunction, lambda:CreateEventSourceMapping | inline policy 'test-functions' of user/qa-ivan |

### user/support-dan

| # | Technique | To | Needs | Granted by |
|---|---|---|---|---|
| 1 | IP07 access-key-of-user | user/alice | iam:CreateAccessKey | inline policy 'helpdesk-keys' of user/support-dan |

## Other findings

| Severity | Principal | Finding |
|---|---|---|
| critical | role/legacy-partner | Role can be assumed by any AWS account. The trust policy allows Principal "\*" with no condition: anyone with an AWS account can use this role. |
| info | role/vendor-readonly | Role trusted by another AWS account. Account 999988887777 can assume this role (with conditions). |

Techniques and fixes: [docs/techniques.md](https://github.com/ele404/iam-paths/blob/main/docs/techniques.md).
