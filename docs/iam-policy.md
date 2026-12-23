# Permissions needed

With `--aws` the tool makes one read-only call, paginated:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadIamConfiguration",
      "Effect": "Allow",
      "Action": "iam:GetAccountAuthorizationDetails",
      "Resource": "*"
    }
  ]
}
```

The AWS managed policies `SecurityAudit` and `ReadOnlyAccess` include it. The AWS CLI command `aws iam get-account-authorization-details` needs the same permission.

## The data is sensitive

The output describes every user, role and policy of the account: who can do what. It contains no passwords or keys, but it is exactly the map an attacker would want. Keep files saved with `--save-input` and the reports out of git: save them outside this checkout (`--save-input ~/audits/auth.json`) and delete them when you are done. The `.gitignore` of this repository ignores JSON files and `report*.md` in any folder except the fictional ones in `examples/`, as a safety net.
