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

The output describes every user, role and policy of the account: who can do what. It contains no passwords or keys, but it is exactly the map an attacker would want. Keep files saved with `--save-input` and the reports out of git (the `.gitignore` of this repository ignores them in the repository folder), and delete them when you are done.
