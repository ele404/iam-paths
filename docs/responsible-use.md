# Responsible use

iam-paths only reads: one IAM API call, or a file you already have. It never creates keys, changes policies or assumes roles. The techniques are described so they can be fixed, and the tool does not carry them out.

- **Run it on accounts you own or administer**, or as part of an assessment you were asked to do in writing.
- **The input and the reports are sensitive**: they are a map of who can take over the account. Do not commit them, share them or leave them in shared folders.
- **Do not try the paths on accounts that are not yours.** Creating an access key for another user to "verify" a path is a real change, and it is logged.

I built this tool to learn how IAM permissions combine and to check my own lab accounts. The author takes no responsibility for misuse.
