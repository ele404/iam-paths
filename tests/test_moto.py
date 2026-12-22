"""Prova completa con --aws contro l'emulatore moto: boto3 vero, niente AWS vero.
Se moto non e' installato il test viene saltato (pip install -r requirements-dev.txt)."""

import io
import json
import os
import tempfile
import unittest
from unittest import mock

try:
    import boto3
    from moto import mock_aws
except ImportError:                                  # pragma: no cover
    mock_aws = None

from iam_paths.cli import main

ADMIN_DOC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


@unittest.skipIf(mock_aws is None, "moto is not installed")
class MotoTests(unittest.TestCase):
    def setUp(self):
        # credenziali finte: se il mock non funzionasse, AWS vero rifiuterebbe la richiesta
        patcher = mock.patch.dict(os.environ, {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                                               "AWS_DEFAULT_REGION": "us-east-1"})
        patcher.start()
        self.addCleanup(patcher.stop)
        for var in ("AWS_PROFILE", "AWS_SESSION_TOKEN"):
            os.environ.pop(var, None)

    def test_live_collection(self):
        with mock_aws(), tempfile.TemporaryDirectory() as folder:
            iam = boto3.client("iam", region_name="us-east-1")
            admin = iam.create_policy(PolicyName="full-admin", PolicyDocument=json.dumps(ADMIN_DOC))["Policy"]["Arn"]
            iam.create_role(RoleName="deployer", AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                        "Principal": {"Service": "lambda.amazonaws.com"}}]}))
            iam.attach_role_policy(RoleName="deployer", PolicyArn=admin)
            iam.create_user(UserName="dev")
            iam.put_user_policy(UserName="dev", PolicyName="deploy", PolicyDocument=json.dumps({
                "Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
                    {"Effect": "Allow", "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"], "Resource": "*"}]}))
            iam.create_user(UserName="reader")
            iam.put_user_policy(UserName="reader", PolicyName="read", PolicyDocument=json.dumps({
                "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}))

            saved, result = os.path.join(folder, "input.json"), os.path.join(folder, "result.json")
            out = io.StringIO()
            code = main(["--aws", "--save-input", saved, "-o", result], out=out, err=io.StringIO())
            self.assertEqual(code, 1)
            with open(result, encoding="utf-8") as handle:
                data = json.load(handle)
            self.assertEqual([a["principal"] for a in data["admins"]], ["role/deployer"])
            self.assertEqual([(p["principal"], [s["technique"] for s in p["steps"]]) for p in data["paths"]],
                             [("user/dev", ["IP12"])])
            # l'input salvato si analizza anche offline, con lo stesso risultato
            offline = os.path.join(folder, "offline.json")
            main(["--input", saved, "-o", offline], out=io.StringIO(), err=io.StringIO())
            with open(offline, encoding="utf-8") as handle:
                self.assertEqual(json.load(handle)["paths"], data["paths"])

    def test_unknown_profile(self):
        err = io.StringIO()
        with mock_aws():
            code = main(["--aws", "--profile", "does-not-exist-iam-paths"], out=io.StringIO(), err=err)
        self.assertEqual(code, 2)
        self.assertIn("cannot talk to AWS", err.getvalue())


if __name__ == "__main__":
    unittest.main()
