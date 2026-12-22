import json
import os
import tempfile
import unittest
import urllib.parse

from iam_paths.loader import ADMIN_POLICY_ARN, InputError, decode_document, load_file, parse
from tests.helpers import ADMIN, account, allow, arn, doc, role, trust, user


class LoaderTests(unittest.TestCase):
    def test_decode_forms(self):
        d = doc(allow("s3:*"))
        self.assertEqual(decode_document(d), d)
        self.assertEqual(decode_document(json.dumps(d)), d)
        self.assertEqual(decode_document(urllib.parse.quote(json.dumps(d))), d)   # formato dell'API grezza
        self.assertIsNone(decode_document("%%%"))
        self.assertIsNone(decode_document(["x"]))

    def test_basic_parse(self):
        acct = parse(account(users=[user("bob", allow("s3:*"), groups=["devs"])],
                             roles=[role("r", trust({"Service": "lambda.amazonaws.com"}), profile=True)]))
        self.assertEqual(acct.account_id, "123456789012")
        bob = acct.principals[arn("user", "bob")]
        self.assertEqual((bob.kind, bob.name, bob.groups, bob.label), ("user", "bob", ["devs"], "user/bob"))
        r = acct.principals[arn("role", "r")]
        self.assertEqual(r.instance_profiles, ["r"])
        self.assertEqual(r.trust["Statement"][0]["Principal"], {"Service": "lambda.amazonaws.com"})

    def test_administrator_access_always_known(self):
        acct = parse(account(users=[user("a", managed=[ADMIN])]))
        self.assertIn(ADMIN_POLICY_ARN, acct.policies)
        self.assertEqual(acct.warnings, [])

    def test_missing_managed_policy_warns(self):
        acct = parse(account(users=[user("a", managed=["arn:aws:iam::aws:policy/PowerUserAccess"])]))
        self.assertEqual(len(acct.warnings), 1)
        self.assertIn("PowerUserAccess", acct.warnings[0])

    def test_policy_name_from_arn(self):
        # l'emulatore moto non mette PolicyName nell'elenco delle policy
        data = account(users=[user("a", managed=[arn("policy", "tools")])])
        data["Policies"] = [{"Arn": arn("policy", "tools"), "DefaultVersionId": "v1",
                             "PolicyVersionList": [{"VersionId": "v1", "IsDefaultVersion": True,
                                                    "Document": doc(allow("s3:*"))}]}]
        self.assertEqual(parse(data).policies[arn("policy", "tools")].name, "tools")

    def test_not_authorization_details(self):
        for data in [[], {}, {"Users": []}, "x", {"UserDetailList": [], "RoleDetailList": []}]:
            with self.subTest(data=data):
                with self.assertRaises(InputError):
                    parse(data)

    def test_malformed_entries_are_skipped(self):
        data = account(users=[user("ok"), {"UserName": "no-arn"}, "junk", None])
        data["Policies"] = [None, {"no": "arn"}, {"Arn": "arn:aws:iam::123456789012:policy/x",
                                                   "PolicyVersionList": [None, {"VersionId": "v1"}]}]
        acct = parse(data)
        self.assertEqual(list(acct.principals), [arn("user", "ok")])

    def test_load_file_errors(self):
        with self.assertRaises(InputError):
            load_file("/nonexistent/iam-paths.json")
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "bad.json")
            with open(path, "w") as handle:
                handle.write("{not json")
            with self.assertRaises(InputError) as ctx:
                load_file(path)
            self.assertIn("not valid JSON", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
