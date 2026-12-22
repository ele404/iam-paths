import contextlib
import io
import json
import os
import tempfile
import unittest

from iam_paths.cli import main
from tests.helpers import ADMIN, account, allow, arn, role, trust, user

ESCALATION = account(users=[user("alice", managed=[ADMIN]),
                            user("bob", allow("iam:CreateAccessKey", arn("user", "alice"))),
                            user("carol", allow("s3:GetObject"))])
CLEAN = account(users=[user("alice", managed=[ADMIN]), user("carol", allow("s3:GetObject"))])
OPEN_ROLE = account(roles=[role("open", trust({"AWS": "*"}), allow("s3:GetObject"))])


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, data, name="auth.json"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        return path

    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        return main(argv, out=out, err=err), out.getvalue(), err.getvalue()

    def test_escalation_exits_1_and_writes_reports(self):
        js, md = os.path.join(self.tmp, "r.json"), os.path.join(self.tmp, "r.md")
        code, out, _ = self.run_main(["--input", self.write(ESCALATION), "-o", js, "--markdown", md])
        self.assertEqual(code, 1)
        self.assertIn("user/bob in 1 step", out)
        self.assertIn("[IP07]", out)
        with open(js, encoding="utf-8") as handle:
            data = json.load(handle)
        self.assertEqual(data["counts"]["can_become_admin"], 1)
        self.assertEqual(data["paths"][0]["steps"][0]["to"], "user/alice")
        with open(md, encoding="utf-8") as handle:
            report = handle.read()
        self.assertIn("```mermaid", report)
        self.assertIn('-->|IP07|', report)

    def test_clean_account_exits_0(self):
        code, out, _ = self.run_main(["--input", self.write(CLEAN)])
        self.assertEqual(code, 0)
        self.assertIn("nobody", out)

    def test_role_open_to_anyone_exits_1(self):
        code, out, _ = self.run_main(["--input", self.write(OPEN_ROLE)])
        self.assertEqual(code, 1)
        self.assertIn("CRITICAL", out)

    def test_principal_filter(self):
        path = self.write(ESCALATION)
        code, out, _ = self.run_main(["--input", path, "--principal", "carol"])
        self.assertEqual(code, 0)
        self.assertNotIn("user/bob in", out)
        code, out, _ = self.run_main(["--input", path, "--principal", arn("user", "bob")])
        self.assertEqual(code, 1)
        code, _, err = self.run_main(["--input", path, "--principal", "nobody-here"])
        self.assertEqual(code, 2)
        self.assertIn("nobody-here", err)

    def test_input_errors_exit_2(self):
        self.assertEqual(self.run_main(["--input", "/nonexistent/x.json"])[0], 2)
        self.assertEqual(self.run_main(["--input", self.write({"Users": []})])[0], 2)

    def test_options_that_need_aws(self):
        code, _, err = self.run_main(["--input", self.write(CLEAN), "--profile", "x"])
        self.assertEqual(code, 2)
        self.assertIn("--aws", err)

    def test_source_is_required(self):
        with self.assertRaises(SystemExit) as ctx, contextlib.redirect_stderr(io.StringIO()):
            main([], out=io.StringIO(), err=io.StringIO())
        self.assertEqual(ctx.exception.code, 2)

    def test_unwritable_report(self):
        code, _, err = self.run_main(["--input", self.write(CLEAN), "-o", os.path.join(self.tmp, "no", "r.json")])
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)

    def test_hostile_names_are_neutralised(self):
        data = account(users=[user("alice", managed=[ADMIN]),
                              user("evil\x1b[2J", allow("iam:CreateAccessKey", arn("user", "alice")))])
        data["UserDetailList"][1]["Arn"] = arn("user", "evil-x")
        md = os.path.join(self.tmp, "r.md")
        code, out, _ = self.run_main(["--input", self.write(data), "--markdown", md])
        self.assertEqual(code, 1)
        self.assertNotIn("\x1b", out)
        self.assertIn("\\x1b", out)
        with open(md, encoding="utf-8") as handle:
            self.assertNotIn("\x1b", handle.read())

    def test_version(self):
        printed = io.StringIO()
        with self.assertRaises(SystemExit) as ctx, contextlib.redirect_stdout(printed):
            main(["--version"], out=io.StringIO(), err=io.StringIO())
        self.assertEqual(ctx.exception.code, 0)
        self.assertRegex(printed.getvalue(), r"^iam-paths \d+\.\d+\.\d+")


if __name__ == "__main__":
    unittest.main()
