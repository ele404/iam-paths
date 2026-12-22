import io
import unittest

from iam_paths.report import md_escape, mermaid_label, print_summary, term_safe, to_json, to_markdown
from tests.helpers import ADMIN, allow, arn, run, user


class ReportTests(unittest.TestCase):
    def data(self, name="bob"):
        analysis = run(users=[user("alice", managed=[ADMIN]),
                              user(name, allow("iam:CreateAccessKey", arn("user", "alice")))])
        return to_json(analysis)

    def test_json_shape(self):
        data = self.data()
        self.assertEqual(data["account"], "123456789012")
        self.assertEqual(data["counts"], {"users": 2, "roles": 0, "groups": 0, "admins": 1, "can_become_admin": 1})
        step = data["paths"][0]["steps"][0]
        self.assertEqual((step["technique"], step["from"], step["to"], step["to_is_admin"]),
                         ("IP07", "user/bob", "user/alice", True))
        self.assertEqual(step["granted_by"], ["inline policy 'p' of user/bob"])

    def test_markdown_tables_and_graph(self):
        md = to_markdown(self.data())
        self.assertIn('n0["user/bob"]', md)
        self.assertIn('n1["user/alice (admin)"]', md)
        self.assertIn("n0 -->|IP07| n1", md)
        self.assertIn("| 1 | IP07 access-key-of-user |", md.replace("\\-", "-"))

    def test_mermaid_and_markdown_escaping(self):
        self.assertEqual(mermaid_label('a"]; click x'), "a___ click x")
        self.assertEqual(md_escape("x|y [z](http://e)"), "x\\|y \\[z\\](http://e)")
        self.assertEqual(term_safe("a\x1bb"), "a\\x1bb")

    def test_summary_text(self):
        out = io.StringIO()
        print_summary(self.data(), out)
        text = out.getvalue()
        self.assertIn("Account 123456789012: 2 users, 0 roles, 0 groups.", text)
        self.assertIn("user/bob in 1 step", text)
        self.assertIn("granted by: inline policy 'p' of user/bob", text)


if __name__ == "__main__":
    unittest.main()
