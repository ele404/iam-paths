"""L'account d'esempio del README: risultati attesi esatti. Se una tecnica cambia
comportamento, qui si vede."""

import unittest
from pathlib import Path

from iam_paths.graph import analyse
from iam_paths.loader import load_file
from iam_paths.report import to_json

LAB = Path(__file__).resolve().parent.parent / "examples" / "lab-account.json"


class LabAccountTests(unittest.TestCase):
    def setUp(self):
        self.data = to_json(analyse(load_file(LAB)))

    def test_admins(self):
        self.assertEqual([a["principal"] for a in self.data["admins"]],
                         ["role/break-glass", "role/lambda-deployer", "user/alice"])

    def test_paths(self):
        paths = {p["principal"]: ([s["technique"] for s in p["steps"]], p["conditional"]) for p in self.data["paths"]}
        self.assertEqual(paths, {
            "role/ci-runner": (["IP01"], False),
            "role/helpdesk": (["IP08", "IP12"], False),
            "user/build-gina": (["IP10"], False),
            "user/dev-bob": (["IP12"], False),
            "user/hannah": (["IP09", "IP08", "IP12"], False),
            "user/intern-carol": (["IP06"], False),
            "user/qa-ivan": (["IP12"], True),
            "user/support-dan": (["IP07"], False),
        })

    def test_safe_principals(self):
        # la boundary di ops-frank gli impedisce di darsi permessi; erin legge e basta
        reachable = {p["principal"] for p in self.data["paths"]}
        for name in ("user/ops-frank", "user/auditor-erin", "role/legacy-partner", "role/vendor-readonly"):
            self.assertNotIn(name, reachable)

    def test_trust_findings(self):
        self.assertEqual([(f["severity"], f["principal"]) for f in self.data["findings"]],
                         [("critical", "role/legacy-partner"), ("info", "role/vendor-readonly")])


if __name__ == "__main__":
    unittest.main()
