import unittest

from iam_paths.policy import evaluate, parse_document, wildcard
from tests.helpers import allow, deny, doc

USER_VARS = {"aws:username": "bob"}


def check(*statements, action="s3:GetObject", resource="arn:aws:s3:::b/k", variables=None, boundary=None):
    return evaluate(parse_document(doc(*statements), "test"), action, resource,
                    variables or {}, parse_document(doc(*boundary), "boundary") if boundary else None)


class WildcardTests(unittest.TestCase):
    def test_wildcards(self):
        self.assertTrue(wildcard("s3:*", "s3:GetObject"))
        self.assertTrue(wildcard("s3:Get?bject", "s3:GetObject"))
        self.assertFalse(wildcard("s3:Get", "s3:GetObject"))
        self.assertTrue(wildcard("iam:*Policy*", "iam:PutUserPolicy"))
        self.assertFalse(wildcard("a.b", "aXb"))                 # il punto non e' un jolly
        self.assertFalse(wildcard("s3:Get?bject", "s3:GetXXObject"))   # ? e' un solo carattere

    def test_actions_ignore_case_resources_do_not(self):
        self.assertTrue(check(allow("S3:getobject")))
        self.assertFalse(check(allow("s3:GetObject", "arn:aws:s3:::B/k")))


class EvaluateTests(unittest.TestCase):
    def test_implicit_deny(self):
        self.assertFalse(check(allow("ec2:*")))

    def test_explicit_deny_wins(self):
        self.assertFalse(check(allow("*"), deny("s3:GetObject")))
        self.assertTrue(check(allow("*"), deny("s3:PutObject")))

    def test_not_action_and_not_resource(self):
        self.assertTrue(check({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}))
        self.assertFalse(check({"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}))
        self.assertFalse(check({"Effect": "Allow", "Action": "*", "NotResource": "arn:aws:s3:::b/*"}))
        self.assertTrue(check({"Effect": "Allow", "Action": "*", "NotResource": "arn:aws:s3:::other/*"}))

    def test_conditional_allow_is_allowed_but_flagged(self):
        d = check(allow("s3:GetObject", Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}))
        self.assertTrue(d)
        self.assertTrue(d.conditional)

    def test_unconditional_allow_preferred(self):
        d = check(allow("s3:GetObject", Condition={"x": {}}), allow("s3:*"))
        self.assertTrue(d)
        self.assertFalse(d.conditional)

    def test_conditional_deny_does_not_block_but_flags(self):
        d = check(allow("*"), deny("s3:*", Condition={"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}))
        self.assertTrue(d)
        self.assertTrue(d.conditional)

    def test_username_variable(self):
        st = allow("iam:CreateAccessKey", "arn:aws:iam::123456789012:user/${aws:username}")
        target = "arn:aws:iam::123456789012:user/bob"
        self.assertTrue(check(st, action="iam:CreateAccessKey", resource=target, variables=USER_VARS))
        self.assertFalse(check(st, action="iam:CreateAccessKey", resource=target,
                               variables={"aws:username": "alice"}))

    def test_unknown_variable_matches_but_is_uncertain(self):
        st = allow("s3:GetObject", "arn:aws:s3:::b/${aws:PrincipalTag/team}/*")
        d = check(st, resource="arn:aws:s3:::b/blue/x")
        self.assertTrue(d)
        self.assertTrue(d.conditional)

    def test_resource_none_means_any_resource(self):
        self.assertTrue(check(allow("ec2:RunInstances", "arn:aws:ec2:*:*:subnet/abc"),
                              action="ec2:RunInstances", resource=None))
        # un Deny limitato a una risorsa non blocca "una risorsa qualsiasi"
        self.assertTrue(check(allow("ec2:*"), deny("ec2:RunInstances", "arn:aws:ec2:*:*:subnet/abc"),
                              action="ec2:RunInstances", resource=None))
        self.assertFalse(check(allow("ec2:*"), deny("ec2:RunInstances"),
                               action="ec2:RunInstances", resource=None))

    def test_boundary_intersects(self):
        self.assertFalse(check(allow("*"), boundary=[allow("ec2:*")]))
        self.assertTrue(check(allow("s3:*"), boundary=[allow("s3:GetObject")]))
        self.assertFalse(check(allow("ec2:*"), boundary=[allow("*")]))   # la boundary non concede

    def test_source_is_reported(self):
        self.assertEqual(check(allow("s3:*")).source, "test")

    def test_malformed_statements_ignored(self):
        statements = parse_document({"Statement": [None, "x", {"Effect": "Maybe", "Action": "*"},
                                                   {"Effect": "Allow"}, {"Effect": "Allow", "Action": "s3:*"}]}, "t")
        self.assertEqual(len(statements), 1)
        self.assertEqual(parse_document("not a dict", "t"), [])
        self.assertEqual(len(parse_document({"Statement": {"Effect": "Allow", "Action": "*"}}, "t")), 1)


if __name__ == "__main__":
    unittest.main()
