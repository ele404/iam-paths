import unittest

from tests.helpers import (ADMIN, A, allow, arn, deny, doc, group, policy, role, run, techniques,
                           trust, user)

ADMIN_USER = user("alice", managed=[ADMIN])
LAMBDA = {"Service": "lambda.amazonaws.com"}


class AdminTests(unittest.TestCase):
    def test_admin_detection(self):
        result = run(users=[ADMIN_USER, user("star", allow("*")),
                            user("almost", allow("*"), deny("organizations:*")),
                            user("power", {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*"],
                                           "Resource": "*"}),
                            user("cond", allow("*", Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}))])
        self.assertEqual({a.rsplit("/", 1)[1] for a in result.admins}, {"alice", "star"})

    def test_admin_through_group(self):
        result = run(users=[user("g", groups=["admins"])], groups=[group("admins", managed=[ADMIN])])
        self.assertIn(arn("user", "g"), result.admins)


class SelfEscalationTests(unittest.TestCase):
    def test_ip01_inline_policy_on_self(self):
        r = run(users=[user("u", allow("iam:PutUserPolicy", arn("user", "${aws:username}")))])
        self.assertEqual(techniques(r, "u"), ["IP01"])

    def test_ip01_on_other_user_is_not_self(self):
        r = run(users=[user("u", allow("iam:PutUserPolicy", arn("user", "someone-else")))])
        self.assertEqual(techniques(r, "u"), [])

    def test_ip01_role(self):
        r = run(roles=[role("r", trust(LAMBDA), allow("iam:PutRolePolicy", arn("role", "r")))])
        self.assertEqual(techniques(r, "r", "role"), ["IP01"])

    def test_ip02_attach_to_self(self):
        r = run(users=[user("u", allow("iam:AttachUserPolicy", arn("user", "u")))])
        self.assertEqual(techniques(r, "u"), ["IP02"])

    def test_ip03_own_group(self):
        r = run(users=[user("u", allow("iam:AttachGroupPolicy", arn("group", "devs")), groups=["devs"])],
                groups=[group("devs", allow("s3:GetObject"))])
        self.assertEqual(techniques(r, "u"), ["IP03"])

    def test_ip03_not_a_member(self):
        r = run(users=[user("u", allow("iam:PutGroupPolicy", arn("group", "devs")))],
                groups=[group("devs", allow("s3:GetObject"))])
        self.assertEqual(techniques(r, "u"), [])

    def test_ip04_join_admin_group(self):
        r = run(users=[user("u", allow("iam:AddUserToGroup", arn("group", "*")))],
                groups=[group("admins", managed=[ADMIN]), group("readers", allow("s3:Get*"))])
        path = r.paths[arn("user", "u")]
        self.assertEqual([s.technique for s in path], ["IP04"])
        self.assertIn("admins", path[0].detail)

    def test_ip04_only_admin_groups(self):
        r = run(users=[user("u", allow("iam:AddUserToGroup", arn("group", "*")))],
                groups=[group("readers", allow("s3:Get*"))])
        self.assertEqual(techniques(r, "u"), [])

    def test_ip05_new_policy_version(self):
        r = run(users=[user("u", allow("iam:CreatePolicyVersion", arn("policy", "tools")),
                            managed=[arn("policy", "tools")])],
                policies=[policy("tools", {"v1": doc(allow("s3:GetObject"))})])
        self.assertEqual(techniques(r, "u"), ["IP05"])

    def test_ip05_not_on_aws_managed_or_unattached(self):
        r = run(users=[user("u", allow("iam:CreatePolicyVersion"),
                            managed=["arn:aws:iam::aws:policy/ReadOnlyAccess"])],
                policies=[policy("unrelated", {"v1": doc(allow("s3:GetObject"))}),
                          {"Arn": "arn:aws:iam::aws:policy/ReadOnlyAccess", "DefaultVersionId": "v1",
                           "PolicyVersionList": [{"VersionId": "v1", "IsDefaultVersion": True,
                                                  "Document": doc(allow("s3:Get*"))}]}])
        self.assertEqual(techniques(r, "u"), [])

    def test_ip06_older_version(self):
        tools = policy("tools", {"v1": doc(allow("*")), "v2": doc(allow("s3:GetObject"))}, default="v2")
        r = run(users=[user("u", allow("iam:SetDefaultPolicyVersion", arn("policy", "tools")),
                            managed=[arn("policy", "tools")])], policies=[tools])
        self.assertEqual(techniques(r, "u"), ["IP06"])
        harmless = policy("tools", {"v1": doc(allow("s3:*")), "v2": doc(allow("s3:GetObject"))}, default="v2")
        r = run(users=[user("u", allow("iam:SetDefaultPolicyVersion", arn("policy", "tools")),
                            managed=[arn("policy", "tools")])], policies=[harmless])
        self.assertEqual(techniques(r, "u"), [])


class BoundaryTests(unittest.TestCase):
    BOUNDARY = policy("limit", {"v1": doc(allow(["ec2:*", "s3:*", "iam:PutUserPolicy",
                                                 "iam:DeleteUserPermissionsBoundary"]))})

    def test_boundary_blocks_self_escalation(self):
        r = run(users=[user("u", allow("iam:PutUserPolicy", arn("user", "u")),
                            boundary=arn("policy", "limit"))], policies=[self.BOUNDARY])
        self.assertEqual(techniques(r, "u"), [])

    def test_boundary_that_can_be_removed(self):
        r = run(users=[user("u", allow(["iam:PutUserPolicy", "iam:DeleteUserPermissionsBoundary"],
                                       arn("user", "u")), boundary=arn("policy", "limit"))],
                policies=[self.BOUNDARY])
        path = r.paths[arn("user", "u")]
        self.assertEqual(path[0].technique, "IP01")
        self.assertIn("iam:DeleteUserPermissionsBoundary", path[0].actions)

    def test_boundary_blocks_lateral_permissions_too(self):
        r = run(users=[ADMIN_USER, user("u", allow("iam:CreateAccessKey", arn("user", "*")),
                                        boundary=arn("policy", "limit"))], policies=[self.BOUNDARY])
        self.assertEqual(techniques(r, "u"), [])

    def test_unknown_boundary_allows_nothing(self):
        r = run(users=[ADMIN_USER, user("u", allow("iam:CreateAccessKey", arn("user", "*")),
                                        boundary=arn("policy", "missing"))])
        self.assertEqual(techniques(r, "u"), [])


class LateralTests(unittest.TestCase):
    def test_ip07_access_key(self):
        r = run(users=[ADMIN_USER, user("u", allow("iam:CreateAccessKey", arn("user", "alice")))])
        self.assertEqual(techniques(r, "u"), ["IP07"])

    def test_ip08_login_profile(self):
        for action in ("iam:CreateLoginProfile", "iam:UpdateLoginProfile"):
            with self.subTest(action=action):
                r = run(users=[ADMIN_USER, user("u", allow(action, arn("user", "alice")))])
                self.assertEqual(techniques(r, "u"), ["IP08"])

    def test_ip09_trust_names_principal(self):
        r = run(users=[user("u")], roles=[role("boss", trust({"AWS": arn("user", "u")}), managed=[ADMIN])])
        self.assertEqual(techniques(r, "u"), ["IP09"])

    def test_ip09_trust_names_account_needs_identity_permission(self):
        boss = role("boss", trust({"AWS": f"arn:aws:iam::{A}:root"}), managed=[ADMIN])
        self.assertEqual(techniques(run(users=[user("u")], roles=[boss]), "u"), [])
        r = run(users=[user("u", allow("sts:AssumeRole", arn("role", "boss")))], roles=[boss])
        self.assertEqual(techniques(r, "u"), ["IP09"])
        bare = role("boss", trust({"AWS": A}), managed=[ADMIN])
        r = run(users=[user("u", allow("sts:AssumeRole"))], roles=[bare])
        self.assertEqual(techniques(r, "u"), ["IP09"])

    def test_ip09_boundary_must_allow_assume_role(self):
        boss = role("boss", trust({"AWS": arn("user", "u")}), managed=[ADMIN])
        limit = policy("limit", {"v1": doc(allow("s3:*"))})
        r = run(users=[user("u", boundary=arn("policy", "limit"))], roles=[boss], policies=[limit])
        self.assertEqual(techniques(r, "u"), [])
        open_limit = policy("limit", {"v1": doc(allow(["s3:*", "sts:AssumeRole"]))})
        r = run(users=[user("u", boundary=arn("policy", "limit"))], roles=[boss], policies=[open_limit])
        self.assertEqual(techniques(r, "u"), ["IP09"])

    def test_ip09_identity_deny_blocks(self):
        r = run(users=[user("u", deny("sts:AssumeRole"))],
                roles=[role("boss", trust({"AWS": arn("user", "u")}), managed=[ADMIN])])
        self.assertEqual(techniques(r, "u"), [])

    def test_ip09_conditional_trust(self):
        r = run(users=[user("u")], roles=[role("boss", trust({"AWS": arn("user", "u")},
                                                             {"Bool": {"aws:MultiFactorAuthPresent": "true"}}),
                                               managed=[ADMIN])])
        self.assertTrue(r.paths[arn("user", "u")][0].conditional)

    def test_ip10_rewrite_trust(self):
        r = run(users=[user("u", allow("iam:UpdateAssumeRolePolicy", arn("role", "boss")))],
                roles=[role("boss", trust(LAMBDA), managed=[ADMIN])])
        self.assertIn("IP10", techniques(r, "u"))

    def test_passrole_techniques(self):
        cases = {
            "ec2.amazonaws.com": ("IP11", ["ec2:RunInstances"]),
            "lambda.amazonaws.com": ("IP12", ["lambda:CreateFunction", "lambda:InvokeFunction"]),
            "cloudformation.amazonaws.com": ("IP13", ["cloudformation:CreateStack"]),
            "glue.amazonaws.com": ("IP14", ["glue:CreateDevEndpoint"]),
            "ecs-tasks.amazonaws.com": ("IP15", ["ecs:RegisterTaskDefinition", "ecs:RunTask"]),
            "codebuild.amazonaws.com": ("IP16", ["codebuild:CreateProject", "codebuild:StartBuild"]),
            "sagemaker.amazonaws.com": ("IP17", ["sagemaker:CreateNotebookInstance",
                                                 "sagemaker:CreatePresignedNotebookInstanceUrl"]),
        }
        for service, (technique, actions) in cases.items():
            with self.subTest(service=service):
                boss = role("boss", trust({"Service": service}), managed=[ADMIN], profile=True)
                ok = run(users=[user("u", allow("iam:PassRole", arn("role", "boss")), allow(actions))], roles=[boss])
                self.assertEqual(techniques(ok, "u"), [technique])
                # senza iam:PassRole, o senza una delle azioni del servizio, niente
                no_pass = run(users=[user("u", allow(actions))], roles=[boss])
                self.assertEqual(techniques(no_pass, "u"), [])
                if len(actions) > 1:
                    partial = run(users=[user("u", allow("iam:PassRole"), allow(actions[:1]))], roles=[boss])
                    self.assertEqual(techniques(partial, "u"), [])

    def test_passrole_to_service_without_technique(self):
        boss = role("boss", trust({"Service": "states.amazonaws.com"}), managed=[ADMIN])
        r = run(users=[user("u", allow("*", Condition={"x": {}}), allow("iam:PassRole"))], roles=[boss])
        self.assertEqual([s.technique for s in r.edges[arn("user", "u")] if s.target == arn("role", "boss")
                          and s.technique in {f"IP{n}" for n in range(11, 18)}], [])

    def test_username_variable_does_not_apply_to_roles(self):
        # un ruolo che si chiama come un utente non diventa quell'utente
        r = run(users=[user("alice", managed=[ADMIN])],
                roles=[role("alice", trust(LAMBDA), allow("iam:CreateAccessKey", arn("user", "${aws:username}")))])
        self.assertEqual(techniques(r, "alice", "role"), [])

    def test_passrole_to_role_trusting_other_service(self):
        boss = role("boss", trust(LAMBDA), managed=[ADMIN])
        r = run(users=[user("u", allow("iam:PassRole"), allow("ec2:RunInstances"))], roles=[boss])
        self.assertEqual(techniques(r, "u"), [])

    def test_ec2_without_instance_profile(self):
        boss = role("boss", trust({"Service": "ec2.amazonaws.com"}), managed=[ADMIN])
        r = run(users=[user("u", allow("iam:PassRole"), allow("ec2:RunInstances"))], roles=[boss])
        self.assertEqual(techniques(r, "u"), [])
        r = run(users=[user("u", allow("iam:PassRole"), allow(["ec2:RunInstances", "iam:CreateInstanceProfile",
                                                                "iam:AddRoleToInstanceProfile"]))], roles=[boss])
        self.assertEqual(techniques(r, "u"), ["IP11"])

    def test_passed_to_service_condition_is_conditional(self):
        boss = role("boss", trust(LAMBDA), managed=[ADMIN])
        r = run(users=[user("u", allow("iam:PassRole", Condition={"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}),
                            allow(["lambda:CreateFunction", "lambda:InvokeFunction"]))], roles=[boss])
        path = r.paths[arn("user", "u")]
        self.assertTrue(path[0].conditional)


class PathTests(unittest.TestCase):
    def test_multi_step_shortest_path(self):
        r = run(users=[ADMIN_USER, user("start"),
                       user("middle", allow("iam:CreateAccessKey", arn("user", "alice")))],
                roles=[role("hop", trust({"AWS": arn("user", "start")}),
                            allow("iam:CreateLoginProfile", arn("user", "middle")))])
        self.assertEqual(techniques(r, "start"), ["IP09", "IP08", "IP07"])
        self.assertEqual(techniques(r, "hop", "role"), ["IP08", "IP07"])

    def test_unconditional_path_preferred(self):
        r = run(users=[ADMIN_USER, user("u", allow("iam:CreateAccessKey", arn("user", "alice"), Condition={"x": {}}),
                                        allow("iam:PutUserPolicy", arn("user", "u")))])
        path = r.paths[arn("user", "u")]
        self.assertEqual([s.technique for s in path], ["IP01"])
        self.assertFalse(path[0].conditional)

    def test_longer_unconditional_path_beats_shorter_conditional(self):
        r = run(users=[ADMIN_USER,
                       user("u", allow("iam:PutUserPolicy", arn("user", "u"), Condition={"Bool": {"x": "true"}}))],
                roles=[role("hop", trust({"AWS": arn("user", "u")}), allow("iam:CreateAccessKey", arn("user", "alice")))])
        path = r.paths[arn("user", "u")]
        self.assertEqual([s.technique for s in path], ["IP09", "IP07"])
        self.assertFalse(any(s.conditional for s in path))

    def test_cycles_terminate(self):
        r = run(users=[user("a", allow("iam:CreateAccessKey", arn("user", "b"))),
                       user("b", allow("iam:CreateAccessKey", arn("user", "a")))])
        self.assertEqual(r.paths, {})

    def test_admins_have_no_path(self):
        r = run(users=[ADMIN_USER])
        self.assertEqual(r.paths, {})
        self.assertIn(arn("user", "alice"), r.admins)


class TrustFindingTests(unittest.TestCase):
    def findings(self, trust_doc):
        return [(f["severity"], f["title"]) for f in run(roles=[role("r", trust_doc)]).findings]

    def test_anyone(self):
        self.assertEqual(self.findings(trust({"AWS": "*"})), [("critical", "Role can be assumed by any AWS account")])
        self.assertEqual(self.findings(trust("*")), [("critical", "Role can be assumed by any AWS account")])
        self.assertEqual(self.findings(trust({"AWS": "*"}, {"StringEquals": {"aws:PrincipalOrgID": "o-x"}}))[0][0], "medium")

    def test_other_account(self):
        self.assertEqual(self.findings(trust({"AWS": "arn:aws:iam::999988887777:root"})),
                         [("info", "Role trusted by another AWS account")])
        self.assertEqual(self.findings(trust({"AWS": "999988887777"}))[0][0], "info")

    def test_same_account_and_services_are_fine(self):
        self.assertEqual(self.findings(trust({"AWS": f"arn:aws:iam::{A}:root"})), [])
        self.assertEqual(self.findings(trust(LAMBDA)), [])


class RobustnessTests(unittest.TestCase):
    def test_odd_documents(self):
        roles = [role("r1", "not a dict"), role("r2", {"Statement": "x"}), role("r3", {"Statement": [{"Effect": "Allow"}]}),
                 role("r4", doc({"Effect": "Allow", "Principal": {"AWS": 5}, "Action": "sts:AssumeRole"}))]
        run(users=[user("u", allow("iam:PassRole"))], roles=roles)


if __name__ == "__main__":
    unittest.main()
