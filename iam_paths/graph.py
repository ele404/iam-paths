"""Le tecniche di scalata, il grafo e i percorsi verso l'amministratore.

Il grafo ha come nodi utenti e ruoli. Un arco A -> B vuol dire "A puo' ottenere i permessi
di B" (crea una chiave di B, assume B, avvia un servizio che lavora come B...). Un arco
A -> ADMIN vuol dire "A puo' darsi da solo tutti i permessi" (scrive una policy su se
stesso, entra in un gruppo di amministratori...). Da ogni principal che non e' gia'
amministratore si cerca il percorso piu' breve verso un amministratore.

Le tecniche sono quelle documentate da Rhino Security Labs e usate da strumenti come
PMapper e Cloudsplaining; docs/techniques.md spiega ognuna, con la correzione.
"""

from collections import deque
from dataclasses import dataclass, field

from .policy import Decision, evaluate

ADMIN = "ADMIN"

# "Amministratore" = puo' fare tutto su tutto. Lo verifico con azioni delicate di servizi
# diversi, tutte senza condizioni: chi le ha tutte non ha limiti che contino.
PROBES = ["iam:AttachRolePolicy", "iam:PutUserPolicy", "iam:CreateAccessKey", "sts:AssumeRole",
          "ec2:RunInstances", "s3:GetObject", "s3:PutBucketPolicy", "lambda:CreateFunction",
          "kms:Decrypt", "secretsmanager:GetSecretValue", "cloudtrail:StopLogging",
          "organizations:LeaveOrganization"]

TECHNIQUES = {
    "IP01": ("inline-policy-on-self", "Writes an inline policy with every permission on itself"),
    "IP02": ("attach-policy-to-self", "Attaches AdministratorAccess to itself"),
    "IP03": ("policy-on-own-group", "Writes or attaches an admin policy on a group it belongs to"),
    "IP04": ("join-admin-group", "Adds itself to a group whose policies make it an admin"),
    "IP05": ("new-policy-version", "Publishes a new default version of a policy attached to it"),
    "IP06": ("old-policy-version", "Switches a policy attached to it back to an older, broader version"),
    "IP07": ("access-key-of-user", "Creates an access key for another user and acts as that user"),
    "IP08": ("password-of-user", "Sets the console password of another user"),
    "IP09": ("assume-role", "Assumes a role that trusts it"),
    "IP10": ("rewrite-trust-policy", "Rewrites a role's trust policy to trust itself, then assumes it"),
    "IP11": ("passrole-ec2", "Starts an EC2 instance with the role and reads its credentials"),
    "IP12": ("passrole-lambda", "Creates a Lambda function that runs as the role, and triggers it"),
    "IP13": ("passrole-cloudformation", "Creates a CloudFormation stack that runs as the role"),
    "IP14": ("passrole-glue", "Creates a Glue job or dev endpoint that runs as the role"),
    "IP15": ("passrole-ecs", "Runs an ECS task with the role"),
    "IP16": ("passrole-codebuild", "Creates and starts a CodeBuild project that runs as the role"),
    "IP17": ("passrole-sagemaker", "Opens a SageMaker notebook that runs as the role"),
}

# servizio che il ruolo deve accettare -> (tecnica, combinazioni di azioni: ne basta una)
PASSROLE = {
    "ec2.amazonaws.com": ("IP11", [["ec2:RunInstances"]]),
    "lambda.amazonaws.com": ("IP12", [["lambda:CreateFunction", "lambda:InvokeFunction"],
                                      ["lambda:CreateFunction", "lambda:CreateEventSourceMapping"]]),
    "cloudformation.amazonaws.com": ("IP13", [["cloudformation:CreateStack"]]),
    "glue.amazonaws.com": ("IP14", [["glue:CreateJob", "glue:StartJobRun"], ["glue:CreateDevEndpoint"]]),
    "ecs-tasks.amazonaws.com": ("IP15", [["ecs:RegisterTaskDefinition", "ecs:RunTask"]]),
    "codebuild.amazonaws.com": ("IP16", [["codebuild:CreateProject", "codebuild:StartBuild"]]),
    "sagemaker.amazonaws.com": ("IP17", [["sagemaker:CreateNotebookInstance",
                                          "sagemaker:CreatePresignedNotebookInstanceUrl"]]),
}


@dataclass
class Step:
    technique: str
    source: str                 # ARN di chi agisce
    target: str                 # ARN del principal ottenuto, o ADMIN
    actions: list
    resource: str
    conditional: bool
    granted_by: list            # policy che concedono le azioni
    detail: str = ""


@dataclass
class Analysis:
    account: object
    admins: dict = field(default_factory=dict)      # ARN -> policy che lo rende admin
    edges: dict = field(default_factory=dict)       # ARN -> [Step]
    paths: dict = field(default_factory=dict)       # ARN -> [Step]
    findings: list = field(default_factory=list)    # altri problemi (trust troppo aperte...)


class Checker:
    """Valuta i permessi di un principal, con cache degli statement."""

    def __init__(self, account):
        self.account = account
        self._cache = {}

    def _policies(self, principal):
        if principal.arn not in self._cache:
            self._cache[principal.arn] = (self.account.statements(principal),
                                          self.account.boundary(principal))
        return self._cache[principal.arn]

    def can(self, principal, action, resource=None, use_boundary=True):
        statements, boundary = self._policies(principal)
        return evaluate(statements, action, resource, principal.variables(),
                        boundary if use_boundary else None)

    def can_all(self, principal, actions, resource=None):
        """Tutte le azioni permesse? Restituisce Decision combinata."""
        conditional, sources = False, []
        for action in actions:
            d = self.can(principal, action, resource)
            if not d:
                return Decision(False)
            conditional |= d.conditional
            sources.append(d.source)
        return Decision(True, conditional, "; ".join(dict.fromkeys(sources)))


def admin_reason(statements, boundary=None, variables=None):
    """Se questi statement danno tutto su tutto, la policy che lo fa; altrimenti ''."""
    sources = []
    for action in PROBES:
        d = evaluate(statements, action, "*", variables or {}, boundary)
        if not d or d.conditional:
            return ""
        sources.append(d.source)
    return sources[0]


def _step(steps, technique, source, target, decision, actions, resource, detail=""):
    steps.append(Step(technique, source.arn, target, list(actions), resource,
                      decision.conditional, [s for s in decision.source.split("; ") if s], detail))


def analyse(account):
    checker = Checker(account)
    result = Analysis(account)
    principals = list(account.principals.values())
    for p in principals:
        statements, boundary = checker._policies(p)
        reason = admin_reason(statements, boundary, p.variables())
        if reason:
            result.admins[p.arn] = reason

    for p in principals:
        if p.arn in result.admins:
            continue
        steps = []
        _self_escalation(checker, account, p, steps)
        _lateral(checker, account, p, principals, steps)
        result.edges[p.arn] = steps

    _trust_findings(account, result)
    for p in principals:
        if p.arn not in result.admins:
            path = _shortest(result, p.arn, unconditional_only=True) or _shortest(result, p.arn, False)
            if path:
                result.paths[p.arn] = path
    return result


def _escape_boundary(checker, p):
    """Il principal puo' togliersi la permissions boundary? (None se non ne ha)"""
    if not p.boundary:
        return None
    kind = "User" if p.kind == "user" else "Role"
    for action in (f"iam:Delete{kind}PermissionsBoundary", f"iam:Put{kind}PermissionsBoundary"):
        d = checker.can(p, action, p.arn)
        if d:
            return d, action
    return False


def _self_escalation(checker, account, p, steps):
    """Archi p -> ADMIN: il principal si da' i permessi da solo."""
    escape = _escape_boundary(checker, p)
    if escape is False:
        return                       # boundary che non puo' togliere: scrivere policy non basta
    extra = [escape[1]] if escape else []
    note = (f"First it removes its permissions boundary ({escape[1]}), which would otherwise "
            "cap what any new policy grants. ") if escape else ""

    def add(technique, actions, resource, detail):
        decision = checker.can_all(p, actions, resource)
        if decision and escape:
            decision = Decision(True, decision.conditional or escape[0].conditional,
                                "; ".join(x for x in (decision.source, escape[0].source) if x))
        if decision:
            _step(steps, technique, p, ADMIN, decision, extra + list(actions), resource, note + detail)

    kind = "User" if p.kind == "user" else "Role"
    add("IP01", [f"iam:Put{kind}Policy"], p.arn, "")
    add("IP02", [f"iam:Attach{kind}Policy"], p.arn, "")
    for group_name in p.groups:
        group = account.groups.get(group_name)
        if group:
            add("IP03", ["iam:PutGroupPolicy"], group.arn, f"Group: {group.name}.")
            add("IP03", ["iam:AttachGroupPolicy"], group.arn, f"Group: {group.name}.")
    if p.kind == "user":
        for group in account.groups.values():
            if group.name in p.groups:
                continue
            if admin_reason(account.group_statements(group)):
                add("IP04", ["iam:AddUserToGroup"], group.arn, f"Group: {group.name}.")
    for arn in account.attached_policies(p):
        policy = account.managed(arn)
        if policy is None or policy.aws_managed:
            continue                 # le policy gestite da AWS non si possono modificare
        add("IP05", ["iam:CreatePolicyVersion"], arn, f"Policy: {policy.name}.")
        for version in policy.versions:
            if version != policy.default and admin_reason(policy.statements(version)):
                add("IP06", ["iam:SetDefaultPolicyVersion"], arn,
                    f"Policy: {policy.name}, version {version} grants every permission.")


def _trust_allows(role, principal, account_id):
    """La trust policy del ruolo nomina direttamente il principal (o chiunque)?
    Restituisce (diretto, tramite account, condizionale) per gli statement che si applicano."""
    direct = via_account = conditional = False
    for st in role.trust.get("Statement", []) if isinstance(role.trust, dict) else []:
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        actions = st.get("Action", [])
        actions = actions if isinstance(actions, list) else [actions]
        if not any(str(a).lower() in ("sts:assumerole", "sts:*", "*") for a in actions):
            continue
        aws = st.get("Principal", {})
        if aws == "*":
            aws = {"AWS": "*"}
        if not isinstance(aws, dict):
            continue
        values = aws.get("AWS", [])
        values = values if isinstance(values, list) else [values]
        for value in map(str, values):
            hit = None
            if value == "*" or value == principal.arn:
                hit = "direct"
            elif value in (account_id, f"arn:aws:iam::{account_id}:root"):
                hit = "account"
            if hit:
                direct |= hit == "direct"
                via_account |= hit == "account"
                conditional |= bool(st.get("Condition"))
    return direct, via_account, conditional


def _lateral(checker, account, p, principals, steps):
    """Archi p -> altro principal."""
    for q in principals:
        if q.arn == p.arn:
            continue
        if q.kind == "user":
            d = checker.can(p, "iam:CreateAccessKey", q.arn)
            if d:
                _step(steps, "IP07", p, q.arn, d, ["iam:CreateAccessKey"], q.arn)
            for action in ("iam:CreateLoginProfile", "iam:UpdateLoginProfile"):
                d = checker.can(p, action, q.arn)
                if d:
                    _step(steps, "IP08", p, q.arn, d, [action], q.arn)
                    break
            continue

        # q e' un ruolo
        direct, via_account, trust_conditional = _trust_allows(q, p, account.account_id)
        if direct or via_account:
            # trust che nomina il principal: basta (stesso account). Trust che nomina
            # l'account: serve anche il permesso sts:AssumeRole nelle policy del principal.
            # Anche con la trust diretta, una permissions boundary deve permettere sts:AssumeRole.
            d = checker.can(p, "sts:AssumeRole", q.arn)
            identity_deny = not d and _explicit_deny(checker, p, "sts:AssumeRole", q.arn)
            _, boundary = checker._policies(p)
            boundary_ok = boundary is None or evaluate(boundary, "sts:AssumeRole", q.arn, p.variables())
            if direct and not identity_deny and boundary_ok:
                decision = Decision(True, trust_conditional or (d.conditional if d else False),
                                    d.source if d else f"trust policy of {q.label}")
                _step(steps, "IP09", p, q.arn, decision, ["sts:AssumeRole"], q.arn)
            elif via_account and d:
                _step(steps, "IP09", p, q.arn, Decision(True, d.conditional or trust_conditional,
                                                       d.source), ["sts:AssumeRole"], q.arn)
        else:
            d = checker.can(p, "iam:UpdateAssumeRolePolicy", q.arn)
            if d:
                # una trust che nomina direttamente il principal basta: sts:AssumeRole nelle sue
                # policy non serve (stesso account)
                _step(steps, "IP10", p, q.arn, d, ["iam:UpdateAssumeRolePolicy"], q.arn)

        services = _trusted_services(q)
        passrole = checker.can(p, "iam:PassRole", q.arn) if services else None
        if not passrole:
            continue
        for service, conditional in services.items():
            technique, combos = PASSROLE[service]
            for combo in combos:
                needed = list(combo)
                if service == "ec2.amazonaws.com" and not q.instance_profiles:
                    needed += ["iam:CreateInstanceProfile", "iam:AddRoleToInstanceProfile"]
                d = checker.can_all(p, needed)
                if d:
                    merged = Decision(True, d.conditional or passrole.conditional or conditional,
                                      "; ".join(dict.fromkeys(x for x in (passrole.source, d.source) if x)))
                    _step(steps, technique, p, q.arn, merged, ["iam:PassRole"] + needed, q.arn)
                    break


def _explicit_deny(checker, p, action, resource):
    statements, _ = checker._policies(p)
    for st in statements:
        if st.effect == "Deny" and not st.conditional and st.matches_action(action):
            hit, uncertain = st.matches_resource(resource, p.variables())
            if hit and not uncertain:
                return True
    return False


def _trusted_services(role):
    """Servizi delle tecniche PassRole che la trust policy del ruolo accetta."""
    found = {}
    statements = role.trust.get("Statement", []) if isinstance(role.trust, dict) else []
    for st in statements if isinstance(statements, list) else [statements]:
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        principal = st.get("Principal")
        if not isinstance(principal, dict):
            continue
        services = principal.get("Service", [])
        for service in services if isinstance(services, list) else [services]:
            if str(service) in PASSROLE:
                found[str(service)] = found.get(str(service), True) and bool(st.get("Condition"))
    return found


def _trust_findings(account, result):
    """Trust policy aperte a chiunque o ad altri account."""
    for role in account.principals.values():
        if role.kind != "role" or not isinstance(role.trust, dict):
            continue
        statements = role.trust.get("Statement", [])
        for st in statements if isinstance(statements, list) else [statements]:
            if not isinstance(st, dict) or st.get("Effect") != "Allow":
                continue
            principal = st.get("Principal")
            values = ["*"] if principal == "*" else []
            if isinstance(principal, dict):
                raw = principal.get("AWS", [])
                values = [str(v) for v in (raw if isinstance(raw, list) else [raw])]
            for value in values:
                if value == "*":
                    severity = "medium" if st.get("Condition") else "critical"
                    result.findings.append({
                        "severity": severity, "principal": role.label,
                        "title": "Role can be assumed by any AWS account",
                        "detail": "The trust policy allows Principal \"*\""
                                  + (" with conditions: check that they limit it to who you expect."
                                     if st.get("Condition") else
                                     " with no condition: anyone with an AWS account can use this role.")})
                    continue
                other = _account_of(value)
                if other and other != account.account_id:
                    result.findings.append({
                        "severity": "info", "principal": role.label,
                        "title": "Role trusted by another AWS account",
                        "detail": f"Account {other} can assume this role"
                                  + (" (with conditions)." if st.get("Condition") else ".")})


def _account_of(value):
    if value.isdigit() and len(value) == 12:
        return value
    if value.startswith("arn:") and value.count(":") >= 5:
        part = value.split(":")[4]
        return part if part.isdigit() else ""
    return ""


def _shortest(result, start, unconditional_only, max_depth=6):
    """Ricerca in ampiezza: il percorso con meno passi verso un admin."""
    queue = deque([(start, [])])
    seen = {start}
    while queue:
        node, path = queue.popleft()
        if len(path) >= max_depth:
            continue
        for step in result.edges.get(node, []):
            if unconditional_only and step.conditional:
                continue
            new_path = path + [step]
            if step.target == ADMIN or step.target in result.admins:
                return new_path
            if step.target not in seen:
                seen.add(step.target)
                queue.append((step.target, new_path))
    return None
