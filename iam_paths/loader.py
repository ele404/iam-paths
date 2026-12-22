"""Lettura dei dati IAM: l'output di `aws iam get-account-authorization-details`.

Quella chiamata restituisce in un colpo solo utenti, gruppi, ruoli e policy, con i
documenti delle policy e tutte le loro versioni: e' l'unica cosa che serve per l'analisi
(ed e' anche l'unico permesso richiesto, iam:GetAccountAuthorizationDetails).
Il file si puo' produrre con la AWS CLI, oppure il tool lo chiede da solo con boto3.
"""

import json
import re
import urllib.parse
from dataclasses import dataclass, field

from .policy import parse_document

ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
# AdministratorAccess esiste sempre; se il file non la contiene (la CLI elenca solo alcune
# policy gestite da AWS) uso il suo contenuto noto, che e' pubblico e non cambia.
ADMIN_DOCUMENT = {"Version": "2012-10-17",
                  "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
ACCOUNT = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}):")


class InputError(Exception):
    """Il file non e' l'output di get-account-authorization-details o non si puo' leggere."""


def decode_document(doc):
    """I documenti arrivano come dict (CLI, boto3) o come JSON codificato per URL (API raw)."""
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str):
        for text in (doc, urllib.parse.unquote(doc)):
            try:
                value = json.loads(text)
            except ValueError:
                continue
            if isinstance(value, dict):
                return value
    return None


@dataclass
class ManagedPolicy:
    arn: str
    name: str
    versions: dict              # id versione -> documento
    default: str                # id della versione in uso

    @property
    def aws_managed(self):
        return ":iam::aws:policy/" in self.arn

    def statements(self, version=None):
        version = version or self.default
        return parse_document(self.versions.get(version), f"managed policy '{self.name}'"
                              + ("" if version == self.default else f" (version {version})"))


@dataclass
class Group:
    name: str
    arn: str
    inline: list                # (nome, documento)
    managed: list               # ARN


@dataclass
class Principal:
    kind: str                   # "user" o "role"
    name: str
    arn: str
    inline: list
    managed: list
    groups: list = field(default_factory=list)
    boundary: str = ""          # ARN della permissions boundary, se c'e'
    trust: dict = None          # trust policy (solo ruoli)
    instance_profiles: list = field(default_factory=list)

    @property
    def label(self):
        return f"{self.kind}/{self.name}"

    def variables(self):
        # ${aws:username} esiste solo per gli utenti IAM; per un ruolo la risorsa
        # "user/${aws:username}" non corrisponde a niente
        return {"aws:username": self.name if self.kind == "user" else "\x00",
                "aws:principaltype": "User" if self.kind == "user" else "AssumedRole"}


@dataclass
class Account:
    account_id: str
    principals: dict            # ARN -> Principal
    groups: dict                # nome -> Group
    policies: dict              # ARN -> ManagedPolicy
    warnings: list

    def managed(self, arn):
        return self.policies.get(arn)

    def group_statements(self, group):
        out = []
        for name, doc in group.inline:
            out += parse_document(doc, f"inline policy '{name}' of group/{group.name}")
        for arn in group.managed:
            if arn in self.policies:
                out += [_via(s, f"group/{group.name}") for s in self.policies[arn].statements()]
        return out

    def statements(self, principal):
        """Tutti gli statement delle policy di identita' del principal (gruppi compresi)."""
        out = []
        for name, doc in principal.inline:
            out += parse_document(doc, f"inline policy '{name}' of {principal.label}")
        for arn in principal.managed:
            if arn in self.policies:
                out += self.policies[arn].statements()
        for group_name in principal.groups:
            if group_name in self.groups:
                out += self.group_statements(self.groups[group_name])
        return out

    def boundary(self, principal):
        if not principal.boundary:
            return None
        policy = self.policies.get(principal.boundary)
        if policy is None:
            return []          # boundary sconosciuta: prudenza, non permette niente
        return policy.statements()

    def attached_policies(self, principal):
        """ARN delle policy gestite attaccate al principal o ai suoi gruppi."""
        arns = list(principal.managed)
        for group_name in principal.groups:
            if group_name in self.groups:
                arns += self.groups[group_name].managed
        return list(dict.fromkeys(arns))


def _via(statement, holder):
    statement.source = f"{statement.source} via {holder}"
    return statement


def _inline(items, key):
    out = []
    for item in items or []:
        if isinstance(item, dict):
            doc = decode_document(item.get("PolicyDocument"))
            if doc is not None:
                out.append((str(item.get("PolicyName", "?")), doc))
    return out


def _managed(items):
    return [str(i["PolicyArn"]) for i in items or [] if isinstance(i, dict) and i.get("PolicyArn")]


def parse(data):
    """Dict con UserDetailList, GroupDetailList, RoleDetailList, Policies -> Account."""
    if not isinstance(data, dict) or not any(k in data for k in ("UserDetailList", "RoleDetailList")):
        raise InputError("this is not the output of 'aws iam get-account-authorization-details' "
                         "(no UserDetailList or RoleDetailList)")
    warnings = []
    policies = {}
    for raw in data.get("Policies") or []:
        if not isinstance(raw, dict) or not raw.get("Arn"):
            continue
        arn = str(raw["Arn"])
        versions, default = {}, str(raw.get("DefaultVersionId", "v1"))
        for version in raw.get("PolicyVersionList") or []:
            if not isinstance(version, dict):
                continue
            doc = decode_document(version.get("Document"))
            if doc is not None:
                versions[str(version.get("VersionId"))] = doc
                if version.get("IsDefaultVersion"):
                    default = str(version.get("VersionId"))
        name = str(raw.get("PolicyName") or arn.rsplit("/", 1)[-1])
        policies[arn] = ManagedPolicy(arn, name, versions, default)
    if ADMIN_POLICY_ARN not in policies:
        policies[ADMIN_POLICY_ARN] = ManagedPolicy(ADMIN_POLICY_ARN, "AdministratorAccess",
                                                   {"v1": ADMIN_DOCUMENT}, "v1")

    groups = {}
    for raw in data.get("GroupDetailList") or []:
        if isinstance(raw, dict) and raw.get("GroupName"):
            groups[str(raw["GroupName"])] = Group(str(raw["GroupName"]), str(raw.get("Arn", "")),
                                                  _inline(raw.get("GroupPolicyList"), "group"),
                                                  _managed(raw.get("AttachedManagedPolicies")))

    principals = {}
    for raw in data.get("UserDetailList") or []:
        if isinstance(raw, dict) and raw.get("Arn") and raw.get("UserName"):
            p = Principal("user", str(raw["UserName"]), str(raw["Arn"]),
                          _inline(raw.get("UserPolicyList"), "user"),
                          _managed(raw.get("AttachedManagedPolicies")),
                          groups=[str(g) for g in raw.get("GroupList") or []],
                          boundary=_boundary(raw))
            principals[p.arn] = p
    for raw in data.get("RoleDetailList") or []:
        if isinstance(raw, dict) and raw.get("Arn") and raw.get("RoleName"):
            p = Principal("role", str(raw["RoleName"]), str(raw["Arn"]),
                          _inline(raw.get("RolePolicyList"), "role"),
                          _managed(raw.get("AttachedManagedPolicies")),
                          boundary=_boundary(raw),
                          trust=decode_document(raw.get("AssumeRolePolicyDocument")) or {},
                          instance_profiles=[str(i.get("InstanceProfileName")) for i in
                                             raw.get("InstanceProfileList") or [] if isinstance(i, dict)])
            principals[p.arn] = p

    if not principals:
        raise InputError("the input contains no IAM users or roles")
    referenced = {arn for p in principals.values() for arn in p.managed + ([p.boundary] if p.boundary else [])}
    referenced |= {arn for g in groups.values() for arn in g.managed}
    for arn in sorted(referenced - set(policies)):
        warnings.append(f"managed policy {arn} is attached but not in the input: its permissions "
                        "are not counted (export it, or run with --aws)")
    account_id = ""
    for arn in principals:
        match = ACCOUNT.match(arn)
        if match:
            account_id = match.group(1)
            break
    return Account(account_id, principals, groups, policies, warnings)


def _boundary(raw):
    boundary = raw.get("PermissionsBoundary")
    if isinstance(boundary, dict) and boundary.get("PermissionsBoundaryArn"):
        return str(boundary["PermissionsBoundaryArn"])
    return ""


def load_file(path):
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc.strerror or exc}") from None
    except (ValueError, UnicodeDecodeError) as exc:
        raise InputError(f"{path} is not valid JSON: {exc}") from None
    return parse(data)


def collect(profile=None, region=None):
    """Chiede i dati ad AWS con boto3 (solo lettura: iam:GetAccountAuthorizationDetails).
    Restituisce il dict grezzo, che si puo' anche salvare e analizzare dopo."""
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        raise InputError("--aws needs boto3: pip install -r requirements.txt") from None
    try:
        session = boto3.Session(profile_name=profile, region_name=region or "us-east-1")
        client = session.client("iam")
        data = {}
        for page in client.get_paginator("get_account_authorization_details").paginate():
            for key, value in page.items():
                if isinstance(value, list):
                    data.setdefault(key, []).extend(value)
        return data
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "error")
        raise InputError(f"AWS refused the request ({code}). The caller needs "
                         "iam:GetAccountAuthorizationDetails.") from None
    except BotoCoreError as exc:
        raise InputError(f"cannot talk to AWS: {exc}") from None
