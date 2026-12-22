"""Valutazione semplificata delle policy IAM.

Risponde a una domanda: "questo principal puo' fare questa azione su questa risorsa?".
Segue le regole di AWS che contano per trovare scalate di privilegio:

- un Deny esplicito vince sempre su un Allow;
- senza un Allow l'azione e' negata (deny implicito);
- Action/NotAction e Resource/NotResource con i caratteri jolly * e ?;
- le variabili nelle risorse, per esempio arn:...:user/${aws:username};
- la permissions boundary: l'azione deve essere permessa ANCHE dalla boundary.

Le condizioni (Condition) non si possono valutare offline: un Allow con condizioni conta
come permesso ma rende il risultato "condizionale"; un Deny con condizioni non blocca (forse
non si applica) ma rende anch'esso il risultato condizionale. Cosi' il tool non perde
percorsi possibili e dice chiaramente quali dipendono da condizioni da controllare a mano.

Cose che qui NON entrano, documentate in docs/how-it-works.md: SCP e RCP di AWS
Organizations, session policy, policy sulle risorse diverse dalla trust policy dei ruoli.
"""

import re
from dataclasses import dataclass
from functools import lru_cache

VARIABLE = re.compile(r"\$\{([^}]*)\}")


@lru_cache(maxsize=4096)
def _compile(pattern, ignore_case):
    regex = "^" + re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".") + "$"
    return re.compile(regex, (re.IGNORECASE | re.DOTALL) if ignore_case else re.DOTALL)


def wildcard(pattern, value, ignore_case=False):
    """Confronto IAM: * = qualsiasi sequenza, ? = un carattere."""
    return _compile(str(pattern), ignore_case).match(str(value)) is not None


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


@dataclass
class Statement:
    effect: str                 # "Allow" o "Deny"
    actions: list               # vuota se lo statement usa NotAction
    not_actions: list
    resources: list
    not_resources: list
    conditional: bool           # ha un blocco Condition
    source: str                 # da dove viene: "inline policy 'x' of user/y", ...

    def matches_action(self, action):
        if self.not_actions:
            return not any(wildcard(a, action, True) for a in self.not_actions)
        return any(wildcard(a, action, True) for a in self.actions)

    def matches_resource(self, resource, variables):
        """(corrisponde?, solo grazie a una variabile sconosciuta?)
        resource None = "una risorsa qualsiasi": per azioni come ec2:RunInstances interessa
        solo che l'azione sia permessa da qualche parte."""
        if resource is None:
            if self.effect == "Allow":
                return True, False
            # un Deny blocca "qualsiasi risorsa" solo se vale per tutte
            return (not self.not_resources and "*" in self.resources), False
        if self.not_resources:
            hits = [_resource_match(p, resource, variables) for p in self.not_resources]
            return not any(h[0] for h in hits), any(h[1] for h in hits)
        hits = [_resource_match(p, resource, variables) for p in self.resources]
        matched = [h for h in hits if h[0]]
        if not matched:
            return False, False
        return True, all(h[1] for h in matched)


def _resource_match(pattern, resource, variables):
    """Sostituisce le variabili conosciute; quelle sconosciute diventano * ma il risultato
    e' marcato come incerto."""
    unknown = False

    def replace(match):
        nonlocal unknown
        name = match.group(1).strip().lower()
        if name in variables:
            return variables[name]
        unknown = True
        return "*"

    expanded = VARIABLE.sub(replace, str(pattern))
    return wildcard(expanded, resource), unknown


def parse_document(document, source):
    """Documento di policy (dict) -> lista di Statement. Ignora gli statement malformati."""
    statements = []
    if not isinstance(document, dict):
        return statements
    for raw in as_list(document.get("Statement")):
        if not isinstance(raw, dict):
            continue
        effect = str(raw.get("Effect", ""))
        if effect not in ("Allow", "Deny"):
            continue
        actions = [str(a) for a in as_list(raw.get("Action"))]
        not_actions = [str(a) for a in as_list(raw.get("NotAction"))]
        if not actions and not not_actions:
            continue
        statements.append(Statement(
            effect=effect, actions=actions, not_actions=not_actions,
            resources=[str(r) for r in as_list(raw.get("Resource"))],
            not_resources=[str(r) for r in as_list(raw.get("NotResource"))],
            conditional=bool(raw.get("Condition")), source=source))
    return statements


@dataclass
class Decision:
    allowed: bool
    conditional: bool = False
    source: str = ""            # la policy che concede il permesso (per dire cosa correggere)

    def __bool__(self):
        return self.allowed


DENIED = Decision(False)


def evaluate(statements, action, resource=None, variables=None, boundary=None):
    """Decisione per una richiesta, data la lista di statement del principal.
    boundary: lista di statement della permissions boundary, o None se non ce n'e'."""
    variables = variables or {}
    best = None
    conditional_deny = False
    for st in statements:
        if not st.matches_action(action):
            continue
        hit, uncertain = st.matches_resource(resource, variables)
        if not hit:
            continue
        if st.effect == "Deny":
            if st.conditional or uncertain:
                conditional_deny = True
                continue
            return DENIED
        decision = Decision(True, st.conditional or uncertain, st.source)
        if best is None or (best.conditional and not decision.conditional):
            best = decision
    if best is None:
        return DENIED
    result = Decision(True, best.conditional or conditional_deny, best.source)
    if boundary is not None:
        limit = evaluate(boundary, action, resource, variables)
        if not limit:
            return DENIED
        result.conditional = result.conditional or limit.conditional
    return result
