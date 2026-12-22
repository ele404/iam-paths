"""Uscite: riepilogo sul terminale, JSON e Markdown con il grafo dei percorsi (Mermaid).

I nomi di utenti, ruoli e policy vengono dal file di input: se qualcuno lo ha preparato
apposta possono contenere caratteri di controllo o sintassi Markdown. Sul terminale i
caratteri di controllo diventano visibili, nel Markdown la sintassi viene neutralizzata,
nel grafo Mermaid restano solo caratteri sicuri.
"""

import re

from . import __version__
from .graph import ADMIN, TECHNIQUES

MD_SPECIAL = re.compile(r"([\\`*_\[\]<>!#|])")
HOME = "https://github.com/ele404/iam-paths"


def term_safe(text):
    out = []
    for ch in str(text):
        if ch.isprintable():
            out.append(ch)
        else:
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
    return "".join(out)


def md_escape(text):
    text = term_safe(str(text).replace("\r", " ").replace("\n", " "))
    return MD_SPECIAL.sub(r"\\\1", text).strip()


def mermaid_label(text):
    """Solo lettere, cifre e pochi segni: niente virgolette o parentesi che chiudano l'etichetta."""
    return re.sub(r"[^A-Za-z0-9 _./@=+,:-]", "_", str(text))


def plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


def label(analysis, arn):
    if arn == ADMIN:
        return "admin"
    principal = analysis.account.principals.get(arn)
    return principal.label if principal else arn


def to_json(analysis):
    acct = analysis.account
    kinds = [p.kind for p in acct.principals.values()]
    return {
        "tool": "iam-paths",
        "version": __version__,
        "account": acct.account_id,
        "counts": {"users": kinds.count("user"), "roles": kinds.count("role"),
                   "groups": len(acct.groups), "admins": len(analysis.admins),
                   "can_become_admin": len(analysis.paths)},
        "admins": [{"principal": label(analysis, arn), "arn": arn, "granted_by": source}
                   for arn, source in sorted(analysis.admins.items(), key=lambda x: label(analysis, x[0]))],
        "paths": [{
            "principal": label(analysis, arn), "arn": arn,
            "conditional": any(s.conditional for s in steps),
            "steps": [{
                "technique": s.technique, "name": TECHNIQUES[s.technique][0],
                "description": TECHNIQUES[s.technique][1],
                "from": label(analysis, s.source), "to": label(analysis, s.target),
                "to_is_admin": s.target == ADMIN or s.target in analysis.admins,
                "actions": s.actions, "resource": s.resource, "conditional": s.conditional,
                "granted_by": s.granted_by, "detail": s.detail,
            } for s in steps],
        } for arn, steps in sorted(analysis.paths.items(), key=lambda x: label(analysis, x[0]))],
        "findings": sorted(analysis.findings, key=lambda f: (f["severity"] != "critical", f["principal"])),
        "warnings": acct.warnings,
    }


def print_summary(data, out):
    c = data["counts"]
    print(f"Account {data['account'] or '?'}: {plural(c['users'], 'user')}, {plural(c['roles'], 'role')}, "
          f"{plural(c['groups'], 'group')}.", file=out)
    for warning in data["warnings"]:
        print(f"[!] {term_safe(warning)}", file=out)

    print(f"\nAdmins ({len(data['admins'])}):", file=out)
    for admin in data["admins"]:
        print(f"  {term_safe(admin['principal']):40} {term_safe(admin['granted_by'])}", file=out)

    print(f"\nCan become admin ({len(data['paths'])}):", file=out)
    if not data["paths"]:
        print("  nobody", file=out)
    for path in data["paths"]:
        n = len(path["steps"])
        note = " (depends on policy conditions: check them)" if path["conditional"] else ""
        print(f"  {term_safe(path['principal'])} in {n} step{'s' if n > 1 else ''}{note}", file=out)
        for i, step in enumerate(path["steps"], 1):
            target = step["to"] + (" (admin)" if step["to_is_admin"] and step["to"] != "admin" else "")
            print(f"    {i}. [{step['technique']}] {step['description']} -> {term_safe(target)}", file=out)
            if step["detail"]:
                print(f"       {term_safe(step['detail'])}", file=out)
            print(f"       needs: {', '.join(step['actions'])}"
                  + (" (with conditions)" if step["conditional"] else ""), file=out)
            if step["granted_by"]:
                print(f"       granted by: {term_safe('; '.join(step['granted_by']))}", file=out)

    if data["findings"]:
        print("\nOther findings:", file=out)
        for f in data["findings"]:
            print(f"  {f['severity'].upper():8} {term_safe(f['principal'])}: {term_safe(f['title'])}. "
                  f"{term_safe(f['detail'])}", file=out)


def to_markdown(data):
    c = data["counts"]
    lines = ["# IAM privilege escalation paths", "",
             (f"Account {md_escape(data['account'] or '?')}: {plural(c['users'], 'user')}, "
              f"{plural(c['roles'], 'role')}, {plural(c['groups'], 'group')}. Admins: {c['admins']}. "
              f"Can become admin: {len(data['paths'])}."), ""]
    if data["warnings"]:
        lines += [f"> {md_escape(w)}" for w in data["warnings"]] + [""]

    lines += ["## Admins", "", "| Principal | Granted by |", "|---|---|"]
    lines += [f"| {md_escape(a['principal'])} | {md_escape(a['granted_by'])} |" for a in data["admins"]]
    lines.append("")

    lines += ["## Paths to admin", ""]
    if not data["paths"]:
        lines += ["No principal can become admin with the techniques checked.", ""]
    else:
        lines += ["```mermaid", "flowchart LR"]
        ids = {}

        def node(name, admin=False):
            if name not in ids:
                ids[name] = f"n{len(ids)}"
                text = ("every permission" if name == "admin"
                        else mermaid_label(name) + (" (admin)" if admin else ""))
                lines.append(f'  {ids[name]}["{text}"]')
            return ids[name]

        drawn = set()
        for path in data["paths"]:
            for step in path["steps"]:
                a = node(step["from"])
                b = node(step["to"], step["to_is_admin"])
                if (a, b, step["technique"]) not in drawn:
                    drawn.add((a, b, step["technique"]))
                    lines.append(f"  {a} -->|{step['technique']}| {b}")
        lines += ["```", ""]
        for path in data["paths"]:
            note = " (depends on policy conditions)" if path["conditional"] else ""
            lines += [f"### {md_escape(path['principal'])}{note}", "",
                      "| # | Technique | To | Needs | Granted by |", "|---|---|---|---|---|"]
            for i, step in enumerate(path["steps"], 1):
                lines.append(f"| {i} | {step['technique']} {md_escape(step['name'])} | "
                             f"{md_escape(step['to'])} | {md_escape(', '.join(step['actions']))} | "
                             f"{md_escape('; '.join(step['granted_by']))} |")
            lines.append("")

    if data["findings"]:
        lines += ["## Other findings", "", "| Severity | Principal | Finding |", "|---|---|---|"]
        lines += [f"| {f['severity']} | {md_escape(f['principal'])} | {md_escape(f['title'] + '. ' + f['detail'])} |"
                  for f in data["findings"]]
        lines.append("")
    lines += [f"Techniques and fixes: [docs/techniques.md]({HOME}/blob/main/docs/techniques.md).", ""]
    return "\n".join(lines)
