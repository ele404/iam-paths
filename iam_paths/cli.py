"""Riga di comando.

Codici di uscita:
  0  nessuno puo' diventare admin e nessuna trust policy aperta a chiunque
  1  almeno un percorso verso admin, o un ruolo assumibile da chiunque
  2  errore: input mancante o non valido, AWS non raggiungibile, report non scrivibile
"""

import argparse
import json
import sys

from . import __version__
from .graph import analyse
from .loader import InputError, collect, load_file, parse
from .report import print_summary, to_json, to_markdown


def build_parser():
    parser = argparse.ArgumentParser(
        prog="iam-paths",
        description="Find who can become administrator in an AWS account, and how "
                    "(IAM privilege escalation paths).")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", metavar="FILE",
                        help="output of 'aws iam get-account-authorization-details' (JSON)")
    source.add_argument("--aws", action="store_true",
                        help="read the data from AWS with boto3 (needs iam:GetAccountAuthorizationDetails)")
    parser.add_argument("--profile", help="with --aws, the AWS CLI profile to use")
    parser.add_argument("--save-input", metavar="FILE",
                        help="with --aws, also save the downloaded data to analyse it later offline")
    parser.add_argument("--principal", action="append", default=[], metavar="NAME",
                        help="only report paths for this user or role (name or ARN, repeatable)")
    parser.add_argument("-o", "--output", metavar="FILE", help="write the result as JSON")
    parser.add_argument("--markdown", metavar="FILE", help="write a Markdown report with a graph")
    parser.add_argument("--version", action="version", version=f"iam-paths {__version__}")
    return parser


def write_file(path, content, err):
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        return True
    except OSError as exc:
        print(f"Error: cannot write {path}: {exc.strerror or exc}", file=err)
        return False


def main(argv=None, out=None, err=None):
    out = out or sys.stdout
    err = err or sys.stderr
    args = build_parser().parse_args(argv)
    if (args.profile or args.save_input) and not args.aws:
        print("Error: --profile and --save-input only make sense with --aws", file=err)
        return 2

    try:
        if args.aws:
            raw = collect(args.profile)
            if args.save_input and not write_file(args.save_input, json.dumps(raw, indent=1, default=str), err):
                return 2
            account = parse(raw)
        else:
            account = load_file(args.input)
    except InputError as exc:
        print(f"Error: {exc}", file=err)
        return 2

    analysis = analyse(account)
    data = to_json(analysis)
    if args.principal:
        wanted = {w.lower() for w in args.principal}
        known = {p.name.lower() for p in account.principals.values()} | {a.lower() for a in account.principals}
        missing = sorted(wanted - known)
        if missing:
            print(f"Error: no user or role called {', '.join(missing)}", file=err)
            return 2
        data["paths"] = [p for p in data["paths"]
                         if p["arn"].lower() in wanted or p["principal"].split("/", 1)[1].lower() in wanted]

    print_summary(data, out)
    ok = True
    if args.output:
        ok &= write_file(args.output, json.dumps(data, indent=2) + "\n", err)
    if args.markdown:
        ok &= write_file(args.markdown, to_markdown(data), err)
    if not ok:
        return 2
    exposed = any(f["severity"] == "critical" for f in data["findings"])
    return 1 if data["paths"] or exposed else 0
