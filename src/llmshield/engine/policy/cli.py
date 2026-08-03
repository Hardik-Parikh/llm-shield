"""`llmshield-policy schema | check <path> [--explain] | simulate --stage --context`"""

from __future__ import annotations

import argparse
import json
import sys

from llmshield.engine.policy import fields
from llmshield.engine.policy.evaluator import PolicyEngine
from llmshield.engine.policy.loader import load
from llmshield.engine.policy.schema import OPERATORS, export_json_schema


def _cmd_schema(_args: argparse.Namespace) -> int:
    schema = export_json_schema(fields.full_registry(), OPERATORS)
    print(json.dumps(schema, indent=2, default=str))
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    result = load(args.path)
    report = result.report
    print(f"ok: {report.ok}")
    for error in report.errors:
        print(f"  ERROR: {error}")
    for warning in report.warnings:
        print(f"  WARNING: {warning}")
    if args.explain:
        print("\nprovenance:")
        for key, source in sorted(result.ruleset.provenance.items()):
            print(f"  {key} <- {source}")
        print("\ncompliance index:")
        for tag, rule_ids in sorted(result.ruleset.compliance_index.items()):
            print(f"  {tag}: {', '.join(rule_ids)}")
    return 0 if report.ok else 1


def _cmd_simulate(args: argparse.Namespace) -> int:
    result = load(args.path)
    if not result.report.ok:
        print("policy set does not validate; fix errors before simulating", file=sys.stderr)
        for error in result.report.errors:
            print(f"  ERROR: {error}", file=sys.stderr)
        return 1
    context = json.loads(args.context)
    engine = PolicyEngine(result.ruleset)
    verdict = engine.evaluate(args.stage, context)
    print(json.dumps({
        "action": verdict.action.value,
        "risk": verdict.risk,
        "rule_id": verdict.rule_id,
        "evidence": verdict.evidence,
    }, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="llmshield-policy")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("schema").set_defaults(func=_cmd_schema)

    check = sub.add_parser("check")
    check.add_argument("path")
    check.add_argument("--explain", action="store_true")
    check.set_defaults(func=_cmd_check)

    simulate = sub.add_parser("simulate")
    simulate.add_argument("path")
    simulate.add_argument("--stage", required=True)
    simulate.add_argument("--context", required=True)
    simulate.set_defaults(func=_cmd_simulate)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
