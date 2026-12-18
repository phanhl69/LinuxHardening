"""Command-line interface: python -m backend.cli <command>.

Exit codes
  0  completed; for audit: no FAIL or ERROR result; for compare: comparable yes or partial_with_warning
  1  completed with findings; for audit: at least one FAIL or ERROR; for compare: comparable no
  2  usage error (argparse)
  3  invalid input: catalog, snapshot or lab-id rejected, or output file already exists
  4  preflight refused: unsupported host or missing authorization flag
"""
import argparse
import sys
from pathlib import Path

from . import catalog as catalog_module
from .compare import compare_runs
from .demo import build
from .engine import PreflightError, check_pseudonym, run_audit
from .evaluators import EVALUATORS
from .host import LocalHost
from .snapshot import SnapshotError, load_json, validate_run, write_json

OK, FINDINGS, INVALID, REFUSED = 0, 1, 3, 4


def _catalog():
    return catalog_module.load(known_checks=EVALUATORS)


def _summary_line(doc):
    s = doc["scoring_summary"]
    counts = " ".join(f"{k}={v}" for k, v in s["counts"].items())

    def pct(value):
        return "not evaluated" if value is None else f"{value:.1f}%"

    return (f"{counts} | pass rate {pct(s['pass_rate'])} | binary coverage {pct(s['binary_coverage'])} | "
            f"applicable coverage {pct(s['applicable_coverage'])} | partial scans {s['partial_scan_error_count']}")


def cmd_catalog(args):
    doc = _catalog()
    print(f"Catalog valid: {len(doc['rules'])} rules, rule_set_hash {doc['rule_set_hash']}")
    return OK


def cmd_audit(args):
    if not args.confirm_authorized:
        print("Refusing to run: pass --confirm-authorized to state that this is the authorized local lab VM.",
              file=sys.stderr)
        return REFUSED
    check_pseudonym(args.lab_id)
    output = Path(args.output)
    if not output.parent.is_dir():
        print(f"Output directory does not exist: {output.parent}", file=sys.stderr)
        return INVALID
    if output.exists():
        print(f"{output} exists; snapshots are never overwritten. Choose a new path.", file=sys.stderr)
        return INVALID
    doc = run_audit(LocalHost(), _catalog(), args.lab_id)
    validate_run(doc, _catalog())
    write_json(output, doc)
    if not doc["execution_euid_is_root"]:
        print("Note: unprivileged run; root-only checks report ERROR rather than PASS.", file=sys.stderr)
    print(_summary_line(doc))
    print(f"Snapshot written to {output}")
    counts = doc["scoring_summary"]["counts"]
    return FINDINGS if counts["FAIL"] or counts["ERROR"] else OK


def cmd_compare(args):
    catalog = _catalog()
    before = validate_run(load_json(args.before), catalog)
    after = validate_run(load_json(args.after), catalog)
    result = compare_runs(before, after)
    write_json(Path(args.output), result, overwrite=args.force)
    if result["comparable"] == "no":
        print("Not comparable: " + "; ".join(result["reasons"]))
        return FINDINGS
    print(f"comparable={result['comparable']} " +
          " ".join(f"{k}={v}" for k, v in result["transition_counts"].items() if v))
    for warning in result["warnings"]:
        print("warning: " + warning)
    print(f"Comparison written to {args.output}")
    return OK


def cmd_demo(args):
    catalog = _catalog()
    folder = Path(args.output_dir)
    folder.mkdir(parents=True, exist_ok=True)
    before, after, comparison = build(catalog)
    for name, doc in (("before", before), ("after", after)):
        validate_run(doc, catalog)
        write_json(folder / f"demo_{name}.json", doc, overwrite=args.force)
        print(f"demo_{name}.json (synthetic): {_summary_line(doc)}")
    write_json(folder / "demo_comparison.json", comparison, overwrite=args.force)
    print(f"demo_comparison.json (synthetic): comparable={comparison['comparable']}")
    return OK


def parser():
    root = argparse.ArgumentParser(prog="python -m backend.cli",
                                   description="CLSA: read-only CIS Ubuntu 22.04 v3.0.0 L1 Server assessment.")
    sub = root.add_subparsers(dest="command", required=True)
    sub.add_parser("catalog", help="validate the pinned rule catalog").set_defaults(func=cmd_catalog)
    audit = sub.add_parser("audit", help="assess this local, authorized lab VM (read-only)")
    audit.add_argument("--output", required=True, help="new snapshot path (never overwritten)")
    audit.add_argument("--lab-id", required=True, help="pseudonymous host label, e.g. lab-vm-01")
    audit.add_argument("--confirm-authorized", action="store_true",
                       help="confirm this host is the explicitly authorized local lab VM")
    audit.set_defaults(func=cmd_audit)
    compare = sub.add_parser("compare", help="compare two validated snapshots")
    compare.add_argument("--before", required=True)
    compare.add_argument("--after", required=True)
    compare.add_argument("--output", required=True)
    compare.add_argument("--force", action="store_true", help="replace an existing comparison file")
    compare.set_defaults(func=cmd_compare)
    demo = sub.add_parser("demo", help="regenerate the synthetic demo fixtures")
    demo.add_argument("--output-dir", default="fixtures")
    demo.add_argument("--force", action="store_true", help="replace existing fixture files")
    demo.set_defaults(func=cmd_demo)
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        return args.func(args)
    except PreflightError as exc:
        print(f"Preflight refused: {exc}", file=sys.stderr)
        return REFUSED
    except (catalog_module.CatalogError, SnapshotError, ValueError, FileExistsError) as exc:
        print(f"Invalid input: {exc}", file=sys.stderr)
        return INVALID


if __name__ == "__main__":
    sys.exit(main())
