"""CLI entry point for ADA Cloud assessment tool."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from ada_cloud_audit.evidence.signing import (
    SigningError,
    generate_keypair,
    load_signing_key,
    load_trusted_keys,
    redact_key_content,
)
from ada_cloud_audit.identity import IdentityError, identify
from ada_cloud_audit.models import AssessmentReport, Provider, Status, Verdict, overall_value
from ada_cloud_audit.report.json_report import write_json_report
from ada_cloud_audit.requirements_list import PROVIDER_KEYS
from ada_cloud_audit.runner import RunnerError, RunPlan, build_report, prepare_run, run_checks

logger = logging.getLogger("ada_cloud_audit")

SIGNING_KEY_ENV = "ADA_EVIDENCE_SIGNING_KEY"

UNSIGNED_WARNING = (
    "WARNING: no signing key supplied; the results file is unsigned and will fail "
    "'ada-cloud-audit verify'."
)


class ArgumentParser(argparse.ArgumentParser):
    """An argument parser whose error messages never repeat key content.

    argparse quotes the arguments it rejects, and an unquoted
    ``--signing-key=$(cat lab.key)`` splits the key into several arguments.
    """

    _args: list[str] = []

    def parse_known_args(self, args=None, namespace=None):
        self._args = list(sys.argv[1:] if args is None else args)
        return super().parse_known_args(args, namespace)

    def error(self, message: str):
        super().error(redact_key_content(message, self._args))


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = ArgumentParser(
        prog="ada-cloud-audit",
        description="ADA Cloud App and Config assessment automation tool. "
        "Runs security checks against a cloud tenant and generates compliance reports.",
    )
    parser.add_argument(
        "--provider",
        choices=["aws", "azure", "gcp"],
        default="aws",
        help="Cloud provider to assess (default: aws)",
    )
    parser.add_argument(
        "--profile",
        default=None,
        help="AWS profile name (default: default profile / env vars)",
    )
    parser.add_argument(
        "--project",
        default=None,
        help="GCP project ID (required for --provider gcp)",
    )
    parser.add_argument(
        "--subscription",
        default=None,
        help="Azure subscription ID (required for --provider azure, or set AZURE_SUBSCRIPTION_ID)",
    )
    parser.add_argument(
        "--region",
        default=None,
        help="AWS starting region (e.g. us-east-1), used for the first calls. Auto-detected on EC2 instances. "
        "All regions the account has enabled are assessed, except regions an organization policy "
        "(a service control policy) blocks; this option does not limit them.",
    )
    parser.add_argument(
        "--output-dir",
        default="./output",
        help="Output directory (default: ./output)",
    )
    parser.add_argument(
        "--lab-name",
        default="",
        help="Security test lab name for report header",
    )
    parser.add_argument(
        "--app-name",
        default="",
        help="Application name for report header",
    )
    parser.add_argument(
        "--app-version",
        default="",
        help="Application version for report header",
    )
    parser.add_argument(
        "--company",
        default="",
        help="Company name for report header",
    )
    parser.add_argument(
        "--json-only",
        action="store_true",
        help="Skip .docx generation, produce only JSON",
    )
    parser.add_argument(
        "--coverage",
        action="store_true",
        help="Print how many requirements each provider's checks automate, "
        "and exit (reads only the packaged list; no cloud access)",
    )
    parser.add_argument(
        "--signing-key",
        metavar="PATH",
        default=None,
        help="Path to the lab's Ed25519 private key file (PEM) used to sign the results "
        f"file (default: the path in {SIGNING_KEY_ENV}); a path, never the key itself. "
        "Create one with 'ada-cloud-audit keygen'.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Detailed console output during assessment",
    )
    args = parser.parse_args(argv)
    # Read here rather than as the option's default, so an error can name the setting.
    args.signing_key_source = "--signing-key"
    if args.signing_key is None:
        args.signing_key = os.environ.get(SIGNING_KEY_ENV) or None
        args.signing_key_source = SIGNING_KEY_ENV
    return args


_PROVIDERS_BY_KEY = {key: provider for provider, key in PROVIDER_KEYS.items()}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run_assessment(args: argparse.Namespace, plan: RunPlan) -> AssessmentReport:
    """Run the planned requirement list against the cloud and return the report."""
    provider = plan.provider

    # Create provider-specific session
    if provider == Provider.AZURE:
        from azure.identity import DefaultAzureCredential
        from ada_cloud_audit.checks.azure.base import AzureSession

        credential = DefaultAzureCredential()
        subscription_id = args.subscription or os.environ.get("AZURE_SUBSCRIPTION_ID")
        if not subscription_id:
            logger.error("Azure subscription ID required. Use --subscription or set AZURE_SUBSCRIPTION_ID.")
            sys.exit(1)
        session = AzureSession(credential=credential, subscription_id=subscription_id)
    elif provider == Provider.GCP:
        import google.auth
        from ada_cloud_audit.checks.gcp.base import GCPSession

        credentials, default_project = google.auth.default()
        project_id = args.project or default_project
        if not project_id:
            logger.error("GCP project ID required. Use --project or set GOOGLE_CLOUD_PROJECT.")
            sys.exit(1)
        session = GCPSession(credentials=credentials, project_id=project_id)
    else:
        import boto3
        session_kwargs = {}
        if args.profile:
            session_kwargs["profile_name"] = args.profile
        if args.region:
            session_kwargs["region_name"] = args.region
        session = boto3.Session(**session_kwargs)

        # Ensure the session has a region.  EC2 instance roles and minimal
        # AWS CLI configs often omit the default region, which causes every
        # regional service client to fail with "You must specify a region."
        if session.region_name is None:
            # Try the EC2 instance metadata service (IMDS) for the
            # current region — works on any EC2 instance.
            try:
                import urllib.request
                url = "http://169.254.169.254/latest/meta-data/placement/region"
                req = urllib.request.Request(url, headers={"X-aws-ec2-metadata-token-ttl-seconds": "21600"})
                # IMDSv2: get token first
                token_req = urllib.request.Request(
                    "http://169.254.169.254/latest/api/token",
                    method="PUT",
                    headers={"X-aws-ec2-metadata-token-ttl-seconds": "21600"},
                )
                token = urllib.request.urlopen(token_req, timeout=2).read().decode()
                req = urllib.request.Request(url, headers={"X-aws-ec2-metadata-token": token})
                detected_region = urllib.request.urlopen(req, timeout=2).read().decode().strip()
            except Exception:
                detected_region = "us-east-1"
                logger.warning(
                    "No AWS region configured and IMDS not available. "
                    "Falling back to %s. Use --region or AWS_DEFAULT_REGION to override.",
                    detected_region,
                )
            session_kwargs["region_name"] = detected_region
            session = boto3.Session(**session_kwargs)

    def progress(message: str) -> None:
        if args.verbose:
            print(message)

    try:
        identity = identify(provider, session)
    except IdentityError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)

    started_at = _utc_now()
    results = run_checks(plan, session, progress)
    finished_at = _utc_now()
    return build_report(
        plan, results, args,
        scope=identity.scope, principal=identity.principal,
        started_at=started_at, finished_at=finished_at,
    )


def keygen_main(argv: list[str]) -> None:
    """``ada-cloud-audit keygen``: write a lab's signing key pair."""
    parser = ArgumentParser(
        prog="ada-cloud-audit keygen",
        description="Generate an Ed25519 key pair for signing results files. "
        "Keep the .key file private; the .pub file goes in the verifier's trusted keys.",
    )
    parser.add_argument("--out-dir", required=True, help="Directory for the key pair")
    parser.add_argument(
        "--name", default="lab", help="File name for the pair: NAME.key and NAME.pub (default: lab)"
    )
    args = parser.parse_args(argv)
    try:
        key_path, pub_path, key_fingerprint = generate_keypair(Path(args.out_dir), args.name)
    except SigningError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
    print(f"Private key: {key_path}")
    print(f"Public key: {pub_path}")
    print(f"Public key fingerprint: {key_fingerprint}")


def verify_main(argv: list[str]) -> None:
    """``ada-cloud-audit verify``: check a lab's results files. Needs no cloud access."""
    from ada_cloud_audit.evidence.rollup import (
        ROLLUP_FILES,
        RollupError,
        build_rollup,
        check_manifest,
        write_rollup,
    )
    from ada_cloud_audit.evidence.verify import collect_run_files, verify_file
    from ada_cloud_audit.requirements_list import ListError, load_requirement_list

    parser = ArgumentParser(
        prog="ada-cloud-audit verify",
        description="Check results files: signature, requirement list and requirement IDs. "
        "Exits 1 if any file fails.",
    )
    parser.add_argument("paths", nargs="+", metavar="PATH", help="Results files or directories of them")
    parser.add_argument(
        "--trusted-keys", required=True, help="JSON file listing the trusted labs' public keys"
    )
    parser.add_argument(
        "--scope",
        metavar="FILE",
        help="Scope manifest (CSV with provider and scope_id columns): the units that must have a run",
    )
    parser.add_argument(
        "--out-dir",
        default="./verify-output",
        help="Directory for rollup.json and rollup.csv (default: ./verify-output)",
    )
    args = parser.parse_args(argv)
    try:
        trusted = load_trusted_keys(Path(args.trusted_keys))
        req_list = load_requirement_list()
    except (SigningError, ListError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
    skipped: list[Path] = []
    unchecked: list[str] = []
    files = collect_run_files([Path(p) for p in args.paths], skipped, unchecked)
    for path in skipped:
        print(f"SKIPPED {path}: roll-up file")
    for text in unchecked:
        print(f"WARNING: {text}", file=sys.stderr)
    if not files:
        print("ERROR: no run files found", file=sys.stderr)
        sys.exit(2)
    outcomes = [verify_file(path, trusted, req_list) for path in files]
    for outcome in outcomes:
        if outcome.ok:
            print(f"VERIFIED {outcome.path} ({outcome.lab_name})")
        else:
            print(f"FAILED {outcome.path}: {outcome.reason}")
    out_dir = Path(args.out_dir)

    def stop(code: int, warnings: list[str] = ()) -> None:
        for text in warnings:
            print(f"WARNING: {text}", file=sys.stderr)
        stale = [n for n in ROLLUP_FILES if (out_dir / n).exists()]
        if stale:
            print(
                f"WARNING: {' and '.join(stale)} in {out_dir} are left over from an earlier "
                f"run and were not updated",
                file=sys.stderr,
            )
        sys.exit(code)

    if not all(o.ok for o in outcomes):
        stop(1)
    try:
        rollup = build_rollup(outcomes, req_list)
    except RollupError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        stop(1)
    if args.scope:
        try:
            missing, unexpected = check_manifest(rollup, Path(args.scope))
        except RollupError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            stop(2)
        rollup["warnings"].extend(
            f"{unit} has a run but is not in the scope manifest" for unit in unexpected
        )
        if missing:
            for unit in missing:
                print(f"MISSING {unit}")
            stop(1, rollup["warnings"])
    for text in rollup["warnings"]:
        print(f"WARNING: {text}", file=sys.stderr)
    rollup["warnings"][:0] = unchecked  # printed when the files were collected
    try:
        write_rollup(rollup, out_dir)
    except RollupError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        stop(2)
    print(f"Roll-up written to: {out_dir}")


# Subcommands are dispatched on the first argument; any other argument list
# is an assessment run.
SUBCOMMANDS = {"keygen": keygen_main, "verify": verify_main}


def main(argv: list[str] | None = None) -> None:
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] in SUBCOMMANDS:
        SUBCOMMANDS[argv[0]](argv[1:])
        return

    args = parse_args(argv)

    # Configure logging
    log_level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if args.coverage:
        from ada_cloud_audit.coverage import build_coverage, current_registries, format_coverage
        from ada_cloud_audit.requirements_list import ListError, load_requirement_list

        try:
            req_list = load_requirement_list()
        except ListError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            sys.exit(2)
        registries, parked, available = current_registries()
        print(format_coverage(build_coverage(req_list, registries, parked, available)))
        sys.exit(0)

    # Fail closed before touching the cloud or the output directory.
    try:
        plan = prepare_run(_PROVIDERS_BY_KEY[args.provider])
    except RunnerError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)

    # Load the signing key before any cloud call, so a bad key costs nothing.
    signing_key = None
    if args.signing_key is None:
        print(UNSIGNED_WARNING, file=sys.stderr)
    else:
        try:
            signing_key = load_signing_key(args.signing_key, args.signing_key_source)
        except SigningError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            sys.exit(2)

    print(f"\nADA Cloud Assessment Tool")
    print(f"Provider: {args.provider.upper()}")
    if args.provider.upper() == "AZURE":
        print(f"Subscription: {args.subscription or os.environ.get('AZURE_SUBSCRIPTION_ID', '(not set)')}")
    elif args.provider.upper() == "GCP":
        project_id = args.project or "(default from credentials)"
        print(f"Project: {project_id}")
    else:
        print(f"Profile: {args.profile or 'default'}")
    print(f"Output: {args.output_dir}")
    print()

    # Run assessment
    report = run_assessment(args, plan)

    # Create output directory
    os.makedirs(args.output_dir, exist_ok=True)

    # Write JSON report
    json_path = os.path.join(args.output_dir, "assessment_results.json")
    write_json_report(report, json_path, signing_key=signing_key)
    print(f"\nJSON report written to: {json_path}")
    if signing_key is None:
        # Again: the first warning has scrolled away during the run.
        print(UNSIGNED_WARNING, file=sys.stderr)

    # Write DOCX reports if not json-only
    if not args.json_only:
        print(
            "WARNING: DOCX reports are deprecated and will be removed in a later "
            "release. assessment_results.json is the tool's complete record of this run.",
            file=sys.stderr,
        )
        try:
            from ada_cloud_audit.report.compliance_report import write_compliance_report
            from ada_cloud_audit.report.developer_report import write_developer_report

            compliance_path = os.path.join(
                args.output_dir, "Cloud App and Config Compliance Report.docx"
            )
            developer_path = os.path.join(
                args.output_dir, "Cloud App and Config Developer Test Report.docx"
            )

            # Locate templates
            repo_root = os.path.dirname(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            )
            template_dir = os.path.join(
                repo_root, "Submission Forms and Templates", "Lab Templates"
            )

            compliance_template = os.path.join(
                template_dir, "Cloud App and Config Compliance Report.docx"
            )
            developer_template = os.path.join(
                template_dir, "Cloud App and Config Developer Test Report.docx"
            )

            if os.path.exists(compliance_template):
                write_compliance_report(report, compliance_template, compliance_path)
                print(f"Compliance report written to: {compliance_path}")
            else:
                print(f"WARNING: Compliance report template not found at {compliance_template}")

            if os.path.exists(developer_template):
                write_developer_report(report, developer_template, developer_path)
                print(f"Developer test report written to: {developer_path}")
            else:
                print(f"WARNING: Developer test report template not found at {developer_template}")
        except ImportError:
            print("WARNING: python-docx not installed, skipping DOCX report generation")
        except Exception as e:
            print(f"WARNING: Error generating DOCX reports: {e}")

    # Print summary
    def count(verdict: Verdict) -> int:
        return sum(
            1 for r in report.results
            if r.status == Status.AUTOMATED and r.verdict == verdict
        )

    manual_count = sum(1 for r in report.results if r.status == Status.MANUAL)
    retired_count = sum(1 for r in report.results if r.status == Status.RETIRED)
    total = len(report.results)

    print(f"\n{'='*50}")
    print(f"Assessment Summary ({total} requirements)")
    print(f"{'='*50}")
    print(f"  PASS:           {count(Verdict.PASS)}")
    print(f"  FAIL:           {count(Verdict.FAIL)}")
    print(f"  NOT APPLICABLE: {count(Verdict.NOT_APPLICABLE)}")
    print(f"  INCONCLUSIVE:   {count(Verdict.INCONCLUSIVE)}")
    print(f"  MANUAL:         {manual_count}")
    print(f"  RETIRED:        {retired_count}")
    print(f"  Overall:        {overall_value(report.results)}")
    print(f"{'='*50}")
