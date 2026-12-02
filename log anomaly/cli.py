from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from detector.engine import DetectionEngine
from detector.models import DetectionConfig


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinellog",
        description="SentinelLog — SOC Log Anomaly & Intrusion Detector CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    analyze_p = sub.add_parser("analyze", help="Analyze a log file and output detection report")
    analyze_p.add_argument("logfile", type=Path, help="Path to log file (.log, .txt, .jsonl)")
    analyze_p.add_argument(
        "--format",
        dest="log_format",
        default="auto",
        choices=["auto", "auth", "web", "firewall", "json"],
        help="Log format (default: auto)",
    )
    analyze_p.add_argument("--zscore", type=float, default=2.5, help="Modified Z-score spike threshold")
    analyze_p.add_argument("--entropy", type=float, default=4.2, help="Shannon entropy threshold")
    analyze_p.add_argument("--bucket-minutes", type=int, default=1, help="Timeline bucket size in minutes")
    analyze_p.add_argument("--allowlist", default="", help="Comma-separated allowlisted IPs or CIDRs")
    analyze_p.add_argument("--output", type=Path, default=None, help="Optional path to write full JSON report")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        if not args.logfile.exists():
            print(f"[ERROR] File not found: {args.logfile}", file=sys.stderr)
            return 2

        raw = args.logfile.read_text(encoding="utf-8", errors="replace")
        allowlist = [x.strip() for x in args.allowlist.split(",") if x.strip()]
        cfg = DetectionConfig(
            log_format=args.log_format,
            zscore_threshold=args.zscore,
            entropy_threshold=args.entropy,
            bucket_minutes=args.bucket_minutes,
            allowlist_ips=allowlist,
        )
        engine = DetectionEngine()
        report = engine.analyze(raw, config=cfg)

        if args.output:
            args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")

        s = report["summary"]
        print(f"=== SentinelLog Analysis: {args.logfile} ===")
        print(
            f"Lines: {s['total_lines']} | Parsed: {s['parse_success_rate']}% | "
            f"Alerts: {s['alert_count']} | Anomalies: {s['anomaly_count']} | "
            f"Incidents: {s['incident_count']} | Peak Risk: {s['peak_risk_score']}/100"
        )
        for inc in report["incidents"]:
            print(
                f"  [{inc['severity']}] {inc['incident_id']} {inc['entity']} "
                f"(Risk {inc['risk_score']}/100) - {inc['narrative']}"
            )
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
