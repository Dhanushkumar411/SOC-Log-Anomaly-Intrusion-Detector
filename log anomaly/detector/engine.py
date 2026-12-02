from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from detector.anomaly import detect_anomalies
from detector.models import (
    SEVERITY_ORDER,
    Alert,
    AnomalyFinding,
    DetectionConfig,
    Incident,
    NormalizedEvent,
)
from detector.parsers import parse_logs
from detector.rules import evaluate_rules, load_rules


def _parse_allowlist(entries: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in entries:
        token = raw.strip()
        if not token:
            continue
        try:
            nets.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            continue
    return nets


def _is_allowlisted(ip_str: str, nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    if not ip_str or not nets:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in nets)


def _severity_from_score(score: int, max_child_sev: str) -> str:
    if max_child_sev == "CRITICAL" or score >= 75:
        return "CRITICAL"
    if max_child_sev == "HIGH" or score >= 45:
        return "HIGH"
    if max_child_sev == "MEDIUM" or score >= 20:
        return "MEDIUM"
    return "LOW"


class DetectionEngine:
    """End-to-end SOC log parsing, rule evaluation, anomaly detection, and correlation."""

    def __init__(self, rules_path: Path | None = None) -> None:
        self.rules = load_rules(rules_path)

    def analyze(self, raw_logs: str, config: DetectionConfig | None = None) -> dict[str, Any]:
        cfg = config or DetectionConfig()
        all_events = parse_logs(raw_logs, log_format=cfg.log_format)

        allow_nets = _parse_allowlist(cfg.allowlist_ips)
        suppressed_count = 0
        events: list[NormalizedEvent] = []
        for ev in all_events:
            if _is_allowlisted(ev.src_ip, allow_nets):
                suppressed_count += 1
                continue
            events.append(ev)

        alerts = evaluate_rules(events, self.rules, cfg)
        anomalies, timeline = detect_anomalies(events, cfg)
        incidents, entity_leaderboard = self._correlate(alerts, anomalies)

        parse_errors = sum(1 for e in all_events if not e.parse_ok)
        source_breakdown = dict(Counter(e.source_type for e in events))
        severity_counts = Counter(a.severity for a in alerts)
        for an in anomalies:
            severity_counts[an.severity] += 1

        tactic_counts = Counter(a.tactic for a in alerts)
        mitre_techniques = sorted({a.mitre_id for a in alerts})
        peak_risk = max((i.risk_score for i in incidents), default=0)

        iocs = {
            "ips": sorted(
                {
                    *(a.entity for a in alerts if _looks_like_ip(a.entity)),
                    *(an.entity for an in anomalies if _looks_like_ip(an.entity)),
                }
            ),
            "users": sorted({e.user for e in events if e.user and e.action in ("auth_failure", "auth_success", "sudo")}),
            "mitre_techniques": mitre_techniques,
        }

        return {
            "summary": {
                "total_lines": len(all_events),
                "analyzed_events": len(events),
                "suppressed_events": suppressed_count,
                "parse_errors": parse_errors,
                "parse_success_rate": round(
                    ((len(all_events) - parse_errors) / len(all_events) * 100) if all_events else 100.0, 1
                ),
                "alert_count": len(alerts),
                "anomaly_count": len(anomalies),
                "incident_count": len(incidents),
                "peak_risk_score": peak_risk,
                "source_breakdown": source_breakdown,
                "severity_breakdown": {
                    "CRITICAL": severity_counts.get("CRITICAL", 0),
                    "HIGH": severity_counts.get("HIGH", 0),
                    "MEDIUM": severity_counts.get("MEDIUM", 0),
                    "LOW": severity_counts.get("LOW", 0),
                },
                "tactic_breakdown": dict(tactic_counts),
            },
            "timeline": timeline,
            "incidents": [i.to_dict() for i in incidents],
            "alerts": [a.to_dict() for a in alerts],
            "anomalies": [an.to_dict() for an in anomalies],
            "entity_leaderboard": entity_leaderboard,
            "iocs": iocs,
            "events": [e.to_dict() for e in events[:300]],
            "rules": self.rules,
        }

    def _correlate(
        self, alerts: list[Alert], anomalies: list[AnomalyFinding]
    ) -> tuple[list[Incident], list[dict[str, Any]]]:
        entity_alerts: dict[str, list[Alert]] = defaultdict(list)
        entity_anomalies: dict[str, list[AnomalyFinding]] = defaultdict(list)

        for al in alerts:
            entity_alerts[al.entity].append(al)
        for an in anomalies:
            entity_anomalies[an.entity].append(an)

        entities = sorted(set(entity_alerts.keys()) | set(entity_anomalies.keys()))
        incidents: list[Incident] = []
        leaderboard: list[dict[str, Any]] = []

        for idx, entity in enumerate(entities, start=1):
            al_list = entity_alerts[entity]
            an_list = entity_anomalies[entity]

            raw_score = sum(a.risk_points for a in al_list) + sum(an.risk_points for an in an_list)
            # Multi-tactic kill-chain bonus
            tactics = sorted({a.tactic for a in al_list})
            if len(tactics) >= 2:
                raw_score += 15
            risk_score = min(100, raw_score)

            child_sevs = [*(a.severity for a in al_list), *(an.severity for an in an_list)]
            max_child = max(child_sevs, key=lambda s: SEVERITY_ORDER.get(s, 0), default="LOW")
            severity = _severity_from_score(risk_score, max_child)

            mitre_ids = sorted({a.mitre_id for a in al_list})
            timestamps = [
                *(a.first_seen for a in al_list if a.first_seen),
                *(a.last_seen for a in al_list if a.last_seen),
                *(an.timestamp for an in an_list if an.timestamp),
            ]
            first_seen = min(timestamps) if timestamps else ""
            last_seen = max(timestamps) if timestamps else ""

            rule_titles = [a.title for a in al_list]
            anom_titles = [an.title for an in an_list]
            parts: list[str] = []
            if rule_titles:
                parts.append(f"Triggered {len(al_list)} rule(s): {', '.join(rule_titles[:3])}")
            if anom_titles:
                parts.append(f"Exhibited {len(an_list)} anomaly signal(s): {', '.join(anom_titles[:2])}")
            if len(tactics) >= 2:
                parts.append(f"Spans {len(tactics)} MITRE tactics ({' -> '.join(tactics)})")

            inc = Incident(
                incident_id=f"INC-{idx:04d}",
                entity=entity,
                severity=severity,
                risk_score=risk_score,
                tactics=tactics,
                mitre_ids=mitre_ids,
                alert_count=len(al_list),
                anomaly_count=len(an_list),
                first_seen=first_seen,
                last_seen=last_seen,
                narrative=". ".join(parts) + ".",
                alerts=[a.alert_id for a in al_list],
                anomalies=[an.anomaly_id for an in an_list],
            )
            incidents.append(inc)
            leaderboard.append(
                {
                    "entity": entity,
                    "risk_score": risk_score,
                    "severity": severity,
                    "alerts": len(al_list),
                    "anomalies": len(an_list),
                    "tactics": tactics,
                }
            )

        incidents.sort(key=lambda i: (i.risk_score, SEVERITY_ORDER.get(i.severity, 0)), reverse=True)
        leaderboard.sort(key=lambda x: x["risk_score"], reverse=True)
        return incidents, leaderboard[:15]


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
