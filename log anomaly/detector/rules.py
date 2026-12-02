from __future__ import annotations

import json
import re
from collections import defaultdict, deque
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

from detector.models import Alert, DetectionConfig, NormalizedEvent

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "soc_rules.json"


def load_rules(rules_path: Path | None = None) -> list[dict[str, Any]]:
    """Load SOC detection rules from JSON catalog."""
    path = rules_path or DEFAULT_RULES_PATH
    with path.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)
    return payload.get("rules", [])


def _decode_multi(text: str) -> str:
    """Decode URL-encoded payloads up to two passes to catch double-encoding."""
    decoded = unquote_plus(text)
    second = unquote_plus(decoded)
    return f"{text} {decoded} {second}" if second != text else text


def _entity_for(ev: NormalizedEvent, group_by: str = "src_ip") -> str:
    val = getattr(ev, group_by, "") or ev.src_ip or ev.user or ev.dst_ip or "unknown"
    return str(val)


def _match_logsource(ev: NormalizedEvent, logsource: str) -> bool:
    if logsource == "any":
        return True
    return ev.source_type == logsource


def _window_slices(
    events: list[NormalizedEvent], window_seconds: int
) -> list[list[NormalizedEvent]]:
    """Group events into maximal bursts exceeding window boundaries."""
    if not events:
        return []
    # Sort events with timestamps first; untimestamped events stay in insertion order
    ordered = sorted(
        events,
        key=lambda e: (e.timestamp is None, e.timestamp.timestamp() if e.timestamp else e.line_number),
    )
    bursts: list[list[NormalizedEvent]] = []
    window: deque[NormalizedEvent] = deque()

    for ev in ordered:
        if ev.timestamp is not None:
            cutoff = ev.timestamp - timedelta(seconds=window_seconds)
            while window and window[0].timestamp is not None and window[0].timestamp < cutoff:
                window.popleft()
        window.append(ev)
        bursts.append(list(window))
    return bursts


def evaluate_rules(
    events: list[NormalizedEvent],
    rules: list[dict[str, Any]],
    config: DetectionConfig,
) -> list[Alert]:
    """Evaluate pattern, threshold, distinct-threshold, sequence, and scanner rules."""
    alerts: list[Alert] = []
    disabled = set(config.disabled_rules)
    alert_seq = 1

    def next_id() -> str:
        nonlocal alert_seq
        aid = f"ALT-{alert_seq:04d}"
        alert_seq += 1
        return aid

    for rule in rules:
        rid = rule["id"]
        if not rule.get("enabled", True) or rid in disabled:
            continue

        rule_type = rule["type"]
        logsource = rule.get("logsource", "any")
        scoped = [ev for ev in events if ev.parse_ok and _match_logsource(ev, logsource)]
        if not scoped:
            continue

        threshold_override = config.threshold_overrides.get(rid)

        if rule_type == "pattern":
            compiled = [re.compile(p, re.IGNORECASE) for p in rule.get("patterns", [])]
            grouped_matches: dict[str, list[NormalizedEvent]] = defaultdict(list)

            for ev in scoped:
                haystack = _decode_multi(f"{ev.path} {ev.message} {ev.raw}")
                if any(rx.search(haystack) for rx in compiled):
                    entity = _entity_for(ev, rule.get("group_by", "src_ip"))
                    grouped_matches[entity].append(ev)

            for entity, matched in grouped_matches.items():
                alerts.append(
                    _build_alert(next_id(), rule, entity, matched, f"Matched {len(matched)} event(s) for {rule['title']}")
                )

        elif rule_type == "threshold":
            action = rule.get("action", "")
            group_by = rule.get("group_by", "src_ip")
            threshold = int(threshold_override or rule.get("threshold", 5))
            window_sec = int(rule.get("window_seconds", 120))

            by_entity: dict[str, list[NormalizedEvent]] = defaultdict(list)
            for ev in scoped:
                if not action or ev.action == action:
                    by_entity[_entity_for(ev, group_by)].append(ev)

            for entity, evs in by_entity.items():
                best_burst: list[NormalizedEvent] = []
                for burst in _window_slices(evs, window_sec):
                    if len(burst) >= threshold and len(burst) >= len(best_burst):
                        best_burst = burst
                if best_burst:
                    alerts.append(
                        _build_alert(
                            next_id(),
                            rule,
                            entity,
                            best_burst,
                            f"{len(best_burst)} '{action}' events from {entity} within {window_sec}s (threshold={threshold})",
                        )
                    )

        elif rule_type == "distinct_threshold":
            action = rule.get("action", "any")
            group_by = rule.get("group_by", "src_ip")
            distinct_field = rule.get("distinct_field", "user")
            threshold = int(threshold_override or rule.get("threshold", 4))
            window_sec = int(rule.get("window_seconds", 300))

            by_entity: dict[str, list[NormalizedEvent]] = defaultdict(list)
            for ev in scoped:
                if action == "any" or ev.action == action:
                    val = getattr(ev, distinct_field, None)
                    if val not in (None, ""):
                        by_entity[_entity_for(ev, group_by)].append(ev)

            for entity, evs in by_entity.items():
                best_burst: list[NormalizedEvent] = []
                best_distinct: set[Any] = set()
                for burst in _window_slices(evs, window_sec):
                    distinct_vals = {getattr(e, distinct_field) for e in burst if getattr(e, distinct_field) not in (None, "")}
                    if len(distinct_vals) >= threshold and len(distinct_vals) >= len(best_distinct):
                        best_burst = burst
                        best_distinct = distinct_vals
                if best_burst:
                    sample_vals = ", ".join(sorted(str(v) for v in best_distinct)[:6])
                    alerts.append(
                        _build_alert(
                            next_id(),
                            rule,
                            entity,
                            best_burst,
                            f"{entity} targeted {len(best_distinct)} distinct {distinct_field} values ({sample_vals}) within {window_sec}s",
                        )
                    )

        elif rule_type == "sequence":
            prior_action = rule.get("prior_action", "auth_failure")
            followup_action = rule.get("followup_action", "auth_success")
            prior_min = int(threshold_override or rule.get("prior_min_count", 3))
            group_by = rule.get("group_by", "src_ip")
            window_sec = int(rule.get("window_seconds", 600))

            by_entity: dict[str, list[NormalizedEvent]] = defaultdict(list)
            for ev in scoped:
                if ev.action in (prior_action, followup_action):
                    by_entity[_entity_for(ev, group_by)].append(ev)

            for entity, evs in by_entity.items():
                ordered = sorted(
                    evs,
                    key=lambda e: (e.timestamp is None, e.timestamp.timestamp() if e.timestamp else e.line_number),
                )
                failures: deque[NormalizedEvent] = deque()
                matched_chain: list[NormalizedEvent] = []
                for ev in ordered:
                    if ev.action == prior_action:
                        if ev.timestamp is not None:
                            cutoff = ev.timestamp - timedelta(seconds=window_sec)
                            while failures and failures[0].timestamp and failures[0].timestamp < cutoff:
                                failures.popleft()
                        failures.append(ev)
                    elif ev.action == followup_action:
                        if ev.timestamp is not None:
                            cutoff = ev.timestamp - timedelta(seconds=window_sec)
                            while failures and failures[0].timestamp and failures[0].timestamp < cutoff:
                                failures.popleft()
                        if len(failures) >= prior_min:
                            matched_chain = [*list(failures)[-prior_min:], ev]
                            break
                if matched_chain:
                    alerts.append(
                        _build_alert(
                            next_id(),
                            rule,
                            entity,
                            matched_chain,
                            f"{entity} succeeded ({followup_action}) after {prior_min}+ {prior_action} attempts within {window_sec}s",
                        )
                    )

        elif rule_type == "scanner":
            agents = [a.lower() for a in rule.get("scanner_agents", [])]
            err_threshold = int(threshold_override or rule.get("error_threshold", 8))
            window_sec = int(rule.get("window_seconds", 60))

            ua_hits: dict[str, list[NormalizedEvent]] = defaultdict(list)
            err_events: dict[str, list[NormalizedEvent]] = defaultdict(list)

            for ev in scoped:
                entity = _entity_for(ev, "src_ip")
                ua_low = ev.user_agent.lower()
                if ua_low and any(sig in ua_low for sig in agents):
                    ua_hits[entity].append(ev)
                if ev.status_code in (401, 403, 404):
                    err_events[entity].append(ev)

            flagged_entities = set(ua_hits.keys())
            for entity, matched in ua_hits.items():
                alerts.append(
                    _build_alert(
                        next_id(),
                        rule,
                        entity,
                        matched,
                        f"Offensive scanner User-Agent detected from {entity} ({len(matched)} requests)",
                    )
                )

            for entity, evs in err_events.items():
                if entity in flagged_entities:
                    continue
                best_burst: list[NormalizedEvent] = []
                for burst in _window_slices(evs, window_sec):
                    if len(burst) >= err_threshold and len(burst) >= len(best_burst):
                        best_burst = burst
                if best_burst:
                    alerts.append(
                        _build_alert(
                            next_id(),
                            rule,
                            entity,
                            best_burst,
                            f"Directory enumeration burst: {len(best_burst)} HTTP 401/403/404 responses from {entity} in {window_sec}s",
                        )
                    )

        elif rule_type == "bytes_threshold":
            limit = int(threshold_override or rule.get("bytes_threshold", 5_000_000))
            by_pair: dict[str, list[NormalizedEvent]] = defaultdict(list)
            for ev in scoped:
                if ev.bytes_out > 0:
                    key = ev.src_ip or "unknown"
                    by_pair[key].append(ev)

            for entity, evs in by_pair.items():
                big = [e for e in evs if e.bytes_out >= limit]
                total = sum(e.bytes_out for e in evs)
                if big or total >= limit * 2:
                    matched = big if big else evs
                    mb = total / (1024 * 1024)
                    alerts.append(
                        _build_alert(
                            next_id(),
                            rule,
                            entity,
                            matched,
                            f"High outbound transfer from {entity}: {mb:.2f} MB across {len(matched)} flow(s)",
                        )
                    )

    alerts.sort(
        key=lambda a: (
            {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(a.severity, 0),
            a.risk_points,
            a.count,
        ),
        reverse=True,
    )
    return alerts


def _build_alert(
    alert_id: str,
    rule: dict[str, Any],
    entity: str,
    matched: list[NormalizedEvent],
    summary: str,
) -> Alert:
    times = [e.timestamp_iso for e in matched if e.timestamp_iso]
    return Alert(
        alert_id=alert_id,
        rule_id=rule["id"],
        title=rule["title"],
        severity=rule["severity"],
        tactic=rule["tactic"],
        mitre_id=rule["mitre_id"],
        entity=entity,
        source_type=rule.get("logsource", "any"),
        count=len(matched),
        risk_points=int(rule.get("risk_points", 20)),
        first_seen=min(times) if times else "",
        last_seen=max(times) if times else "",
        summary=summary,
        remediation=rule.get("remediation", ""),
        sample_lines=[e.line_number for e in matched[:8]],
        evidence=[e.raw for e in matched[:5]],
    )
