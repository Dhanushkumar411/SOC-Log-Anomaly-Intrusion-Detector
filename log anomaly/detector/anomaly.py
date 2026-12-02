from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote_plus

from detector.models import AnomalyFinding, DetectionConfig, NormalizedEvent


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _bucket_key(dt: datetime, bucket_minutes: int) -> str:
    utc = dt.astimezone(timezone.utc)
    floored_min = (utc.minute // bucket_minutes) * bucket_minutes
    floored = utc.replace(minute=floored_min, second=0, microsecond=0)
    return floored.isoformat().replace("+00:00", "Z")


def detect_anomalies(
    events: list[NormalizedEvent], config: DetectionConfig
) -> tuple[list[AnomalyFinding], list[dict[str, Any]]]:
    """Run statistical & behavioral anomaly detectors and return findings + timeline."""
    findings: list[AnomalyFinding] = []
    seq = 1

    def next_id() -> str:
        nonlocal seq
        aid = f"ANM-{seq:04d}"
        seq += 1
        return aid

    # 1. Time-bucket traffic volume spike detection (Modified Z-score + Z-score fallback)
    bucket_counts: Counter[str] = Counter()
    bucket_events: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        if ev.timestamp is not None:
            key = _bucket_key(ev.timestamp, max(1, config.bucket_minutes))
            bucket_counts[key] += 1
            bucket_events[key].append(ev)

    timeline: list[dict[str, Any]] = []
    if bucket_counts:
        sorted_keys = sorted(bucket_counts.keys())
        values = [float(bucket_counts[k]) for k in sorted_keys]
        med = statistics.median(values)
        deviations = [abs(v - med) for v in values]
        mad = statistics.median(deviations)
        mean_val = statistics.mean(values)
        stdev_val = statistics.pstdev(values) if len(values) > 1 else 0.0

        for k in sorted_keys:
            count = bucket_counts[k]
            if mad > 0:
                score = 0.6745 * (count - med) / mad
            elif stdev_val > 0:
                score = (count - mean_val) / stdev_val
            else:
                score = 0.0

            is_spike = len(values) >= 3 and score >= config.zscore_threshold and count > med
            timeline.append(
                {
                    "bucket": k,
                    "count": count,
                    "zscore": round(score, 2),
                    "is_anomaly": is_spike,
                }
            )
            if is_spike:
                top_ip = Counter(e.src_ip for e in bucket_events[k] if e.src_ip).most_common(1)
                entity = top_ip[0][0] if top_ip else "global-traffic"
                sev = "CRITICAL" if score >= config.zscore_threshold * 1.8 else "HIGH"
                findings.append(
                    AnomalyFinding(
                        anomaly_id=next_id(),
                        detector="volume_spike",
                        title="Anomalous Log Volume Spike (Modified Z-Score)",
                        severity=sev,
                        entity=entity,
                        score=round(score, 2),
                        metric_label="Modified Z-Score",
                        metric_value=f"{count} events (Z={score:.2f})",
                        baseline_value=f"median={med:.1f} events/bucket",
                        risk_points=25 if sev == "HIGH" else 35,
                        timestamp=k,
                        description=f"Traffic burst of {count} events in {config.bucket_minutes}m bucket {k}, exceeding baseline median ({med:.1f}).",
                        evidence=[e.raw for e in bucket_events[k][:4]],
                    )
                )

    # 2. High-entropy URI / payload obfuscation detector
    entropy_hits: dict[str, list[tuple[float, NormalizedEvent]]] = defaultdict(list)
    for ev in events:
        if not ev.parse_ok:
            continue
        candidate = unquote_plus(ev.path or "")
        # Inspect query string or long path segments (skip short static URLs)
        target = candidate.split("?", 1)[1] if "?" in candidate else candidate
        if len(target) >= 24:
            ent = shannon_entropy(target)
            if ent >= config.entropy_threshold:
                entity = ev.src_ip or ev.user or "unknown"
                entropy_hits[entity].append((ent, ev))

    for entity, hits in entropy_hits.items():
        peak_ent, peak_ev = max(hits, key=lambda x: x[0])
        findings.append(
            AnomalyFinding(
                anomaly_id=next_id(),
                detector="entropy_payload",
                title="High-Entropy Obfuscated URI / Encoded Payload",
                severity="HIGH" if peak_ent >= config.entropy_threshold + 0.5 else "MEDIUM",
                entity=entity,
                score=round(peak_ent, 2),
                metric_label="Shannon Entropy",
                metric_value=f"{peak_ent:.2f} bits/char ({len(hits)} hits)",
                baseline_value=f"threshold={config.entropy_threshold:.2f} bits/char",
                risk_points=25,
                timestamp=peak_ev.timestamp_iso,
                description=f"Detected {len(hits)} request(s) from {entity} with unusually high character randomness (peak H={peak_ent:.2f}), indicative of base64/hex payloads or fuzzing.",
                evidence=[ev.raw for _, ev in hits[:4]],
            )
        )

    # 3. C2 Beaconing / Periodic Callback Detector (low inter-arrival jitter)
    flow_groups: dict[tuple[str, str, int | None], list[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        if ev.timestamp and ev.src_ip and ev.dst_ip and ev.source_type == "firewall":
            if ev.action in ("allow", "accept", ""):
                flow_groups[(ev.src_ip, ev.dst_ip, ev.dst_port)].append(ev)

    for (src_ip, dst_ip, dst_port), evs in flow_groups.items():
        if len(evs) < 5:
            continue
        ordered = sorted(evs, key=lambda e: e.timestamp.timestamp())  # type: ignore[union-attr]
        intervals = [
            ordered[i].timestamp.timestamp() - ordered[i - 1].timestamp.timestamp()  # type: ignore[union-attr]
            for i in range(1, len(ordered))
        ]
        positive = [iv for iv in intervals if iv > 0]
        if len(positive) < 4:
            continue
        mean_iv = statistics.mean(positive)
        std_iv = statistics.pstdev(positive)
        cv = (std_iv / mean_iv) if mean_iv > 0 else 1.0
        if 5.0 <= mean_iv <= 3600.0 and cv <= 0.25:
            findings.append(
                AnomalyFinding(
                    anomaly_id=next_id(),
                    detector="c2_beacon",
                    title="Periodic C2 Beaconing Pattern (Low-Jitter Callbacks)",
                    severity="CRITICAL" if cv <= 0.1 else "HIGH",
                    entity=src_ip,
                    score=round(1.0 - cv, 3),
                    metric_label="Inter-Arrival Jitter (CV)",
                    metric_value=f"CV={cv:.3f}, interval={mean_iv:.1f}s ({len(ordered)} flows)",
                    baseline_value="Normal human traffic CV > 0.50",
                    risk_points=40,
                    timestamp=ordered[-1].timestamp_iso,
                    description=f"Internal host {src_ip} connected to {dst_ip}:{dst_port or '?'} {len(ordered)} times at near-constant {mean_iv:.1f}s intervals (CV={cv:.3f}).",
                    evidence=[e.raw for e in ordered[:4]],
                )
            )

    # 4. Per-IP HTTP 4xx/5xx Error Ratio Outlier
    ip_http_total: Counter[str] = Counter()
    ip_http_errors: Counter[str] = Counter()
    ip_http_samples: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        if ev.source_type == "web" and ev.src_ip and ev.status_code is not None:
            ip_http_total[ev.src_ip] += 1
            if ev.status_code >= 400:
                ip_http_errors[ev.src_ip] += 1
                ip_http_samples[ev.src_ip].append(ev)

    for ip, total in ip_http_total.items():
        if total >= 6:
            err_ratio = ip_http_errors[ip] / total
            if err_ratio >= 0.70:
                findings.append(
                    AnomalyFinding(
                        anomaly_id=next_id(),
                        detector="error_ratio",
                        title="Abnormal HTTP 4xx/5xx Error Ratio",
                        severity="MEDIUM",
                        entity=ip,
                        score=round(err_ratio * 100, 1),
                        metric_label="Error Ratio",
                        metric_value=f"{err_ratio*100:.1f}% ({ip_http_errors[ip]}/{total})",
                        baseline_value="Expected < 20% error rate",
                        risk_points=18,
                        timestamp=ip_http_samples[ip][-1].timestamp_iso if ip_http_samples[ip] else "",
                        description=f"Client {ip} triggered {ip_http_errors[ip]} error responses out of {total} HTTP requests ({err_ratio*100:.1f}%), typical of probing or fuzzing.",
                        evidence=[e.raw for e in ip_http_samples[ip][:4]],
                    )
                )

    # 5. Off-Hours Privileged / Successful Authentication (00:00-05:59 UTC)
    off_hours_auth: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        if ev.source_type == "auth" and ev.action in ("auth_success", "sudo") and ev.timestamp is not None:
            hour = ev.timestamp.astimezone(timezone.utc).hour
            if 0 <= hour < 6:
                entity = ev.src_ip or ev.user or "unknown"
                off_hours_auth[entity].append(ev)

    for entity, evs in off_hours_auth.items():
        findings.append(
            AnomalyFinding(
                anomaly_id=next_id(),
                detector="off_hours_auth",
                title="Off-Hours Privileged / Interactive Authentication",
                severity="MEDIUM",
                entity=entity,
                score=float(len(evs)),
                metric_label="Off-Hours Sessions",
                metric_value=f"{len(evs)} event(s) between 00:00–05:59 UTC",
                baseline_value="Normal business window 06:00–23:59 UTC",
                risk_points=15,
                timestamp=evs[-1].timestamp_iso,
                description=f"Detected {len(evs)} off-hours authentication/sudo event(s) associated with {entity}.",
                evidence=[e.raw for e in evs[:4]],
            )
        )

    findings.sort(
        key=lambda f: ({"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(f.severity, 0), f.risk_points, f.score),
        reverse=True,
    )
    return findings, timeline
