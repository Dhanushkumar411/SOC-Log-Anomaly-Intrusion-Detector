from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


@dataclass
class NormalizedEvent:
    """Canonical event schema produced by all log format parsers."""

    line_number: int
    raw: str
    source_type: str  # auth | web | firewall | json | unknown
    timestamp: datetime | None = None
    timestamp_iso: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: int | None = None
    protocol: str = ""
    user: str = ""
    action: str = ""  # auth_failure, auth_success, sudo, allow, drop, http_request, cloud_event
    method: str = ""
    path: str = ""
    status_code: int | None = None
    bytes_out: int = 0
    user_agent: str = ""
    message: str = ""
    parse_ok: bool = True

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["timestamp"] = self.timestamp_iso
        return data


@dataclass
class Alert:
    """Signature or behavioral rule match mapped to MITRE ATT&CK."""

    alert_id: str
    rule_id: str
    title: str
    severity: str
    tactic: str
    mitre_id: str
    entity: str
    source_type: str
    count: int
    risk_points: int
    first_seen: str
    last_seen: str
    summary: str
    remediation: str
    sample_lines: list[int] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AnomalyFinding:
    """Statistical or unsupervised behavioral anomaly finding."""

    anomaly_id: str
    detector: str  # volume_spike | entropy_payload | c2_beacon | bytes_outlier | off_hours_auth | error_ratio
    title: str
    severity: str
    entity: str
    score: float
    metric_label: str
    metric_value: str
    baseline_value: str
    risk_points: int
    timestamp: str
    description: str
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Incident:
    """Correlated multi-signal security incident grouped by primary entity."""

    incident_id: str
    entity: str
    severity: str
    risk_score: int
    tactics: list[str]
    mitre_ids: list[str]
    alert_count: int
    anomaly_count: int
    first_seen: str
    last_seen: str
    narrative: str
    alerts: list[str] = field(default_factory=list)
    anomalies: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DetectionConfig:
    """Runtime tuning knobs for SOC analysts and API callers."""

    log_format: str = "auto"  # auto | auth | web | firewall | json
    zscore_threshold: float = 2.5
    entropy_threshold: float = 4.2
    bucket_minutes: int = 1
    allowlist_ips: list[str] = field(default_factory=list)
    disabled_rules: list[str] = field(default_factory=list)
    threshold_overrides: dict[str, int] = field(default_factory=dict)
