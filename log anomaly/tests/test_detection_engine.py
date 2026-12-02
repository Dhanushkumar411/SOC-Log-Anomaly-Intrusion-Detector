from detector.anomaly import shannon_entropy
from detector.engine import DetectionEngine
from detector.models import DetectionConfig
from detector.samples import SCENARIOS


def test_mixed_incident_triggers_rules_anomalies_and_correlation():
    engine = DetectionEngine()
    report = engine.analyze(SCENARIOS["mixed_incident"]["logs"])

    rule_ids = {a["rule_id"] for a in report["alerts"]}
    detectors = {an["detector"] for an in report["anomalies"]}

    assert "SOC-AUTH-001" in rule_ids  # SSH brute force
    assert "SOC-AUTH-002" in rule_ids  # Password spray
    assert "SOC-AUTH-003" in rule_ids  # Compromise after brute force
    assert "SOC-AUTH-004" in rule_ids  # Sudo escalation
    assert "SOC-WEB-001" in rule_ids   # SQLi
    assert "SOC-WEB-003" in rule_ids   # Path traversal
    assert "SOC-WEB-004" in rule_ids   # Command injection
    assert "SOC-WEB-005" in rule_ids   # Scanner UA / 404 burst
    assert "SOC-NET-001" in rule_ids   # Port scan
    assert "SOC-NET-002" in rule_ids   # Exfiltration
    assert "SOC-CLOUD-001" in rule_ids # StopLogging / CreateAccessKey

    assert "c2_beacon" in detectors
    assert "entropy_payload" in detectors
    assert report["summary"]["incident_count"] >= 3
    assert report["summary"]["peak_risk_score"] >= 75


def test_allowlist_suppresses_trusted_subnet():
    engine = DetectionEngine()
    cfg = DetectionConfig(allowlist_ips=["185.220.101.42", "45.155.205.0/24"])
    report = engine.analyze(SCENARIOS["mixed_incident"]["logs"], config=cfg)

    entities = {a["entity"] for a in report["alerts"]}
    assert "185.220.101.42" not in entities
    assert "45.155.205.91" not in entities
    assert report["summary"]["suppressed_events"] > 0


def test_disabled_rule_tuning():
    engine = DetectionEngine()
    cfg = DetectionConfig(disabled_rules=["SOC-WEB-001", "SOC-AUTH-001"])
    report = engine.analyze(SCENARIOS["mixed_incident"]["logs"], config=cfg)

    rule_ids = {a["rule_id"] for a in report["alerts"]}
    assert "SOC-WEB-001" not in rule_ids
    assert "SOC-AUTH-001" not in rule_ids


def test_shannon_entropy_distinguishes_encoded_payloads():
    low = shannon_entropy("/api/v1/health/status/check")
    high = shannon_entropy("blob=Z2V0X3NoZWxsX2N2ZTIwMjZfODkxMjM0NTY3ODkwYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo9PQ==")
    assert high > low
    assert high > 4.2
