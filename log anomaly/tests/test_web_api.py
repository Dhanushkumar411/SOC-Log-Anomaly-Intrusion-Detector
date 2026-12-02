from api.index import app as vercel_app
from detector.samples import SCENARIOS


def test_health_and_dashboard_routes():
    client = vercel_app.test_client()

    res_home = client.get("/")
    assert res_home.status_code == 200
    assert b"SentinelLog" in res_home.data

    res_health = client.get("/api/health")
    assert res_health.status_code == 200
    assert res_health.get_json()["status"] == "ok"

    res_rules = client.get("/api/rules")
    assert res_rules.status_code == 200
    assert len(res_rules.get_json()["rules"]) >= 10

    res_css = client.get("/static/styles.css")
    assert res_css.status_code == 200
    res_js = client.get("/static/app.js")
    assert res_js.status_code == 200


def test_analyze_endpoint_json_and_validation():
    client = vercel_app.test_client()

    bad = client.post("/api/analyze", json={"logs": "   "})
    assert bad.status_code == 400

    ok = client.post(
        "/api/analyze",
        json={
            "logs": SCENARIOS["c2_exfil"]["logs"],
            "log_format": "firewall",
            "zscore_threshold": 2.0,
        },
    )
    assert ok.status_code == 200
    data = ok.get_json()
    assert data["summary"]["alert_count"] >= 2
    assert any(an["detector"] == "c2_beacon" for an in data["anomalies"])
