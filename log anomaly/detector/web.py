from __future__ import annotations

from pathlib import Path
from typing import Any

from flask import Flask, jsonify, render_template, request

from detector.engine import DetectionEngine
from detector.models import DetectionConfig
from detector.samples import SCENARIOS

BASE_DIR = Path(__file__).resolve().parent.parent


def create_app() -> Flask:
    """Create and configure the SentinelLog Flask application."""
    app = Flask(
        __name__,
        template_folder=str(BASE_DIR / "templates"),
        static_folder=str(BASE_DIR / "static"),
        static_url_path="/static",
    )
    app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024  # 4 MB safe serverless payload cap
    engine = DetectionEngine()

    @app.get("/")
    def index() -> str:
        return render_template("index.html")

    @app.get("/api/health")
    def health() -> Any:
        return jsonify({"status": "ok", "service": "SentinelLog", "rules_loaded": len(engine.rules)})

    @app.get("/api/scenarios")
    def list_scenarios() -> Any:
        return jsonify({"scenarios": SCENARIOS})

    @app.get("/api/rules")
    def list_rules() -> Any:
        return jsonify({"rules": engine.rules})

    @app.post("/api/analyze")
    def analyze() -> Any:
        raw_logs = ""
        payload: dict[str, Any] = {}

        if request.content_type and "multipart/form-data" in request.content_type:
            uploaded = request.files.get("file")
            if uploaded is not None:
                raw_logs = uploaded.read().decode("utf-8", errors="replace")
            else:
                raw_logs = request.form.get("logs", "")
            payload = {
                "log_format": request.form.get("log_format", "auto"),
                "zscore_threshold": request.form.get("zscore_threshold", 2.5),
                "entropy_threshold": request.form.get("entropy_threshold", 4.2),
                "bucket_minutes": request.form.get("bucket_minutes", 1),
                "allowlist_ips": [
                    x.strip() for x in request.form.get("allowlist_ips", "").split(",") if x.strip()
                ],
            }
        else:
            payload = request.get_json(silent=True) or {}
            raw_logs = str(payload.get("logs", ""))

        if not raw_logs.strip():
            return jsonify({"error": "No log content provided."}), 400

        try:
            config = DetectionConfig(
                log_format=str(payload.get("log_format", "auto")),
                zscore_threshold=float(payload.get("zscore_threshold", 2.5)),
                entropy_threshold=float(payload.get("entropy_threshold", 4.2)),
                bucket_minutes=max(1, int(payload.get("bucket_minutes", 1))),
                allowlist_ips=[str(x).strip() for x in payload.get("allowlist_ips", []) if str(x).strip()],
                disabled_rules=[str(x) for x in payload.get("disabled_rules", [])],
                threshold_overrides={
                    str(k): int(v)
                    for k, v in (payload.get("threshold_overrides") or {}).items()
                    if str(v).isdigit()
                },
            )
        except (TypeError, ValueError) as exc:
            return jsonify({"error": f"Invalid configuration parameter: {exc}"}), 400

        report = engine.analyze(raw_logs, config=config)
        return jsonify(report)

    return app
