"""SentinelLog — SOC Log Anomaly & Intrusion Detector package."""

from detector.engine import DetectionEngine
from detector.models import DetectionConfig

__all__ = ["DetectionEngine", "DetectionConfig"]
