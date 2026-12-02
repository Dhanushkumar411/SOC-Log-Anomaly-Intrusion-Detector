from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Iterable

from detector.models import NormalizedEvent

# Common regexes
SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s:]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.+)$"
)

WEB_COMBINED_RE = re.compile(
    r'^(?P<src_ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+?)(?:\s+HTTP/[\d.]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

FW_KV_RE = re.compile(r"\b([A-Z_]+)=([^\s]+)")
FW_ARROW_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<action>ALLOW|DENY|DROP|BLOCK|ACCEPT|REJECT)\s+"
    r"(?P<proto>TCP|UDP|ICMP|ANY)\s+"
    r"(?P<src_ip>[0-9a-fA-F.:]+?)(?::\d+)?\s*(?:->|to)\s*"
    r"(?P<dst_ip>[0-9a-fA-F.:]+?):(?P<dst_port>\d+)"
    r"(?:\s+(?P<rest>.*))?$",
    re.IGNORECASE,
)

SSH_FAILED_RE = re.compile(
    r"Failed\s+(?:password|publickey|keyboard-interactive)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F.:]+)",
    re.IGNORECASE,
)
SSH_INVALID_USER_RE = re.compile(
    r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F.:]+)",
    re.IGNORECASE,
)
SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?:password|publickey|keyboard-interactive)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F.:]+)",
    re.IGNORECASE,
)
SUDO_RE = re.compile(
    r"sudo(?:\[\d+\])?:\s*(?P<user>[^\s:]+)\s*:.*?(?:USER=(?P<target>\S+))?.*?(?:COMMAND=(?P<cmd>.+))?",
    re.IGNORECASE,
)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _parse_timestamp(raw_ts: str, default_year: int | None = None) -> datetime | None:
    """Parse common syslog, Nginx/Apache CLF, and ISO-8601 timestamps."""
    if not raw_ts:
        return None
    ts = raw_ts.strip()

    # ISO-8601
    try:
        iso_candidate = ts.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso_candidate)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass

    # Nginx / Apache CLF: 02/Dec/2026:10:15:01 +0000 or without tz
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            dt = datetime.strptime(ts, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    # Syslog: Dec  2 10:15:01
    year = default_year or datetime.now(timezone.utc).year
    normalized_ws = re.sub(r"\s+", " ", ts)
    try:
        dt = datetime.strptime(f"{year} {normalized_ws}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _iso_or_empty(dt: datetime | None) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if dt else ""


def detect_line_format(line: str) -> str:
    """Heuristically classify a single raw log line."""
    stripped = line.strip()
    if not stripped:
        return "unknown"
    if stripped.startswith("{") and stripped.endswith("}"):
        return "json"
    if WEB_COMBINED_RE.match(stripped):
        return "web"
    if FW_ARROW_RE.match(stripped) or ("SRC=" in stripped and "DST=" in stripped):
        return "firewall"
    if SYSLOG_PREFIX_RE.match(stripped) or any(
        tok in stripped for tok in ("sshd", "sudo", "pam_unix", "useradd", "usermod", "su:")
    ):
        return "auth"
    return "unknown"


def parse_auth_line(line: str, line_number: int) -> NormalizedEvent:
    """Parse Linux syslog / SSH / sudo authentication log lines."""
    m = SYSLOG_PREFIX_RE.match(line)
    ts_str = m.group("ts") if m else ""
    proc = m.group("proc").lower() if m else ""
    msg = m.group("msg") if m else line
    dt = _parse_timestamp(ts_str)

    src_ip = ""
    user = ""
    action = "auth_info"

    if fm := SSH_FAILED_RE.search(msg):
        action = "auth_failure"
        user = fm.group("user")
        src_ip = fm.group("ip")
    elif im := SSH_INVALID_USER_RE.search(msg):
        action = "auth_failure"
        user = im.group("user")
        src_ip = im.group("ip")
    elif am := SSH_ACCEPTED_RE.search(msg):
        action = "auth_success"
        user = am.group("user")
        src_ip = am.group("ip")
    elif "sudo" in proc or "sudo:" in line.lower():
        action = "sudo"
        if sm := SUDO_RE.search(line):
            user = sm.group("user") or ""
        if "incorrect password" in msg.lower() or "not in sudoers" in msg.lower():
            action = "auth_failure"
    elif "authentication failure" in msg.lower():
        action = "auth_failure"
    elif "useradd" in proc or "usermod" in proc:
        action = "account_change"

    if not src_ip:
        rhost = re.search(r"rhost=([0-9a-fA-F.:]+)", msg)
        if rhost:
            src_ip = rhost.group(1)
        elif action not in ("sudo", "account_change"):
            from_ip = re.search(r"\bfrom\s+((?:\d{1,3}\.){3}\d{1,3})\b", msg)
            if from_ip:
                src_ip = from_ip.group(1)

    if not user:
        um = re.search(r"\buser=([^\s;]+)", msg)
        if um:
            user = um.group(1)

    return NormalizedEvent(
        line_number=line_number,
        raw=line,
        source_type="auth",
        timestamp=dt,
        timestamp_iso=_iso_or_empty(dt),
        src_ip=src_ip,
        user=user,
        action=action,
        message=msg,
        parse_ok=bool(m or src_ip or action != "auth_info"),
    )


def parse_web_line(line: str, line_number: int) -> NormalizedEvent:
    """Parse Nginx / Apache Combined or Common HTTP access log lines."""
    m = WEB_COMBINED_RE.match(line)
    if not m:
        return NormalizedEvent(
            line_number=line_number,
            raw=line,
            source_type="web",
            message=line,
            parse_ok=False,
        )

    dt = _parse_timestamp(m.group("ts"))
    raw_bytes = m.group("bytes")
    bytes_out = int(raw_bytes) if raw_bytes and raw_bytes.isdigit() else 0
    user = "" if m.group("user") == "-" else m.group("user")
    status = int(m.group("status"))

    return NormalizedEvent(
        line_number=line_number,
        raw=line,
        source_type="web",
        timestamp=dt,
        timestamp_iso=_iso_or_empty(dt),
        src_ip=m.group("src_ip"),
        user=user,
        action="http_request",
        method=m.group("method"),
        path=m.group("path"),
        status_code=status,
        bytes_out=bytes_out,
        user_agent=m.group("ua") or "",
        message=f'{m.group("method")} {m.group("path")} -> {status}',
        parse_ok=True,
    )


def parse_firewall_line(line: str, line_number: int) -> NormalizedEvent:
    """Parse firewall arrow logs or iptables/syslog key=value network flow logs."""
    if am := FW_ARROW_RE.match(line):
        dt = _parse_timestamp(am.group("ts"))
        rest = am.group("rest") or ""
        kv = {k.upper(): v for k, v in FW_KV_RE.findall(rest)}
        bytes_out = int(kv.get("BYTES", kv.get("LEN", "0"))) if str(kv.get("BYTES", kv.get("LEN", "0"))).isdigit() else 0
        return NormalizedEvent(
            line_number=line_number,
            raw=line,
            source_type="firewall",
            timestamp=dt,
            timestamp_iso=_iso_or_empty(dt),
            src_ip=am.group("src_ip"),
            dst_ip=am.group("dst_ip"),
            dst_port=int(am.group("dst_port")),
            protocol=am.group("proto").upper(),
            action=am.group("action").lower(),
            bytes_out=bytes_out,
            message=line,
            parse_ok=True,
        )

    # Key=value syslog/iptables format
    ts_m = SYSLOG_PREFIX_RE.match(line)
    dt = _parse_timestamp(ts_m.group("ts")) if ts_m else None
    if dt is None:
        iso_m = re.match(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:?\d{2})?)\b", line)
        if iso_m:
            dt = _parse_timestamp(iso_m.group(1))

    kv = {k.upper(): v for k, v in FW_KV_RE.findall(line)}
    if "SRC" not in kv and "DST" not in kv:
        return NormalizedEvent(
            line_number=line_number,
            raw=line,
            source_type="firewall",
            message=line,
            parse_ok=False,
        )

    dpt = kv.get("DPT") or kv.get("DST_PORT")
    bytes_val = kv.get("BYTES") or kv.get("LEN") or "0"
    action_raw = kv.get("ACTION") or ("drop" if "DROP" in line.upper() or "DENY" in line.upper() else "allow")

    return NormalizedEvent(
        line_number=line_number,
        raw=line,
        source_type="firewall",
        timestamp=dt,
        timestamp_iso=_iso_or_empty(dt),
        src_ip=kv.get("SRC", ""),
        dst_ip=kv.get("DST", ""),
        dst_port=int(dpt) if dpt and dpt.isdigit() else None,
        protocol=kv.get("PROTO", "").upper(),
        action=action_raw.lower(),
        bytes_out=int(bytes_val) if bytes_val.isdigit() else 0,
        message=line,
        parse_ok=True,
    )


def _event_from_json_obj(obj: dict, line_number: int, raw: str) -> NormalizedEvent:
    """Map CloudTrail / generic JSON audit logs into NormalizedEvent."""
    ts_raw = (
        obj.get("eventTime")
        or obj.get("timestamp")
        or obj.get("time")
        or obj.get("@timestamp")
        or ""
    )
    dt = _parse_timestamp(str(ts_raw))

    user_identity = obj.get("userIdentity")
    inferred_user = ""
    if isinstance(user_identity, dict):
        inferred_user = (
            user_identity.get("userName")
            or user_identity.get("arn")
            or user_identity.get("type")
            or ""
        )
    user = str(obj.get("user") or obj.get("username") or inferred_user or "")

    src_ip = str(
        obj.get("sourceIPAddress")
        or obj.get("src_ip")
        or obj.get("client_ip")
        or obj.get("ip")
        or ""
    )
    dst_ip = str(obj.get("dst_ip") or obj.get("dest_ip") or "")
    dst_port = obj.get("dst_port") or obj.get("dest_port")
    event_name = str(obj.get("eventName") or obj.get("action") or obj.get("event") or "cloud_event")
    path = str(obj.get("path") or obj.get("uri") or obj.get("requestURI") or "")
    method = str(obj.get("method") or obj.get("httpMethod") or "")
    status = obj.get("status_code") or obj.get("status")
    bytes_out = obj.get("bytes_out") or obj.get("bytes") or 0
    ua = str(obj.get("userAgent") or obj.get("user_agent") or "")
    msg = str(obj.get("message") or obj.get("errorMessage") or event_name)

    return NormalizedEvent(
        line_number=line_number,
        raw=raw,
        source_type="json",
        timestamp=dt,
        timestamp_iso=_iso_or_empty(dt),
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=int(dst_port) if str(dst_port).isdigit() else None,
        user=user,
        action=event_name,
        method=method,
        path=path,
        status_code=int(status) if str(status).isdigit() else None,
        bytes_out=int(bytes_out) if str(bytes_out).isdigit() else 0,
        user_agent=ua,
        message=f"{event_name}: {msg}" if msg != event_name else event_name,
        parse_ok=True,
    )


def parse_json_line(line: str, line_number: int) -> NormalizedEvent:
    try:
        obj = json.loads(line)
        if isinstance(obj, dict):
            return _event_from_json_obj(obj, line_number, line)
    except json.JSONDecodeError:
        pass
    return NormalizedEvent(
        line_number=line_number,
        raw=line,
        source_type="json",
        message=line,
        parse_ok=False,
    )


def parse_logs(raw_text: str, log_format: str = "auto") -> list[NormalizedEvent]:
    """Parse raw log text (or JSON array) into normalized events."""
    stripped = raw_text.strip()
    if not stripped:
        return []

    # Support full JSON array or CloudTrail {"Records": [...]}
    if log_format in ("auto", "json") and stripped.startswith("["):
        try:
            records = json.loads(stripped)
            if isinstance(records, list):
                return [
                    _event_from_json_obj(item, idx + 1, json.dumps(item))
                    for idx, item in enumerate(records)
                    if isinstance(item, dict)
                ]
        except json.JSONDecodeError:
            pass
    elif log_format in ("auto", "json") and stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
            if isinstance(doc, dict) and isinstance(doc.get("Records"), list):
                return [
                    _event_from_json_obj(item, idx + 1, json.dumps(item))
                    for idx, item in enumerate(doc["Records"])
                    if isinstance(item, dict)
                ]
        except json.JSONDecodeError:
            pass

    events: list[NormalizedEvent] = []
    for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        fmt = detect_line_format(line) if log_format == "auto" else log_format
        if fmt == "auth":
            events.append(parse_auth_line(line, line_no))
        elif fmt == "web":
            events.append(parse_web_line(line, line_no))
        elif fmt == "firewall":
            events.append(parse_firewall_line(line, line_no))
        elif fmt == "json":
            events.append(parse_json_line(line, line_no))
        else:
            events.append(
                NormalizedEvent(
                    line_number=line_no,
                    raw=line,
                    source_type="unknown",
                    message=line,
                    parse_ok=False,
                )
            )
    return events
