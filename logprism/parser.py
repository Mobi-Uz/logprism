import json
import re
from dataclasses import dataclass, field
from typing import Any

@dataclass(frozen=True)
class ParsedRecord:
    raw: str
    format_type: str
    timestamp: str | None = None
    level: str | None = None
    message: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)


class LogParser:
    """Parses diverse raw log lines into canonical ParsedRecord objects."""

    _KV_REGEX = re.compile(r'([a-zA-Z0-9_\.\-]+)=(?:"([^"]*)"|\'([^\']*)\'|([^\s]+))')
    _LOG_LEVELS = {"DEBUG", "INFO", "WARN", "WARNING", "ERROR", "CRITICAL", "FATAL"}

    def parse(self, line: str) -> ParsedRecord:
        line_str = line.strip()
        if not line_str:
            return ParsedRecord(raw=line, format_type="empty")

        if line_str.startswith("{") and line_str.endswith("}"):
            try:
                data = json.loads(line_str)
                if isinstance(data, dict):
                    return self._from_dict(line, data)
            except json.JSONDecodeError:
                pass

        kv_matches = self._KV_REGEX.findall(line_str)
        if len(kv_matches) >= 2:
            attributes = {}
            for key, val_dq, val_sq, val_raw in kv_matches:
                val = val_dq or val_sq or val_raw
                attributes[key] = val
            
            level = attributes.pop("level", None) or attributes.pop("loglevel", None)
            if level:
                level = str(level).upper()
            timestamp = attributes.pop("timestamp", None) or attributes.pop("time", None) or attributes.pop("ts", None)
            message = attributes.pop("message", None) or attributes.pop("msg", None)

            return ParsedRecord(
                raw=line,
                format_type="key_value",
                timestamp=str(timestamp) if timestamp is not None else None,
                level=level,
                message=str(message) if message is not None else line_str,
                attributes=attributes
            )

        return self._parse_unstructured(line, line_str)

    def _from_dict(self, raw: str, data: dict[str, Any]) -> ParsedRecord:
        attrs = dict(data)
        timestamp = attrs.pop("timestamp", None) or attrs.pop("time", None) or attrs.pop("ts", None)
        level = attrs.pop("level", None) or attrs.pop("loglevel", None) or attrs.pop("severity", None)
        message = attrs.pop("message", None) or attrs.pop("msg", None) or attrs.pop("event", None)

        if level is not None:
            level = str(level).upper()

        return ParsedRecord(
            raw=raw,
            format_type="json",
            timestamp=str(timestamp) if timestamp is not None else None,
            level=level,
            message=str(message) if message is not None else None,
            attributes=attrs
        )

    def _parse_unstructured(self, raw: str, line_str: str) -> ParsedRecord:
        tokens = line_str.split()
        found_level = None
        for token in tokens[:5]:
            clean_token = token.strip("[]():,").upper()
            if clean_token in self._LOG_LEVELS:
                found_level = clean_token
                break

        return ParsedRecord(
            raw=raw,
            format_type="unstructured",
            timestamp=None,
            level=found_level,
            message=line_str,
            attributes={}
        )
