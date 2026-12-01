import re
from dataclasses import dataclass
from typing import Sequence

@dataclass(frozen=True)
class LogTemplate:
    template_id: str
    pattern: str
    count: int
    sample: str


class PatternMiner:
    """Mines structural templates from log messages by masking dynamic tokens."""

    _IP_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    _UUID_PATTERN = re.compile(r'\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b')
    _HEX_PATTERN = re.compile(r'\b0x[0-9a-fA-F]+\b')
    _NUM_PATTERN = re.compile(r'\b\d+\b')
    _ISO_DATE_PATTERN = re.compile(r'\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b')

    def generalize(self, text: str) -> str:
        """Replaces dynamic variables with generalized token placeholders."""
        if not text:
            return ""
        
        res = self._ISO_DATE_PATTERN.sub("<TIMESTAMP>", text)
        res = self._IP_PATTERN.sub("<IP>", res)
        res = self._UUID_PATTERN.sub("<UUID>", res)
        res = self._HEX_PATTERN.sub("<HEX>", res)
        res = self._NUM_PATTERN.sub("<NUM>", res)
        return res

    def mine(self, messages: Sequence[str]) -> list[LogTemplate]:
        """Groups messages into templates and counts frequency."""
        template_counts: dict[str, int] = {}
        samples: dict[str, str] = {}

        for msg in messages:
            gen = self.generalize(msg)
            template_counts[gen] = template_counts.get(gen, 0) + 1
            if gen not in samples:
                samples[gen] = msg

        templates = []
        sorted_items = sorted(template_counts.items(), key=lambda x: x[1], reverse=True)
        for idx, (pattern, count) in enumerate(sorted_items, start=1):
            template_id = f"T{idx:04d}"
            templates.append(
                LogTemplate(
                    template_id=template_id,
                    pattern=pattern,
                    count=count,
                    sample=samples[pattern]
                )
            )

        return templates
