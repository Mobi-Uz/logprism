import math
from dataclasses import dataclass
from typing import Sequence
from .miner import PatternMiner, LogTemplate

@dataclass(frozen=True)
class AnomalyReport:
    rare_templates: list[LogTemplate]
    total_logs: int
    unique_templates_count: int
    entropy: float
    rare_ratio: float


class AnomalyDetector:
    """Detects unusual log structural behavior, rare templates, and computes log entropy."""

    def __init__(self, miner: PatternMiner | None = None, rare_threshold_ratio: float = 0.05):
        self.miner = miner or PatternMiner()
        self.rare_threshold_ratio = rare_threshold_ratio

    def analyze(self, messages: Sequence[str]) -> AnomalyReport:
        if not messages:
            return AnomalyReport(
                rare_templates=[],
                total_logs=0,
                unique_templates_count=0,
                entropy=0.0,
                rare_ratio=0.0
            )

        templates = self.miner.mine(messages)
        total_logs = len(messages)
        
        entropy = 0.0
        rare_templates: list[LogTemplate] = []
        rare_log_count = 0

        for tmpl in templates:
            p = tmpl.count / total_logs
            if p > 0:
                entropy -= p * math.log2(p)
            
            if p <= self.rare_threshold_ratio:
                rare_templates.append(tmpl)
                rare_log_count += tmpl.count

        rare_ratio = rare_log_count / total_logs

        return AnomalyReport(
            rare_templates=rare_templates,
            total_logs=total_logs,
            unique_templates_count=len(templates),
            entropy=round(entropy, 4),
            rare_ratio=round(rare_ratio, 4)
        )
