# LogPrism

> High-performance structured log parsing, pattern mining, and anomaly detection engine.

`logprism` is a zero-dependency Python 3.12 library for analyzing heterogeneous log streams. It parses multi-format logs (JSON, Key-Value, Unstructured), abstracts dynamic parameters into generalized templates, and detects statistical anomalies in log template distributions.

## Features

- **Multi-Format Parsing**: Auto-detects and parses JSON, Key-Value (`k=v`), and unstructured text logs into canonical `ParsedRecord` objects.
- **Pattern Mining**: Generalizes dynamic variables (IP addresses, UUIDs, timestamps, numbers, hex addresses) into structured log templates.
- **Anomaly Detection**: Calculates Shannon entropy over log pattern distributions and pinpoints rare, low-frequency event templates.
- **Zero Dependencies**: Pure Python 3.12 standard library implementation.

## Quick Start

```python
from logprism import LogParser, PatternMiner, AnomalyDetector

# 1. Parse raw log lines
parser = LogParser()
record = parser.parse('{"timestamp": "2026-03-30T10:00:00Z", "level": "ERROR", "msg": "Database connection failed", "db_id": 42}')
print(record.level)        # "ERROR"
print(record.attributes)   # {'db_id': 42}

# 2. Mine templates from log stream
miner = PatternMiner()
logs = [
    "User 101 logged in from 192.168.1.10",
    "User 102 logged in from 192.168.1.15",
    "Failed password attempt for root from 10.0.0.1",
]
templates = miner.mine(logs)
for t in templates:
    print(f"[{t.count}x] {t.pattern}")

# 3. Detect log anomalies
detector = AnomalyDetector(rare_threshold_ratio=0.4)
report = detector.analyze(logs)
print(f"Log Entropy: {report.entropy}")
print(f"Rare Templates Count: {len(report.rare_templates)}")
```

## Running Tests

Run unit tests with the standard Python test runner:

```bash
python -m unittest discover -v
```

## License

MIT License.
