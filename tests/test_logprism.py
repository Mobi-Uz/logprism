import os
import unittest
from logprism import (
    LogParser,
    ParsedRecord,
    PatternMiner,
    LogTemplate,
    AnomalyDetector,
    AnomalyReport,
)

class TestLogParser(unittest.TestCase):
    def setUp(self):
        self.parser = LogParser()

    def test_parse_json(self):
        raw = '{"timestamp": "2026-03-30", "level": "info", "message": "Service started", "port": 8080}'
        rec = self.parser.parse(raw)
        self.assertEqual(rec.format_type, "json")
        self.assertEqual(rec.timestamp, "2026-03-30")
        self.assertEqual(rec.level, "INFO")
        self.assertEqual(rec.message, "Service started")
        self.assertEqual(rec.attributes, {"port": 8080})

    def test_parse_key_value(self):
        raw = 'time="2026-03-30" level=warn msg="High memory usage" host="server-1" ram=92'
        rec = self.parser.parse(raw)
        self.assertEqual(rec.format_type, "key_value")
        self.assertEqual(rec.level, "WARN")
        self.assertEqual(rec.message, "High memory usage")
        self.assertEqual(rec.attributes.get("host"), "server-1")
        self.assertEqual(rec.attributes.get("ram"), "92")

    def test_parse_unstructured(self):
        raw = "[ERROR] Failed to connect to host 10.0.0.1 at line 42"
        rec = self.parser.parse(raw)
        self.assertEqual(rec.format_type, "unstructured")
        self.assertEqual(rec.level, "ERROR")
        self.assertEqual(rec.message, raw)

    def test_parse_empty(self):
        rec = self.parser.parse("   ")
        self.assertEqual(rec.format_type, "empty")
        self.assertIsNone(rec.level)


class TestPatternMiner(unittest.TestCase):
    def setUp(self):
        self.miner = PatternMiner()

    def test_generalize_patterns(self):
        text = "User 55 connected from 192.168.1.1 with session 12345678-1234-1234-1234-123456789abc addr 0xDEADBEEF at 2026-03-30T12:00:00Z"
        gen = self.miner.generalize(text)
        self.assertIn("<NUM>", gen)
        self.assertIn("<IP>", gen)
        self.assertIn("<UUID>", gen)
        self.assertIn("<HEX>", gen)
        self.assertIn("<TIMESTAMP>", gen)

    def test_mine_templates(self):
        logs = [
            "User 10 logged in from 10.0.0.1",
            "User 11 logged in from 10.0.0.2",
            "User 12 logged in from 10.0.0.3",
            "System rebooted at 0x12",
        ]
        templates = self.miner.mine(logs)
        self.assertEqual(len(templates), 2)
        self.assertEqual(templates[0].count, 3)
        self.assertEqual(templates[0].pattern, "User <NUM> logged in from <IP>")
        self.assertEqual(templates[1].count, 1)


class TestAnomalyDetector(unittest.TestCase):
    def setUp(self):
        self.detector = AnomalyDetector(rare_threshold_ratio=0.2)

    def test_empty_logs(self):
        report = self.detector.analyze([])
        self.assertEqual(report.total_logs, 0)
        self.assertEqual(report.unique_templates_count, 0)
        self.assertEqual(report.entropy, 0.0)
        self.assertEqual(report.rare_ratio, 0.0)

    def test_anomaly_detection(self):
        logs = [
            "HTTP GET /index.html 200",
            "HTTP GET /index.html 200",
            "HTTP GET /index.html 200",
            "HTTP GET /index.html 200",
            "HTTP GET /index.html 200",
            "CRITICAL SEGFAULT at 0xDEADBEEF",
        ]
        report = self.detector.analyze(logs)
        self.assertEqual(report.total_logs, 6)
        self.assertEqual(report.unique_templates_count, 2)
        self.assertGreater(report.entropy, 0.0)
        self.assertEqual(len(report.rare_templates), 1)
        self.assertEqual(report.rare_templates[0].sample, "CRITICAL SEGFAULT at 0xDEADBEEF")

    def test_os_path_like_handling(self):
        class LogFilePath(os.PathLike):
            def __fspath__(self):
                return "/var/log/syslog.log"

        path_obj = LogFilePath()
        self.assertEqual(os.fspath(path_obj), "/var/log/syslog.log")


if __name__ == "__main__":
    unittest.main()
