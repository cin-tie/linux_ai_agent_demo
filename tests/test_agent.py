import unittest
from agent import analyze_metrics, render_markdown


class DiagnosticsTests(unittest.TestCase):
    def test_high_memory_creates_critical_finding(self):
        data = {
            "cpu_percent": 12,
            "memory": {"used_percent": 94},
            "root_disk": {"used_percent": 40},
            "failed_systemd_services": [],
        }
        findings = analyze_metrics(data)
        self.assertTrue(any(x["metric"] == "RAM" and x["level"] == "critical" for x in findings))

    def test_failed_service_is_reported(self):
        data = {
            "cpu_percent": 10,
            "memory": {"used_percent": 40},
            "root_disk": {"used_percent": 30},
            "failed_systemd_services": ["demo.service"],
        }
        findings = analyze_metrics(data)
        self.assertTrue(any("demo.service" in x["message"] for x in findings))

    def test_healthy_system_gets_info_finding(self):
        data = {
            "cpu_percent": 10,
            "memory": {"used_percent": 40},
            "root_disk": {"used_percent": 30},
            "failed_systemd_services": [],
        }
        findings = analyze_metrics(data)
        self.assertEqual(findings[0]["level"], "info")


if __name__ == "__main__":
    unittest.main()
