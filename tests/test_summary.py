
import unittest

from loghub.main import generate_summary


class TestGenerateSummary(unittest.TestCase):

    def test_healthy_status(self):

        summary = generate_summary(
            10,
            [{}] * 10,
            [],
            {}
        )

        self.assertEqual(summary["health_status"], "HEALTHY")

    def test_warning_status(self):

        unified_report = {
            "app.log:5": {
                "level": "ERROR"
            }
        }

        summary = generate_summary(
            10,
            [{}] * 10,
            [],
            unified_report
        )

        self.assertEqual(summary["health_status"], "WARNING")
        self.assertEqual(summary["errors"], 1)

    def test_critical_status(self):

        unified_report = {
            "server.log:8": {
                "level": "CRITICAL"
            }
        }

        summary = generate_summary(
            10,
            [{}] * 10,
            [],
            unified_report
        )

        self.assertEqual(summary["health_status"], "CRITICAL")
        self.assertEqual(summary["critical"], 1)


if __name__ == "__main__":
    unittest.main()
