
import unittest
from loghub.parser import process_logs


class TestLogParser(unittest.TestCase):

    def test_parse_standard_text_log(self):
        logs = [
            "2026-11-30 12:30:45 ERROR Database connection failed"
        ]

        results, invalid_logs = process_logs(logs)

        self.assertEqual(len(results), 1)
        self.assertEqual(len(invalid_logs), 0)

        self.assertEqual(results[0]["timestamp"], "2026-11-30 12:30:45")
        self.assertEqual(results[0]["level"], "ERROR")
        self.assertEqual(results[0]["message"], "Database connection failed")
        self.assertEqual(results[0]["line_number"], 1)

    def test_parse_json_log(self):
        logs = [
            '{"timestamp": "2026-11-30 12:31:00", '
            '"level": "WARNING", '
            '"message": "High memory usage"}'
        ]

        results, invalid_logs = process_logs(logs)

        self.assertEqual(len(results), 1)
        self.assertEqual(len(invalid_logs), 0)

        self.assertEqual(results[0]["level"], "WARNING")
        self.assertEqual(results[0]["message"], "High memory usage")

    def test_blank_lines_preserve_line_numbers(self):
        logs = [
            "2026-11-30 12:30:45 INFO Server started",
            "",
            "2026-11-30 12:30:50 ERROR Server failed"
        ]

        results, invalid_logs = process_logs(logs)

        self.assertEqual(len(results), 2)
        self.assertEqual(len(invalid_logs), 0)

        self.assertEqual(results[0]["line_number"], 1)
        self.assertEqual(results[1]["line_number"], 3)


if __name__ == "__main__":
    unittest.main()
