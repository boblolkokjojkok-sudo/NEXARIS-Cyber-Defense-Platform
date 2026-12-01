import tempfile
import unittest
from pathlib import Path

import config_manager


class ConfigVersionTests(unittest.TestCase):
    def test_v1_config_gets_safe_v2_defaults(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "config.json"
            path.write_text('{"config_version": 1, "baseline": {"warmup_flows": 7}}', encoding="utf-8")
            cfg = config_manager.load_config(path)
            self.assertEqual(cfg["config_version"], 13)
            self.assertEqual(cfg["baseline"]["warmup_flows"], 7)
            self.assertIn("process", cfg)
            self.assertFalse(cfg["privacy"]["store_payload"])


if __name__ == "__main__":
    unittest.main()
