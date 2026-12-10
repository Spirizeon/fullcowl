import json
import shutil
import tempfile
import unittest
from pathlib import Path

from fullcowl import bundle, config, db, pipeline, scanner, seed


class FactoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.info = seed.seed()

    def test_01_seed(self):
        self.assertEqual(self.info["cases"], 7)
        self.assertEqual(len(db.rows("SELECT * FROM repos")), 4)
        self.assertEqual(len(db.rows("SELECT * FROM cases")), 7)
        self.assertEqual(
            db.one("SELECT name FROM tenants")["name"], "Cedarline Health"
        )

    def test_02_scanner_finds_every_class(self):
        api = {f["rule_id"] for f in scanner.scan_repo(config.REPOS / "api")}
        worker = {f["rule_id"] for f in scanner.scan_repo(config.REPOS / "worker")}
        shared = {f["rule_id"] for f in scanner.scan_repo(config.REPOS / "shared-lib")}
        self.assertIn("cedarline/idor-note-read", api)
        self.assertIn("cedarline/path-traversal-export", api)
        self.assertIn("cedarline/aws-access-key", api)
        self.assertIn("cedarline/eval-usage", api)
        self.assertIn("cedarline/sql-string-format", worker)
        self.assertIn("cedarline/vulnerable-dependency", shared)

    def test_03_idor_proves_patches_verifies_and_attests(self):
        case = pipeline.run_case("api-idor")
        self.assertEqual(case["state"], "READY", case.get("reason"))
        checks = json.loads(case["verification"])
        self.assertTrue(all(check["passed"] for check in checks), checks)
        case = pipeline.approve_case("api-idor", "elena", "demo approval")
        self.assertEqual(case["state"], "ATTESTED")
        self.assertTrue(case["commit_sha"])

    def test_04_bundle_verifies_offline(self):
        row = db.one("SELECT * FROM bundles WHERE case_id=?", ("api-idor",))
        self.assertIsNotNone(row)
        result = bundle.verify_bundle(row["path"])
        self.assertTrue(result["valid"], result)

    def test_05_unproven_case_is_not_fixed(self):
        case = pipeline.run_case("api-eval-fp")
        self.assertEqual(case["state"], "UNPROVEN")
        self.assertIn("not attacker-reachable", case["reason"])

    def test_06_secret_escalates_without_a_patch(self):
        case = pipeline.run_case("api-secret")
        self.assertEqual(case["state"], "NEEDS_HUMAN")
        self.assertIn("rotation", case["reason"])
        self.assertFalse((config.PATCHES / "api-secret.diff").exists())

    def test_07_dependency_upgrade(self):
        case = pipeline.run_case("shared-lib-pyyaml")
        self.assertEqual(case["state"], "READY", case.get("reason"))
        case = pipeline.approve_case("shared-lib-pyyaml", "priya")
        self.assertEqual(case["state"], "ATTESTED")
        text = (config.REPOS / "shared-lib" / "pyproject.toml").read_text()
        self.assertIn("PyYAML==6.0.2", text)

    def test_08_approval_permissions(self):
        case = pipeline.run_case("worker-sqli")
        self.assertEqual(case["state"], "READY", case.get("reason"))
        with self.assertRaises(PermissionError):
            pipeline.approve_case("worker-sqli", "elena")
        with self.assertRaises(PermissionError):
            pipeline.approve_case("worker-sqli", "marcus")
        case = pipeline.approve_case("worker-sqli", "tom")
        self.assertEqual(case["state"], "ATTESTED")

    def test_09_tampered_bundle_is_rejected(self):
        row = db.one("SELECT * FROM bundles WHERE case_id=?", ("api-idor",))
        source = Path(row["path"])
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "bundle"
            shutil.copytree(source, target)
            manifest = target / "manifest.json"
            data = json.loads(manifest.read_text())
            data["finding"]["severity"] = "low"
            manifest.write_text(json.dumps(data))
            result = bundle.verify_bundle(target)
            self.assertFalse(result["valid"])

    def test_10_variant_is_linked(self):
        case = db.one("SELECT * FROM cases WHERE id=?", ("worker-traversal",))
        self.assertEqual(case["variant_of"], "api-traversal")

    def test_11_rerun_is_idempotent(self):
        before = db.one("SELECT version, state FROM cases WHERE id=?", ("api-idor",))
        pipeline.run_case("api-idor")
        after = db.one("SELECT version, state FROM cases WHERE id=?", ("api-idor",))
        self.assertEqual(before["version"], after["version"])
        self.assertEqual(before["state"], after["state"])

    def test_12_metrics(self):
        metrics = pipeline.metrics()
        self.assertGreaterEqual(metrics["attested"], 3)
        self.assertEqual(metrics["engineer_hours_saved"], metrics["attested"] * 9)


if __name__ == "__main__":
    unittest.main()
