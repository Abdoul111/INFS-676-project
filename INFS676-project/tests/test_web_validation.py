import unittest

from web.app import app


class WebValidationTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_validation_api_generates_report_for_legacy_dashboard(self):
        response = self.client.get("/api/validation")

        self.assertEqual(response.status_code, 200)
        report = response.get_json()
        self.assertEqual(report["summary"]["scenarioCount"], 4)
        self.assertEqual(report["summary"]["modelPassCount"], 4)
        self.assertEqual(report["evidenceLevel"], "MODEL_ONLY")
        self.assertEqual(report["summary"]["fullyObservedScenarioCount"], 0)
        self.assertIsNone(report["metrics"]["accuracy"])
        self.assertEqual(len(report["dataSources"]), 4)


if __name__ == "__main__":
    unittest.main()
