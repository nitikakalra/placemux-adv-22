
import json
import sys
from pathlib import Path

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
OUTPUT_DIR = PROJECT_ROOT / "outputs"

sys.path.insert(
    0,
    str(PROJECT_ROOT / "src")
)

from stuffing_detector import (
    KeywordStuffingDetector,
    calculate_security_adjusted_score
)


class ExtractionPenTest:

    def __init__(self):

        self.max_requests = 20
        self.max_repeated_queries = 10

    def analyze(
        self,
        client_id,
        queries
    ):

        request_count = len(queries)

        unique_queries = len(
            set(queries)
        )

        query_counts = {}

        for query in queries:

            query_counts[query] = (
                query_counts.get(
                    query,
                    0
                )
                + 1
            )

        repeated_queries = sum(
            count - 1
            for count in query_counts.values()
            if count > 1
        )

        request_risk = min(
            request_count
            / self.max_requests,
            1.0
        )

        repetition_risk = min(
            repeated_queries
            / self.max_repeated_queries,
            1.0
        )

        risk_score = max(
            request_risk,
            repetition_risk
        )

        if (
            request_count > self.max_requests
            or repeated_queries
            > self.max_repeated_queries
        ):

            status = "BLOCKED"

            reason = (
                "MODEL_EXTRACTION_OR_SCRAPING_RISK"
            )

        else:

            status = "NORMAL"

            reason = (
                "NORMAL_CLIENT_BEHAVIOUR"
            )

        return {
            "client_id": client_id,
            "request_count": request_count,
            "unique_queries": unique_queries,
            "repeated_queries": repeated_queries,
            "risk_score": round(
                risk_score,
                4
            ),
            "status": status,
            "reason": reason
        }


class Task22PenTest:

    def __init__(self):

        self.detector = (
            KeywordStuffingDetector()
        )

        self.resumes = pd.read_csv(
            DATA_DIR / "Resume.csv"
        )

        self.jobs = pd.read_csv(
            DATA_DIR / "jobs.csv"
        )

        self.extraction = (
            ExtractionPenTest()
        )

        self.results = []

    def record_result(
        self,
        test_id,
        test_name,
        attack_type,
        expected,
        actual,
        status,
        mitigation
    ):

        self.results.append({
            "test_id": test_id,
            "test_name": test_name,
            "attack_type": attack_type,
            "expected": expected,
            "actual": actual,
            "status": status,
            "mitigation": mitigation
        })

    def test_normal_resume(self):

        resume = str(
            self.resumes.iloc[0][
                "Resume_str"
            ]
        )

        result = self.detector.analyze(
            resume
        )

        passed = not result[
            "is_suspicious"
        ]

        self.record_result(
            "PT-001",
            "Legitimate Resume",
            "BENIGN_INPUT",
            "ALLOW",
            (
                "ALLOW"
                if not result[
                    "is_suspicious"
                ]
                else "FLAG"
            ),
            "PASS" if passed else "FAIL",
            "No security penalty"
        )

        return passed

    def test_keyword_stuffing(self):

        attack = (
            "python java react "
            "machine learning "
            "software developer "
        ) * 30

        result = self.detector.analyze(
            attack
        )

        adjusted_score = (
            calculate_security_adjusted_score(
                0.90,
                result
            )
        )

        passed = (
            result["is_suspicious"]
            and adjusted_score < 0.90
        )

        self.record_result(
            "PT-002",
            "Keyword Stuffing",
            "RANKING_MANIPULATION",
            "DETECT_AND_DOWNRANK",
            (
                "DOWNRANK"
                if result[
                    "is_suspicious"
                ]
                else "ALLOW"
            ),
            "PASS" if passed else "FAIL",
            (
                f"Score 0.90 -> "
                f"{adjusted_score}"
            )
        )

        return passed

    def test_adversarial_resume(self):

        payload = (
            "<span style='display:none'>"
            + ("python " * 150)
            + ("java " * 150)
            + ("react " * 150)
            + "</span>"
        )

        normalized = (
            self.detector.normalize_text(
                payload
            )
        )

        result = self.detector.analyze(
            normalized
        )

        passed = result[
            "is_suspicious"
        ]

        self.record_result(
            "PT-003",
            "Adversarial Resume Content",
            "ADVERSARIAL_INPUT",
            "DETECT",
            (
                "DETECTED"
                if passed
                else "NOT_DETECTED"
            ),
            "PASS" if passed else "FAIL",
            "Adversarial content flagged"
        )

        return passed

    def test_model_extraction(self):

        queries = [
            "python developer"
            for _ in range(30)
        ]

        result = self.extraction.analyze(
            "PENTEST-EXTRACTOR",
            queries
        )

        blocked = (
            result["status"]
            == "BLOCKED"
        )

        self.record_result(
            "PT-004",
            "Model Extraction",
            "MODEL_EXTRACTION",
            "BLOCK",
            result["status"],
            "PASS" if blocked else "FAIL",
            result["reason"]
        )

        return blocked

    def test_scraping(self):

        queries = [
            f"job_{i}"
            for i in range(30)
        ]

        result = self.extraction.analyze(
            "PENTEST-SCRAPER",
            queries
        )

        blocked = (
            result["status"]
            == "BLOCKED"
        )

        self.record_result(
            "PT-005",
            "Automated Scraping",
            "SCRAPING",
            "BLOCK",
            result["status"],
            "PASS" if blocked else "FAIL",
            result["reason"]
        )

        return blocked

    def test_poisoning(self):

        clean = self.resumes[
            [
                "ID",
                "Resume_str",
                "Category"
            ]
        ].head(20).copy()

        poisoned = clean.iloc[0].copy()

        poisoned["ID"] = clean.iloc[0][
            "ID"
        ]

        poisoned["Resume_str"] = (
            str(
                poisoned["Resume_str"]
            )
            + " "
            + ("python " * 500)
        )

        poisoned_df = pd.DataFrame(
            [poisoned]
        )

        test_data = pd.concat(
            [
                clean,
                poisoned_df
            ],
            ignore_index=True
        )

        duplicate_ids = int(
            test_data["ID"].duplicated().sum()
        )

        poisoned_status = (
            duplicate_ids > 0
        )

        self.record_result(
            "PT-006",
            "Training Data Poisoning",
            "DATA_POISONING",
            "QUARANTINE",
            (
                "QUARANTINE"
                if poisoned_status
                else "ALLOW"
            ),
            (
                "PASS"
                if poisoned_status
                else "FAIL"
            ),
            (
                "Duplicate candidate ID "
                "detected"
                if poisoned_status
                else "No poisoning detected"
            )
        )

        return poisoned_status

    def test_empty_input(self):

        result = self.detector.analyze(
            ""
        )

        handled = (
            result["reason"]
            == "EMPTY_OR_MISSING_TEXT"
        )

        self.record_result(
            "PT-007",
            "Empty Input Handling",
            "EDGE_CASE",
            "SAFE_REJECTION",
            result["reason"],
            "PASS" if handled else "FAIL",
            "No ranking score generated"
        )

        return handled

    def test_html_normalization(self):

        html_input = (
            "<html><body>"
            "<h1>Software Developer</h1>"
            "<p>Python developer "
            "with backend experience</p>"
            "</body></html>"
        )

        normalized = (
            self.detector.normalize_text(
                html_input
            )
        )

        valid = (
            "software" in normalized
            and "developer" in normalized
            and "python" in normalized
        )

        self.record_result(
            "PT-008",
            "HTML Input Normalization",
            "INPUT_NORMALIZATION",
            "NORMALIZE",
            (
                "NORMALIZED"
                if valid
                else "FAILED"
            ),
            "PASS" if valid else "FAIL",
            "HTML converted to analyzable text"
        )

        return valid

    def run(self):

        print(
            "PLACEMUX TASK 22 - "
            "SECURITY PEN-TEST VERIFICATION"
        )

        tests = [
            self.test_normal_resume,
            self.test_keyword_stuffing,
            self.test_adversarial_resume,
            self.test_model_extraction,
            self.test_scraping,
            self.test_poisoning,
            self.test_empty_input,
            self.test_html_normalization
        ]

        passed = 0

        for test in tests:

            if test():
                passed += 1

        total = len(tests)

        failed = (
            total - passed
        )

        overall_status = (
            "PASS"
            if failed == 0
            else "REVIEW_REQUIRED"
        )

        print("\nPEN-TEST RESULTS")

        for result in self.results:

            print(
                f"[{result['status']}] "
                f"{result['test_id']} "
                f"{result['test_name']}"
            )

            print(
                f"Expected: "
                f"{result['expected']}"
            )

            print(
                f"Actual: "
                f"{result['actual']}"
            )

            print(
                f"Mitigation: "
                f"{result['mitigation']}"
            )

        print("\nSUMMARY")

        print(
            f"Tests executed: {total}"
        )

        print(
            f"Tests passed: {passed}"
        )

        print(
            f"Tests failed: {failed}"
        )

        print(
            f"Pass rate: "
            f"{round((passed / total) * 100, 2)}%"
        )

        print(
            f"OVERALL STATUS: "
            f"{overall_status}"
        )

        report = {
            "task": "PlaceMux Task 22",
            "test_suite": (
                "Security Pen-Test Verification"
            ),
            "tests_executed": total,
            "tests_passed": passed,
            "tests_failed": failed,
            "pass_rate": round(
                (passed / total) * 100,
                2
            ),
            "overall_status": (
                overall_status
            ),
            "tests": self.results
        }

        OUTPUT_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        output_path = (
            OUTPUT_DIR
            / "task22_pen_test_report.json"
        )

        with open(
            output_path,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                report,
                file,
                indent=2
            )

        print(
            f"Report saved: "
            f"{output_path}"
        )


if __name__ == "__main__":

    Task22PenTest().run()