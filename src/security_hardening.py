
import json
import os
from datetime import datetime, timezone

from stuffing_detector import (
    KeywordStuffingDetector,
    calculate_security_adjusted_score
)

from extraction_detector import (
    ExtractionDetector
)

from poisoning_detector import (
    PoisoningDetector
)


class PlaceMuxSecurityEngine:

    def __init__(self):

        self.stuffing_detector = (
            KeywordStuffingDetector()
        )

        self.extraction_detector = (
            ExtractionDetector()
        )

        self.poisoning_detector = (
            PoisoningDetector()
        )

    # =========================================================
    # Resume / ranking security
    # =========================================================

    def evaluate_candidate(
        self,
        candidate_id,
        resume_text,
        original_score
    ):

        stuffing_result = (
            self.stuffing_detector.analyze(
                resume_text
            )
        )

        adjusted_score = (
            calculate_security_adjusted_score(
                original_score,
                stuffing_result
            )
        )

        if stuffing_result["is_suspicious"]:

            decision = "FLAG_AND_DOWNRANK"

        else:

            decision = "ALLOW"

        return {
            "candidate_id": candidate_id,
            "original_score": round(
                float(original_score),
                4
            ),
            "adjusted_score": adjusted_score,
            "security_risk": stuffing_result[
                "risk_score"
            ],
            "security_reason": stuffing_result[
                "reason"
            ],
            "decision": decision,
            "stuffing_analysis": stuffing_result
        }

    # =========================================================
    # Query / extraction security
    # =========================================================

    def evaluate_request(
        self,
        client_id,
        query_signature
    ):

        self.extraction_detector.record_request(
            client_id,
            query_signature
        )

        return (
            self.extraction_detector.analyze_client(
                client_id
            )
        )

    # =========================================================
    # Training data security
    # =========================================================

    def evaluate_training_data(
        self,
        dataframe
    ):

        return (
            self.poisoning_detector.detect(
                dataframe
            )
        )

    # =========================================================
    # End-to-end security test
    # =========================================================

    def run_security_demo(self):

        results = {}

        # -----------------------------------------------------
        # Attack 1: Keyword stuffing
        # -----------------------------------------------------

        attack_resume = """
        Python Python Python Python Python Python
        Java Java Java Java Java Java
        React React React React React React
        developer developer developer developer developer
        """

        results["keyword_stuffing"] = (
            self.evaluate_candidate(
                candidate_id="ATTACK-CANDIDATE-001",
                resume_text=attack_resume,
                original_score=0.90
            )
        )

        # -----------------------------------------------------
        # Attack 2: Model extraction
        # -----------------------------------------------------

        client_id = "ATTACKER-001"

        for _ in range(30):

            self.evaluate_request(
                client_id=client_id,
                query_signature="repeated-probing-query"
            )

        results["model_extraction"] = (
            self.extraction_detector.analyze_client(
                client_id
            )
        )

        return results


def save_security_report(
    results,
    output_path="outputs/task22_security_report.json"
):

    os.makedirs(
        os.path.dirname(output_path),
        exist_ok=True
    )

    report = {
        "task": "PlaceMux Task 22",
        "title": (
            "Security Hardening, Threat Model "
            "& Pen-Test Remediation"
        ),
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "results": results
    }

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

    return report


if __name__ == "__main__":

    print("=" * 70)
    print(
        "PLACEMUX TASK 22 - INTEGRATED "
        "SECURITY HARDENING"
    )
    print("=" * 70)

    engine = PlaceMuxSecurityEngine()

    results = engine.run_security_demo()

    print("\nKEYWORD STUFFING DEFENCE")

    stuffing = results[
        "keyword_stuffing"
    ]

    print(
        f"Candidate: "
        f"{stuffing['candidate_id']}"
    )

    print(
        f"Original score: "
        f"{stuffing['original_score']}"
    )

    print(
        f"Adjusted score: "
        f"{stuffing['adjusted_score']}"
    )

    print(
        f"Risk score: "
        f"{stuffing['security_risk']}"
    )

    print(
        f"Decision: "
        f"{stuffing['decision']}"
    )

    print("\nMODEL EXTRACTION DEFENCE")

    extraction = results[
        "model_extraction"
    ]

    print(
        f"Client: "
        f"{extraction['client_id']}"
    )

    print(
        f"Requests: "
        f"{extraction['request_count']}"
    )

    print(
        f"Repeated queries: "
        f"{extraction['repeated_queries']}"
    )

    print(
        f"Risk score: "
        f"{extraction['risk_score']}"
    )

    print(
        f"Status: "
        f"{extraction['status']}"
    )

    report = save_security_report(
        results
    )

    print("\nREPORT")

    print(
        "Saved: "
        "outputs/task22_security_report.json"
    )

    print("\nFINAL SECURITY DEMO")

    if (
        stuffing["decision"]
        == "FLAG_AND_DOWNRANK"
        and extraction["status"]
        == "BLOCKED"
    ):

        print(
            "STATUS: PASS - SECURITY ATTACKS "
            "DETECTED AND MITIGATED"
        )

    else:

        print(
            "STATUS: FAIL - SECURITY CONTROLS "
            "REQUIRE REVIEW"
        )

    print("=" * 70)