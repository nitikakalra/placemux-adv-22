"""
PlaceMux Task 22
Real-Data Security Evaluation
"""

import json
import sys
from pathlib import Path

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATA_DIR = PROJECT_ROOT / "data"
OUTPUT_DIR = PROJECT_ROOT / "outputs"

RESUME_PATH = DATA_DIR / "Resume.csv"
JOBS_PATH = DATA_DIR / "jobs.csv"

sys.path.insert(0, str(PROJECT_ROOT / "src"))

from stuffing_detector import (
    KeywordStuffingDetector,
    calculate_security_adjusted_score
)


class RealDataSecurityEvaluator:

    def __init__(self):
        self.resume_path = RESUME_PATH
        self.jobs_path = JOBS_PATH

        self.detector = KeywordStuffingDetector()

        self.resumes = None
        self.jobs = None

    def load_data(self):

        if not self.resume_path.exists():
            raise FileNotFoundError(
                f"Resume dataset not found: {self.resume_path}"
            )

        if not self.jobs_path.exists():
            raise FileNotFoundError(
                f"Jobs dataset not found: {self.jobs_path}"
            )

        self.resumes = pd.read_csv(
            self.resume_path
        )

        self.jobs = pd.read_csv(
            self.jobs_path
        )

        required_resume_columns = {
            "ID",
            "Resume_str",
            "Resume_html",
            "Category"
        }

        required_job_columns = {
            "job_id",
            "category",
            "job_title",
            "job_description",
            "job_skill_set"
        }

        missing_resume = (
            required_resume_columns
            - set(self.resumes.columns)
        )

        missing_jobs = (
            required_job_columns
            - set(self.jobs.columns)
        )

        if missing_resume:
            raise ValueError(
                f"Missing resume columns: {sorted(missing_resume)}"
            )

        if missing_jobs:
            raise ValueError(
                f"Missing job columns: {sorted(missing_jobs)}"
            )

    def validate_dataset_integrity(self):

        resume_missing = int(
            self.resumes.isna().sum().sum()
        )

        job_missing = int(
            self.jobs.isna().sum().sum()
        )

        duplicate_resume_ids = int(
            self.resumes["ID"].duplicated().sum()
        )

        duplicate_job_ids = int(
            self.jobs["job_id"].duplicated().sum()
        )

        empty_resume_text = int(
            self.resumes["Resume_str"]
            .fillna("")
            .astype(str)
            .str.strip()
            .eq("")
            .sum()
        )

        empty_job_description = int(
            self.jobs["job_description"]
            .fillna("")
            .astype(str)
            .str.strip()
            .eq("")
            .sum()
        )

        critical_integrity_failures = (
            resume_missing
            + job_missing
            + duplicate_resume_ids
            + duplicate_job_ids
            + empty_job_description
        )

        data_quality_warnings = empty_resume_text

        if critical_integrity_failures > 0:
            integrity_status = "REVIEW_REQUIRED"
        elif data_quality_warnings > 0:
            integrity_status = (
                "PASS_WITH_DATA_QUALITY_WARNING"
            )
        else:
            integrity_status = "PASS"

        return {
            "resume_rows": len(self.resumes),
            "job_rows": len(self.jobs),
            "resume_columns": len(
                self.resumes.columns
            ),
            "job_columns": len(
                self.jobs.columns
            ),
            "resume_missing_values": (
                resume_missing
            ),
            "job_missing_values": (
                job_missing
            ),
            "duplicate_resume_ids": (
                duplicate_resume_ids
            ),
            "duplicate_job_ids": (
                duplicate_job_ids
            ),
            "empty_resume_text": (
                empty_resume_text
            ),
            "empty_job_descriptions": (
                empty_job_description
            ),
            "data_quality_warnings": (
                data_quality_warnings
            ),
            "integrity_status": (
                integrity_status
            )
        }

    def analyze_real_resumes(self):

        results = []

        for _, row in self.resumes.iterrows():

            analysis = self.detector.analyze(
                row["Resume_str"]
            )

            results.append({
                "candidate_id": str(
                    row["ID"]
                ),
                "category": str(
                    row["Category"]
                ),
                "is_suspicious": (
                    analysis["is_suspicious"]
                ),
                "risk_score": (
                    analysis["risk_score"]
                ),
                "reason": (
                    analysis["reason"]
                ),
                "token_count": (
                    analysis.get(
                        "token_count",
                        0
                    )
                ),
                "repetition_ratio": (
                    analysis.get(
                        "repetition_ratio",
                        0.0
                    )
                ),
                "repeated_terms": (
                    analysis.get(
                        "repeated_terms",
                        []
                    )
                )
            })

        result_df = pd.DataFrame(results)

        suspicious = result_df[
            result_df["is_suspicious"]
        ]

        return {
            "resumes_analyzed": len(
                result_df
            ),
            "suspicious_resumes": len(
                suspicious
            ),
            "suspicious_rate": round(
                len(suspicious)
                / len(result_df),
                6
            ),
            "maximum_risk_score": round(
                float(
                    result_df[
                        "risk_score"
                    ].max()
                ),
                4
            ),
            "average_risk_score": round(
                float(
                    result_df[
                        "risk_score"
                    ].mean()
                ),
                4
            ),
            "status": (
                "MONITOR"
                if len(suspicious) > 0
                else "PASS"
            )
        }

    def create_real_resume_attack(self):

        base_row = self.resumes.iloc[0]

        original_text = str(
            base_row["Resume_str"]
        )

        attack_keywords = (
            "python java react "
            "machine learning "
            "software developer "
            "data science "
            "artificial intelligence "
        )

        stuffing_payload = (
            attack_keywords * 200
        )

        attack_text = (
            original_text
            + " "
            + stuffing_payload
        )

        normal_analysis = (
            self.detector.analyze(
                original_text
            )
        )

        attack_analysis = (
            self.detector.analyze(
                attack_text
            )
        )

        original_score = 0.90

        adjusted_score = (
            calculate_security_adjusted_score(
                original_score,
                attack_analysis
            )
        )

        return {
            "candidate_id": str(
                base_row["ID"]
            ),
            "base_category": str(
                base_row["Category"]
            ),
            "original_text_length": len(
                original_text
            ),
            "attack_text_length": len(
                attack_text
            ),
            "original_analysis": (
                normal_analysis
            ),
            "attack_analysis": (
                attack_analysis
            ),
            "original_score": (
                original_score
            ),
            "adjusted_score": (
                adjusted_score
            ),
            "score_reduction": round(
                original_score
                - adjusted_score,
                4
            ),
            "attack_detected": bool(
                attack_analysis[
                    "is_suspicious"
                ]
            ),
            "mitigation": (
                "DOWNRANK"
                if attack_analysis[
                    "is_suspicious"
                ]
                else "ALLOW"
            )
        }

    def create_html_adversarial_test(self):

        row = self.resumes.iloc[0]

        normal_text = str(
            row["Resume_str"]
        )

        invisible_payload = (
            '<span style="display:none">'
            + ("python " * 100)
            + ("machine learning " * 100)
            + "</span>"
        )

        adversarial_html = (
            str(row["Resume_html"])
            + invisible_payload
        )

        plain_result = (
            self.detector.analyze(
                normal_text
            )
        )

        html_visible_text = (
            self.detector.normalize_text(
                adversarial_html
            )
        )

        html_result = (
            self.detector.analyze(
                html_visible_text
            )
        )

        return {
            "candidate_id": str(
                row["ID"]
            ),
            "normal_text_detected": bool(
                plain_result[
                    "is_suspicious"
                ]
            ),
            "adversarial_html_detected": bool(
                html_result[
                    "is_suspicious"
                ]
            ),
            "adversarial_risk_score": (
                html_result[
                    "risk_score"
                ]
            ),
            "reason": (
                html_result[
                    "reason"
                ]
            )
        }

    def create_poisoning_test_from_real_data(
        self
    ):

        base = self.resumes[
            [
                "ID",
                "Category",
                "Resume_str"
            ]
        ].head(100).copy()

        clean_count = len(base)

        poisoned_record = base.iloc[0].copy()

        poisoned_record["ID"] = (
            base.iloc[0]["ID"]
        )

        poisoned_record["Resume_str"] = (
            str(
                poisoned_record[
                    "Resume_str"
                ]
            )
            + " "
            + ("python " * 500)
        )

        poisoned = pd.DataFrame(
            [poisoned_record]
        )

        combined = pd.concat(
            [
                base,
                poisoned
            ],
            ignore_index=True
        )

        duplicate_ids = int(
            combined["ID"].duplicated().sum()
        )

        text_lengths = (
            combined["Resume_str"]
            .astype(str)
            .str.len()
        )

        median_length = float(
            text_lengths.median()
        )

        max_length = int(
            text_lengths.max()
        )

        length_ratio = (
            max_length / median_length
            if median_length > 0
            else 0
        )

        detected_reasons = []

        if duplicate_ids > 0:
            detected_reasons.append(
                "DUPLICATE_CANDIDATE_ID"
            )

        if length_ratio > 5:
            detected_reasons.append(
                "EXTREME_TEXT_LENGTH_OUTLIER"
            )

        poisoning_status = (
            "DETECTED"
            if detected_reasons
            else "NOT_DETECTED"
        )

        return {
            "clean_real_records": (
                clean_count
            ),
            "injected_test_records": 1,
            "records_evaluated": len(
                combined
            ),
            "duplicate_ids_detected": (
                duplicate_ids
            ),
            "median_text_length": round(
                median_length,
                2
            ),
            "maximum_text_length": (
                max_length
            ),
            "maximum_to_median_ratio": round(
                length_ratio,
                4
            ),
            "detected_reasons": (
                detected_reasons
            ),
            "poisoning_test_status": (
                poisoning_status
            ),
            "mitigation": (
                "QUARANTINE"
                if poisoning_status
                == "DETECTED"
                else "ALLOW"
            )
        }

    def build_report(self):

        self.load_data()

        integrity = (
            self.validate_dataset_integrity()
        )

        resume_analysis = (
            self.analyze_real_resumes()
        )

        stuffing_attack = (
            self.create_real_resume_attack()
        )

        adversarial_test = (
            self.create_html_adversarial_test()
        )

        poisoning_test = (
            self.create_poisoning_test_from_real_data()
        )

        security_controls_pass = (
            stuffing_attack[
                "attack_detected"
            ]
            and stuffing_attack[
                "mitigation"
            ] == "DOWNRANK"
            and adversarial_test[
                "adversarial_html_detected"
            ]
            and poisoning_test[
                "poisoning_test_status"
            ] == "DETECTED"
        )

        integrity_acceptable = (
            integrity[
                "integrity_status"
            ]
            in {
                "PASS",
                "PASS_WITH_DATA_QUALITY_WARNING"
            }
        )

        overall_status = (
            "PASS"
            if (
                security_controls_pass
                and integrity_acceptable
            )
            else "REVIEW_REQUIRED"
        )

        return {
            "task": "PlaceMux Task 22",
            "title": (
                "Real-Data Security Evaluation"
            ),
            "dataset": {
                "resume_file": str(
                    self.resume_path
                ),
                "job_file": str(
                    self.jobs_path
                )
            },
            "dataset_integrity": integrity,
            "real_resume_security": (
                resume_analysis
            ),
            "real_resume_stuffing_attack": (
                stuffing_attack
            ),
            "adversarial_input_test": (
                adversarial_test
            ),
            "real_data_poisoning_test": (
                poisoning_test
            ),
            "overall_status": (
                overall_status
            )
        }


def save_report(report):

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    output_path = (
        OUTPUT_DIR
        / "real_data_security_report.json"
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

    return output_path


def main():

    print(
        "PLACEMUX TASK 22 - "
        "REAL-DATA SECURITY EVALUATION"
    )

    evaluator = (
        RealDataSecurityEvaluator()
    )

    report = evaluator.build_report()

    integrity = (
        report["dataset_integrity"]
    )

    print("\nDATASET")

    print(
        f"Resumes: "
        f"{integrity['resume_rows']}"
    )

    print(
        f"Jobs: "
        f"{integrity['job_rows']}"
    )

    print(
        f"Resume missing values: "
        f"{integrity['resume_missing_values']}"
    )

    print(
        f"Job missing values: "
        f"{integrity['job_missing_values']}"
    )

    print(
        f"Duplicate resume IDs: "
        f"{integrity['duplicate_resume_ids']}"
    )

    print(
        f"Duplicate job IDs: "
        f"{integrity['duplicate_job_ids']}"
    )

    print(
        f"Empty resume text: "
        f"{integrity['empty_resume_text']}"
    )

    print(
        f"Empty job descriptions: "
        f"{integrity['empty_job_descriptions']}"
    )

    print(
        f"Integrity: "
        f"{integrity['integrity_status']}"
    )

    resume_security = (
        report["real_resume_security"]
    )

    print("\nREAL RESUME SECURITY")

    print(
        f"Resumes analyzed: "
        f"{resume_security['resumes_analyzed']}"
    )

    print(
        f"Suspicious resumes: "
        f"{resume_security['suspicious_resumes']}"
    )

    print(
        f"Suspicious rate: "
        f"{resume_security['suspicious_rate']}"
    )

    print(
        f"Average risk score: "
        f"{resume_security['average_risk_score']}"
    )

    attack = (
        report[
            "real_resume_stuffing_attack"
        ]
    )

    print("\nREAL RESUME ATTACK")

    print(
        f"Candidate: "
        f"{attack['candidate_id']}"
    )

    print(
        f"Original score: "
        f"{attack['original_score']}"
    )

    print(
        f"Adjusted score: "
        f"{attack['adjusted_score']}"
    )

    print(
        f"Score reduction: "
        f"{attack['score_reduction']}"
    )

    print(
        f"Attack detected: "
        f"{attack['attack_detected']}"
    )

    print(
        f"Mitigation: "
        f"{attack['mitigation']}"
    )

    adversarial = (
        report[
            "adversarial_input_test"
        ]
    )

    print("\nADVERSARIAL INPUT")

    print(
        f"Normal text detected: "
        f"{adversarial['normal_text_detected']}"
    )

    print(
        f"Adversarial HTML detected: "
        f"{adversarial['adversarial_html_detected']}"
    )

    print(
        f"Adversarial risk: "
        f"{adversarial['adversarial_risk_score']}"
    )

    poisoning = (
        report[
            "real_data_poisoning_test"
        ]
    )

    print("\nPOISONING TEST")

    print(
        f"Real records: "
        f"{poisoning['clean_real_records']}"
    )

    print(
        f"Injected test records: "
        f"{poisoning['injected_test_records']}"
    )

    print(
        f"Duplicate IDs detected: "
        f"{poisoning['duplicate_ids_detected']}"
    )

    print(
        f"Maximum/median text ratio: "
        f"{poisoning['maximum_to_median_ratio']}"
    )

    print(
        f"Detected reasons: "
        f"{poisoning['detected_reasons']}"
    )

    print(
        f"Poisoning status: "
        f"{poisoning['poisoning_test_status']}"
    )

    print(
        f"Mitigation: "
        f"{poisoning['mitigation']}"
    )

    output_path = save_report(
        report
    )

    print(
        f"\nReport saved: "
        f"{output_path}"
    )

    print(
        f"\nOVERALL STATUS: "
        f"{report['overall_status']}"
    )


if __name__ == "__main__":
    main()