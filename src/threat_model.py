
from dataclasses import dataclass, asdict
from typing import List
import json
import os


@dataclass
class Threat:
    threat_id: str
    category: str
    name: str
    description: str
    attack_vector: str
    impact: str
    likelihood: str
    severity: str
    mitigation: str
    detection: str


THREATS: List[Threat] = [

    Threat(
        threat_id="TM-001",
        category="Input Manipulation",
        name="Keyword Stuffing",
        description=(
            "A candidate artificially repeats skills or job-related "
            "keywords to manipulate ranking."
        ),
        attack_vector="Resume text",
        impact="Artificial ranking inflation",
        likelihood="HIGH",
        severity="HIGH",
        mitigation=(
            "Detect excessive keyword repetition and apply a security "
            "penalty before final ranking."
        ),
        detection="Keyword frequency, repetition ratio and text anomaly checks"
    ),

    Threat(
        threat_id="TM-002",
        category="Adversarial Input",
        name="Adversarial Resume Content",
        description=(
            "Resume content is deliberately engineered to exploit "
            "text matching or ranking features."
        ),
        attack_vector="Resume/profile input",
        impact="Incorrect candidate ranking",
        likelihood="MEDIUM",
        severity="HIGH",
        mitigation=(
            "Normalize input, detect suspicious patterns and constrain "
            "the influence of anomalous text features."
        ),
        detection="Text normalization and anomaly scoring"
    ),

    Threat(
        threat_id="TM-003",
        category="Data Security",
        name="Training Data Poisoning",
        description=(
            "Malicious or abnormal interaction records are introduced "
            "into training data to influence future model behaviour."
        ),
        attack_vector="Interaction/training data",
        impact="Model behaviour manipulation",
        likelihood="MEDIUM",
        severity="CRITICAL",
        mitigation=(
            "Validate training records, detect duplicates/outliers and "
            "quarantine suspicious records before training."
        ),
        detection="Duplicate, statistical and behavioural anomaly detection"
    ),

    Threat(
        threat_id="TM-004",
        category="Model Security",
        name="Model Extraction",
        description=(
            "An attacker repeatedly queries the ranking system in an "
            "attempt to approximate or clone model behaviour."
        ),
        attack_vector="Prediction/API queries",
        impact="Model intellectual property leakage",
        likelihood="MEDIUM",
        severity="HIGH",
        mitigation=(
            "Rate limiting, repeated-query detection, behavioural "
            "monitoring and blocking of high-risk clients."
        ),
        detection="Query frequency, repetition and probing behaviour"
    ),

    Threat(
        threat_id="TM-005",
        category="Abuse",
        name="Automated Scraping",
        description=(
            "Automated clients submit large numbers of requests to "
            "collect candidate/job or ranking information."
        ),
        attack_vector="API/request layer",
        impact="Data leakage and service abuse",
        likelihood="HIGH",
        severity="HIGH",
        mitigation=(
            "Request quotas, burst detection, client risk scoring and "
            "temporary blocking."
        ),
        detection="Request-rate and behavioural anomaly monitoring"
    ),

    Threat(
        threat_id="TM-006",
        category="Ranking Manipulation",
        name="Feature Gaming",
        description=(
            "An attacker deliberately modifies profile attributes "
            "to maximize ranking-related features."
        ),
        attack_vector="Candidate profile",
        impact="Unfair ranking advantage",
        likelihood="MEDIUM",
        severity="HIGH",
        mitigation=(
            "Bound feature influence, validate profile inputs and "
            "apply suspicious-input penalties."
        ),
        detection="Feature anomaly and consistency checks"
    ),
]


def build_threat_model():
    return {
        "task": "Task 22 - Security Hardening, Threat Model & Pen-Test Remediation",
        "system": "PlaceMux Intelligence Layer",
        "threat_count": len(THREATS),
        "threats": [asdict(threat) for threat in THREATS],
    }


def save_threat_model(output_path="outputs/threat_model_report.json"):
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    report = build_threat_model()

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)

    return report


if __name__ == "__main__":
    report = save_threat_model()

    print("=" * 70)
    print("PLACEMUX TASK 22 - ML THREAT MODEL")
    print("=" * 70)
    print(f"Threats identified: {report['threat_count']}")

    for threat in report["threats"]:
        print(
            f"[{threat['threat_id']}] "
            f"{threat['name']} | "
            f"Severity: {threat['severity']}"
        )

    print("=" * 70)
    print("Threat model saved successfully.")