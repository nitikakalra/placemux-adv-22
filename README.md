# PlaceMux Phase 3 - Task 22
## Security Hardening, Threat Model & Pen-Test Remediation

### Project Overview

PlaceMux Task 22 focuses on hardening the AI/ML intelligence layer against security threats that can manipulate ranking, poison training data, scrape system outputs, or extract model behaviour.

The implementation provides security controls for:

- ML threat modelling
- Keyword stuffing detection
- Ranking manipulation mitigation
- Adversarial resume detection
- Model extraction detection
- Automated scraping detection
- Training-data poisoning detection
- Real-data security evaluation
- Input normalization
- Edge-case handling
- End-to-end penetration testing

The implementation uses the real PlaceMux datasets:

- Resume.csv
- jobs.csv

### Dataset

Resume dataset:

- Rows: 2,484
- Columns: 4
- Missing values: 0
- Duplicate resume IDs: 0
- Empty resume text records: 1

Jobs dataset:

- Rows: 1,167
- Columns: 5
- Missing values: 0
- Duplicate job IDs: 0
- Empty job descriptions: 0

The single empty resume-text record is retained as a data-quality warning rather than silently removed.

### Project Structure

```text
placemux adv 22
│
├── .gitignore
├── README.md
├── requirements.txt
│
├── data
│   ├── jobs.csv
│   └── Resume.csv
│
├── models
│
├── outputs
│   ├── real_data_security_report.json
│   ├── task22_pen_test_report.json
│   ├── task22_security_report.json
│   └── threat_model_report.json
│
└── src
    ├── extraction_detector.py
    ├── poisoning_detector.py
    ├── pen_test_task22.py
    ├── real_data_security.py
    ├── security_hardening.py
    ├── stuffing_detector.py
    └── threat_model.py