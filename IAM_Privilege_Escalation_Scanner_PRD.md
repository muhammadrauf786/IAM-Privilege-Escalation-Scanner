# Product Requirements Document (PRD)

**Project Title:** AI IAM Policy Checker (Privilege Escalation Scanner)
**Category:** Python - AI Security & Privacy Tools
**Target Audience:** Cloud Engineers, DevSecOps.

## 1. Executive Summary & Objective
The AI IAM Policy Checker scans mocked AWS IAM JSON policies to identify overly permissive configurations, specifically those allowing wildcard (`*`) actions on sensitive services or granting broad identity management rights (`iam:CreateUser`, `iam:AttachUserPolicy`). It uses an LLM to assess the specific privilege escalation risk and suggests a scoped-down, least-privilege policy alternative.

## 2. Core Features & Capabilities
- **Policy Parsing:** Loads and parses AWS IAM policies in JSON format.
- **Rule Engine:** Detects dangerous combinations (e.g., `Effect: Allow` + `Action: *` or `Resource: *`).
- **AI Remediation:** Asks OpenAI to explain the risk of the specific wildcard and provide a strictly scoped JSON policy snippet replacing the wildcard.
- **Reporting:** Structured JSON output of findings.

## 3. Technical Specifications & Architecture
- **Language:** Python 3.9+
- **Key Libraries:** `openai`, `argparse`, `json`

### 3.1 Required Directory Structure
```text
IAM_Privilege_Escalation_Scanner/
├── IAM_Privilege_Escalation_Scanner_PRD.md
├── README.md
├── requirements.txt
├── .gitignore
├── LICENSE
├── src/
│   └── iam_scanner.py
└── tests/
    └── test_iam_scanner.py
```

## 4. Organic Git & Anti-Bot Strategy
- **README Style:** Cloud Security Posture Management.
- **Commit Strategy (Backdating Script):**
  - **Commit 1:** Message: `Initial setup for IAM policy scanner`.
  - **Commit 2:** Message: `Add heuristic scanning for IAM wildcards and risky actions`.
  - **Commit 3:** Message: `Integrate LLM to generate least-privilege policy updates`.

## 5. Security & Edge Cases
- **No Cloud Credentials Required:** This tool operates purely on static JSON files and does not require AWS credentials or API access, ensuring safety and compliance.
