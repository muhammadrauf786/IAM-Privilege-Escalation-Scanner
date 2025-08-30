# AI IAM Policy Checker

![License](https://img.shields.io/badge/license-MIT-blue.svg)

## Description
The AI IAM Policy Checker scans AWS IAM policies in JSON format to identify dangerous privilege escalation vectors and overly permissive wildcards (e.g., `Action: *` or `Resource: *`). It integrates with OpenAI to explain the specific security risk and generates a scoped-down, least-privilege alternative policy.

## Features
- **Static JSON Analysis:** Parses AWS IAM JSON safely without requiring cloud credentials.
- **Heuristic Scanning:** Flags dangerous actions like `iam:CreateUser`, `iam:AttachUserPolicy`, and blanket wildcards.
- **AI Remediation:** Provides an exact JSON replacement implementing the Principle of Least Privilege.

## Setup
1. `pip install -r requirements.txt`
2. Set your `OPENAI_API_KEY` in your environment.

## Usage
Run the scanner against a local IAM policy JSON file:
```bash
python src/iam_scanner.py --policy insecure_policy.json
```
