# Contributing

Thanks for your interest in the IAM Privilege Escalation Scanner.

## Setup

- Python 3.9 or newer
- pip install -r requirements.txt
- python -m unittest discover -s tests -v

## Process

- Open an issue first for detection logic changes.
- Escalation catalogue coverage and severity ranking come before new checks.
- Never commit API keys or real account policies.
- Add tests with forced policy shapes, including missed-path cases.
