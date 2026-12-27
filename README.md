# IAM Privilege Escalation Scanner: Static Policy Check Sketch

A small Python scanner that reads one AWS IAM policy JSON file, flags dangerous actions and wildcard resources, and asks a model for a least privilege replacement per finding. No AWS credentials, no live account access.

Full write-up: https://muhammadrauf.com/aws-iam-privilege-escalation-scanner-python/

## Honest scope, read first

This is a two-rule sketch, not a production IAM review. Rule one flags any Allow action in a short dangerous list or starting with the iam prefix, so read-only iam:GetUser is flagged exactly like iam:CreateAccessKey, and a correctly scoped iam:PassRole on one role ARN gets the same finding as PassRole everywhere. Conditions are ignored and there is no severity ranking. Rule two flags a literal wildcard resource only with wildcard, s3, or ec2 actions. Verified misses on 2026-12-27: sts:AssumeRole on wildcard, lambda:CreateFunction, rds wildcard, NotAction near-admin shapes, and wildcards inside an ARN all return zero findings. Combinations across statements are never checked. Findings still exit with code zero, an empty policy reports all clear, and malformed shapes (list policy, string Statement, numeric Action) crash with tracebacks. No sample policy ships with the repository. The model name is hardcoded and dated, the dependency is unpinned, finding fields are interpolated into the prompt, and the suggested replacement is never parsed or re-scanned. Live model behaviour was not verified; fake replies forced API error, empty choices, and empty content, all degrading into the remediation field. Do not gate a pipeline on this and do not treat a clean result as a clean account.

## Features

- Static JSON policy scan, no cloud credentials required
- Dangerous action list plus iam prefix rule
- Wildcard resource check for wildcard, s3, and ec2 actions
- JSON audit report with per-finding AI remediation suggestion
- Graceful degradation when the model package or key is missing
- One unit test covering admin wildcard and dangerous IAM action

## Installation

```bash
git clone https://github.com/muhammadrauf786/IAM-Privilege-Escalation-Scanner.git
cd IAM-Privilege-Escalation-Scanner
pip install -r requirements.txt
python src/iam_scanner.py --policy insecure_policy.json
```

Write your own policy JSON; no sample ships with the repository. Set OPENAI_API_KEY for live remediation suggestions. Python 3.9 or newer.

## Testing

```bash
python -m unittest discover -s tests -v
```

One test passes. Probes on 2026-12-27 verified the misses and noise listed in the honest scope above, findings exit zero, missing or malformed file exits one, missing flag exits two.

## Limitations

- Prefix rule flags read-only iam actions, no severity ranking
- AssumeRole, Lambda, RDS, NotAction, and ARN wildcards missed
- Scope, conditions, boundaries, and combinations unchecked
- Findings exit zero, empty policy reports all clear
- Hardcoded dated model, unpinned dependency, unvalidated remediation

## Contributing

See CONTRIBUTING.md. A real escalation catalogue and severity ranking come before features.

## License

MIT License. See the `LICENSE` file for details. Copyright holder Shahzad Sial as stated in that file.

Maintainer: Muhammad Rauf. Related AI automation work: https://muhammadrauf.com/ai-solutions/
