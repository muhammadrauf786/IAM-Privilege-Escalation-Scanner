import argparse
import json
import os
import sys

try:
    import openai
except ImportError:
    openai = None

DANGEROUS_ACTIONS = [
    "iam:CreateUser",
    "iam:CreateAccessKey",
    "iam:AttachUserPolicy",
    "iam:PutUserPolicy",
    "iam:PassRole",
    "*"
]

def load_policy(filepath: str) -> dict:
    try:
        with open(filepath, 'r') as f:
            return json.load(f)
    except Exception as e:
        print(f"Error loading IAM policy: {e}")
        sys.exit(1)

def scan_policy(policy: dict) -> list:
    findings = []
    
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
        
    for idx, stmt in enumerate(statements):
        if stmt.get("Effect") == "Allow":
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
                
            resources = stmt.get("Resource", [])
            if isinstance(resources, str):
                resources = [resources]
                
            for action in actions:
                if action in DANGEROUS_ACTIONS or action.startswith("iam:"):
                    findings.append({
                        "statement_id": stmt.get("Sid", f"Statement-{idx}"),
                        "action": action,
                        "resource": resources,
                        "issue": f"Overly permissive or dangerous action '{action}' detected."
                    })
                    
            if "*" in resources and ("*" in actions or any(a.startswith("s3:") or a.startswith("ec2:") for a in actions)):
                findings.append({
                    "statement_id": stmt.get("Sid", f"Statement-{idx}"),
                    "issue": "Wildcard resource '*' used with broad permissions."
                })
                
    return findings

def ai_policy_remediation(finding: dict) -> str:
    if not openai:
        return "OpenAI not installed. Remediation skipped."
        
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        return "OPENAI_API_KEY not set. Remediation skipped."

    openai.api_key = api_key
    
    prompt = f"""You are an AWS Cloud Security Architect.
I found a potential privilege escalation vector in an IAM policy statement:
Statement ID: {finding.get('statement_id')}
Issue: {finding.get('issue')}
Action(s): {finding.get('action', 'N/A')}
Resource: {finding.get('resource', 'N/A')}

Explain the risk in 1 sentence. Then, provide a corrected, least-privilege JSON snippet for this statement replacing the dangerous wildcard or action. Output only the JSON snippet for the remediation.
"""
    
    try:
        completion = openai.chat.completions.create(
            model="gpt-3.5-turbo",
            messages=[
                {"role": "system", "content": "You are a cloud security policy generator."},
                {"role": "user", "content": prompt}
            ],
            max_tokens=250
        )
        return completion.choices[0].message.content.strip()
    except Exception as e:
        return f"AI Error: {str(e)}"

def main():
    parser = argparse.ArgumentParser(description="AI IAM Policy Checker")
    parser.add_argument("--policy", type=str, required=True, help="Path to IAM Policy JSON file")
    args = parser.parse_args()

    print(f"[*] Analyzing IAM Policy: {args.policy}...")
    policy = load_policy(args.policy)
    
    findings = scan_policy(policy)
    
    if not findings:
        print("[+] No obvious privilege escalation vectors detected.")
        sys.exit(0)
        
    print(f"[!] Found {len(findings)} potential IAM misconfigurations. Requesting AI Remediation...")
    
    results = []
    for f in findings:
        remediation = ai_policy_remediation(f)
        f['ai_remediation'] = remediation
        results.append(f)
        
    print("\n--- IAM Security Audit Report ---")
    print(json.dumps(results, indent=2))

if __name__ == "__main__":
    main()
