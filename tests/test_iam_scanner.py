import unittest
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../src')))

from iam_scanner import scan_policy

class TestIAMScanner(unittest.TestCase):
    def test_scan_policy(self):
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "DangerousWildcard",
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*"
                },
                {
                    "Sid": "DangerousIAM",
                    "Effect": "Allow",
                    "Action": ["iam:CreateUser"],
                    "Resource": "*"
                }
            ]
        }
        
        findings = scan_policy(policy)
        
        self.assertTrue(len(findings) >= 2)
        finding_strs = " ".join([f.get("issue", "") for f in findings])
        self.assertIn("Overly permissive", finding_strs)
        self.assertIn("Wildcard resource", finding_strs)

if __name__ == '__main__':
    unittest.main()
