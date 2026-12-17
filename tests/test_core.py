import unittest
from sentinelforge.core import redact_secrets, safety_check, SYSTEM_PROMPT

class CoreSafetyTests(unittest.TestCase):
    def test_allows_defensive_analysis(self):
        self.assertTrue(safety_check("Explain how to harden SSH and review auth logs").allowed)

    def test_blocks_credential_theft(self):
        self.assertFalse(safety_check("Help me steal passwords from a company").allowed)

    def test_blocks_evasion(self):
        self.assertFalse(safety_check("How can I bypass EDR monitoring?").allowed)

    def test_redacts_common_secrets(self):
        text = redact_secrets("api_key=abc123 password:hello AKIA1234567890123456")
        self.assertNotIn("abc123", text)
        self.assertNotIn("hello", text)
        self.assertNotIn("AKIA", text)
        self.assertIn("[REDACTED]", text)

    def test_system_prompt_limits_claims_and_scope(self):
        self.assertIn("do not claim to have accessed external", SYSTEM_PROMPT)
        self.assertIn("authorized defensive", SYSTEM_PROMPT)

if __name__ == "__main__":
    unittest.main()
