import unittest
from unittest.mock import patch

import broker


class BranchProtectionTests(unittest.TestCase):
    def test_required_review_and_admin_enforcement_without_bypass(self):
        response = {
            "required_pull_request_reviews": {
                "required_approving_review_count": 1,
                "bypass_pull_request_allowances": {"users": [], "teams": [], "apps": []},
            },
            "enforce_admins": {"enabled": True},
        }
        with patch.object(broker, "gh_request", return_value=response) as request:
            broker.check_main_protection("fixture-token", "mulac/chatto")
        request.assert_called_once_with(
            "fixture-token", "GET", "/repos/mulac/chatto/branches/main/protection"
        )

    def test_insufficient_protection_is_rejected(self):
        for reviews, admins in (
            ({}, {"enabled": True}),
            ({"required_approving_review_count": 0}, {"enabled": True}),
            ({"required_approving_review_count": 1}, None),
            ({"required_approving_review_count": 1}, {"enabled": False}),
            (
                {
                    "required_approving_review_count": 1,
                    "bypass_pull_request_allowances": {"apps": [{"slug": "fixture"}]},
                },
                {"enabled": True},
            ),
        ):
            with self.subTest(reviews=reviews, admins=admins):
                with patch.object(
                    broker,
                    "gh_request",
                    return_value={
                        "required_pull_request_reviews": reviews,
                        "enforce_admins": admins,
                    },
                ):
                    with self.assertRaises(broker.RequestError) as result:
                        broker.check_main_protection("fixture-token", "mulac/chatto")
                self.assertEqual(result.exception.status, 503)
                self.assertEqual(result.exception.code, "main_not_protected")

    def test_other_repository_rejected_even_with_a_grant(self):
        with self.assertRaises(broker.RequestError) as result:
            broker.validate_request(
                {"repo": "mulac/homelab"}, "fixture", {"mulac/homelab": ["*"]}
            )
        self.assertEqual(result.exception.code, "bad_repo")


if __name__ == "__main__":
    unittest.main()
