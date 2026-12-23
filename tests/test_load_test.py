import asyncio
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from pydantic import ValidationError

from core.load_test import validate_target
import main
from main import LoadTestIn, start_load_test


class ValidateTargetTests(unittest.TestCase):
    def setUp(self):
        self.allowed_hosts = {"localhost", "staging.example.com"}

    def test_accepts_exact_allowlisted_host(self):
        self.assertEqual(
            validate_target("https://staging.example.com/health", self.allowed_hosts),
            "https://staging.example.com/health",
        )

    def test_rejects_host_that_only_looks_like_allowlisted_host(self):
        with self.assertRaisesRegex(ValueError, "Host no autorizado"):
            validate_target("https://staging.example.com.attacker.test/", self.allowed_hosts)

    def test_rejects_credentials_and_unsupported_schemes(self):
        for url in ("https://user:pass@localhost/", "file://localhost/etc/hosts"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_target(url, self.allowed_hosts)

    def test_rejects_invalid_port(self):
        with self.assertRaisesRegex(ValueError, "puerto no son válidos"):
            validate_target("http://localhost:99999/", self.allowed_hosts)

    def test_api_rejects_unallowlisted_host_before_starting(self):
        payload = LoadTestIn(
            url="https://outside.example/",
            requests=1,
            authorized=True,
        )
        with self.assertRaises(HTTPException) as raised:
            asyncio.run(start_load_test(payload))
        self.assertEqual(raised.exception.status_code, 400)

    def test_api_requires_explicit_authorization(self):
        payload = LoadTestIn(url="http://localhost/", requests=1, authorized=False)
        with self.assertRaises(HTTPException) as raised:
            asyncio.run(start_load_test(payload))
        self.assertEqual(raised.exception.status_code, 400)

    def test_api_rejects_more_than_the_request_cap(self):
        with self.assertRaises(ValidationError):
            LoadTestIn(url="http://localhost/", requests=51, authorized=True)

    def test_api_starts_an_allowlisted_job(self):
        async def fake_run(job):
            job["status"] = "completed"
            job["finished_at"] = 1

        async def start():
            with patch.object(main.load_tests, "_run", new=fake_run):
                result = await start_load_test(
                    LoadTestIn(
                        url="http://localhost/health",
                        requests=1,
                        authorized=True,
                    )
                )
                await asyncio.sleep(0)
                self.assertEqual(main.load_tests.get(result["job"]["id"])["status"], "completed")
                main.load_tests.jobs.pop(result["job"]["id"])

        asyncio.run(start())


if __name__ == "__main__":
    unittest.main()
