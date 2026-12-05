#!/usr/bin/env python3
"""Offline tests for whatsapp_bindings.py. Numbers are Ofcom drama-range
(+44 7700 900xxx), never real. Run: python3 apps/family-agent/test-whatsapp-bindings.py"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import whatsapp_bindings as wb  # noqa: E402


def write(obj):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as fh:
        fh.write(obj if isinstance(obj, str) else json.dumps(obj))
    return path


class Bindings(unittest.TestCase):
    def test_normalise(self):
        for raw in ("+447700900123", "+44 7700 900123", "447700900123",
                    "whatsapp:+447700900123", "447700900123@s.whatsapp.net",
                    "447700900123:12@s.whatsapp.net", "+44 (7700) 900-123"):
            self.assertEqual(wb.normalise(raw), "+447700900123", raw)
        for bad in ("", "+0123456789", "+12", "calum", None, 447700900123,
                    "+4477009001234567"):
            self.assertIsNone(wb.normalise(bad), bad)

    def test_load_and_resolve(self):
        b = wb.load(write({"version": 1, "bindings": {
            "+447700900123": {"username": "calum"},
            "+44 7700 900456": "ejames",
            "+447700900789": {"username": "Bad@Email.com"},
            "not-a-number": "calum"}}))
        self.assertEqual(b, {"+447700900123": "calum", "+447700900456": "ejames"})
        self.assertEqual(wb.resolve(b, "447700900123@s.whatsapp.net"), "calum")
        self.assertIsNone(wb.resolve(b, "+447700900999"))
        self.assertIsNone(wb.resolve(b, "garbage"))
        self.assertEqual(wb.allowlist(b), ["+447700900123", "+447700900456"])

    def test_conflicting_duplicate_drops_both(self):
        b = wb.load(write({"bindings": {"+447700900123": "calum",
                                        "+44 7700 900123": "ejames"}}))
        self.assertEqual(b, {})

    def test_fail_closed(self):
        for content in ("", "not json", "[]", '{"bindings": []}',
                        '{"bindings": null}'):
            self.assertEqual(wb.load(write(content)), {}, content)
        self.assertEqual(wb.load("/nonexistent/bindings.json"), {})

    def test_redact_hides_number(self):
        tag = wb.redact("+447700900123")
        self.assertTrue(tag.startswith("wa:") and "7700" not in tag)
        self.assertEqual(tag, wb.redact("447700900123@s.whatsapp.net"))


if __name__ == "__main__":
    unittest.main(verbosity=1)
