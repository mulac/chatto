#!/usr/bin/env python3
"""Unit tests for scripts/verify_hestia_pins.py."""
from __future__ import annotations

import hashlib
import json
import pathlib
import tempfile
import unittest
import urllib.error
from unittest import mock

import verify_hestia_pins as vhp

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestVerifyHestiaPins(unittest.TestCase):
    def test_repo_manifests_align_offline(self) -> None:
        prop = (REPO_ROOT / "apps" / "property" / "property.yaml").read_text(encoding="utf-8")
        _ref, _tag, digest = vhp.parse_property_pins(prop)
        vhp.verify_predeploy_alignment(REPO_ROOT, digest)

    def test_mismatched_pins_rejected(self) -> None:
        bad = """
          image: ghcr.io/mulac/hestia:sha-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@sha256:1111111111111111111111111111111111111111111111111111111111111111
          image: ghcr.io/mulac/hestia:sha-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@sha256:1111111111111111111111111111111111111111111111111111111111111111
          image: ghcr.io/mulac/hestia:sha-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb@sha256:2222222222222222222222222222222222222222222222222222222222222222
        """
        with self.assertRaises(vhp.VerificationError):
            vhp.parse_property_pins(bad)

    def test_stale_predeploy_digest_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "apps" / "property-predeploy").mkdir(parents=True)
            (root / "cluster" / "platform").mkdir(parents=True)
            (root / "apps" / "property-predeploy" / "job.yaml").write_text(
                "metadata:\n  annotations:\n    hestia.mulac/release: property-predeploy-000000000000\n",
                encoding="utf-8",
            )
            (root / "cluster" / "platform" / "property.yaml").write_text(
                "  dependsOn:\n    - name: property-predeploy\n", encoding="utf-8"
            )
            (root / "cluster" / "platform" / "property-predeploy.yaml").write_text(
                "  wait: true\n", encoding="utf-8"
            )
            with self.assertRaises(vhp.VerificationError):
                vhp.verify_predeploy_alignment(
                    root,
                    "sha256:596a245f704a7a3de4b817e1c434a4adeb5c2e8caf85922db169e0077a2c1def",
                )

    def test_ghcr_verification_happy_path(self) -> None:
        tag = "sha-ad1a2fc184f22ebd0e6ae0fda6d322e787137be6"
        amd_d = "sha256:" + "a" * 64
        arm_d = "sha256:" + "b" * 64
        att_amd = "sha256:" + "c" * 64
        att_arm = "sha256:" + "d" * 64
        blob_amd = "sha256:" + "e" * 64
        blob_arm = "sha256:" + "f" * 64

        index_bytes = json.dumps(
            {
                "manifests": [
                    {"digest": amd_d, "platform": {"os": "linux", "architecture": "amd64"}},
                    {"digest": arm_d, "platform": {"os": "linux", "architecture": "arm64"}},
                    {
                        "digest": att_amd,
                        "annotations": {
                            "vnd.docker.reference.type": "attestation-manifest",
                            "vnd.docker.reference.digest": amd_d,
                        },
                    },
                    {
                        "digest": att_arm,
                        "annotations": {
                            "vnd.docker.reference.type": "attestation-manifest",
                            "vnd.docker.reference.digest": arm_d,
                        },
                    },
                ]
            }
        ).encode("utf-8")
        index_digest = "sha256:" + hashlib.sha256(index_bytes).hexdigest()

        def fake_http(url: str, *, method: str = "GET", headers=None, timeout=20, attempts=5):
            if url.startswith("https://ghcr.io/token"):
                return 200, {}, json.dumps({"token": "tok"}).encode()
            if url.endswith(f"/manifests/{tag}"):
                return 200, {"docker-content-digest": index_digest}, index_bytes
            if method == "HEAD" and (url.endswith(amd_d) or url.endswith(arm_d)):
                return 200, {}, b""
            if url.endswith(att_amd):
                return 200, {}, json.dumps(
                    {"layers": [{"digest": blob_amd, "annotations": {"in-toto.io/predicate-type": "https://slsa.dev/provenance/v1"}}]}
                ).encode()
            if url.endswith(att_arm):
                return 200, {}, json.dumps(
                    {"layers": [{"digest": blob_arm, "annotations": {"in-toto.io/predicate-type": "https://slsa.dev/provenance/v1"}}]}
                ).encode()
            if url.endswith(blob_amd):
                return 200, {}, json.dumps(
                    {"subject": [{"name": f"pkg:docker/ghcr.io/mulac/hestia@{tag}", "digest": {"sha256": "a" * 64}}]}
                ).encode()
            if url.endswith(blob_arm):
                return 200, {}, json.dumps(
                    {"subject": [{"name": f"pkg:docker/ghcr.io/mulac/hestia@{tag}", "digest": {"sha256": "b" * 64}}]}
                ).encode()
            raise AssertionError(f"Unexpected URL: {method} {url}")

        with mock.patch.object(vhp, "http_request_with_retry", side_effect=fake_http):
            res = vhp.verify_ghcr_image(tag, index_digest, "dummy-token")
            self.assertEqual(res["platforms"], ["linux/amd64", "linux/arm64"])
            self.assertEqual(res["provenance"], ["linux/amd64", "linux/arm64"])

    def test_ghcr_403_fails_closed_with_settings_hint(self) -> None:
        err = urllib.error.HTTPError("https://ghcr.io/token", 403, "Forbidden", {}, None)
        with mock.patch.object(vhp, "http_request_with_retry", side_effect=err):
            with self.assertRaises(vhp.VerificationError) as ctx:
                vhp.verify_ghcr_image("sha-" + "a" * 40, "sha256:" + "1" * 64, "dummy")
            self.assertIn("packages/container/hestia/settings", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
