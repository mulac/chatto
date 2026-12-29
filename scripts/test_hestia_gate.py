"""No provider or registry access. The real encrypted drill is check_hestia_recovery.py."""

import shutil
import json
import check_hestia_cutover as cutover
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import bump_hestia as bump
import hestia_release as release
import verify_hestia_pins as pins
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps/property-predeploy"))
import gate

LOCK = dict(
    sha="a" * 40,
    index="sha256:" + "1" * 64,
    flux="sha256:" + "2" * 64,
    builder=release.SOURCE + "/actions/runs/55/attempts/1",
    version="1.0.9999",
)


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / "state"
        self.state.mkdir()
        self.snap = self.root / "snapshots/current"
        self.snap.mkdir(parents=True)
        (self.snap / "manifest.json").write_text("{}")
        self.db = sqlite3.connect(self.root / gate.STATE)
        self.addCleanup(self.db.close)
        self.db.executescript(
            "pragma journal_mode=wal;create table sentinel(x);insert into sentinel values(42);"
        )

    def stage(self):
        gate.run("stage", self.root, self.root, "legacy", gate.LEGACY)

    def test_wal_and_concurrent_change(self):
        self.stage()
        stage = self.root / "stage"
        shutil.copytree(stage, self.root / "verify/scratch/stage")
        self.assertEqual(
            gate.inspect_db(stage / "user_state.sqlite"),
            gate.inspect_db(self.root / gate.STATE),
        )
        gate.run("verify", self.root, self.root, "legacy", gate.LEGACY)
        self.db.executescript("insert into sentinel values(43);")
        with self.assertRaises(ValueError):
            gate.run("verify", self.root, self.root, "legacy", gate.LEGACY)

    def test_assignment_and_index(self):
        for name in ("members", "member-index"):
            p = self.state / name
            p.mkdir()
            with self.assertRaises(ValueError):
                self.stage()
            p.rmdir()
        self.db.executescript(
            "create table owner_assignment(owner);insert into owner_assignment values('x');"
        )
        with self.assertRaises(ValueError):
            self.stage()

    def test_missing_snapshot(self):
        (self.snap / "manifest.json").unlink()
        with self.assertRaises(FileNotFoundError):
            self.stage()


class AnchoredCatalogue(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "snapshots" / gate.V7_NAME
        self.path.mkdir(parents=True)
        (self.path.parent / "current").symlink_to(self.path.name)
        for name in gate.V7_FILES:
            (self.path / name).write_bytes(b"fixture")
        self.data = {
            "files": {n: 7 for n in gate.V7_FILES},
            "sha256": {n: gate.digest(self.path / n) for n in gate.V7_FILES},
        }
        self.raw = json.dumps(self.data).encode()
        self.manifest = self.path / "manifest.json"
        self.manifest.write_bytes(self.raw)
        self.pin = gate.digest(self.manifest)

    def check(self, mode="off"):
        # A disposable trust anchor. The production constant must reject it.
        with patch.object(gate, "V7_MANIFEST", self.pin):
            gate.snapshot(self.root, mode, {"manifest": self.pin})

    def test_changed_manifest_or_file(self):
        with self.assertRaises(ValueError):
            gate.snapshot(self.root, "off", {"manifest": self.pin})
        for mode in ("legacy", "oidc"):
            with self.assertRaises(ValueError):
                self.check(mode)
        self.manifest.write_bytes(self.raw + b" ")
        with self.assertRaises(ValueError):
            self.check()
        self.manifest.write_bytes(self.raw)
        extra = self.path / "extra"
        extra.write_bytes(b"fixture")
        with self.assertRaises(ValueError):
            self.check()
        extra.unlink()
        item = self.path / "uk_towns.parquet"
        item.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.check()
        item.unlink()
        with self.assertRaises(ValueError):
            self.check()
        item.symlink_to("uk_locations.parquet")
        with self.assertRaises(ValueError):
            self.check()

    def test_even_authenticated_malformed_catalogue_fails(self):
        hashes = self.data["sha256"]
        name = "uk_towns.parquet"
        sizes = self.data["files"]
        invalid = [
            self.data | {"sha256": hashes | {"../extra": hashes[name]}},
            self.data | {"sha256": hashes | {name: "0" * 64}},
            self.data | {"sha256": hashes | {name: "bad"}},
            self.data | {"sha256": {k: v for k, v in hashes.items() if k != name}},
            self.data | {"files": sizes | {name: True}},
            self.data | {"files": sizes | {name: 8}},
            self.data | {"files": {}},
        ]
        for raw in [json.dumps(d).encode() for d in invalid] + [
            b'{', b'{"sha256": {},' + self.raw[1:],
            self.raw.replace(b'"files": {', b'"files": {"uk_towns.parquet":7,'),
        ]:
            self.manifest.write_bytes(raw)
            self.pin = gate.digest(self.manifest)
            with self.assertRaises(ValueError):
                self.check()


class Promotion(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for d in (
            "apps/property",
            "apps/property-predeploy",
            "cluster/platform",
            "sources",
        ):
            shutil.copytree(ROOT / d, self.root / d)
        (self.root / "scripts").mkdir()
        self.prop = self.root / "apps/property/property.yaml"
        self.job = self.root / "apps/property-predeploy/job.yaml"

    def promote(self):
        for path, text in bump.prepare(self.root, LOCK).items():
            path.write_text(text)
        pins.verify_predeploy_alignment(self.root, LOCK["index"])
        return yaml.safe_load(self.job.read_text())["metadata"]["annotations"][
            "hestia.mulac/release"
        ]

    def test_temporary_frontend(self):
        text = self.prop.read_text()
        if pins.parse_property_pins(text)[2] != release.OLD:
            self.skipTest("Temporary frontend already retired")
        pins.verify_predeploy_alignment(self.root, release.OLD)
        for old, new in (
            ("53d7bcb37c546da4", "0" * 16),
            ("hestia-web-27e768c", "other-bundle"),
            ("mountPath: /web", "mountPath: /data"),
            ("mountPath: /app/frontend/dist", "mountPath: /other"),
            ("filter=\"data\"", "filter=\"other\""),
            (release.OLD, LOCK["index"]),
        ):
            changed = text.replace(old, new, 1)
            self.assertNotEqual(text, changed)
            with self.assertRaises((ValueError, pins.VerificationError)):
                pins.parse_property_pins(changed)
        with self.assertRaises(pins.VerificationError):
            pins.parse_property_pins(bump.remove_web_override(text))
        self.assertEqual(self.prop.read_text(), text)

    def test_interim_sweep_only(self):
        text=self.prop.read_text()
        if pins.parse_property_pins(text)[2]!=release.OLD:
            self.skipTest("Temporary sweep already retired")
        self.assertEqual(release.containers(text)[release.SWEEP]["image"],release.INTERIM_REF)
        self.assertEqual(text.count(release.BASE_REF),3)
        for changed in (
            text.replace(release.INTERIM_REF,release.BASE_REF),
            text.replace(release.INTERIM["sha"],LOCK["sha"]),
            text.replace(release.INTERIM["index"],LOCK["index"]),
            text.replace(release.BASE_REF,release.INTERIM_REF,1),
            text.replace("--include-residential","--unexpected"),
            text.replace(release.INTERIM_REF,"SWAP").replace(release.BASE_REF,release.INTERIM_REF,1).replace("SWAP",release.BASE_REF),
        ):
            with self.assertRaises((ValueError,pins.VerificationError)):
                pins.parse_property_pins(changed)
        self.promote()
        self.assertNotIn(release.INTERIM_REF,self.prop.read_text())

    def test_no_interim_promotion(self):
        for field in ("index","sha"):
            with self.assertRaises(ValueError):
                bump.prepare(self.root,LOCK|{field:release.INTERIM[field]})

    def test_bootstrap_verifies_both_images(self):
        if pins.parse_property_pins(self.prop.read_text())[2]!=release.OLD:
            self.skipTest("Temporary sweep already retired")
        with patch.object(pins,"verify_ghcr_image",side_effect=[{},ValueError("invalid sweep provenance")]) as verify:
            with self.assertRaisesRegex(ValueError,"invalid sweep provenance"):
                pins.main(["--root",str(self.root),"--registry-only"])
            self.assertEqual(verify.call_args_list[0].args[:2],("sha-"+release.BASE_SHA,release.OLD))
            self.assertEqual(verify.call_args.args[:2],("sha-"+release.INTERIM["sha"],release.INTERIM["index"]))
            self.assertEqual(verify.call_args.kwargs["lock"],release.INTERIM)

    def test_full_image_owns_frontend(self):
        self.promote()
        text = self.prop.read_text()
        self.assertEqual(text.count(LOCK["index"]), 3)
        for marker in ("web-assets", "web-bundle", "hestia-web-", "/app/frontend/dist"):
            self.assertNotIn(marker, text)
        self.assertEqual(release.containers(text)[release.BACKUP]["command"], release.NIGHTLY)
        for old, new in (
            ("mountPath: /data", "mountPath: /app/frontend/dist"),
            ("- name: data", "- name: web-assets"),
            ("      volumes:", "      volumes:\n        - name: web-bundle\n          emptyDir: {}"),
        ):
            changed = text.replace(old, new, 1)
            self.assertNotEqual(text, changed)
            with self.assertRaises(ValueError):
                pins.parse_property_pins(changed)

    def test_cutover(self):
        # Isolate the pre-cutover baseline even when #176 is enabled upstream.
        config = self.prop.with_name("kustomization.yaml")
        plain = yaml.safe_load(config.read_text())
        plain.pop("patches", None)
        config.write_text(yaml.safe_dump(plain))
        before = self.promote()
        self.assertIn("-off-", before)
        prop = self.prop.read_text()
        for name, indent in (("property-api", 10), ("backup", 14)):
            lines = prop.splitlines(True)
            loc = lines.index(" " * (indent - 2) + "- name: " + name + "\n")
            i = next(
                i
                for i in range(loc, len(lines))
                if lines[i].strip() in ("env:", "volumeMounts:")
            )
            if lines[i].strip() == "volumeMounts:":
                lines.insert(i, " " * indent + "env:\n")
            lines.insert(
                i + 1,
                " " * (indent + 2)
                + "- name: HESTIA_AUTH\n"
                + " " * (indent + 4)
                + "value: oidc\n",
            )
            prop = "".join(lines)
        self.prop.write_text(
            prop.replace(
                "name: HESTIA_AUTH",
                "name: HESTIA_WORKSPACE\n              value: household\n            - name: HESTIA_AUTH",
                1,
            )
        )
        (self.job.parent / "policy.json").write_text(
            '{"inventorySha256":"' + "1" * 64 + '"}'
        )
        with self.assertRaises(ValueError):
            pins.verify_predeploy_alignment(self.root, LOCK["index"])
        after = self.promote()
        self.assertIn("-oidc-", after)
        self.assertNotEqual(after, self.promote())

    def test_mixed_image_and_wrong_revision_source(self):
        self.promote()
        old = self.job.read_text()
        self.job.write_text(old.replace(LOCK["index"], "sha256:" + "3" * 64, 2))
        with self.assertRaises((ValueError, pins.VerificationError)):
            pins.verify_predeploy_alignment(self.root, LOCK["index"])
        self.job.write_text(old)
        path = self.root / "cluster/platform/property-predeploy.yaml"
        path.write_text(
            path.read_text().replace("name: flux-system", "name: unrelated")
        )
        with self.assertRaises(ValueError):
            pins.verify_predeploy_alignment(self.root, LOCK["index"])

    def test_missing_flux_registration_and_name(self):
        path = self.root / "cluster/platform/kustomization.yaml"
        prior = path.read_text()
        path.write_text(prior.replace("  - property-predeploy.yaml\n", ""))
        with self.assertRaises(ValueError):
            self.promote()
        path.write_text(prior)
        path = self.job.parent / "kustomization.yaml"
        data = yaml.safe_load(path.read_text())
        data.pop("replacements")
        path.write_text(yaml.safe_dump(data))
        with self.assertRaises(ValueError):
            self.promote()

    def test_extra_service(self):
        doc = {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"namespace": "property", "name": "property-api"},
        }
        expected = {("Service", "property-api")}
        release.resources(yaml.safe_dump(doc), expected)
        with self.assertRaises(ValueError):
            release.resources(yaml.safe_dump_all([doc, doc]), expected)

    def test_local_extras(self):
        self.promote()
        for path in [self.prop, self.job.parent / "networkpolicy.yaml"]:
            prior = path.read_text()
            path.write_text(
                prior
                + "\n---\napiVersion: v1\nkind: Service\nmetadata: {name: unrelated, namespace: property}\n"
            )
            with self.assertRaises(ValueError):
                pins.verify_predeploy_alignment(self.root, LOCK["index"])
            path.write_text(prior)

    def test_anchor_policy(self):
        policy = self.job.parent / "policy.json"
        expected = json.dumps({"v7": {"manifest": gate.V7_MANIFEST}})
        policy.write_text(expected)
        self.promote()
        for invalid in (expected.replace(gate.V7_MANIFEST, "0" * 64),
                        '{"v7": {},' + expected[1:], '{"v7": {}}'):
            policy.write_text(invalid)
            with self.assertRaises(ValueError):
                self.promote()

    def test_same_mode_policy_change(self):
        name = self.promote()
        policy = dict(
            v7=dict(manifest="a" * 64, files={str(i): "b" * 64 for i in range(9)})
        )
        (self.job.parent / "policy.json").write_text(json.dumps(policy))
        with self.assertRaises(ValueError):
            pins.verify_predeploy_alignment(self.root, LOCK["index"])
        self.assertNotEqual(name, self.promote())

    def test_live_receipt(self):
        name = self.promote()
        job = yaml.safe_load(self.job.read_text())
        job["metadata"].update(
            uid="synthetic", name=name, creationTimestamp="2026-01-01T00:00:01Z"
        )
        job["status"] = dict(
            conditions=[dict(type="Complete", status="True")],
            succeeded=1,
            startTime="2026-01-01T00:00:02Z",
            completionTime="2026-01-01T00:01:00Z",
        )
        rev = "main@sha1:" + LOCK["sha"]
        flux = [
            dict(
                metadata=dict(namespace="flux-system", name=n, generation=1),
                spec={},
                status=dict(
                    observedGeneration=1,
                    lastAppliedRevision=rev,
                    lastAttemptedRevision=rev,
                    conditions=[dict(type="Ready", status="True")],
                ),
            )
            for n in ("property", "property-predeploy")
        ]

        def check(since="2026-01-01T00:00:00Z"):
            cutover.validate(job, flux, job, since, LOCK["sha"])

        check()
        with self.assertRaises(ValueError):
            check("2026-01-01T00:01:12Z")
        flux[1]["status"]["lastAppliedRevision"] = "old"
        with self.assertRaises(ValueError):
            check()
        flux[1]["status"]["lastAppliedRevision"] = rev
        job["status"]["conditions"][0]["status"] = "False"
        with self.assertRaises(ValueError):
            check()

    def test_trusted_run(self):
        with patch.object(release, "proof", return_value=LOCK) as proof:
            pins.trusted_release(LOCK)
            proof.assert_called_once_with("55")
            with self.assertRaises(ValueError):
                pins.trusted_release(LOCK | dict(index="sha256:" + "5" * 64))

    def test_deploy_registry_error_is_sanitized(self):
        from urllib.error import HTTPError

        for code in (403, 404):
            with (
                patch.object(pins, "fetch_ghcr_bearer", return_value="fixture"),
                patch.object(pins, "http_request_with_retry",
                             side_effect=HTTPError("private-url", code, "private-message", {}, None)),
                self.assertRaises(pins.VerificationError) as error,
            ):
                pins.verify_flux(LOCK, {}, "fixture")
            self.assertEqual(str(error.exception),
                             f"GHCR mulac/hestia-deploy manifest {LOCK['version']} read failed (HTTP {code})")

    def test_registry_slsa_v1(self):
        definition = {
            "buildType": "https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md",
            "externalParameters": {"configSource": {"path": "Dockerfile"}},
        }
        builder = {"id": LOCK["builder"]}
        vcs = {"source": release.SOURCE, "revision": LOCK["sha"]}
        statement = {
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "buildDefinition": definition,
                "runDetails": {"builder": builder, "metadata": {"vcs": vcs, "buildkit_completeness": {"resolvedDependencies": False}}},
            },
        }
        release.provenance(statement, LOCK)
        for key in ("materials", "resolvedDependencies"):
            with patch.dict(definition, {key: False}), self.assertRaises(ValueError):
                release.provenance(statement, LOCK)
        for obj, key, bad in (
            (statement, "predicateType", "https://slsa.dev/provenance/v0.2"),
            (definition, "buildType", "https://mobyproject.org/buildkit@v1"),
            (builder, "id", "untrusted"),
            (vcs, "revision", "0" * 40),
            (vcs, "source", "https://github.com/other/repo"),
        ):
            with patch.dict(obj, {key: bad}), self.assertRaises(ValueError):
                release.provenance(statement, LOCK)
        del statement["predicate"]["runDetails"]["metadata"]
        with self.assertRaises(ValueError):
            release.provenance(statement, LOCK)

    def test_trust(self):
        statement = {
            "predicateType": "https://slsa.dev/provenance/v0.2",
            "predicate": {
                "builder": {"id": LOCK["builder"]},
                "buildType": "https://mobyproject.org/buildkit@v1",
                "metadata": {"vcs:revision": LOCK["sha"]},
            },
        }
        with self.assertRaises(ValueError):
            release.provenance(statement, LOCK)
        statement["predicate"]["metadata"].clear()
        with self.assertRaises(ValueError):
            release.provenance(statement, LOCK)
        statement["predicate"]["metadata"].update(
            {"vcs:revision": LOCK["sha"], "vcs:source": release.SOURCE}
        )
        release.provenance(statement, LOCK)
        statement["predicate"]["configSource"] = {
            "uri": release.SOURCE,
            "digest": {"sha1": "0" * 40},
        }
        with self.assertRaises(ValueError):
            release.provenance(statement, LOCK)
        del statement["predicate"]["configSource"]
        for source in ("https://github.com/other/repo", release.SOURCE):
            statement["predicate"]["resolvedDependencies"] = [
                {"uri": source, "digest": {"sha1": "0" * 40}}
            ]
            with self.assertRaises(ValueError):
                release.provenance(statement, LOCK)
        del statement["predicate"]["resolvedDependencies"]
        for changed in ({"builder": "untrusted"}, {"sha": "3" * 40}):
            with self.assertRaises(ValueError):
                release.provenance(statement, LOCK | changed)
        with (
            patch.object(pins, "fetch_ghcr_bearer", return_value="fixture"),
            patch.object(
                pins, "http_request_with_retry", return_value=(200, {}, b"tampered")
            ),
        ):
            with self.assertRaises(ValueError):
                pins.verify_flux(LOCK, {}, "fixture")
