"""Synthetic release metadata only. No access to a cluster, registry or accounts."""

import json
from copy import deepcopy

import pytest

from activation.plan import API, BACKUP, ISSUER, NIGHTLY, ORIGIN, SWEEP, join, patches

IMAGE = "ghcr.io/mulac/hestia:sha-" + "1" * 40 + "@sha256:" + "2" * 64
JOB = "property-predeploy-1-0-9999"


def fixture():
    live = {name: {"name": name, "image": IMAGE} for name in (API, BACKUP, SWEEP)}
    live[BACKUP].update(name="backup", command=NIGHTLY)
    jobs = {
        JOB: {
            "image": IMAGE,
            "command": ["python", "/app/deploy/prerelease.py"],
            "env": [{"name": "HESTIA_RELEASE_ID", "value": "1.0.9999"}],
        }
    }
    return live, deepcopy(live), jobs


def test_role_isolation():
    public, admin = (json.dumps(join(role)) for role in ("public", "admin"))
    assert "JOIN_POCKET_KEY" in public and "JOIN_OPERATOR_KEY" not in public
    assert "JOIN_OPERATOR_KEY" in admin and "JOIN_POCKET_KEY" not in admin
    for role in (public, admin):
        assert "JOIN_GRANT_KEY" not in role and "HESTIA_CLIENT_SECRET" not in role
        assert (
            "JOIN_EXCLUSIVE_GROUP_WRITER" in role and "JOIN_SHARED_LOCAL_LEDGER" in role
        )
        assert ISSUER in role and ORIGIN in role and "Hestia-users" in role
    with pytest.raises(ValueError):
        join("other")


def test_scoped_patches():
    api, backup = patches(*fixture(), IMAGE, "1.0.9999")
    assert [x["metadata"]["name"] for x in (api, backup)] == [API, BACKUP]
    assert "JOIN_" not in json.dumps(api) and "image" not in json.dumps([api, backup])
    assert "hestia-invite" not in json.dumps(api)
    assert "HESTIA_WORKSPACE" not in json.dumps(backup)
    assert {"name": "HESTIA_WORKSPACE", "value": "household"} in api["spec"][
        "template"
    ]["spec"]["containers"][0]["env"]
    full, nightly = patches(*fixture(), IMAGE, "1.0.9999", invitations=True)
    assert backup == nightly and "hestia-invite-client" in json.dumps(full)
    assert "JOIN_" not in json.dumps(full)
    assert "HESTIA_AUTH" in json.dumps(backup) and "secret" not in json.dumps(backup)


@pytest.mark.parametrize(
    "scope,name",
    [(0, API), (0, BACKUP), (0, SWEEP), (1, API), (1, SWEEP), (1, BACKUP), (2, JOB)],
)
def test_mixed_image(scope, name):
    inputs = fixture()
    inputs[scope][name]["image"] = "other"
    with pytest.raises(ValueError):
        patches(*inputs, IMAGE, "1.0.9999")


def test_release_and_nightly():
    for version in ("1.0.238", "1.0.219", "1.0.9998"):
        with pytest.raises(ValueError):
            patches(*fixture(), IMAGE, version)
    inputs = fixture()
    for d in inputs[:2]:
        d[BACKUP]["command"] = ["python", "-c"]
    with pytest.raises(ValueError):
        patches(*inputs, IMAGE, "1.0.9999")


def test_relabelled_old_index():
    old = (
        IMAGE.split("@")[0]
        + "@sha256:99f252c40953d8ff3effc566313dfe8316befda513592cd9d6b56108ddc4e863"
    )
    inputs = fixture()
    for group in inputs:
        for item in group.values():
            item["image"] = old
    with pytest.raises(ValueError, match="Superseded"):
        patches(*inputs, old, "1.0.9999")
