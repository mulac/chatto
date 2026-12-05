#!/usr/bin/env python3
"""Offline unit tests for the cluster-read broker's authorize().

Run: python3 apps/cluster-read-broker/test-authorize.py
No cluster, no network. Not mounted into the pod (not in the ConfigMap).
Covers the PR #70 re-review finding: a granted `namespace` argument must
only authorise tools and kinds that are genuinely namespaced.
"""
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "crb", os.path.join(HERE, "cluster-read-broker.py"))
crb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(crb)

GRANT = {
    "namespaces": ["llm"],
    "tools": ["pods_get", "pods_list_in_namespace", "pods_log", "pods_top",
              "events_list", "resources_get", "resources_list",
              "nodes_top", "pods_list", "namespaces_list"],
    "cluster_tools": [],
}


def ok(tool, args, grant=GRANT):
    return crb.authorize(grant, tool, args)[0]


class AuthorizeTests(unittest.TestCase):
    def test_namespaced_tools_in_granted_namespace(self):
        for tool in ("pods_get", "pods_log", "pods_list_in_namespace",
                     "pods_top", "events_list"):
            self.assertTrue(ok(tool, {"namespace": "llm"}), tool)

    def test_namespaced_tool_wrong_namespace(self):
        self.assertFalse(ok("pods_get", {"namespace": "kube-system"}))

    def test_namespaced_tool_not_granted(self):
        self.assertFalse(ok("pods_get", {"namespace": "llm"},
                            {"namespaces": ["llm"], "tools": []}))

    def test_namespace_never_authorises_tools_that_ignore_it(self):
        # Even when the tool is in `tools` and a namespace is granted.
        for tool in ("nodes_top", "namespaces_list", "pods_list",
                     "api_resources_list", "some_future_tool"):
            self.assertFalse(ok(tool, {"namespace": "llm"}), tool)

    def test_cluster_tools_grant_covers_them(self):
        g = dict(GRANT, cluster_tools=["nodes_top"])
        self.assertTrue(ok("nodes_top", {"namespace": "llm"}, g))
        self.assertTrue(ok("nodes_top", {}, g))
        self.assertFalse(ok("namespaces_list", {}, g))

    def test_no_namespace_needs_cluster_tools(self):
        self.assertFalse(ok("pods_get", {}))
        self.assertFalse(ok("events_list", {}))
        self.assertFalse(ok("pods_top", {}))
        g = dict(GRANT, cluster_tools=["events_list"])
        self.assertTrue(ok("events_list", {}, g))

    def test_generic_tools_namespaced_kinds(self):
        for api, kind in (("v1", "Pod"), ("apps/v1", "Deployment"),
                          ("batch/v1", "Job"), ("v1", "Service"),
                          ("networking.k8s.io/v1", "NetworkPolicy")):
            for tool in ("resources_get", "resources_list"):
                self.assertTrue(
                    ok(tool, {"apiVersion": api, "kind": kind,
                              "namespace": "llm"}), (tool, kind))

    def test_generic_tools_reject_cluster_scoped_kinds_with_namespace(self):
        cases = (("v1", "Node"), ("v1", "Namespace"),
                 ("v1", "PersistentVolume"),
                 ("rbac.authorization.k8s.io/v1", "ClusterRole"),
                 ("rbac.authorization.k8s.io/v1", "ClusterRoleBinding"),
                 ("apiextensions.k8s.io/v1", "CustomResourceDefinition"),
                 ("storage.k8s.io/v1", "StorageClass"),
                 ("admissionregistration.k8s.io/v1",
                  "ValidatingWebhookConfiguration"))
        for api, kind in cases:
            for tool in ("resources_get", "resources_list"):
                self.assertFalse(
                    ok(tool, {"apiVersion": api, "kind": kind,
                              "namespace": "llm"}), (tool, kind))

    def test_generic_tools_reject_lookalike_kind_in_other_group(self):
        # A CRD called Service/Pod in another API group may be cluster-scoped.
        self.assertFalse(ok("resources_get", {
            "apiVersion": "example.com/v1", "kind": "Service",
            "namespace": "llm"}))
        self.assertFalse(ok("resources_list", {
            "kind": "Pod", "namespace": "llm"}))  # no apiVersion

    def test_generic_tools_reject_unknown_and_missing_kind(self):
        self.assertFalse(ok("resources_list", {"namespace": "llm"}))
        self.assertFalse(ok("resources_get", {
            "apiVersion": "v1", "kind": "ServiceAccount",
            "namespace": "llm"}))

    def test_generic_tools_no_namespace_denied_without_cluster_grant(self):
        self.assertFalse(ok("resources_list", {
            "apiVersion": "v1", "kind": "Node"}))
        self.assertFalse(ok("resources_list", {
            "apiVersion": "v1", "kind": "Pod"}))

    def test_cluster_grant_still_cannot_read_secrets(self):
        g = dict(GRANT, cluster_tools=["resources_list", "resources_get"])
        for kind in ("Secret", "secret", "secrets", "ConfigMap", "configmaps"):
            self.assertFalse(ok("resources_list", {
                "apiVersion": "v1", "kind": kind}, g), kind)
            self.assertFalse(ok("resources_get", {
                "apiVersion": "v1", "kind": kind, "namespace": "llm"}, g),
                kind)
        # explicit cluster grant does cover a cluster-scoped kind
        self.assertTrue(ok("resources_list", {
            "apiVersion": "v1", "kind": "Node"}, g))

    def test_secret_denied_even_when_granted_and_namespaced(self):
        self.assertFalse(ok("resources_get", {
            "apiVersion": "v1", "kind": "Secret", "namespace": "llm"}))

    def test_destructive_tools_denied(self):
        g = dict(GRANT, tools=["pods_delete", "pods_exec"],
                 cluster_tools=["pods_delete"])
        self.assertFalse(ok("pods_delete", {"namespace": "llm"}, g))
        self.assertFalse(ok("pods_exec", {"namespace": "llm"}, g))

    def test_malformed_arguments_denied(self):
        self.assertFalse(ok("pods_get", {"namespace": ["llm"]}))
        self.assertFalse(ok("resources_get", {"kind": ["Pod"],
                                              "namespace": "llm"}))
        self.assertFalse(ok("resources_get", {
            "apiVersion": 1, "kind": "Pod", "namespace": "llm"}))
        self.assertFalse(ok("", {"namespace": "llm"}))
        self.assertFalse(ok(None, {}))
        self.assertFalse(ok("pods_get", "not-a-dict"))

    def test_empty_grant_denies_everything(self):
        self.assertFalse(ok("pods_get", {"namespace": "llm"}, {}))
        self.assertFalse(ok("nodes_top", {}, {}))


if __name__ == "__main__":
    unittest.main(verbosity=1)
