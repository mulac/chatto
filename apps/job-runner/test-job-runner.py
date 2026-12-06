#!/usr/bin/env python3
"""Tests for the M5 sandbox job path: agent -> job.<agent>.req -> job-runner
-> Job (fake Kubernetes) -> signed job.<agent>.result -> agent. Real
nats-server (skipped when $NATS_SERVER / PATH has none), real Ed25519
signatures and tokens, throwaway keys, an in-memory fake Kubernetes. No
cluster. Run:
  NATS_SERVER=/path/to/nats-server python3 apps/job-runner/test-job-runner.py
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BUS = os.path.join(HERE, "..", "agent-bus")
AGENTS = os.path.join(HERE, "..", "agents")
sys.path.insert(0, HERE)
sys.path.insert(0, BUS)
import busclient  # noqa: E402
import ed25519  # noqa: E402
import idtoken  # noqa: E402
import jobproto  # noqa: E402
import trust  # noqa: E402
import nkeys  # noqa: E402


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


jr = _load("job_runner", os.path.join(HERE, "job-runner.py"))
ra = _load("render_auth", os.path.join(BUS, "render-auth.py"))
bi = _load("bus_init", os.path.join(BUS, "bus-init.py"))
ops = _load("bus_ops_tests", os.path.join(BUS, "test-bus-ops.py"))
seed_for, pem_for = ops.seed_for, ops.pem_for

IMAGE = "python:3.13-slim@sha256:test"
GRANTS = {
    "supervisor": {"name": "chatto", "tools": ["chat", "echo"]},
    "task_agents": {
        "sbx": {"owner": "calum", "supervisor": "chatto", "tools": ["echo", "exec.sandboxed"]},
        "plain": {"owner": "calum", "supervisor": "chatto", "tools": ["echo"]},
    },
    "tool_vocabulary": ["chat", "echo", "exec.sandboxed"],
}


def keys_json():
    def entry(name, kid):
        return [{"kid": kid, "alg": "EdDSA", "x": idtoken.b64u(ed25519.public_key(seed_for(name)))}]
    return {"version": 1, "principals": {
        "gateway": entry("gw-sign", "gateway-1"),
        "agent:sbx": entry("sbx-sign", "sbx-1"),
        "agent:plain": entry("plain-sign", "plain-1"),
        "job-runner": entry("jr-sign", "job-runner-1")}}


class FakeKube:
    """Behaviour is chosen by the command text."""
    def __init__(self):
        self.jobs, self.deleted, self.allow = {}, [], {IMAGE}

    def allowlist(self):
        return set(self.allow)

    def create_job(self, body):
        name = body["metadata"]["name"]
        if name in self.jobs:
            raise jr.KubeError(409, "exists")
        self.jobs[name] = body
        return body

    def get_job(self, name):
        body = self.jobs[name]
        cmd = body["spec"]["template"]["spec"]["containers"][0]["command"][2]
        if cmd.startswith("fail"):
            return {"metadata": body["metadata"], "status": {"failed": 1}}
        if cmd.startswith("hang"):
            return {"metadata": body["metadata"], "status": {"failed": 1, "conditions": [
                {"type": "Failed", "status": "True", "reason": "DeadlineExceeded"}]}}
        return {"metadata": body["metadata"], "status": {"succeeded": 1}}

    def delete_job(self, name):
        self.deleted.append(name)
        self.jobs.pop(name, None)

    def job_pod(self, name):
        cmd = self.jobs[name]["spec"]["template"]["spec"]["containers"][0]["command"][2]
        code = 3 if cmd.startswith("fail") else 0
        return {"metadata": {"name": name + "-pod"}, "status": {"containerStatuses": [
            {"state": {"terminated": {"exitCode": code}}}]}}

    def pod_log(self, pod, limit):
        cmd = self.jobs[pod[:-4]]["spec"]["template"]["spec"]["containers"][0]["command"][2]
        data = b"x" * 100000 if cmd.startswith("big") else b"hello from the sandbox\n"
        return data[:limit]


class Server:
    def __init__(self, tmp):
        users = ("gateway", "admin", "agent-sbx", "agent-plain", "job-runner")
        public = {u: nkeys.encode_user_public(ed25519.public_key(seed_for(u))) for u in users}
        merge = json.loads(ra.render(GRANTS, public).split("\n", 6)[6]
                           )["spec"]["values"]["config"]["merge"]
        self.port = ops.free_port()
        conf = dict(merge, port=self.port, jetstream={"store_dir": os.path.join(tmp, "js")})
        path = os.path.join(tmp, "n.conf")
        with open(path, "w") as fh:
            json.dump(conf, fh)
        import subprocess
        self.proc = subprocess.Popen([ops.find_server(), "-c", path],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.url = f"nats://127.0.0.1:{self.port}"
        import socket
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)

    def bus(self, user):
        b = busclient.Bus(self.url, key_pem=pem_for(seed_for(user)), name=user,
                          inbox_prefix=f"_INBOX.{user}")
        b.connect()
        return b


@unittest.skipUnless(ops.find_server(), "nats-server not available")
class JobPath(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="job-runner-")
        cls.srv = Server(cls.tmp)
        admin = cls.srv.bus("admin")
        bi.ensure(admin, ra.bus_config(GRANTS))
        admin.close()
        cls.keys = keys_json()
        path = os.path.join(cls.tmp, "keys.json")
        with open(path, "w") as fh:
            json.dump(cls.keys, fh)
        cls.registry = idtoken.load_registry(path)
        cls.kube = FakeKube()
        cls.sign = (seed_for("jr-sign"), "job-runner-1")
        cls.stop = threading.Event()
        cls.runner_errors = []
        cls.thread = threading.Thread(target=cls.serve, daemon=True)
        cls.thread.start()

    @classmethod
    def serve(cls):
        bus = cls.srv.bus("job-runner")
        inbox = "_INBOX.job-runner.pull"
        bus.subscribe(inbox)
        try:
            while not cls.stop.is_set():
                msg = bus.pull("JOBS_REQ", "job-runner", inbox, expires_s=1)
                if msg:
                    subject, raw, ack = msg
                    try:
                        jr.handle(bus, cls.kube, subject, raw, cls.registry, GRANTS, cls.sign, ack)
                    except Exception as exc:  # noqa: BLE001 - reported by the tests
                        cls.runner_errors.append(repr(exc))
        finally:
            bus.close()

    @classmethod
    def tearDownClass(cls):
        cls.stop.set()
        cls.thread.join(10)
        cls.srv.proc.terminate()
        cls.srv.proc.wait(10)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # -- helpers
    def token(self, aud="sbx", sub="calum", confirm=None, now=None):
        return idtoken.issue_user_token(seed_for("gw-sign"), "gateway-1", sub, "web", aud,
                                        confirm=confirm, now=now)

    def agent(self, name="sbx"):
        bus = self.srv.bus(f"agent-{name}")
        bus.subscribe(f"_INBOX.agent-{name}.job")
        return bus

    def run_request(self, job_id, command="echo hi", name="sbx", token=None,
                    image=IMAGE, trust="trusted", timeout=30, seed_name=None, tamper=None):
        bus = self.agent(name)
        env = jobproto.build_request(
            seed_for(seed_name or f"{name}-sign"), f"{name}-1", name,
            token if token is not None else self.token(aud=name), "calum", job_id,
            image, command, timeout, trust)
        if tamper:
            tamper(env)
        bus.publish(f"job.{name}.req", json.dumps(env))
        self.assertEqual(bus.flush(), [])
        try:
            result, _ = jobproto.wait_result(bus, self.registry, name, job_id,
                                             f"_INBOX.agent-{name}.job", time.time() + 20)
        finally:
            bus.close()
        return result

    # -- tests
    def test_1_signed_request_runs_and_returns_a_signed_result(self):
        r = self.run_request("job-ok-1")
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["exit_code"], 0)
        self.assertEqual(r["output"], "hello from the sandbox\n")
        self.assertFalse(r["truncated"])
        name = jr.job_name("sbx", "job-ok-1")
        self.assertIn(name, self.kube.deleted)  # the Job is cleaned up
        self.assertEqual(self.runner_errors, [])

    def test_2_job_spec_is_locked_down(self):
        body = jr.job_manifest("aj-x", "sbx", "j1", "r1", IMAGE, "echo hi", 30)
        pod = body["spec"]["template"]["spec"]
        c = pod["containers"][0]
        self.assertIs(pod["automountServiceAccountToken"], False)
        self.assertEqual(pod["serviceAccountName"], "agent-job")
        self.assertEqual(pod["runtimeClassName"], "gvisor")
        self.assertIs(c["securityContext"]["readOnlyRootFilesystem"], True)
        self.assertIs(c["securityContext"]["allowPrivilegeEscalation"], False)
        self.assertEqual(c["securityContext"]["capabilities"], {"drop": ["ALL"]})
        self.assertEqual(body["spec"]["backoffLimit"], 0)
        self.assertEqual(body["spec"]["activeDeadlineSeconds"], 30)
        hosts = pod["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"][
            "nodeSelectorTerms"][0]["matchExpressions"][0]["values"]
        self.assertEqual(hosts, ["flint", "slate"])
        # Same security-relevant fields as the operator template in Git.
        with open(os.path.join(HERE, "..", "agent-sandbox", "job-template.yaml")) as fh:
            tpl = fh.read()
        for needle in ("backoffLimit: 0", "automountServiceAccountToken: false",
                       "readOnlyRootFilesystem: true", "allowPrivilegeEscalation: false",
                       'drop: ["ALL"]', "serviceAccountName: agent-job",
                       "runAsNonRoot: true", 'values: ["flint", "slate"]',
                       "runtimeClassName: gvisor",
                       jr.PIP_PROXY):
            self.assertIn(needle, tpl)

    def test_3_failed_timeout_and_truncated_outcomes(self):
        r = self.run_request("job-fail-1", command="fail now")
        self.assertEqual((r["status"], r["exit_code"]), ("failed", 3))
        r = self.run_request("job-hang-1", command="hang forever")
        self.assertEqual(r["status"], "timeout")
        r = self.run_request("job-big-1", command="big output")
        self.assertEqual(r["status"], "ok")
        self.assertTrue(r["truncated"])
        self.assertEqual(len(r["output"]), jr.MAX_OUTPUT)

    def test_4_forged_unsigned_or_tampered_requests_run_nothing(self):
        before = dict(self.kube.jobs), len(self.kube.deleted)
        # signed by the wrong agent key
        r = self.run_request("job-forge-1", seed_name="plain-sign")
        self.assertEqual(r["status"], "denied")
        self.assertIn("not signed", r["error"])
        # unsigned
        r = self.run_request("job-forge-2", tamper=lambda e: e.pop("agent_sig"))
        self.assertEqual(r["status"], "denied")
        # command changed after signing
        r = self.run_request("job-forge-3", tamper=lambda e: e["payload"].update(command="rm -rf /"))
        self.assertEqual(r["status"], "denied")
        # user token swapped for a forged one (wrong signing key)
        forged = idtoken.issue_user_token(seed_for("not-the-gateway"), "gateway-1",
                                          "calum", "web", "sbx")
        r = self.run_request("job-forge-4", token=forged)
        self.assertEqual(r["status"], "denied")
        self.assertIn("user_token", r["error"])
        self.assertEqual((dict(self.kube.jobs), len(self.kube.deleted)), before)

    def test_5_permission_scope(self):
        # no exec.sandboxed grant
        # (the bus already refuses `plain` the publish: see test 8; this
        # is the runner's own check, in case a permission were misrendered)
        env = jobproto.build_request(seed_for("plain-sign"), "plain-1", "plain",
                                     self.token(aud="plain"), "calum", "job-nogrant-1",
                                     IMAGE, "echo hi", 30)
        with self.assertRaisesRegex(jr.Denied, "no exec.sandboxed grant"):
            jr.decide("job.plain.req", env, self.registry, GRANTS, {IMAGE})
        # the supervisor has no key here, so its requests fail the signature check first
        with self.assertRaisesRegex(jr.Denied, "not signed by agent:chatto"):
            jr.decide("job.chatto.req", env, self.registry, GRANTS, {IMAGE})
        # a user who is not the agent's owner
        r = self.run_request("job-user-1", token=self.token(sub="evan"))
        self.assertEqual(r["status"], "denied")
        # token for another agent (wrong audience)
        r = self.run_request("job-aud-1", token=self.token(aud="plain"))
        self.assertEqual(r["status"], "denied")
        # expired token
        r = self.run_request("job-exp-1", token=self.token(now=int(time.time()) - 1000))
        self.assertEqual(r["status"], "denied")
        # image off the allowlist, bad timeout, bad job id
        self.assertEqual(self.run_request("job-img-1", image="evil:latest")["status"], "denied")
        self.assertEqual(self.run_request("job-to-1", timeout=100000)["status"], "denied")
        # untrusted needs a confirmation
        r = self.run_request("job-unt-1", trust="untrusted")
        self.assertEqual(r["status"], "denied")
        self.assertIn("confirmation", r["error"])
        r = self.run_request("job-unt-2", trust="untrusted", token=self.confirm_token("echo hi"))
        self.assertEqual(r["status"], "ok")
        self.assertEqual(self.runner_errors, [])

    def confirm_token(self, command, timeout=30, now=None, tool="exec.sandboxed"):
        claim = trust.confirmation_claim("sbx", tool, {"image": IMAGE, "command": command,
                                                       "timeout": timeout})
        return self.token(confirm=claim, now=now)

    def test_11_household_agent_exec_by_tier(self):
        import copy
        g = copy.deepcopy(GRANTS)
        g["task_agents"]["sbx"].update({"serves": "household", "tier_tools": {
            "admin": ["echo", "exec.sandboxed"], "family": ["echo"]}})

        def req(sub, tier):
            tok = idtoken.issue_user_token(seed_for("gw-sign"), "gateway-1", sub, "whatsapp", "sbx",
                                           tier=tier)
            return jobproto.build_request(seed_for("sbx-sign"), "sbx-1", "sbx", tok, sub,
                                          "job-hh-1", IMAGE, "echo hi", 30, "trusted")
        agent, claims, _ = jr.decide("job.sbx.req", req("karen", "admin"), self.registry, g, {IMAGE},
                                     jti_store=trust.MemoryJtiStore())
        self.assertEqual((agent, claims["sub"]), ("sbx", "karen"))
        for tier in ("family", None):
            with self.assertRaisesRegex(jr.Denied, "tier may not run sandbox code"):
                jr.decide("job.sbx.req", req("karen", tier), self.registry, g, {IMAGE},
                          jti_store=trust.MemoryJtiStore())

    def test_10_write_confirmation_bound_fresh_single_use(self):
        tok = self.confirm_token("echo confirmed")
        # a bare `confirm: true` is not a confirmation
        r = self.run_request("job-cf-0", "echo confirmed", trust="untrusted",
                             token=self.token(confirm=True))
        self.assertIn("needs a user confirmation", r["error"])
        # bound to the action: same token, different command -> denied
        r = self.run_request("job-cf-1", "echo other", trust="untrusted", token=tok)
        self.assertIn("different action", r["error"])
        # first use ok (jti recorded in KV idtoken-jti on the live server)
        r = self.run_request("job-cf-2", "echo confirmed", trust="untrusted", token=tok)
        self.assertEqual(r["status"], "ok", r)
        # replay of the same confirmation -> denied
        r = self.run_request("job-cf-3", "echo confirmed", trust="untrusted", token=tok)
        self.assertIn("already used", r["error"])
        # stale: issued > CONFIRM_MAX_AGE_S ago (still inside the token TTL)
        old = self.confirm_token("echo confirmed", now=int(time.time()) - trust.CONFIRM_MAX_AGE_S - 20)
        r = self.run_request("job-cf-4", "echo confirmed", trust="untrusted", token=old)
        self.assertIn("stale", r["error"])
        # a missing label counts as untrusted
        r = self.run_request("job-cf-5", "echo confirmed", trust=None)
        self.assertEqual(r["status"], "denied")
        self.assertEqual(self.runner_errors, [])

    def test_6_redelivered_request_adopts_the_existing_job(self):
        req = "req-sbx-job-adopt-1"
        name = jr.job_name("sbx", "job-adopt-1")
        # Pre-existing Job from the same request: adopted, not duplicated.
        self.kube.jobs[name] = jr.job_manifest(name, "sbx", "job-adopt-1", req, IMAGE, "echo hi", 30)
        r = self.run_request("job-adopt-1")
        self.assertEqual(r["status"], "ok")
        # A Job with this name from a different request is refused.
        other = jr.job_name("sbx", "job-adopt-2")
        self.kube.jobs[other] = jr.job_manifest(other, "sbx", "job-adopt-2", "someone-else",
                                                IMAGE, "echo hi", 30)
        r = self.run_request("job-adopt-2")
        self.assertEqual(r["status"], "error")
        self.kube.jobs.pop(other)

    def test_7_agent_rejects_forged_or_foreign_results(self):
        good = jobproto.build_result(*self.sign, "sbx", "calum", "r", "j", "ok", 0, "out")
        self.assertEqual(jobproto.verify_result(good, self.registry, "sbx", "j")["output"], "out")
        # signed by someone else
        bad = jobproto.build_result(seed_for("sbx-sign"), "sbx-1", "sbx", "calum", "r", "j", "ok")
        for env, agent, job in ((bad, "sbx", "j"), (good, "plain", "j"), (good, "sbx", "other")):
            with self.assertRaises(idtoken.IdentityError):
                jobproto.verify_result(env, self.registry, agent, job)
        tampered = json.loads(json.dumps(good))
        tampered["payload"]["output"] = "forged"
        with self.assertRaises(idtoken.IdentityError):
            jobproto.verify_result(tampered, self.registry, "sbx", "j")
        unsigned = dict(good)
        unsigned.pop("agent_sig")
        with self.assertRaises(idtoken.IdentityError):
            jobproto.verify_result(unsigned, self.registry, "sbx", "j")
        self.assertEqual(good["trust"], "untrusted")

    def test_8_bus_permissions(self):
        def denied(bus, subject):
            bus.publish(subject, b"x")
            errs = bus.flush()
            self.assertTrue(errs and "Permissions Violation" in errs[0], subject)
        a = self.agent("sbx")
        for subject in ("job.sbx.result", "job.plain.req", "job.plain.result", "agent.plain.inbox",
                        "in.web.calum", "$JS.API.CONSUMER.MSG.NEXT.JOBS_REQ.job-runner",
                        "$JS.API.CONSUMER.MSG.NEXT.JOBS_RESULT.jobres-plain"):
            denied(a, subject)
        a.close()
        p = self.agent("plain")  # no exec.sandboxed: cannot even ask
        denied(p, "job.plain.req")
        denied(p, "$JS.API.CONSUMER.MSG.NEXT.JOBS_RESULT.jobres-plain")
        p.close()
        runner = self.srv.bus("job-runner")
        for subject in ("agent.sbx.inbox", "in.web.calum", "agent.sbx.out", "job.sbx.req",
                        "$JS.API.STREAM.DELETE.JOBS_RESULT", "$JS.API.CONSUMER.MSG.NEXT.AUDIT.archiver"):
            denied(runner, subject)
        runner.close()

    def test_9_task_agent_exec_sandboxed_end_to_end(self):
        """The real task-agent code path: verified task in, signed request
        out, signed result back, output labelled untrusted."""
        os.environ.update(AGENT_NAME="sbx", AGENT_OWNER="calum", AGENT_SUPERVISOR="chatto",
                          AGENT_TOOLS=json.dumps(["echo", "exec.sandboxed"]),
                          IDENTITY_KEYS=os.path.join(self.tmp, "keys.json"),
                          AGENT_KEY_PATH=os.path.join(self.tmp, "sbx.pem"),
                          MEMORY_DIR=os.path.join(self.tmp, "mem"))
        with open(os.environ["AGENT_KEY_PATH"], "wb") as fh:
            fh.write(pem_for(seed_for("sbx-sign")))
        sys.path.insert(0, AGENTS)
        ta = _load("task_agent_under_test", os.path.join(AGENTS, "task-agent.py"))
        bus = self.agent("sbx")
        ta.BUS, ta.RESULT_INBOX, ta.CURRENT_ACK = bus, "_INBOX.agent-sbx.job", None

        def task(task_id, payload, token=None, tool_type="exec.sandboxed", trust_label="trusted"):
            env = {"task_id": task_id, "agent": "sbx", "type": tool_type,
                   "requested_by": "calum", "delegated_by": "gateway", "trust": trust_label,
                   "user_token": token or self.token(aud="sbx"), "payload": payload}
            return idtoken.sign_envelope(seed_for("gw-sign"), "gateway-1", env)
        try:
            r = ta.handle_task(task("task-e2e-1", {"image": IMAGE, "command": "echo hi", "timeout": 30}))
            self.assertEqual(r["status"], "ok", r)
            self.assertEqual(r["trust"], "untrusted")
            self.assertEqual(r["result"]["output"], "hello from the sandbox\n")
            # an image off the allowlist is denied by the runner, not run
            r = ta.handle_task(task("task-e2e-2", {"image": "evil:1", "command": "x", "timeout": 5}))
            self.assertEqual(r["status"], "denied")
            self.assertIn("allowlist", r["error"])
            # a task the gateway did not sign never reaches the runner
            bad = task("task-e2e-3", {"image": IMAGE, "command": "echo hi", "timeout": 30})
            bad["payload"]["command"] = "echo tampered"
            self.assertEqual(ta.handle_task(bad)["status"], "denied")
            # untrusted: the agent checks the confirmation, the runner
            # consumes its jti; a replay of the same task is refused
            ta.JTI_STORE = trust.MemoryJtiStore()  # agent side only checks for exec
            pl = {"image": IMAGE, "command": "echo hi", "timeout": 30}
            r = ta.handle_task(task("task-e2e-4", pl, trust_label="untrusted"))
            self.assertIn("needs a user confirmation", r["error"])
            tok = self.confirm_token("echo hi")
            r = ta.handle_task(task("task-e2e-5", pl, token=tok, trust_label="untrusted"))
            self.assertEqual(r["status"], "ok", r)
            r = ta.handle_task(task("task-e2e-6", pl, token=tok, trust_label="untrusted"))
            self.assertEqual(r["status"], "denied")
            self.assertIn("already used", r["error"])
            self.assertEqual(ta.JTI_STORE.seen, set())
        finally:
            bus.close()

    def test_10_copies_are_identical(self):
        def same(a, b):
            with open(a, "rb") as x, open(b, "rb") as y:
                return x.read() == y.read()
        for name, src in (("busclient.py", BUS), ("nkeys.py", BUS), ("ed25519.py", AGENTS),
                          ("idtoken.py", AGENTS), ("jobproto.py", AGENTS), ("trust.py", AGENTS),
                          ("keys.json", AGENTS), ("agents-registry.json", AGENTS)):
            self.assertTrue(same(os.path.join(HERE, name), os.path.join(src, name)), name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
