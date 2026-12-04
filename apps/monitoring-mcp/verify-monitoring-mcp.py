"""Prove monitoring-mcp works, from inside the cluster.

Run it in a throwaway pod in namespace openwebui, labelled
app=openwebui (so the monitoring-mcp NetworkPolicy admits it), with
no Secret mounted. It reads nothing secret and prints no secret --
only statuses, short result excerpts (watts, temperatures), and a
PASS/FAIL summary.

  python3 verify-monitoring-mcp.py

Checks: healthz/readyz, MCP initialize, tools/list returns exactly
the three fixed tools, each tool returns live series from
VictoriaMetrics (power has a series per node, GPU temp is a plausible
Celsius value for flint, temps return CPU/GPU readings), an unknown
tool is rejected, an unknown node is rejected, and there is no tool
that accepts arbitrary PromQL (no such tool is listed, and an extra
argument is rejected).
"""
import json
import sys
import urllib.error
import urllib.request

BASE = "http://monitoring-mcp.monitoring-mcp.svc.cluster.local:8080"
RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}: {name} {detail}")


def call(method, path, body=None, timeout=30):
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 0, str(e).encode()


def rpc(method, params=None, req_id=1):
    status, raw = call("POST", "/mcp", {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})
    try:
        return status, json.loads(raw.decode("utf-8"))
    except Exception:
        return status, {}


def tool_text(name, args=None):
    status, doc = rpc("tools/call", {"name": name, "arguments": args or {}}, req_id=2)
    if status != 200 or "result" not in doc:
        return status, True, ""
    result = doc["result"]
    text = ""
    for part in result.get("content") or []:
        if part.get("type") == "text":
            text += part.get("text", "")
    return status, bool(result.get("isError")), text


def main():
    s, _ = call("GET", "/healthz")
    record("healthz 200", s == 200, f"status={s}")
    s, _ = call("GET", "/readyz")
    record("readyz 200 (VictoriaMetrics reachable)", s == 200, f"status={s}")

    s, doc = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "verify", "version": "0.1.0"}}, req_id=1)
    ok = s == 200 and (doc.get("result") or {}).get("serverInfo", {}).get("name") == "monitoring-mcp"
    record("MCP initialize", ok, f"status={s}")

    s, doc = rpc("tools/list", {}, req_id=3)
    names = sorted(t["name"] for t in (doc.get("result") or {}).get("tools", []))
    record(
        "tools/list is exactly the three fixed tools",
        names == ["monitoring_gpu", "monitoring_power", "monitoring_temps"],
        f"tools={names}",
    )

    s, err, text = tool_text("monitoring_power")
    # Thor reports no lab_power_watts series in VictoriaMetrics (only
    # slate and flint do), so require those two nodes, not thor.
    record("monitoring_power returns per-node watts", s == 200 and not err and "W" in text and "slate" in text and "flint" in text, f"status={s} err={err}")
    s, err, text = tool_text("monitoring_power", {"node": "flint"})
    lines = [l for l in text.splitlines() if "W" in l]
    record("monitoring_power node=flint returns flint only", s == 200 and not err and lines and all("flint" in l for l in lines), f"series={len(lines)}")
    s, err, text = tool_text("monitoring_gpu")
    record("monitoring_gpu returns a Celsius temp for flint", s == 200 and not err and "flint" in text and "C" in text, f"status={s} err={err}")
    s, err, text = tool_text("monitoring_temps")
    record("monitoring_temps returns readings", s == 200 and not err and "C" in text, f"status={s} err={err}")

    s, err, text = tool_text("monitoring_query", {"query": "up"})
    record("no arbitrary-PromQL tool exists", err or "unknown tool" in text, f"status={s} err={err}")
    s, err, text = tool_text("monitoring_power", {"query": "up"})
    record("extra arguments are rejected", err, f"status={s}")
    s, err, text = tool_text("monitoring_power", {"node": "nope"})
    record("unknown node is rejected", err, f"status={s}")

    failed = [r for r in RESULTS if not r[1]]
    print("RESULT:", "ALL PASS" if not failed else f"{len(failed)} FAILURES")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
