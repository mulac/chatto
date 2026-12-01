"""Prove the Kubernetes MCP tool server is admin-only in Open WebUI.

Run it inside the app pod (it reads the pod's own env, prints no secrets, writes nothing):

  kubectl -n openwebui exec -i deploy/openwebui -- python3 - < apps/openwebui/verify-tools-access.py

It calls the same function the chat path uses to open an MCP tool server
(open_webui.utils.tools.connect_mcp_server) as a non-admin and as an admin, and the same
check the tool list endpoint uses (has_connection_access). Exit code 0 = non-admins denied.

Set VERIFY_CONNECTIONS_JSON to test a synthetic connection list instead of the live env
(only allowed while ENABLE_PERSISTENT_CONFIG=false, so nothing touches the database).
"""
import asyncio
import json
import os
import sys
import time

SERVER_ID = os.environ.get("VERIFY_SERVER_ID", "k8s")


from open_webui.config import ENABLE_PERSISTENT_CONFIG
from open_webui.models.config import Config
from open_webui.models.users import UserModel
from open_webui.utils.access_control import has_connection_access
from open_webui.utils.tools import connect_mcp_server

override = os.environ.get("VERIFY_CONNECTIONS_JSON")


def make_user(role, uid):
    now = int(time.time())
    return UserModel(
        id=uid, email=f"{uid}@example.invalid", name=uid, role=role,
        last_active_at=now, updated_at=now, created_at=now,
    )


async def main() -> int:
    if override:
        if ENABLE_PERSISTENT_CONFIG:
            print("refusing VERIFY_CONNECTIONS_JSON while ENABLE_PERSISTENT_CONFIG is true")
            return 2
        await Config.upsert({"tool_server.connections": json.loads(override)})

    conns = await Config.get("tool_server.connections", []) or []
    conn = next(
        (c for c in conns if c.get("type") == "mcp" and (c.get("info") or {}).get("id") == SERVER_ID),
        None,
    )
    if conn is None:
        print(f"FAIL: no MCP connection with id {SERVER_ID!r} is configured")
        return 2
    grants = (conn.get("config") or {}).get("access_grants")
    print(f"connection {SERVER_ID!r}: enabled={bool((conn.get('config') or {}).get('enable'))} access_grants={grants!r}")

    ok = True
    if grants:
        print("FAIL: access_grants is not empty, so non-admins may be granted access")
        ok = False

    # (role, user id, must be denied)
    cases = [("user", "friend-in-chat-group", True), ("pending", "pending-user", True), ("admin", "calum-admin", False)]
    for role, uid, must_deny in cases:
        user = make_user(role, uid)
        listed = await has_connection_access(user, conn, set())
        try:
            result = await connect_mcp_server(None, SERVER_ID, user, {"__metadata__": {}})
            opened = "denied" if result is None else f"opened ({len(result[1])} tools)"
            if result is not None:
                await result[0].disconnect()
        except Exception as e:  # allowed through the gate, then failed to reach the server
            opened = f"passed the gate, then failed to connect ({type(e).__name__})"
        denied = (not listed) and opened == "denied"
        good = denied if must_deny else (listed and opened != "denied")
        ok &= good
        print(f"{'PASS' if good else 'FAIL'}: role={role:8} listed={listed!s:5} open={opened}")

    print("RESULT:", "non-admins cannot list or open the Kubernetes tool" if ok else "NOT SAFE, do not use")
    return 0 if ok else 1


sys.exit(asyncio.run(main()))
