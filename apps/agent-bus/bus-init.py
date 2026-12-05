#!/usr/bin/env python3
"""Ensure the agent-bus streams, KV buckets and durable consumers exist.

Run by the bus-init CronJob as the `admin` NATS user. Creates what is
missing from bus-config.json; never deletes or rewrites an existing
stream or consumer (a typo in Git must not rewrite history -- same rule
as apps/nats). Changing a definition is a deliberate admin action.

Fails closed and quietly: with no admin key mounted (the out-of-band
Secret agent-bus-nkey-admin does not exist yet) it logs that and exits
0, so a missing Secret is not a failing pod.

Env: NATS_URL, ADMIN_KEY_PATH (default /keys/private.pem),
BUS_CONFIG (default /config/bus-config.json).
"""
import json
import os
import sys
import time

import busclient

NATS_URL = os.environ.get("NATS_URL", "nats://agent-bus-nats.agent-bus.svc.cluster.local:4222")
ADMIN_KEY_PATH = os.environ.get("ADMIN_KEY_PATH", "/keys/private.pem")
BUS_CONFIG = os.environ.get("BUS_CONFIG", "/config/bus-config.json")


def log(event, **fields):
    print(json.dumps({"ts": int(time.time()), "event": event, **fields}),
          flush=True)


def ensure(bus, config):
    created = existing = 0
    for stream in config["streams"]:
        name = stream["name"]
        try:
            bus.js(f"STREAM.INFO.{name}")
            existing += 1
            continue
        except busclient.NatsError as exc:
            if "10059" not in str(exc) and "not found" not in str(exc):
                raise
        bus.js(f"STREAM.CREATE.{name}", stream)
        created += 1
        log("stream_created", stream=name)
    for item in config["consumers"]:
        stream, cfg = item["stream"], item["config"]
        durable = cfg["durable_name"]
        try:
            bus.js(f"CONSUMER.INFO.{stream}.{durable}")
            existing += 1
            continue
        except busclient.NatsError as exc:
            if "10014" not in str(exc) and "not found" not in str(exc):
                raise
        bus.js(f"CONSUMER.CREATE.{stream}.{durable}",
               {"stream_name": stream, "config": cfg})
        created += 1
        log("consumer_created", stream=stream, consumer=durable)
    return created, existing


def main():
    try:
        with open(ADMIN_KEY_PATH, "rb") as fh:
            key = fh.read()
    except OSError:
        log("skipped", reason="no admin key mounted (Secret agent-bus-nkey-admin absent)")
        return 0
    with open(BUS_CONFIG, encoding="utf-8") as fh:
        config = json.load(fh)
    last = None
    for _attempt in range(12):
        bus = busclient.Bus(NATS_URL, key_pem=key, name="bus-init",
                            inbox_prefix="_INBOX.admin")
        try:
            bus.connect()
            created, existing = ensure(bus, config)
            log("done", created=created, existing=existing)
            return 0
        except (OSError, busclient.NatsError) as exc:
            last = str(exc)[:200]
            log("retry", error=last)
            time.sleep(10)
        finally:
            bus.close()
    log("failed", error=last)
    return 1


if __name__ == "__main__":
    sys.exit(main())
