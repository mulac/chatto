#!/usr/bin/env python3
"""agent-bus JetStream configuration and state record (nightly CronJob).

Design doc v2 section 11, narrowed on 5 Dec 2026 (Calum): this backs up
stream, KV-bucket and consumer CONFIGURATION and STATE (message counts,
first/last sequence, consumer positions) only. It never reads or copies
message payloads, so the backup holds no chat text, task payloads,
audit events or dead letters. Message history is NOT backed up: losing
the JetStream volume loses the queued and stored messages. The streams,
buckets and consumers themselves come back from Git (bus-config.json via
bus-init), so this record is mainly for drift checks and for knowing
what was lost.

Writes $OUT_DIR/<UTC stamp>/bus-state.json atomically, touches
$OUT_DIR/last-ok on success, and prunes to the newest $KEEP sets only
after a successful run. Runs as NATS user `backup`, whose permissions
are limited to stream names, stream info and consumer names/info
(render-auth.py): it cannot read messages, take snapshots, publish or
delete.

Env: NATS_URL, KEY_PATH (default /keys/private.pem), OUT_DIR (default
/backup), KEEP (default 14).
"""
import json
import os
import shutil
import sys
import time

import busclient

NATS_URL = os.environ.get("NATS_URL", "nats://agent-bus-nats.agent-bus.svc.cluster.local:4222")
KEY_PATH = os.environ.get("KEY_PATH", "/keys/private.pem")
OUT_DIR = os.environ.get("OUT_DIR", "/backup")
KEEP = int(os.environ.get("KEEP", "14"))


def log(event, **fields):
    print(json.dumps({"ts": int(time.time()), "event": event, **fields}), flush=True)


def names(bus, api, key, extra=None):
    out, offset = [], 0
    while True:
        reply = bus.js(api, dict(extra or {}, offset=offset))
        page = reply.get(key) or []
        out += page
        offset += len(page)
        if not page or offset >= reply.get("total", 0):
            return sorted(out)


def collect(bus):
    record = {"v": 1, "streams": {}}
    for stream in names(bus, "STREAM.NAMES", "streams"):
        info = bus.js(f"STREAM.INFO.{stream}")
        state = info.get("state", {})
        entry = {
            "config": info.get("config"),
            "state": {k: state.get(k) for k in
                      ("messages", "bytes", "first_seq", "last_seq", "consumer_count")},
            "consumers": {},
        }
        for consumer in names(bus, f"CONSUMER.NAMES.{stream}", "consumers"):
            cinfo = bus.js(f"CONSUMER.INFO.{stream}.{consumer}")
            entry["consumers"][consumer] = {
                "config": cinfo.get("config"),
                "state": {"delivered": cinfo.get("delivered"),
                          "ack_floor": cinfo.get("ack_floor"),
                          "num_pending": cinfo.get("num_pending"),
                          "num_ack_pending": cinfo.get("num_ack_pending"),
                          "num_redelivered": cinfo.get("num_redelivered")}}
        record["streams"][stream] = entry
    return record


def backup():
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    with open(KEY_PATH, "rb") as fh:
        key = fh.read()
    bus = busclient.Bus(NATS_URL, key_pem=key, name="bus-backup",
                        inbox_prefix="_INBOX.backup", timeout=30)
    try:
        bus.connect()
        record = collect(bus)
    except (OSError, busclient.NatsError) as exc:
        log("failed", error=str(exc)[:160])
        return 1
    finally:
        bus.close()
    if not record["streams"]:
        log("failed", error="no streams listed")
        return 1
    record["stamp"] = stamp
    out = os.path.join(OUT_DIR, stamp)
    os.makedirs(out, exist_ok=True)
    tmp = os.path.join(out, "bus-state.json.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, os.path.join(out, "bus-state.json"))
    with open(os.path.join(OUT_DIR, "last-ok"), "w", encoding="utf-8") as fh:
        fh.write(stamp + "\n")
    sets = sorted(d for d in os.listdir(OUT_DIR)
                  if os.path.isdir(os.path.join(OUT_DIR, d)) and d[:1].isdigit())
    for old in sets[:-KEEP]:
        shutil.rmtree(os.path.join(OUT_DIR, old))
        log("pruned", dir=old)
    consumers = sum(len(s["consumers"]) for s in record["streams"].values())
    log("done", streams=len(record["streams"]), consumers=consumers,
        messages=sum(s["state"]["messages"] or 0 for s in record["streams"].values()),
        kept=min(len(sets), KEEP))
    return 0


def main(argv):
    if argv[:1] == ["backup"]:
        return backup()
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
