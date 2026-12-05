#!/usr/bin/env python3
"""Dead-letter forwarder for the agent-bus (design doc v2 section 6.3).

JetStream publishes a MAX_DELIVERIES advisory when a consumer gives up
on a message (max_deliver reached). Core NATS advisories are lost while
no one listens, so bus-init creates the ADVISORIES stream capturing
`$JS.EVENT.ADVISORY.CONSUMER.MAX_DELIVERIES.>`; this forwarder pulls
from its durable consumer `dlq-forwarder` on that stream, so a restart
or an outage loses nothing.

For each advisory it fetches the original message by stream sequence
(`STREAM.MSG.GET`) and publishes a wrapper to `dlq.<stream>` (stored by
the DLQ stream, 30 days): {v, type "dlq", stream, consumer, stream_seq,
deliveries, advisory_id, original_subject, original_b64, ts}. It then
acks the advisory. The original stays in its stream (it is not deleted:
removing it is an admin action). Delivery is at-least-once: a crash
between the publish and the ack makes a duplicate DLQ entry with the
same advisory_id.

The log line holds ids and counts only, never the message body.

Env: NATS_URL, KEY_PATH (default /keys/private.pem).
"""
import base64
import json
import os
import sys
import time

import busclient

NATS_URL = os.environ.get("NATS_URL", "nats://agent-bus-nats.agent-bus.svc.cluster.local:4222")
KEY_PATH = os.environ.get("KEY_PATH", "/keys/private.pem")
STREAM = "ADVISORIES"
DURABLE = "dlq-forwarder"
PREFIX = "_INBOX.dlq-forwarder"
# Streams whose messages the forwarder may fetch and copy (render-auth.py
# grants MSG.GET on exactly these; AUDIT, DLQ and KV buckets are not here).
SOURCE_STREAMS = ("INBOUND", "AGENT_INBOX", "AGENT_OUT", "JOBS_REQ", "JOBS_RESULT", "SCHED")
PULL_S = 10


def log(event, **fields):
    print(json.dumps({"ts": int(time.time()), "event": event, **fields}), flush=True)


def forward(bus, advisory):
    """Copy the dead-lettered message to dlq.<stream>. Returns the
    PubAck dict. Raises NatsError on a bus problem (caller retries)."""
    stream = advisory.get("stream")
    seq = advisory.get("stream_seq")
    entry = {"v": 1, "type": "dlq", "stream": stream,
             "consumer": advisory.get("consumer"), "stream_seq": seq,
             "deliveries": advisory.get("deliveries"),
             "advisory_id": advisory.get("id"),
             "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if stream not in SOURCE_STREAMS or not isinstance(seq, int):
        entry["error"] = "stream not forwardable"
    else:
        try:
            msg = bus.js(f"STREAM.MSG.GET.{stream}", {"seq": seq})["message"]
            entry["original_subject"] = msg["subject"]
            entry["original_b64"] = msg.get("data", "")
        except busclient.NatsError as exc:
            if "no message found" not in str(exc) and "10037" not in str(exc):
                raise
            entry["error"] = "original no longer in stream"
    ack = json.loads(bus.request(f"dlq.{stream}", json.dumps(entry), timeout=5) or b"{}")
    if ack.get("error") or ack.get("stream") != "DLQ":
        raise busclient.NatsError(f"dlq publish not stored: {ack}")
    return ack, entry


def run_once(bus, inbox):
    """Handle at most one advisory. True when something was handled."""
    msg = bus.pull(STREAM, DURABLE, inbox, expires_s=PULL_S)
    if msg is None:
        return False
    _subject, payload, ack_subject = msg
    try:
        advisory = json.loads(payload)
    except ValueError:
        log("bad_advisory")
        if ack_subject:
            bus.publish(ack_subject)
        return True
    ack, entry = forward(bus, advisory)
    bus.publish("audit.dlq-forwarder", {
        "event": "dead_letter", "stream": entry["stream"], "consumer": entry["consumer"],
        "stream_seq": entry["stream_seq"], "deliveries": entry["deliveries"],
        "advisory_id": entry["advisory_id"], "dlq_seq": ack.get("seq")})
    if ack_subject:
        bus.publish(ack_subject)
    log("forwarded", stream=entry["stream"], consumer=entry["consumer"],
        stream_seq=entry["stream_seq"], deliveries=entry["deliveries"],
        dlq_seq=ack.get("seq"), missing="error" in entry)
    return True


def main():
    with open(KEY_PATH, "rb") as fh:
        key = fh.read()
    log("starting")
    while True:
        bus = busclient.Bus(NATS_URL, key_pem=key, name="dlq-forwarder",
                            inbox_prefix=PREFIX, timeout=30)
        try:
            bus.connect()
            inbox = f"{PREFIX}.pull"
            bus.subscribe(inbox)
            log("connected")
            while True:
                run_once(bus, inbox)
        except (OSError, busclient.NatsError, ValueError) as exc:
            log("reconnecting", error=str(exc)[:160])
            time.sleep(5)
        finally:
            bus.close()


if __name__ == "__main__":
    sys.exit(main())
