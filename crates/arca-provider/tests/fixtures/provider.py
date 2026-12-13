#!/usr/bin/python3 -I
"""Independent subset peer. The test selects faults through a local file."""
import hashlib
import json
import os
import sys

with open("mode", encoding="ascii") as config:
    mode = config.read()

assert len(sys.argv) == 1
assert "local-sentinel" not in repr((os.environ, sys.argv))
assert set(os.environ) <= {"LC_ALL", "PATH", "LC_CTYPE"}
for seq, line in enumerate(sys.stdin, 1):
    assert "local-sentinel" not in line and "grant_ref" not in line
    request = json.loads(line)
    assert request["jsonrpc"] == "2.0" and request["id"] == seq
    method = request["method"]
    with open("calls", "a", encoding="ascii") as log:
        print(method, file=log)
    reply = {"jsonrpc": "2.0", "id": seq}
    params = request["params"]
    if seq == 1:
        assert method == "initialize"
        assert params == {"protocol": "arca-provider/v1", "schema": 1}
        caps = ["inventory.discover", "quote.get"]
        if mode == "extra":
            caps.append("inventory.poll")
        if mode == "duplicate":
            caps.append(caps[0])
        if mode == "write":
            caps.append("capacity.ensure")
        if mode == "major":
            params["schema"] = 2
        if mode == "protocol":
            params["protocol"] = "other"
        reply["result"] = dict(params, capabilities=caps)
    elif method == "inventory.discover":
        assert params["input"] == {"snapshot": None, "cursor": None}
        if mode == "error":
            print("peer-sentinel", file=sys.stderr)
            reply["error"] = {"code": -32000, "message": "peer-sentinel",
                              "data": {"retry_after": 23}}
        elif mode == "duplicate-key":
            print('{"jsonrpc":"2.0","id":2,"id":2,"result":{}}', flush=True)
            continue
        else:
            page = {"snapshot": "one", "partial": False, "next": None, "resources": []}
            if mode == "missing-next":
                del page["next"]
            if mode == "promotion":
                page["data_tier"] = "local_private"
            if mode == "field":
                page["unexpected"] = "peer-sentinel"
            if mode == "wrong-id":
                reply["id"] += 1
            reply["result"] = page
    elif method == "quote.get":
        assert params["input"]["spec"]["endpoint"]["extension"] == "http"
        spec = params["input"]["spec"]
        canonical = json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()
        digest = hashlib.sha256(b"arca-provider/v1/spec\0" + canonical).hexdigest()
        assert digest == params["input"]["digest"]
        reply["result"] = [{
            "id": "burst", "key": {"scope": params["scope"], "region": "south",
                                   "kind": "service", "external_id": "unit"},
            "inventory_rev": digest, "spec": digest,
            "shape": {"machine": "managed_sandbox", "execution": {"native": "http"},
                      "nested": False, "kvm": False, "accelerator": None},
            "usage": "eligible", "scale": {"min": 0, "max": 4, "concurrency": 8},
            "quality": "standard", "reliability_bp": 9990, "completion_ms": {"known": 850},
            "tariff": {"currency": "USD", "compute_micros": {"known": 10},
                       "transfer_micros": {"known": 10}, "overhead_micros": {"known": 2},
                       "credit_micros": {"known": 1}},
            "quota": {"known": 8}, "energy_wh": {"unknown": "unmeasured"},
            "migrations": 1, "observed_ms": 900, "expires_ms": 1900, "evidence": digest,
        }]
    else:
        raise AssertionError("unexpected dispatch")
    print(json.dumps(reply), flush=True)
