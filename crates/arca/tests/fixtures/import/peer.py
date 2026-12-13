"""Small paired-link fixture exercising the production upload and service call."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import secrets
import socket


def exercise_peer(root, cli, saved, artifact):
    config = root / "node.json"
    config.write_text(json.dumps({
        "stateDir": str(root), "incus": {"socket": str(root / "incus.sock"), "pools": []},
        "identityPhones": ["fixture"], "listen": {"unix": str(root / "arca.sock"), "tailnet": None},
        "tokens": {"hashDir": str(root / "tokens")},
        "kernel": {"projects": [], "scratch": False, "droiddProjects": [], "reservedCidrs": []},
    }))
    token = root / "peer.token"
    token.write_text("arca_" + secrets.token_urlsafe(32))
    token.chmod(0o600)
    flags = ["apply", "--plan", saved, "--rehearsal", "--resume", "--tenant", "abcdefgh",
             "--peer", "fixture", "--token-file", token, "--config", config]

    def frame(conn, message):
        data = json.dumps(message).encode()
        conn.sendall(len(data).to_bytes(4, "big") + data)

    def serve(listener, correct):
        # One upload connection, then MCP initialize and service_create.
        for index in range(3 if correct else 1):
            conn, _ = listener.accept()
            with conn, conn.makefile("rb") as msg:
                conn.settimeout(10)
                dial = json.loads(msg.readline())
                assert dial["dial"] == "fixture"
                conn.sendall(b'{"ok":true}\n')
                if index == 0:
                    assert dial["alpn"] == "arca/vm-import/1"
                    header = json.loads(msg.read(int.from_bytes(msg.read(4), "big")))
                    assert header["resume"] and header["sha256"] == artifact["sha256"]
                    frame(conn, {"ok": True, "offset": 0})
                    actual = hashlib.sha256()
                    count = 0
                    while chunk := msg.read(128 << 10):
                        count += len(chunk)
                        actual.update(chunk)
                    assert actual.hexdigest() == header["sha256"] and count == header["bytes"]
                    frame(conn, dict(ok=True, name=header["name"], bytes=count,
                                     sha256=actual.hexdigest() if correct else "0" * 64))
                else:
                    assert msg.readline().startswith(b"POST /mcp ")
                    length = 0
                    while (line := msg.readline()) != b"\r\n":
                        if line.startswith(b"Content-Length: "):
                            length = int(line.split(b":")[1])
                    body = json.loads(msg.read(length))
                    if index == 2:
                        assert body["params"]["name"] == "service_create"
                        args = body["params"]["arguments"]
                        assert args["settings"]["diskImage"] == "sha256-" + artifact["sha256"] + ".ext4"
                        assert args["tenant"] == "abcdefgh" and args["start"]
                    reply = json.dumps({"result": {"structuredContent": {"state": "running"}}}).encode()
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " +
                                 str(len(reply)).encode() + b"\r\n\r\n" + reply)

    with socket.socket(socket.AF_UNIX) as listener, ThreadPoolExecutor(1) as worker:
        listener.bind(str(root / ".link-control.sock"))
        listener.listen()
        listener.settimeout(10)
        for correct in (False, True):
            future = worker.submit(serve, listener, correct)
            result = cli(*flags, ok=correct)
            future.result(timeout=20)
            if correct:
                assert result["service"]["state"] == "running"
            else:
                assert b"receipt" in result
