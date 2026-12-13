#!/usr/bin/python3
"""Compare whole frames independently of the host serializer."""
import sys

assert sys.stdin.buffer.readline() == (
    b'{"id":1,"jsonrpc":"2.0","method":"extract","params":'
    b'{"artifactId":"disk","cursor":0,"planDigest":"plan"}}\n'
)
sys.stdout.buffer.write(
    b'{"jsonrpc":"2.0","id":1,"result":{"cursor":0,"next_cursor":3,"data":"YWJj",'
    b'"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",'
    b'"final_sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}}\n'
)
sys.stdout.buffer.flush()
assert sys.stdin.buffer.readline() == (
    b'{"id":2,"jsonrpc":"2.0","method":"verify","params":{"receipt":'
    b'{"artifact_id":"disk","bytes":3,"plan_digest":"plan",'
    b'"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}}}\n'
)
sys.stdout.buffer.write(b'{"jsonrpc":"2.0","id":2,"result":{"ok":true}}\n')
