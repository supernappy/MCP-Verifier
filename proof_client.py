#!/usr/bin/env python3
"""proof_client.py — a minimal, genuine MCP client used to prove the
verifier server end to end.

It spawns server.py as a subprocess and speaks the real protocol
(newline-delimited JSON-RPC 2.0): initialize, the initialized
notification, tools/list, then tools/call for every proof case,
followed by light fuzzing (bad JSON, unknown method/tool, malformed
arguments) to show the server stays alive and answers cleanly.

Everything the client sends and receives is written verbatim to
proof-session.log. Exit code 0 only if every expectation holds.

    python3 proof_client.py
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
LOG_PATH = os.path.join(HERE, "proof-session.log")

EXPECTATIONS = []


def expect(label, condition):
    EXPECTATIONS.append((label, bool(condition)))
    return condition


class Client:
    def __init__(self, log):
        self.log = log
        self.proc = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "server.py")],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.next_id = 0

    def _write(self, text):
        self.log.write(text + "\n")
        self.log.flush()
        self.proc.stdin.write(text + "\n")
        self.proc.stdin.flush()

    def _read(self):
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError("server closed its output stream")
        self.log.write(line if line.endswith("\n") else line + "\n")
        self.log.flush()
        return json.loads(line)

    def send_raw(self, text):
        self._write(text)
        return self._read()

    def request(self, method, params=None):
        self.next_id += 1
        req = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if params is not None:
            req["params"] = params
        self._write(json.dumps(req))
        resp = self._read()
        assert resp.get("id") == self.next_id, f"id mismatch: {resp}"
        return resp

    def notify(self, method):
        self._write(json.dumps({"jsonrpc": "2.0", "method": method}))

    def call(self, name, arguments):
        resp = self.request("tools/call",
                            {"name": name, "arguments": arguments})
        return resp

    def close(self):
        self.proc.stdin.close()
        self.proc.wait(timeout=30)


def text_of(resp):
    result = resp.get("result") or {}
    parts = [c.get("text", "") for c in result.get("content", [])]
    return "\n".join(parts), result.get("isError", False)


def main() -> int:
    with open(LOG_PATH, "w", encoding="utf-8") as log:
        def note(text):
            log.write(text + "\n")
            log.flush()
            print(text)

        note("=== MCP verifier server — proof session ===")
        client = Client(log)
        try:
            note("--- initialize ---")
            resp = client.request("initialize", {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "proof_client", "version": "0.1.0"},
            })
            result = resp.get("result") or {}
            expect("initialize answers with serverInfo mcp-verifier",
                   result.get("serverInfo", {}).get("name") == "mcp-verifier")
            client.notify("notifications/initialized")

            note("--- tools/list ---")
            resp = client.request("tools/list")
            names = [t["name"] for t in
                     (resp.get("result") or {}).get("tools", [])]
            note(f"tools offered: {names}")
            expect("tools/list offers the three verifier tools",
                   names == ["verify_receipt", "verify_claim",
                             "verify_manifest"])

            note("--- 1. verify_receipt: the FLEET receipt (real "
                 "cross-machine transfer, Dec 29) + its file -> PASS ---")
            text, is_error = text_of(client.call("verify_receipt", {
                "receipt_path": os.path.join(
                    HERE, "..", "mini-torrent", "fleet",
                    "fleet-receipt-2026-12-29.json"),
                "manifest_path": os.path.join(FIX, "fleet", "manifest.json"),
                "file_path": os.path.join(FIX, "fleet", "received.bin"),
                "key_dir": os.path.join(FIX, "fleet", "keys-receipt-signer"),
                "manifest_key_dir": os.path.join(
                    FIX, "fleet", "keys-manifest-signer"),
            }))
            note(text)
            expect("fleet receipt verifies PASS",
                   text.startswith("PASS") and not is_error)

            note("--- 2. verify_receipt: local receipt against a "
                 "one-byte-flipped file -> FAIL ---")
            text, is_error = text_of(client.call("verify_receipt", {
                "receipt_path": os.path.join(FIX, "local", "receipt.json"),
                "manifest_path": os.path.join(FIX, "local", "manifest.json"),
                "file_path": os.path.join(FIX, "local", "tampered.bin"),
                "key_dir": os.path.join(FIX, "local", "keys"),
            }))
            note(text)
            expect("one-byte-flipped file FAILs",
                   text.startswith("FAIL") and not is_error)

            note("--- 3. verify_receipt: forged-key receipt -> refused "
                 "(FAIL, signer mismatch) ---")
            text, is_error = text_of(client.call("verify_receipt", {
                "receipt_path": os.path.join(FIX, "forged",
                                             "forged-receipt.json"),
                "manifest_path": os.path.join(FIX, "local", "manifest.json"),
                "file_path": os.path.join(FIX, "local", "received.bin"),
                "key_dir": os.path.join(FIX, "local", "keys"),
            }))
            note(text)
            expect("forged-key receipt is refused",
                   text.startswith("FAIL")
                   and "signer does not match" in text and not is_error)

            note("--- 4. verify_claim: a real sealed work-chain entry "
                 "-> PASS ---")
            text, is_error = text_of(client.call("verify_claim", {
                "claim_id": "writability-009-bench",
            }))
            note(text)
            expect("sealed claim verifies PASS",
                   text.startswith("PASS") and not is_error)

            note("--- 5. verify_claim: an unknown claim id -> clean "
                 "REFUSED ---")
            text, is_error = text_of(client.call("verify_claim", {
                "claim_id": "no-such-claim",
            }))
            note(text)
            expect("unknown claim is refused cleanly",
                   text.startswith("REFUSED") and is_error)

            note("--- 6. verify_manifest: local file + signed manifest, "
                 "piece 3 from the root alone -> PASS ---")
            text, is_error = text_of(client.call("verify_manifest", {
                "file_path": os.path.join(FIX, "local", "received.bin"),
                "manifest_path": os.path.join(FIX, "local", "manifest.json"),
                "key_dir": os.path.join(FIX, "local", "keys"),
                "piece_index": 3,
            }))
            note(text)
            expect("manifest + piece proof PASS",
                   text.startswith("PASS") and not is_error)

            note("--- 7. verify_manifest: tampered file -> FAIL ---")
            text, is_error = text_of(client.call("verify_manifest", {
                "file_path": os.path.join(FIX, "local", "tampered.bin"),
                "manifest_path": os.path.join(FIX, "local", "manifest.json"),
                "key_dir": os.path.join(FIX, "local", "keys"),
            }))
            note(text)
            expect("tampered file FAILs the manifest check",
                   text.startswith("FAIL") and not is_error)

            note("--- 8. fuzz: unknown tool ---")
            resp = client.call("definitely_not_a_tool", {})
            expect("unknown tool gets a JSON-RPC error, server alive",
                   resp.get("error", {}).get("code") == -32602)

            note("--- 9. fuzz: missing required argument ---")
            text, is_error = text_of(client.call("verify_receipt", {
                "receipt_path": os.path.join(FIX, "local", "receipt.json"),
            }))
            note(text)
            expect("missing arguments produce a clean tool error",
                   is_error and text.startswith("ERROR"))

            note("--- 10. fuzz: nonexistent file path ---")
            text, is_error = text_of(client.call("verify_manifest", {
                "file_path": "/nonexistent/file.bin",
                "manifest_path": os.path.join(FIX, "local", "manifest.json"),
                "key_dir": os.path.join(FIX, "local", "keys"),
            }))
            note(text)
            expect("nonexistent path produces a clean tool error",
                   is_error and text.startswith("ERROR"))

            note("--- 11. fuzz: malformed JSON line ---")
            resp = client.send_raw("{this is not json")
            expect("malformed JSON gets a parse error, server alive",
                   resp.get("error", {}).get("code") == -32700)

            note("--- 12. fuzz: unknown method ---")
            resp = client.request("no/such_method")
            expect("unknown method gets -32601",
                   resp.get("error", {}).get("code") == -32601)

            note("--- 13. server still healthy after the fuzz ---")
            resp = client.request("ping")
            expect("ping answers after fuzz", resp.get("result") == {})
        finally:
            client.close()

        note("=== expectations ===")
        failed = 0
        for label, ok in EXPECTATIONS:
            note(f"{'PASS' if ok else 'FAIL'}  {label}")
            failed += 0 if ok else 1
        note(f"=== proof session {'COMPLETE — all expectations held' if not failed else 'FAILED'} "
             f"({len(EXPECTATIONS) - failed}/{len(EXPECTATIONS)}) ===")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
