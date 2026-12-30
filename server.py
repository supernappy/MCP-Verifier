#!/usr/bin/env python3
"""MCP verifier server — the existing Eri/mini-torrent verification
machinery, exposed as Model Context Protocol tools over stdio.

This server contains no verification logic of its own. Each tool is a
thin, validating wrapper around a verifier that already exists and
has its own track record:

  verify_receipt  -> mini-torrent/verify_receipt.py   (subprocess)
  verify_claim    -> verifier-agent/work-chain/seal_work.py
                     verify-entry                     (subprocess)
  verify_manifest -> mini-torrent/merkle.py via this project's
                     manifest_check.py shim           (subprocess)

The wrapped projects are consumed READ-ONLY. The protocol layer is
hand-rolled (newline-delimited JSON-RPC 2.0: initialize, ping,
tools/list, tools/call) on the Python standard library alone, so the
whole server can be audited in one read; the only subprocesses it
spawns are the wrapped verifiers themselves, run with the
mini-torrent project's venv python (which carries `cryptography`)
or the system python3 for the stdlib-only sealer.

CUSTODY — read this before trusting any result: the sealer, the
signer, and these checks all stand under ONE operator
(SAME-OPERATOR). INDEPENDENT verification is 0. A PASS from any tool
here means the evidence matches the seal. It never proves the
underlying claim was right.

Paths in tool arguments are local filesystem paths on the machine
running this server. Missing or malformed inputs produce clean tool
errors; the server never crashes or hangs on a bad call (subprocess
checks carry timeouts).

Configuration (environment, optional):
  MCP_VERIFIER_MINI_TORRENT_DIR  default: ../mini-torrent
  MCP_VERIFIER_WORK_CHAIN_DIR    default: ../verifier-agent/work-chain
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MINI_DIR = os.environ.get(
    "MCP_VERIFIER_MINI_TORRENT_DIR",
    os.path.normpath(os.path.join(HERE, "..", "mini-torrent")))
WORK_CHAIN_DIR = os.environ.get(
    "MCP_VERIFIER_WORK_CHAIN_DIR",
    os.path.normpath(os.path.join(HERE, "..", "verifier-agent", "work-chain")))
VENV_PY = os.path.join(MINI_DIR, ".venv", "bin", "python")
MINI_PY = VENV_PY if os.path.exists(VENV_PY) else sys.executable
SEAL_WORK = os.path.join(WORK_CHAIN_DIR, "seal_work.py")
MANIFEST_CHECK = os.path.join(HERE, "manifest_check.py")
SUBPROCESS_TIMEOUT = 180

HONESTY = (
    "Custody: SAME-OPERATOR — the sealer, the signer, and these "
    "checks all stand under one operator. INDEPENDENT verification: "
    "0. A PASS means the evidence matches the seal; it never proves "
    "the underlying claim was right."
)

SERVER_INFO = {"name": "mcp-verifier", "version": "0.1.0"}
PROTOCOL_VERSION = "2024-11-05"


# ---------------------------------------------------------------------------
# Tool implementations — validation + subprocess wrapping only
# ---------------------------------------------------------------------------

class ToolError(Exception):
    """A clean, reportable tool-input problem (not a crash)."""


def _require(args, field):
    value = args.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ToolError(f"missing or invalid argument: {field} "
                        f"(a non-empty path string is required)")
    return value


def _require_file(args, field):
    path = _require(args, field)
    if not os.path.isfile(path):
        raise ToolError(f"{field} is not an existing file: {path}")
    return path


def _require_dir(args, field):
    path = _require(args, field)
    if not os.path.isdir(path):
        raise ToolError(f"{field} is not an existing directory: {path}")
    return path


def _run(argv, timeout=SUBPROCESS_TIMEOUT):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        raise ToolError(f"wrapped verifier timed out after {timeout}s: "
                        f"{os.path.basename(argv[1] if len(argv) > 1 else argv[0])}")
    except OSError as exc:
        raise ToolError(f"could not run the wrapped verifier: {exc}")
    return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()


def _result(verdict, body_lines):
    text = "\n".join([verdict, *body_lines, "", HONESTY])
    return {"content": [{"type": "text", "text": text}],
            "isError": verdict.startswith("ERROR")}


def tool_verify_receipt(args):
    receipt = _require_file(args, "receipt_path")
    manifest = _require_file(args, "manifest_path")
    file_path = _require_file(args, "file_path")
    key_dir = _require_dir(args, "key_dir")
    argv = [MINI_PY, os.path.join(MINI_DIR, "verify_receipt.py"),
            receipt, manifest, file_path, "--key-dir", key_dir]
    if args.get("manifest_key_dir") is not None:
        argv += ["--manifest-key-dir",
                 _require_dir(args, "manifest_key_dir")]
    code, out, err = _run(argv)
    lines = [out] if out else []
    if err:
        lines.append(err)
    if code == 0:
        return _result("PASS", lines)
    return _result("FAIL — the receipt does not verify", lines)


def tool_verify_claim(args):
    claim_id = _require(args, "claim_id")
    if any(c in claim_id for c in "/\\\x00"):
        raise ToolError("claim_id must be a bare claim id, not a path")
    code, out, err = _run([sys.executable, SEAL_WORK,
                           "verify-entry", claim_id])
    lines = []
    if out:
        lines.append(out)
    if err:
        lines.append(err)
    if code == 0:
        return _result(
            "PASS — the claim was recorded as made in the sealed work "
            "chain, and its evidence files re-hash to the seal", lines)
    if "REFUSED" in (out + err):
        return {"content": [{"type": "text", "text":
                             "\n".join(["REFUSED — no such sealed claim",
                                        *lines, "", HONESTY])}],
                "isError": True}
    return _result("FAIL — the entry does not re-verify against the seal",
                   lines)


def tool_verify_manifest(args):
    file_path = _require_file(args, "file_path")
    manifest = _require_file(args, "manifest_path")
    key_dir = _require_dir(args, "key_dir")
    argv = [MINI_PY, MANIFEST_CHECK, MINI_DIR, file_path, manifest, key_dir]
    piece_index = args.get("piece_index")
    if piece_index is not None:
        if not isinstance(piece_index, int) or isinstance(piece_index, bool) \
                or piece_index < 0:
            raise ToolError("piece_index must be a non-negative integer")
        argv.append(str(piece_index))
    code, out, err = _run(argv)
    try:
        checks = json.loads(out)
    except (ValueError, TypeError):
        raise ToolError(f"manifest check produced no verdict "
                        f"(exit {code}): {err or out or 'no output'}")
    lines = [
        f"manifest signature valid for the given key: {checks['signature_ok']}"
        f" (signer {checks['signer']})",
        f"file length {checks['file_length']} vs manifest "
        f"{checks['manifest_length']}; piece count matches: "
        f"{checks['piece_count_ok']}",
        f"Merkle root recomputed from the file: {checks['root_recomputed']}",
        f"root matches the signed manifest: {checks['root_matches']}",
    ]
    if checks.get("piece") is not None:
        p = checks["piece"]
        lines.append(
            f"piece {p['index']}: verified from the signed root alone "
            f"({p['proof_siblings']} sibling hashes): "
            f"{p['verified_from_root']}")
    if code == 0:
        return _result("PASS", lines)
    return _result("FAIL — the file does not verify against the "
                   "signed manifest", lines)


TOOLS = [
    {
        "name": "verify_receipt",
        "description": (
            "Verify a mini-torrent sealed transfer receipt against the "
            "signed Merkle manifest and the received file, using the "
            "project's own independent verifier (verify_receipt.py): "
            "receipt signature and signer, manifest signature, "
            "receipt/manifest agreement, the file's size and SHA-256, "
            "and the Merkle root recomputed from the file. "
            + HONESTY),
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt_path": {"type": "string",
                                 "description": "path to the receipt JSON"},
                "manifest_path": {"type": "string",
                                  "description": "path to the signed manifest JSON"},
                "file_path": {"type": "string",
                              "description": "path to the received file the receipt covers"},
                "key_dir": {"type": "string",
                            "description": "directory holding the receipt signer's identity_public.pem"},
                "manifest_key_dir": {"type": "string",
                                     "description": "optional: directory holding the manifest signer's identity_public.pem, when it differs from the receipt signer's (fleet transfers)"},
            },
            "required": ["receipt_path", "manifest_path", "file_path",
                         "key_dir"],
        },
        "handler": tool_verify_receipt,
    },
    {
        "name": "verify_claim",
        "description": (
            "Check one sealed entry of the agent work chain, live, via "
            "the chain's own sealer (seal_work.py verify-entry): the "
            "evidence digest bound into the sealed program, the chain "
            "head against its signature sidecar, and every evidence "
            "file of the named claim re-hashed against the seal. "
            "This establishes that the claim was recorded as made and "
            "its evidence hashes match — never that the claim was "
            "right. " + HONESTY),
        "inputSchema": {
            "type": "object",
            "properties": {
                "claim_id": {"type": "string",
                             "description": "the sealed claim id, e.g. writability-009-bench"},
            },
            "required": ["claim_id"],
        },
        "handler": tool_verify_claim,
    },
    {
        "name": "verify_manifest",
        "description": (
            "Verify a file against its Ed25519-signed Merkle root "
            "manifest (mini-torrent better track, merkle.py): the "
            "manifest's signature and signer, the file's length and "
            "piece count, and the Merkle root recomputed from the "
            "file. With piece_index, one piece is additionally "
            "verified from the signed root alone via its Merkle "
            "proof. " + HONESTY),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string",
                              "description": "path to the file to check"},
                "manifest_path": {"type": "string",
                                  "description": "path to the signed manifest JSON"},
                "key_dir": {"type": "string",
                            "description": "directory holding the manifest signer's identity_public.pem"},
                "piece_index": {"type": "integer",
                                "description": "optional: also verify this piece from the root alone"},
            },
            "required": ["file_path", "manifest_path", "key_dir"],
        },
        "handler": tool_verify_manifest,
    },
]

TOOL_BY_NAME = {t["name"]: t for t in TOOLS}


# ---------------------------------------------------------------------------
# MCP stdio protocol (newline-delimited JSON-RPC 2.0)
# ---------------------------------------------------------------------------

def _send(message):
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def _error(req_id, code, message):
    _send({"jsonrpc": "2.0", "id": req_id,
           "error": {"code": code, "message": message}})


def handle(request):
    if not isinstance(request, dict):
        _error(None, -32600, "invalid request: not a JSON object")
        return
    req_id = request.get("id")
    method = request.get("method")
    if not isinstance(method, str):
        if req_id is not None:
            _error(req_id, -32600, "invalid request: no method")
        return
    if req_id is None:
        return  # notification: nothing to answer

    if method == "initialize":
        params = request.get("params") or {}
        version = params.get("protocolVersion") or PROTOCOL_VERSION
        _send({"jsonrpc": "2.0", "id": req_id, "result": {
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": SERVER_INFO,
            "instructions": (
                "Verification tools wrapping the Eri/mini-torrent "
                "machinery. " + HONESTY),
        }})
        return
    if method == "ping":
        _send({"jsonrpc": "2.0", "id": req_id, "result": {}})
        return
    if method == "tools/list":
        listing = [{k: t[k] for k in ("name", "description", "inputSchema")}
                   for t in TOOLS]
        _send({"jsonrpc": "2.0", "id": req_id,
               "result": {"tools": listing}})
        return
    if method == "tools/call":
        params = request.get("params") or {}
        name = params.get("name")
        tool = TOOL_BY_NAME.get(name)
        if tool is None:
            _error(req_id, -32602, f"unknown tool: {name!r}")
            return
        args = params.get("arguments")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            _error(req_id, -32602, "arguments must be a JSON object")
            return
        try:
            result = tool["handler"](args)
        except ToolError as exc:
            result = {"content": [{"type": "text",
                                   "text": f"ERROR — {exc}\n\n{HONESTY}"}],
                      "isError": True}
        except Exception as exc:  # the server must not die on a bad call
            result = {"content": [{"type": "text",
                                   "text": f"ERROR — unexpected failure "
                                           f"in {name}: {exc!r}\n\n{HONESTY}"}],
                      "isError": True}
        _send({"jsonrpc": "2.0", "id": req_id, "result": result})
        return
    _error(req_id, -32601, f"method not found: {method}")


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except ValueError:
            _error(None, -32700, "parse error: not valid JSON")
            continue
        try:
            handle(request)
        except Exception as exc:  # last-resort guard: keep serving
            print(f"mcp-verifier: handler error: {exc!r}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
