# MCP Verifier Server

A [Model Context Protocol](https://modelcontextprotocol.io) server,
over stdio, that exposes the verification machinery we already have
as tools any MCP client (Claude Desktop, Cursor, LM Studio, …) can
call. It is distribution, not new machinery: the server contains no
verification logic of its own — each tool is a thin, validating
wrapper around an existing, separately proven verifier, which it
runs as a subprocess and whose output it returns verbatim.

## The honesty line — read this first

**Custody is SAME-OPERATOR: the sealer, the signer, and these checks
all stand under one operator. INDEPENDENT verification is 0. A PASS
means the evidence matches the seal; it never proves the underlying
claim was right.** This line is stated in the server's tool
descriptions, in the `initialize` instructions, and at the foot of
every tool result, so it travels with every answer the server gives.

## Tools

| Tool | Wraps | What it checks |
|---|---|---|
| `verify_receipt` | `mini-torrent/verify_receipt.py` | A sealed transfer receipt against its signed Merkle manifest and the received file: receipt signature + signer, manifest signature, receipt↔manifest agreement, file size + whole-file SHA-256, and the Merkle root recomputed from the file. Optional `manifest_key_dir` for fleet transfers, where the manifest signer differs from the receipt signer. |
| `verify_claim` | `verifier-agent/work-chain/seal_work.py verify-entry` | One sealed entry of the agent work chain, checked live: the evidence digest bound into the sealed program, the chain head against its signature sidecar, and every evidence file of the named claim re-hashed against the seal. An unknown claim id is refused by name. |
| `verify_manifest` | `mini-torrent/merkle.py` (via `manifest_check.py`) | A file against its Ed25519-signed Merkle root manifest: manifest signature + signer, file length and piece count, the root recomputed from the file — and, with `piece_index`, one piece verified from the signed root alone via its Merkle proof. |

All arguments are local filesystem paths (plus `claim_id` /
`piece_index`). Missing files, missing arguments, unknown tools, and
malformed JSON produce clean errors; the server keeps serving.

## Run it

The server itself is Python standard library only (the MCP protocol
layer — `initialize`, `ping`, `tools/list`, `tools/call` as
newline-delimited JSON-RPC 2.0 — is hand-rolled in `server.py`, so
the whole thing can be audited in one read). It finds the wrapped
projects relative to its own location and runs the crypto-carrying
verifiers with the mini-torrent project's venv python:

```sh
python3 server.py        # then speak MCP on stdin/stdout
```

Optional environment overrides: `MCP_VERIFIER_MINI_TORRENT_DIR`,
`MCP_VERIFIER_WORK_CHAIN_DIR`.

### Client configuration (Claude Desktop / Cursor)

Paste `client-config.json` (adjust the path to where this project
lives on your machine):

```json
{
  "mcpServers": {
    "verifier": {
      "command": "python3",
      "args": ["/home/hatch/workspace/projects/mcp-verifier/server.py"]
    }
  }
}
```

## Proof

`proof_client.py` is a small, genuine MCP client: it spawns the
server, performs the real handshake, lists the tools, and runs the
proof cases. `proof-session.log` is the verbatim wire transcript of
the run of Dec 29, 2026 — 15/15 expectations held:

- the **fleet receipt** (the real RackNerd→MacBook MTSP/1 transfer of
  Dec 29) + its manifest + the received file → **PASS** (the
  manifest, file, and both signers' public keys were copied from the
  MacBook for this proof; the receipt itself is the one in
  `mini-torrent/fleet/`);
- the local receipt against a **one-byte-flipped** file → **FAIL**;
- a **forged-key receipt** (built exactly as the mini-torrent test
  suite builds it) → **refused** (signer does not match);
- a real sealed work-chain claim (`writability-009-bench`) → **PASS**;
  an unknown claim id → clean **REFUSED**;
- manifest + per-piece proof → **PASS**; tampered file → **FAIL**;
- fuzzing (unknown tool/method, missing args, nonexistent path,
  malformed JSON) → clean errors, server still answering afterwards.

Re-run it any time: `python3 proof_client.py` (fixtures are already
built; rebuild them with `build_fixtures.py`, run under the
mini-torrent venv python).

## Limits

- **Local stdio only.** No HTTP transport, no network listener, no
  authentication — whoever can run the server can call it. Paths in
  tool arguments are paths on the machine running the server.
- **Same-operator custody** (see the honesty line). These tools
  detect tampering and inconsistency against a seal; they are not an
  independent audit, and a PASS is not a judgement that a claim was
  true, a transfer was wise, or a file is safe to use.
- The wrapped verifiers' own limits apply unchanged: mini-torrent
  receipts are single-file, and the work-chain check re-hashes the
  evidence files at their recorded paths — an evidence file that has
  moved reports MISMATCH/MISSING, by design.
- Fixture keys under `fixtures/` are throwaway identities created
  for the proof (including the attacker's, in `fixtures/forged/`).
  The fleet signers' *public* keys under `fixtures/fleet/` are the
  real ones from the Dec 29 fleet test; their private keys never
  left their machines.
