#!/usr/bin/env python3
"""manifest_check.py — the verify_manifest helper for the MCP server.

This file contains NO verification logic of its own. It is a thin
orchestration shim, run as a subprocess with the mini-torrent
project's venv python, that calls the better track's own functions
(mini-torrent/merkle.py + keys.py):

  - merkle.verify_manifest        — the manifest's Ed25519 signature
                                    and signer fingerprint;
  - merkle.leaf_hash/merkle_root  — the root recomputed from the file;
  - merkle.merkle_proof +
    merkle.verify_piece_from_root — a per-piece verdict from the
                                    signed root alone.

Usage:
    manifest_check.py MINI_TORRENT_DIR FILE MANIFEST KEY_DIR [PIECE_INDEX]

Prints one JSON object with the individual check results.
"""

import json
import os
import sys


def main() -> int:
    mini_dir, file_path, manifest_path, key_dir = sys.argv[1:5]
    piece_index = int(sys.argv[5]) if len(sys.argv) > 5 else None
    sys.path.insert(0, mini_dir)

    import keys as keymod
    import merkle

    out = {"signature_ok": False, "signer": None,
           "file_length": None, "manifest_length": None,
           "piece_count_ok": False, "root_recomputed": None,
           "root_matches": False, "piece": None, "ok": False}

    manifest = merkle.load_manifest(manifest_path)
    public = keymod.load_public(key_dir)
    out["signer"] = manifest.get("signer")
    out["signature_ok"] = merkle.verify_manifest(manifest, public)
    out["manifest_length"] = manifest.get("length")

    with open(file_path, "rb") as fh:
        data = fh.read()
    out["file_length"] = len(data)
    piece_length = manifest["piece_length"]
    leaves = [merkle.leaf_hash(data[i:i + piece_length])
              for i in range(0, len(data), piece_length)]
    out["piece_count_ok"] = (len(leaves) == manifest["num_pieces"]
                             and len(data) == manifest["length"])
    if leaves:
        out["root_recomputed"] = merkle.merkle_root(leaves).hex()
        out["root_matches"] = out["root_recomputed"] == manifest["root"]

    if piece_index is not None:
        piece = data[piece_index * piece_length:(piece_index + 1) * piece_length]
        proof = merkle.merkle_proof(leaves, piece_index)
        verified = merkle.verify_piece_from_root(
            manifest, public, piece_index, piece, proof)
        out["piece"] = {"index": piece_index,
                        "proof_siblings": len(proof),
                        "verified_from_root": bool(verified)}

    out["ok"] = bool(out["signature_ok"] and out["piece_count_ok"]
                     and out["root_matches"]
                     and (out["piece"] is None
                          or out["piece"]["verified_from_root"]))
    print(json.dumps(out, indent=1, sort_keys=True))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
