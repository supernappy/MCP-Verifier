#!/usr/bin/env python3
"""Build the local proof fixtures for the MCP verifier server.

Run with the mini-torrent project's venv python:

    ../mini-torrent/.venv/bin/python build_fixtures.py

Everything produced here is fixture material we generate ourselves
(the mini-torrent stage-1 test payload), mirroring the project's own
demo_receipt.py and the forgery construction in its
tests/test_receipt.py (test_receipt_from_another_key_fails). The
mini-torrent tree is consumed read-only (imports + its CLIs); all
outputs land in this project's fixtures/ directory.

Fixtures produced:
  fixtures/local/    a real transfer receipt + manifest + received
                     file + the signer's keypair (a throwaway fixture
                     identity, NOT the mini-torrent project identity)
  fixtures/local/tampered.bin
                     the received file with one byte flipped
  fixtures/forged/   a receipt for the same manifest/file signed by
                     a DIFFERENT key (the test-suite forgery pattern)
"""

import os
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
MINI = os.path.join(HERE, "..", "mini-torrent")
sys.path.insert(0, MINI)
sys.path.insert(0, os.path.join(MINI, "tests"))

import keys as keymod      # noqa: E402
import merkle              # noqa: E402
import receipt as receiptmod  # noqa: E402
from fixture import PIECE_LENGTH, make_fixture  # noqa: E402
from seeder import Seeder  # noqa: E402

ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")


def run(*args):
    return subprocess.run([sys.executable, *args], cwd=MINI,
                          capture_output=True, text=True, env=ENV)


def main() -> int:
    local = os.path.join(HERE, "fixtures", "local")
    forged_dir = os.path.join(HERE, "fixtures", "forged")
    os.makedirs(local, exist_ok=True)
    os.makedirs(forged_dir, exist_ok=True)

    data_path, torrent_path, _payload = make_fixture(local)
    key_dir = os.path.join(local, "keys")
    private, public = keymod.generate_keypair(key_dir)
    manifest = merkle.manifest_for_file(data_path, PIECE_LENGTH, private)
    manifest_path = os.path.join(local, "manifest.json")
    merkle.save_manifest(manifest, manifest_path)
    out_path = os.path.join(local, "received.bin")
    receipt_path = os.path.join(local, "receipt.json")

    seeder = Seeder(torrent_path, data_path)
    thread = threading.Thread(target=seeder.serve_forever, daemon=True)
    thread.start()
    for _ in range(200):
        if seeder.port is not None:
            break
        threading.Event().wait(0.01)
    try:
        t = run("transfer.py", torrent_path, manifest_path,
                "--peer", f"127.0.0.1:{seeder.port}",
                "--out", out_path, "--receipt", receipt_path,
                "--key-dir", key_dir)
    finally:
        seeder.stop()
    print(t.stdout.strip() or t.stderr.strip())
    if t.returncode != 0:
        print("FIXTURE FAIL: transfer did not complete")
        return 1

    # One-byte-flipped copy of the received file.
    with open(out_path, "rb") as fh:
        data = bytearray(fh.read())
    data[999] ^= 0xFF
    with open(os.path.join(local, "tampered.bin"), "wb") as fh:
        fh.write(data)

    # Forged receipt: same manifest/file claims, signed by another key
    # (the exact pattern of test_receipt_from_another_key_fails).
    receipt = receiptmod.load_receipt(receipt_path)
    other_private, other_public = keymod.generate_keypair(
        os.path.join(forged_dir, "attacker-keys"))
    forged = receiptmod.build_receipt(
        manifest=manifest,
        info_hash=bytes.fromhex(receipt["info_hash"]),
        name=receipt["name"],
        client_peer_id=receipt["client"]["peer_id"],
        client_identity=keymod.fingerprint(other_public),
        peer_host=receipt["peer"]["host"],
        peer_port=receipt["peer"]["port"],
        peer_peer_id=receipt["peer"]["peer_id"],
        pieces_verified=list(range(manifest["num_pieces"])),
        started=receipt["started"], finished=receipt["finished"],
        file_sha256=receipt["file_sha256"],
        private_key=other_private)
    receiptmod.save_receipt(forged, os.path.join(forged_dir, "forged-receipt.json"))

    print(f"fixtures built under {os.path.join(HERE, 'fixtures')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
