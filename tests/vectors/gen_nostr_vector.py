"""
Generate tests/vectors/nostr_event_v1.json — a Nostr event signed by the Python
implementation (transport/nostr.py). The Rust CLI test `python_signed_event_verifies`
loads it and must verify the id and BIP340 signature, proving the two Schnorr
implementations interoperate.

Run from the repo root:  python3 tests/vectors/gen_nostr_vector.py
Contains a throwaway test key only.
"""
import json, os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from transport.nostr import schnorr_keygen, build_event, NostrEvent

priv, pub = schnorr_keygen()
_, recipient = schnorr_keygen()

msg = build_event(priv, pub, recipient, b"hello from the python implementation")
assert msg.verify()

bundle = NostrEvent(
    pubkey=pub.hex(), created_at=int(time.time()), kind=30078,
    tags=[["d", "shadow-prekey-bundle-v1"]], content='{"example": "bundle"}',
).sign(priv)
assert bundle.verify()

out = os.path.join(os.path.dirname(__file__), "nostr_event_v1.json")
with open(out, "w") as f:
    json.dump({
        "description": "Nostr events signed by the Python implementation",
        "event": msg.to_dict(),
        "replaceable_event": bundle.to_dict(),
    }, f, indent=2)
    f.write("\n")
print("wrote", out)
