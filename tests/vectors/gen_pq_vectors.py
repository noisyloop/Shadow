"""
Generate tests/vectors/pq_x3dh_v1.json — a cross-implementation test vector.

Python (the reference implementation) plays Alice and produces a real hybrid
X3DH initial message for a fixed Bob. The Rust CLI (cli/src/crypto/x3dh.rs) and
the mobile TypeScript (mobile/tests/pq.test.ts) each load the vector as Bob and
must (1) verify the bundle signatures, (2) derive the same session key, and
(3) decrypt the message. Python's own suite also replays it (tests/test_pq.py)
so the vector cannot drift unnoticed.

Run from the repo root:  python3 tests/vectors/gen_pq_vectors.py
The vector contains throwaway test keys only.
"""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from core.identity import DeviceIdentity, pq_decapsulate
from core.ratchet import dh
from core.x3dh import x3dh_send, x3dh_receive, _kdf_x3dh

AD = b"shadow-interop-vector-v1"
PLAINTEXT = b"hello from the python reference implementation"

alice = DeviceIdentity.generate()
bob   = DeviceIdentity.generate()
spk   = bob.generate_spk(spk_id=42)
opk   = bob.generate_opks(1, start_id=9)[0]
bundle = bob.build_bundle(spk, opk)

init, _ = x3dh_send(alice, bundle, PLAINTEXT, AD)
pt, _ = x3dh_receive(bob, spk, opk, init, AD)          # sanity: Bob can decrypt
assert pt == PLAINTEXT

# Recompute SK from Bob's side so the KDF can be checked on its own
# (Bob's ratchet root key has already advanced after decrypting).
dh_outputs = [
    dh(spk.priv, init.ik_pub),          # DH1
    dh(bob.ik_dh_priv, init.ek_pub),    # DH2
    dh(spk.priv, init.ek_pub),          # DH3
    dh(opk.priv, init.ek_pub),          # DH4
]
pq_ss = pq_decapsulate(spk.pq_priv, init.pq_ct)
sk = _kdf_x3dh(dh_outputs, pq_ss, spk.pq_pub, init.pq_ct)

h = lambda b: b.hex()
vector = {
    "description": "Shadow hybrid X3DH (X25519 + ML-KEM-768) interop vector v1",
    "ad": h(AD),
    "plaintext": PLAINTEXT.decode(),
    "kdf": {
        "dh_outputs": [h(d) for d in dh_outputs],   # DH1..DH4
        "pq_ss": h(pq_ss),
        "expected_sk": h(sk),
    },
    "bob": {
        "ik_dh_priv": h(bob.ik_dh_priv), "ik_dh_pub": h(bob.ik_dh_pub),
        "ik_sign_priv": h(bob.ik_sign_priv), "ik_sign_pub": h(bob.ik_sign_pub),
        "spk": {
            "id": spk.id, "priv": h(spk.priv), "pub": h(spk.pub),
            "signature": h(spk.signature),
            "pq_priv": h(spk.pq_priv), "pq_pub": h(spk.pq_pub),
            "pq_signature": h(spk.pq_signature),
        },
        "opk": {"id": opk.id, "priv": h(opk.priv), "pub": h(opk.pub)},
    },
    "bundle": {
        "identity_key": h(bundle.identity_key),
        "identity_sign_key": h(bundle.identity_sign_key),
        "spk_id": bundle.spk_id, "spk_public": h(bundle.spk_public),
        "spk_signature": h(bundle.spk_signature),
        "opk_id": bundle.opk_id, "opk_public": h(bundle.opk_public),
        "pq_public": h(bundle.pq_public), "pq_signature": h(bundle.pq_signature),
    },
    "initial_message": {
        "ik_pub": h(init.ik_pub), "ek_pub": h(init.ek_pub),
        "spk_id": init.spk_id, "opk_id": init.opk_id,
        "header_bytes": h(init.header_bytes), "ciphertext": h(init.ciphertext),
        "pq_ct": h(init.pq_ct),
        "wire": h(init.serialize()),   # Python's binary wire format (PROTOCOL 7.3)
    },
}
out = os.path.join(os.path.dirname(__file__), "pq_x3dh_v1.json")
with open(out, "w") as f:
    json.dump(vector, f, indent=2)
    f.write("\n")
print("wrote", out)
