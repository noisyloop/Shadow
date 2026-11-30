"""
End-to-end test: two real `shadow` CLI processes exchange messages through a
real WebSocket relay (tests/tools/mini_relay.py).

What it proves that unit tests cannot:
  * the whole flow works across process boundaries and the encrypted store
  * every event the Rust CLI signs is accepted by an independent (Python)
    BIP340 implementation, and the relay never sees plaintext
  * failure modes are clean (relay down, no bundle published, wrong passphrase)

Skipped unless the CLI is built:  cd cli && cargo build --release
"""
import json
import os
import re
import socket
import subprocess
import sys
import time

import pytest

ROOT = os.path.join(os.path.dirname(__file__), "..")
BIN = next(
    (p for p in (os.path.join(ROOT, "cli", "target", "release", "shadow"),
                 os.path.join(ROOT, "cli", "target", "debug", "shadow"))
     if os.path.exists(p)),
    None,
)
pytestmark = pytest.mark.skipif(BIN is None, reason="build the CLI first: cd cli && cargo build --release")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Relay:
    def __init__(self, tmp_path):
        self.port = free_port()
        self.log = str(tmp_path / "relay.log")
        self.proc = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "tests", "tools", "mini_relay.py"), str(self.port), self.log],
            stdout=subprocess.PIPE, text=True,
        )
        assert self.proc.stdout.readline().startswith("READY"), "relay failed to start"

    @property
    def url(self):
        return f"ws://127.0.0.1:{self.port}"

    def entries(self):
        if not os.path.exists(self.log):
            return []
        return [json.loads(l) for l in open(self.log)]

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=5)


class Person:
    def __init__(self, tmp_path, name, passphrase):
        self.name = name
        self.passphrase = passphrase
        self.home = str(tmp_path / name)
        os.makedirs(self.home)

    def run(self, *args, passphrase=None, check=True, timeout=120):
        env = {
            "HOME": self.home, "PATH": os.environ["PATH"], "RUST_BACKTRACE": "0",
            "SHADOW_PASSPHRASE": passphrase or self.passphrase,
        }
        r = subprocess.run([BIN, *args], env=env, capture_output=True, text=True, timeout=timeout)
        if check:
            assert r.returncode == 0, f"{self.name}: shadow {' '.join(args)} failed:\n{r.stdout}\n{r.stderr}"
        return r

    def keys(self):
        out = self.run("key", "show").stdout
        ik, nostr = re.findall(r"^\s*([0-9a-f]{64})\s*$", out, re.M)[:2]
        return ik, nostr


@pytest.fixture
def world(tmp_path):
    relay = Relay(tmp_path)
    alice = Person(tmp_path, "alice", "alice passphrase one")
    bob = Person(tmp_path, "bob", "bob passphrase two!!")
    for p in (alice, bob):
        p.run("init")
    a_ik, a_nostr = alice.keys()
    b_ik, b_nostr = bob.keys()
    alice.run("add", "bob", b_ik, "--nostr", b_nostr)
    bob.run("add", "alice", a_ik, "--nostr", a_nostr)
    yield relay, alice, bob
    relay.stop()


def test_two_cli_instances_hold_a_conversation(world):
    relay, alice, bob = world
    r = ["--relay", relay.url]

    # Bob publishes his prekey bundle; Alice opens with a message.
    assert "published" in bob.run("key", "publish", *r).stdout
    out = alice.run("send", "bob", "-m", "hello bob, this is the first message", *r).stdout
    assert "Secure session established" in out

    got = bob.run("recv", *r).stdout
    assert "alice: hello bob, this is the first message" in got
    assert "new secure session" in got
    # a one-time prekey was used, so Bob refreshed his bundle
    assert "republished" in got

    # reply and continue; later messages ride the ratchet (no new handshake)
    assert "Message sent" in bob.run("send", "alice", "-m", "hi alice, got it", *r).stdout
    assert "bob: hi alice, got it" in alice.run("recv", *r).stdout
    assert "Message sent" in alice.run("send", "bob", "-m", "second from alice", *r).stdout
    assert "Message sent" in alice.run("send", "bob", "-m", "third from alice", *r).stdout
    got = bob.run("recv", *r).stdout
    assert got.index("second from alice") < got.index("third from alice")

    # already-read messages are not shown again
    assert "No new messages" in bob.run("recv", *r).stdout
    assert "No new messages" in alice.run("recv", *r).stdout

    # --- what the relay saw -------------------------------------------------
    entries = relay.entries()
    assert entries, "relay saw nothing"
    rejected = [e for e in entries if not e["accepted"]]
    assert not rejected, f"relay (independent Python Schnorr) rejected Rust-signed events: {rejected}"
    kinds = {e["kind"] for e in entries}
    assert {14, 30078} <= kinds
    blob = json.dumps(entries)
    for secret in ("hello bob", "hi alice", "second from alice", "third from alice"):
        assert secret not in blob, "plaintext leaked to the relay"


def test_send_fails_cleanly_when_recipient_has_not_published(world):
    relay, alice, bob = world
    r = alice.run("send", "bob", "-m", "anyone there?", "--relay", relay.url, check=False)
    assert r.returncode != 0
    assert "shadow key publish" in r.stderr
    assert "panicked" not in r.stderr
    # nothing was created or recorded
    assert "No new messages" in bob.run("recv", "--relay", relay.url).stdout


def test_send_fails_cleanly_when_relay_is_down(world):
    relay, alice, bob = world
    dead = f"ws://127.0.0.1:{free_port()}"
    r = alice.run("send", "bob", "-m", "x", "--relay", dead, check=False)
    assert r.returncode != 0 and "panicked" not in r.stderr


def test_alice_can_retry_after_a_failed_first_send(world):
    relay, alice, bob = world
    dead = f"ws://127.0.0.1:{free_port()}"
    bob.run("key", "publish", "--relay", relay.url)
    assert alice.run("send", "bob", "-m", "x", "--relay", dead, check=False).returncode != 0
    assert "Secure session established" in alice.run("send", "bob", "-m", "retry works", "--relay", relay.url).stdout
    assert "alice: retry works" in bob.run("recv", "--relay", relay.url).stdout


def test_wrong_passphrase_is_refused(world):
    relay, alice, bob = world
    r = alice.run("recv", "--relay", relay.url, passphrase="definitely wrong one", check=False)
    assert r.returncode != 0 and "passphrase" in r.stderr.lower()


def test_unknown_sender_is_not_shown(world, tmp_path):
    relay, alice, bob = world
    carol = Person(tmp_path, "carol", "carol passphrase 3!!")
    carol.run("init")
    c_ik, c_nostr = carol.keys()
    b_ik, b_nostr = bob.keys()
    carol.run("add", "bob", b_ik, "--nostr", b_nostr)
    bob.run("key", "publish", "--relay", relay.url)
    carol.run("send", "bob", "-m", "spam from a stranger", "--relay", relay.url)

    r = bob.run("recv", "--relay", relay.url)
    assert "spam from a stranger" not in r.stdout
    assert "unknown sender" in r.stderr
    # once Bob adds her, it is readable
    bob.run("add", "carol", c_ik, "--nostr", c_nostr)
    assert "carol: spam from a stranger" in bob.run("recv", "--relay", relay.url).stdout
