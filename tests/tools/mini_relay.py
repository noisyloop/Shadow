"""
A minimal NIP-01 Nostr relay for end-to-end testing the Shadow CLI.

It is deliberately strict where a real relay would be, so the test exercises
the CLI honestly:
  * every EVENT is verified (id + BIP340 signature) with the *Python*
    implementation in transport/nostr.py, independent of the Rust one that
    produced it; bad events get ["OK", id, false, "invalid: ..."]
  * replaceable events (kinds 30000-39999) replace by pubkey + kind + d tag
  * REQ supports kinds, authors, #p, #d, since, limit
  * accepted/rejected events are appended to a JSON-lines log for assertions

Usage:  python3 tests/tools/mini_relay.py <port> <logfile>
Prints "READY <port>" on stdout once listening.
"""
import asyncio, json, os, sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from websockets.asyncio.server import serve
from transport.nostr import NostrEvent

EVENTS: list[dict] = []
LOG = None


def log(entry: dict) -> None:
    if LOG:
        with open(LOG, "a") as f:
            f.write(json.dumps(entry) + "\n")


def matches(f: dict, ev: dict) -> bool:
    def tag_ok(name, wanted):
        if not wanted:
            return True
        return any(t and t[0] == name and len(t) > 1 and t[1] in wanted for t in ev["tags"])
    return (
        (not f.get("kinds") or ev["kind"] in f["kinds"])
        and (not f.get("authors") or ev["pubkey"] in f["authors"])
        and tag_ok("p", f.get("#p"))
        and tag_ok("d", f.get("#d"))
        and ev["created_at"] >= f.get("since", 0)
    )


async def handler(ws):
    async for raw in ws:
        try:
            msg = json.loads(raw)
        except Exception:
            await ws.send(json.dumps(["NOTICE", "invalid json"]))
            continue
        if not isinstance(msg, list) or not msg:
            continue

        if msg[0] == "EVENT" and len(msg) >= 2:
            d = msg[1]
            try:
                ev = NostrEvent.from_dict(d)
                ok = ev.verify()
                why = "" if ok else "invalid: bad id or signature"
            except Exception as e:  # malformed event
                ok, why = False, f"invalid: {e}"
            eid = d.get("id", "") if isinstance(d, dict) else ""
            if ok:
                if 30000 <= d["kind"] < 40000:
                    dtag = next((t[1] for t in d["tags"] if t and t[0] == "d" and len(t) > 1), "")
                    EVENTS[:] = [
                        e for e in EVENTS
                        if not (e["kind"] == d["kind"] and e["pubkey"] == d["pubkey"]
                                and next((t[1] for t in e["tags"] if t and t[0] == "d" and len(t) > 1), "") == dtag)
                    ]
                EVENTS.append(d)
            log({"accepted": ok, "kind": d.get("kind"), "id": eid, "reason": why, "content": d.get("content")})
            await ws.send(json.dumps(["OK", eid, ok, why]))

        elif msg[0] == "REQ" and len(msg) >= 3:
            sub = msg[1]
            filters = msg[2:]
            sent = 0
            for ev in sorted(EVENTS, key=lambda e: e["created_at"]):
                if any(matches(f, ev) for f in filters):
                    limit = min((f.get("limit", 10**9) for f in filters), default=10**9)
                    if sent >= limit:
                        break
                    await ws.send(json.dumps(["EVENT", sub, ev]))
                    sent += 1
            await ws.send(json.dumps(["EOSE", sub]))


async def main():
    global LOG
    port = int(sys.argv[1])
    LOG = sys.argv[2] if len(sys.argv) > 2 else None
    async with serve(handler, "127.0.0.1", port):
        print(f"READY {port}", flush=True)
        await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
