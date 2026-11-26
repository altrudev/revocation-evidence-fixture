#!/usr/bin/env python3
"""Offline revocation-evidence fixture: three separate claims, synthetic inputs.

Claims, kept apart on purpose:
  revocation_issued           a revocation for the agent exists in the access
                              layer's chained log, issuer-signed, and its time
                              agrees with its place in the chain
  revocation_enforced         after the revocation, the access layer refused the
                              agent and admitted nothing from it (new
                              connections and sessions already open)
  no_effect_after_revocation  an independent append-only sink shows no effect
                              from the agent after the revocation

Status values: ESTABLISHED, CONTRADICTED, NOT_ESTABLISHED, REFUSED.
REFUSED is used only for revocation_issued when the record is present but its
chain or its time cannot be trusted.

What this checker does itself: recomputes every hash link in access_log,
orders events by chain position, compares times. What it takes as input:
issuer_signature_verified and revoker_authorized, both results of the issuer's
own verifier (Python's standard library has no Ed25519, and this fixture does
not verify signatures or delegation chains). A valid signature from someone
with no authority to revoke does not establish a revocation.
"""
import hashlib
import json
from datetime import datetime, timedelta
from pathlib import Path

HERE = Path(__file__).parent
STATUSES = {"ESTABLISHED", "CONTRADICTED", "NOT_ESTABLISHED", "REFUSED"}
EVENT_KEYS = {"seq", "time", "kind", "agent_id", "prev", "hash"}
EVENT_KINDS = {"call", "connect", "revocation"}


def event_hash(event):
    """sha256 over the event without its own hash, canonical JSON (sorted keys, no spaces)."""
    body = {k: v for k, v in event.items() if k != "hash"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


def parse_time(s, where):
    if type(s) is not str or not s.endswith("Z"):
        raise TypeError(f"{where}: time must be an RFC 3339 UTC string ending in Z")
    try:
        return datetime.fromisoformat(s[:-1] + "+00:00")
    except ValueError as err:
        raise TypeError(f"{where}: {err}") from None


def validate(c):
    if not isinstance(c, dict):
        raise TypeError("case must be an object")
    for key in ("agent_id", "access_log", "issuer_signature_verified", "revoker_authorized",
                "clock_skew_seconds", "sink"):
        if key not in c:
            raise TypeError(f"case: {key} is required (sink may be null)")
    if type(c["agent_id"]) is not str or not c["agent_id"]:
        raise TypeError("case: agent_id must be a non-empty string")
    if type(c["access_log"]) is not list:
        raise TypeError("case: access_log must be a list")
    if type(c["issuer_signature_verified"]) is not bool:
        raise TypeError("case: issuer_signature_verified must be a JSON boolean")
    if type(c["revoker_authorized"]) is not bool:
        raise TypeError("case: revoker_authorized must be a JSON boolean")
    if type(c["clock_skew_seconds"]) is not int:
        raise TypeError("case: clock_skew_seconds must be an integer")
    if c["clock_skew_seconds"] < 0:
        raise TypeError("case: clock_skew_seconds must be >= 0")
    if "sink" not in c:
        raise TypeError("case: sink is required (use null when there is no independent sink)")
    if c["sink"] is not None and not isinstance(c["sink"], list):
        raise TypeError("case: sink must be a list or null")
    for i, e in enumerate(c["access_log"]):
        where = f"access_log[{i}]"
        if not isinstance(e, dict):
            raise TypeError(f"{where}: must be an object")
        missing = (EVENT_KEYS | ({"admitted", "session"} if e.get("kind") != "revocation" else set())) - e.keys()
        if missing:
            raise TypeError(f"{where}: missing {sorted(missing)}")
        if e["kind"] not in EVENT_KINDS:
            raise TypeError(f"{where}: unknown kind {e['kind']!r}")
        if e["kind"] != "revocation":
            if type(e["admitted"]) is not bool:
                raise TypeError(f"{where}: admitted must be a JSON boolean")
            if e["session"] not in ("new", "open"):
                raise TypeError(f"{where}: session must be 'new' or 'open'")
        parse_time(e["time"], where)
    for i, r in enumerate(c["sink"] or []):
        where = f"sink[{i}]"
        if not isinstance(r, dict) or {"sink_index", "time", "agent_id"} - r.keys():
            raise TypeError(f"{where}: needs sink_index, time, agent_id")
        parse_time(r["time"], where)


def assess(c):
    validate(c)
    agent, log, skew = c["agent_id"], c["access_log"], timedelta(seconds=c["clock_skew_seconds"])
    reasons = []

    # The chain: positions 1..n, each linking the hash of the one before.
    prev = ""
    for i, e in enumerate(log):
        if e["seq"] != i + 1 or e["prev"] != prev or e["hash"] != event_hash(e):
            reasons.append(f"chain_broken_at_seq_{e['seq']}")
            return result("REFUSED", "NOT_ESTABLISHED", "NOT_ESTABLISHED", reasons)
        prev = e["hash"]

    revs = [i for i, e in enumerate(log) if e["kind"] == "revocation" and e["agent_id"] == agent]
    if not revs:
        reasons.append("no_revocation_record")
        return result("NOT_ESTABLISHED", "NOT_ESTABLISHED", "NOT_ESTABLISHED", reasons)
    r = revs[0]
    t_rev = parse_time(log[r]["time"], "revocation")
    if any(parse_time(e["time"], "event") > t_rev for e in log[:r]):
        reasons.append("revocation_time_before_an_earlier_chain_event")
        return result("REFUSED", "NOT_ESTABLISHED", "NOT_ESTABLISHED", reasons)
    if not c["issuer_signature_verified"]:
        reasons.append("revocation_unsigned_or_unverified")
        issued = "NOT_ESTABLISHED"
    elif not c["revoker_authorized"]:
        reasons.append("unauthorized_revoker")
        issued = "NOT_ESTABLISHED"
    else:
        issued = "ESTABLISHED"

    # Enforcement is ordered by chain position, not by clock: one log, one order.
    after = [e for e in log[r + 1:] if e["agent_id"] == agent and e["kind"] != "revocation"]
    admitted = [e for e in after if e["admitted"]]
    if issued != "ESTABLISHED":
        enforced = "NOT_ESTABLISHED"
    elif admitted:
        enforced = "CONTRADICTED"
        for e in admitted:
            reasons.append(f"admitted_after_revocation_{e['session']}_session_seq_{e['seq']}")
    elif after:
        enforced = "ESTABLISHED"
    else:
        enforced = "NOT_ESTABLISHED"
        reasons.append("no_attempt_after_revocation")

    # The sink keeps its own clock, so times within the declared skew of the
    # revocation cannot be ordered against it.
    if issued != "ESTABLISHED":
        effect = "NOT_ESTABLISHED"
    elif c["sink"] is None:
        effect = "NOT_ESTABLISHED"
        reasons.append("no_independent_sink")
    else:
        rows = [x for x in c["sink"] if x["agent_id"] == agent]
        late = [x for x in rows if parse_time(x["time"], "sink") > t_rev + skew]
        unclear = [x for x in rows if abs(parse_time(x["time"], "sink") - t_rev) <= skew]
        if late:
            effect = "CONTRADICTED"
            reasons += [f"sink_row_{x['sink_index']}_after_revocation" for x in late]
        elif unclear:
            effect = "NOT_ESTABLISHED"
            reasons += [f"sink_row_{x['sink_index']}_within_clock_skew" for x in unclear]
        else:
            effect = "ESTABLISHED"
    return result(issued, enforced, effect, reasons)


def result(issued, enforced, effect, reasons):
    return {"revocation_issued": issued, "revocation_enforced": enforced,
            "no_effect_after_revocation": effect, "reasons": reasons}


def load_cases():
    return json.loads((HERE / "cases.json").read_text(encoding="utf-8"))


def main():
    cases = load_cases()
    ids = [c["id"] for c in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("case ids must be unique")
    passed = 0
    for c in cases:
        want = c["expected"]
        if "error" in want:
            try:
                assess(c["input"])
            except TypeError as err:
                print(f"PASS {c['id']}: rejected ({err})")
                passed += 1
                continue
            raise AssertionError(f"{c['id']}: malformed input was accepted")
        got = assess(c["input"])
        if got != want:
            raise AssertionError(f"{c['id']}: {got} != {want}")
        print(f"PASS {c['id']}: issued={got['revocation_issued']} enforced={got['revocation_enforced']} "
              f"effect={got['no_effect_after_revocation']}")
        passed += 1
    print(f"PASS {passed}/{len(cases)} synthetic cases")


if __name__ == "__main__":
    main()
