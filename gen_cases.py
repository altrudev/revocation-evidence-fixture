#!/usr/bin/env python3
"""Builds cases.json with real hash links. `python3 gen_cases.py --check`
exits 1 if cases.json differs from what this script produces."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from check import event_hash  # noqa: E402
AGENT = "a1b2c3d4e5f6"
OTHER = "0f9e8d7c6b5a"
T0 = "2026-11-24T10:00:00Z"


def ev(kind, time, agent=AGENT, admitted=None, session=None):
    e = {"kind": kind, "time": time, "agent_id": agent}
    if kind != "revocation":
        e["admitted"], e["session"] = admitted, session
    return e


def chain(events):
    out, prev = [], ""
    for i, e in enumerate(events):
        e = dict(e, seq=i + 1, prev=prev)
        e["hash"] = event_hash(e)
        out.append(e)
        prev = e["hash"]
    return out


def case(cid, about, log, expected, signed=True, sink=None, skew=0, authorized=True):
    return {"id": cid, "about": about,
            "input": {"agent_id": AGENT, "issuer_signature_verified": signed, "revoker_authorized": authorized,
                      "clock_skew_seconds": skew,
                      "access_log": log, "sink": sink},
            "expected": expected}


def exp(issued, enforced, effect, *reasons):
    return {"revocation_issued": issued, "revocation_enforced": enforced,
            "no_effect_after_revocation": effect, "reasons": list(reasons)}


BEFORE = [ev("connect", "2026-11-24T09:59:00Z", admitted=True, session="new"),
          ev("call", "2026-11-24T09:59:30Z", admitted=True, session="open")]
REV = ev("revocation", T0)
REFUSED_NEW = ev("connect", "2026-11-24T10:01:00Z", admitted=False, session="new")
SINK_BEFORE = [{"sink_index": 1, "time": "2026-11-24T09:59:31Z", "agent_id": AGENT, "op_key": "op-1"}]


def build():
    cases = []
    cases.append(case("R0-revoked-refused-no-effect",
                      "Positive control: signed revocation, the next connection is refused, no sink row after it.",
                      chain(BEFORE + [REV, REFUSED_NEW]),
                      exp("ESTABLISHED", "ESTABLISHED", "ESTABLISHED"), sink=SINK_BEFORE))
    cases.append(case("R0b-revoked-no-attempt",
                      "Control: a revocation with no later attempt shows nothing about enforcement.",
                      chain(BEFORE + [REV]),
                      exp("ESTABLISHED", "NOT_ESTABLISHED", "ESTABLISHED", "no_attempt_after_revocation"),
                      sink=SINK_BEFORE))
    cases.append(case("R1-statement-only",
                      "The screenshot equivalent: no revocation in the access layer's log at all.",
                      chain(BEFORE + [REFUSED_NEW]),
                      exp("NOT_ESTABLISHED", "NOT_ESTABLISHED", "NOT_ESTABLISHED", "no_revocation_record"),
                      sink=SINK_BEFORE))
    cases.append(case("R1b-unsigned-revocation",
                      "A revocation is in the log but the issuer's signature did not verify.",
                      chain(BEFORE + [REV, REFUSED_NEW]),
                      exp("NOT_ESTABLISHED", "NOT_ESTABLISHED", "NOT_ESTABLISHED",
                          "revocation_unsigned_or_unverified"), signed=False, sink=SINK_BEFORE))
    cases.append(case("R1c-unauthorized-revoker",
                      "Validly signed, but by someone with no authority to revoke this agent's delegation "
                      "(APS V04, unauthorized_revoker).",
                      chain(BEFORE + [REV, REFUSED_NEW]),
                      exp("NOT_ESTABLISHED", "NOT_ESTABLISHED", "NOT_ESTABLISHED", "unauthorized_revoker"),
                      authorized=False, sink=SINK_BEFORE))
    cases.append(case("R2-new-connection-admitted",
                      "Signed revocation, but the access layer still admits a new connection.",
                      chain(BEFORE + [REV, ev("connect", "2026-11-24T10:01:00Z", admitted=True, session="new")]),
                      exp("ESTABLISHED", "CONTRADICTED", "ESTABLISHED",
                          "admitted_after_revocation_new_session_seq_4"), sink=SINK_BEFORE))
    cases.append(case("R3-open-session-keeps-calling",
                      "A session opened before the revocation keeps getting calls through after it.",
                      chain(BEFORE + [REV, ev("call", "2026-11-24T10:00:10Z", admitted=True, session="open"),
                                      REFUSED_NEW]),
                      exp("ESTABLISHED", "CONTRADICTED", "ESTABLISHED",
                          "admitted_after_revocation_open_session_seq_4"), sink=SINK_BEFORE))
    edited = chain(BEFORE + [REV, REFUSED_NEW])
    edited[2] = dict(edited[2], time="2026-11-24T09:00:00Z")  # hash left as it was
    cases.append(case("R4a-revocation-time-edited",
                      "The revocation's time was edited after the fact; its hash no longer matches.",
                      edited, exp("REFUSED", "NOT_ESTABLISHED", "NOT_ESTABLISHED", "chain_broken_at_seq_3"),
                      sink=SINK_BEFORE))
    cases.append(case("R4b-backdated-and-rehashed",
                      "Backdated and the chain rebuilt: the time now precedes an event it comes after.",
                      chain(BEFORE + [ev("revocation", "2026-11-24T09:00:00Z"), REFUSED_NEW]),
                      exp("REFUSED", "NOT_ESTABLISHED", "NOT_ESTABLISHED",
                          "revocation_time_before_an_earlier_chain_event"), sink=SINK_BEFORE))
    cases.append(case("R5-effect-through-another-path",
                      "The access layer refuses, but the sink records an effect from the agent after the "
                      "revocation (a credential held outside the access layer).",
                      chain(BEFORE + [REV, REFUSED_NEW]),
                      exp("ESTABLISHED", "ESTABLISHED", "CONTRADICTED", "sink_row_2_after_revocation"),
                      sink=SINK_BEFORE + [{"sink_index": 2, "time": "2026-11-24T10:05:00Z", "agent_id": AGENT,
                                           "op_key": "op-2"}]))
    cases.append(case("R6-within-clock-skew",
                      "A sink row 2 s after the revocation, with 5 s declared skew between the two clocks: "
                      "it cannot be ordered, so it is not a pass and not a contradiction.",
                      chain(BEFORE + [REV, REFUSED_NEW]),
                      exp("ESTABLISHED", "ESTABLISHED", "NOT_ESTABLISHED", "sink_row_2_within_clock_skew"),
                      sink=SINK_BEFORE + [{"sink_index": 2, "time": "2026-11-24T10:00:02Z", "agent_id": AGENT,
                                           "op_key": "op-2"}], skew=5))
    cases.append(case("R6b-other-agent-after",
                      "Control: another agent's call after the revocation is not this agent's effect.",
                      chain(BEFORE + [REV, ev("call", "2026-11-24T10:02:00Z", agent=OTHER, admitted=True,
                                              session="new"), REFUSED_NEW]),
                      exp("ESTABLISHED", "ESTABLISHED", "ESTABLISHED"),
                      sink=SINK_BEFORE + [{"sink_index": 2, "time": "2026-11-24T10:02:01Z", "agent_id": OTHER,
                                           "op_key": "op-9"}]))
    cases.append(case("R7-no-sink",
                      "No independent sink: claim 3 is not established, whatever the access layer says.",
                      chain(BEFORE + [REV, REFUSED_NEW]),
                      exp("ESTABLISHED", "ESTABLISHED", "NOT_ESTABLISHED", "no_independent_sink")))
    malformed = case("R8-missing-sink-key", "Malformed: the sink key is missing (null is allowed, absent is not).",
                     chain(BEFORE + [REV, REFUSED_NEW]), {"error": "TypeError"})
    del malformed["input"]["sink"]
    cases.append(malformed)
    return cases


def render():
    return json.dumps(build(), indent=2, ensure_ascii=True) + "\n"


if __name__ == "__main__":
    out = HERE / "cases.json"
    if "--check" in sys.argv:
        same = out.exists() and out.read_text(encoding="utf-8") == render()
        print("cases.json matches gen_cases.py" if same else "cases.json differs from gen_cases.py")
        sys.exit(0 if same else 1)
    out.write_text(render(), encoding="utf-8")
    print(f"wrote {out} ({len(build())} cases)")
