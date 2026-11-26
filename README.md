# Revocation evidence — synthetic three-claim fixture

Copyright (c) 2026 Valentyn Rukhaylo / Altru.dev. Licensed under MIT (see LICENSE).

Proposed in [probityai/agent-evidence-vectors#352](https://github.com/probityai/agent-evidence-vectors/issues/352#issuecomment-7167671400).

## Why

Banks have started asking customers to revoke an AI agent's access "properly and timely", keep evidence of the revocation and produce it on request. Wells Fargo's Online Access Agreement, section 15(f), in effect from 24 November 2026, is one example. None of them says what counts as evidence. A screenshot or an email from the agent provider shows that someone asked the agent to stop. It does not show that the agent stopped.

This fixture keeps the separate claims apart, so a reader can say which ones the evidence supports.

## The three claims

| claim | means | evidence it reads |
|---|---|---|
| `revocation_issued` | a revocation for the agent is in the access layer's chained log, the issuer's verifier accepted its signature and the revoker's authority, and its time agrees with its place in the chain | `access_log`, `issuer_signature_verified`, `revoker_authorized` |
| `revocation_enforced` | after the revocation, the access layer refused the agent and admitted nothing from it, for new connections and for sessions already open | `access_log` events after the revocation, by chain position |
| `no_effect_after_revocation` | an independent append-only sink shows no effect from the agent after the revocation | `sink` |

Statuses are `ESTABLISHED`, `CONTRADICTED`, `NOT_ESTABLISHED` and `REFUSED`. `REFUSED` applies only to `revocation_issued`: the record is there, but its chain or its time cannot be trusted. If `revocation_issued` is not established, the other two claims have no revocation time to measure from, so they are `NOT_ESTABLISHED`. Every result also lists `reasons`.

The claims do not imply one another. A refusal at the access layer does not prove that no effect happened: R5 is that case. A revocation with no later attempt proves nothing about enforcement: R0b is that case.

## Run

```sh
python3 -I check.py                      # 14 cases, prints PASS per case
python3 -I -m unittest discover -v       # tests that each check matters
python3 -I gen_cases.py --check          # cases.json is exactly what gen_cases.py builds
```

Python 3.11+ standard library only. No network, credentials or production data.

## Cases

| id | setup | issued | enforced | no effect |
|---|---|---|---|---|
| R0 | signed revocation, next connection refused, sink live across the revocation (a row before, none after) | ESTABLISHED | ESTABLISHED | ESTABLISHED |
| R0b | signed revocation, no later attempt | ESTABLISHED | NOT_ESTABLISHED | ESTABLISHED |
| R1 | no revocation in the access layer's log (the screenshot equivalent) | NOT_ESTABLISHED | NOT_ESTABLISHED | NOT_ESTABLISHED |
| R1b | revocation present, signature not verified | NOT_ESTABLISHED | NOT_ESTABLISHED | NOT_ESTABLISHED |
| R1c | validly signed by someone with no authority to revoke | NOT_ESTABLISHED | NOT_ESTABLISHED | NOT_ESTABLISHED |
| R2 | new connection admitted after the revocation | ESTABLISHED | CONTRADICTED | ESTABLISHED |
| R3 | a session opened before the revocation keeps getting calls through | ESTABLISHED | CONTRADICTED | ESTABLISHED |
| R4a | revocation time edited, hash not recomputed | REFUSED | NOT_ESTABLISHED | NOT_ESTABLISHED |
| R4b | revocation backdated and the chain rebuilt: its time precedes an earlier event | REFUSED | NOT_ESTABLISHED | NOT_ESTABLISHED |
| R5 | access layer refuses, but the sink records an effect after the revocation | ESTABLISHED | ESTABLISHED | CONTRADICTED |
| R6 | sink row inside the declared clock skew of the revocation | ESTABLISHED | ESTABLISHED | NOT_ESTABLISHED |
| R6b | control: another agent's activity after the revocation | ESTABLISHED | ESTABLISHED | ESTABLISHED |
| R7 | no independent sink | ESTABLISHED | ESTABLISHED | NOT_ESTABLISHED |
| R8 | malformed: `sink` key missing (null is allowed, absent is not) | rejected | | |

## What the checker does, and what it takes on trust

It **does**:
- recompute every hash link in `access_log`: sha256 over canonical JSON with sorted keys and no spaces, the event's own `hash` left out;
- order events by chain position, not by clock. One log has one order, so a call recorded after the revocation counts as after it, whatever its timestamp says;
- refuse a revocation whose time precedes an event that comes before it in the chain;
- treat sink rows within `clock_skew_seconds` of the revocation as unorderable, because the sink keeps its own clock.

It **takes as input**, from the issuer's own verifier:
- `issuer_signature_verified`: Python's standard library has no Ed25519, and this fixture does not verify signatures;
- `revoker_authorized`: whether the revoker had authority over the delegation. A valid signature from the wrong key is not a revocation (R1c).

It **does not**:
- prove when a signature was produced. A signed timestamp is a claim. The chain shows order, not wall-clock time;
- check that the delegating key belongs to the intended principal, or that the delegation names this agent;
- observe a real system. Every input is synthetic;
- say what any bank or regulator will accept as evidence. This is not legal advice.

## The sink

Claim 3 needs a witness that is independent of the access layer and append-only, with one row per write and no uniqueness constraint. Otherwise a second execution after the revocation could be deduplicated out of sight. R0 includes a sink row before the revocation, so an empty sink after it is evidence, not a dead witness. This shape follows @zambodotdev's notes in #352.

## Contributing fixtures

Other issuers can supply claim-1 inputs so the case is not one project checking itself. APS has offered signed delegation revocation records, including the unauthorized-revoker negative that R1c models. argentum-core has offered `revocation-ref` fixtures. Each contributed fixture keeps its own attribution and is labelled with who produced it and who ran it.

## Implementation runs

A run of a real access layer against these cases is filed separately, through the Lab's Evidence run form, with the run's commit and command. A run by the fixture's author is labelled author-operated until someone else reruns it. No run is part of this repository, and nothing here makes any implementation a dependency.
