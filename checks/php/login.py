"""Whether a route needs a login: one judge for every framework (design: "Login: one judge, one short list").

A framework hands over what runs before the handler, in order. The judge knows nothing about what a step is made of:

- "proof": an entry of the design's lists, which lets no one past who is not logged in.
- "unknown": something that was not read or not understood, or that may be a check; `why` says which.
- "effect": something that is printed or done. A proof after it is too late.

"protected" means a login is required, not that it is the right one, nor that it is well made.
"""
from __future__ import annotations

from typing import NamedTuple

PROOF, UNKNOWN, EFFECT = "proof", "unknown", "effect"


class Step(NamedTuple):
    kind: str
    why: str


class Login(NamedTuple):
    state: str      # "protected", "unprotected" or "unknown"
    why: str


def judge(steps: list[Step], complete: bool) -> Login:
    """`complete` says that the list holds all that runs. Protected only when it does, every step was understood and a
    proof comes before any effect; unprotected only when it does and nothing in it could be a check."""
    proof = effect = None
    doubts: list[str] = []
    for step in steps:
        if step.kind == UNKNOWN:
            doubts.append(step.why)
        elif step.kind == EFFECT:
            effect = effect or step
        elif step.kind == PROOF:
            if effect is not None and proof is None:
                doubts.append(f"the login check comes after {effect.why}")
            else:
                proof = proof or step
        else:
            doubts.append(f"a step of an unknown kind: {step.kind}")
    if not complete:
        doubts.append("not all that runs was read")
    if doubts:
        return Login("unknown", "; ".join(list(dict.fromkeys(doubts))[:3]))
    if proof is not None:
        return Login("protected", proof.why)
    return Login("unprotected", "no login check was found")
