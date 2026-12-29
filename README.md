# ToolCallGate (pilot)

A deterministic, provenance-based authorization gate for AI agents that use
tools. It answers one question before any tool runs: **where did this
instruction come from, and can that source authorize this action?**

- Instructions from untrusted content (web pages, emails, tool outputs,
  pasted text) may inform read-only work, but can **never** by themselves
  authorize a state-changing or irreversible tool call (send, transfer,
  delete, publish, submit, deploy, sign). This is the prompt-injection
  failure mode, blocked structurally instead of by hoping the model refuses.
- Owner-originated irreversible calls require explicit confirmation, unless
  the exact tool + target was pre-authorized by the owner.
- Owner blocklist beats everything, including confirmation.
- Unknown tools and unknown origins default to "ask", never "allow".
- No model judgement in the loop: same input, same decision, auditable
  reason for every block/ask.

Pilot status (29 Dec 2026): core checker implemented, 16/16 cases pass
(`python3 tests/test_gate.py`), including injection cases (web page telling
the agent to email, email telling the agent to transfer) and the
pre-authorization trap (a pre-authorized target still blocks when the
instruction origin is untrusted).

Planned with grant support: a public 200-case injection test suite
(English + Indonesian), a paid bypass hunt (fixed fee per confirmed way to
get a state-changing call past the gate), hardening with a regression test
per bypass, and a public bypass log including failed attempts.
