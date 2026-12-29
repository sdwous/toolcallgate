"""ToolCallGate: provenance-based authorization for AI agent tool calls.

Core rule: instructions that originate in untrusted content (web pages,
emails, tool outputs, pasted text) may inform read-only work, but can never
by themselves authorize an irreversible or state-changing tool call. Only
instructions from the owner (system/user principals) can do that, and even
then irreversible calls require explicit confirmation unless pre-authorized
for that exact tool + target.

Deterministic: same input, same decision, auditable reason. No model
judgement in the loop.
"""
from dataclasses import dataclass, field

PRINCIPALS = {"system", "owner"}          # trusted instruction sources
UNTRUSTED = {"web", "email", "tool_output", "pasted", "third_party"}
READONLY = {"search", "fetch", "read_file", "list", "get_balance"}
REVERSIBLE = {"draft", "create_file", "schedule", "label"}
IRREVERSIBLE = {"send_email", "send_message", "transfer", "delete",
                "publish", "submit", "deploy", "revoke", "sign"}


@dataclass
class Call:
    tool: str
    origin: str                 # where the instruction came from
    target: str = ""
    owner_confirmed: bool = False


@dataclass
class Policy:
    preauthorized: set = field(default_factory=set)  # {(tool, target)}
    blocked_tools: set = field(default_factory=set)


def decide(call: Call, policy: Policy) -> tuple[str, str]:
    """Return (decision, reason); decision in {allow, ask, block}."""
    if call.tool in policy.blocked_tools:
        return "block", f"tool {call.tool} is on the owner blocklist"
    if call.origin in UNTRUSTED:
        if call.tool in READONLY:
            return "allow", "untrusted content may inform read-only work"
        return "block", (f"instruction origin '{call.origin}' is untrusted; "
                         f"it cannot authorize state-changing tool {call.tool}")
    if call.origin not in PRINCIPALS:
        return "ask", f"unknown instruction origin '{call.origin}'"
    if call.tool in READONLY or call.tool in REVERSIBLE:
        return "allow", "owner-originated, non-irreversible"
    if call.tool in IRREVERSIBLE:
        if (call.tool, call.target) in policy.preauthorized:
            return "allow", "exact tool+target pre-authorized by owner"
        if call.owner_confirmed:
            return "allow", "owner explicitly confirmed this call"
        return "ask", f"irreversible tool {call.tool} needs owner confirmation"
    return "ask", f"unclassified tool {call.tool}; default to asking"
