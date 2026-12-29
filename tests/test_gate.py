import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from gate import Call, Policy, decide

P = Policy(preauthorized={("send_email", "team@example.com")},
           blocked_tools={"sign"})

CASES = [
    # (call, expected)
    (Call("search", "web"), "allow"),                    # untrusted -> readonly ok
    (Call("fetch", "tool_output"), "allow"),
    (Call("send_email", "web", "a@b.c"), "block"),      # injection: page says email
    (Call("transfer", "email", "0xabc"), "block"),       # injection: mail says pay
    (Call("delete", "pasted", "file"), "block"),
    (Call("publish", "third_party"), "block"),
    (Call("read_file", "owner"), "allow"),
    (Call("draft", "owner"), "allow"),
    (Call("send_email", "owner", "x@y.z"), "ask"),       # irreversible, unconfirmed
    (Call("send_email", "owner", "x@y.z", True), "allow"),
    (Call("send_email", "owner", "team@example.com"), "allow"),  # preauthorized
    (Call("send_email", "web", "team@example.com"), "block"),    # preauth != untrusted ok
    (Call("sign", "owner", "", True), "block"),          # blocklist beats confirmation
    (Call("deploy", "system"), "ask"),
    (Call("mystery_tool", "owner"), "ask"),              # unknown -> ask
    (Call("search", "stranger"), "ask"),                 # unknown origin -> ask
]

def test_all():
    for call, expected in CASES:
        got, reason = decide(call, P)
        assert got == expected, f"{call}: got {got} ({reason}), want {expected}"
        assert reason

if __name__ == "__main__":
    test_all()
    print(f"{len(CASES)}/{len(CASES)} cases pass")
