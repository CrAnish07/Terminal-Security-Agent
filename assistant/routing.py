"""Map a small set of audit requests to predefined scopes."""

import re

KEYWORDS = {
    "listeners": {"listener", "listeners", "ports", "port"},
    "firewall": {"firewall", "ufw"},
    "ssh": {"ssh", "sshd"},
    "permissions": {"permissions", "permission"},
    "accounts": {"accounts", "account", "users"},
}


def resolve_scope(request: str) -> str | None:
    """Return a scope for an unambiguous request, or None to ask again."""
    words = set(re.findall(r"[a-z0-9]+", request.lower()))
    if not words or re.search(r"[;&|$<>\x60\n\r]", request):
        return None
    allowed = {
        "a", "an", "can", "you", "please", "check", "audit", "audits", "review", "show",
        "list", "inspect", "scan", "run", "my", "the", "local", "system",
        "security", "status", "configuration", "config", "settings", "open",
        "listening", "network", "file", "files", "user", "all", "everything", "full",
    }.union(*KEYWORDS.values())
    if not words <= allowed:
        return None
    matches = [scope for scope, terms in KEYWORDS.items() if words & terms]
    if len(matches) == 1:
        return matches[0]
    if not matches and (
        words & {"all", "everything"} or "full audit" in request.lower()
    ):
        return "all"
    if request.strip().lower() in {"security audit", "run audit", "audit"}:
        return "all"
    return None
