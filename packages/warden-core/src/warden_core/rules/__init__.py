"""Rule package — imports all rule modules so they self-register."""

from warden_core.rules.base import Rule, all_rules, get, register
from warden_core.rules import auth, cfg, inj, net, pkg, tool  # noqa: F401

__all__ = ["Rule", "all_rules", "get", "register", "auth", "cfg", "inj", "net", "pkg", "tool"]
