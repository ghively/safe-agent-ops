"""The policy engine: turns a request into allow, deny or needs-approval.

`decide()` is a pure function. It never runs anything and never touches state,
so every rule in it can be tested on its own and explained to a reviewer.
"""

from __future__ import annotations

import re
import tomllib
import unicodedata
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

TIERS = ["low", "medium", "high", "forbidden"]
DEFAULT_POLICY = Path(__file__).resolve().parent.parent / "policy.toml"
MAX_TEXT = 200          # longest text input an agent may send
MAX_INT = 999_999_999   # largest whole number (either sign) an agent may send


class PolicyError(ValueError):
    """The policy file itself is wrong. Raised at load time, never mid-run."""


class Outcome(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    NEEDS_APPROVAL = "needs_approval"


@dataclass(frozen=True)
class ActionRule:
    name: str
    risk: str
    params: tuple[str, ...]
    description: str = ""
    limits: dict[str, tuple[int, int]] = field(default_factory=dict)
    timeout_seconds: float = 5.0
    reversible: bool = True


@dataclass(frozen=True)
class Role:
    name: str
    actions: frozenset[str]
    environments: frozenset[str]


@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    agent: str
    action: str
    params: dict[str, Any]
    risk: str | None
    reasons: tuple[str, ...]

    @property
    def reason(self) -> str:
        return "; ".join(self.reasons)


@dataclass
class Policy:
    actions: dict[str, ActionRule]
    roles: dict[str, Role]
    agents: dict[str, str]
    environments: dict[str, int]
    approvers: frozenset[str]
    approval_ttl_minutes: int

    @classmethod
    def load(cls, path: str | Path = DEFAULT_POLICY) -> Policy:
        try:
            with open(path, "rb") as fh:
                raw = tomllib.load(fh)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise PolicyError(f"cannot read {path}: {exc}") from exc
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Policy:
        # A typo must never quietly drop a safeguard, so every table accepts only
        # the keys it knows and every value is type-checked.
        _keys("the policy", raw, TOP_KEYS)
        execution = _table(raw, "execution", "the policy")
        _keys("[execution]", execution, {"default_timeout_seconds"})
        default_timeout = _number(execution.get("default_timeout_seconds", 5), "[execution] default_timeout_seconds")

        actions = {}
        for name, spec in _table(raw, "actions", "the policy").items():
            where = f"action {name!r}"
            spec = _as_table(spec, where)
            _keys(where, spec, ACTION_KEYS)
            risk = spec.get("risk")
            if risk not in TIERS:
                raise PolicyError(f"{where}: risk must be one of {TIERS}, got {risk!r}")
            params = _strings(spec.get("params", []), f"{where}: params")
            description = spec.get("description", "")
            if not isinstance(description, str):
                raise PolicyError(f"{where}: description must be text")
            limits = {}
            for key, bounds in _table(spec, "limits", where).items():
                if key not in params:
                    raise PolicyError(f"{where}: limit on unknown param {key!r}")
                if (not isinstance(bounds, list) or len(bounds) != 2
                        or not all(_is_int(b) and abs(b) <= MAX_INT for b in bounds) or bounds[0] > bounds[1]):
                    raise PolicyError(f"{where}: limits.{key} must be [low, high] whole numbers, low <= high")
                limits[key] = (bounds[0], bounds[1])
            reversible = spec.get("reversible", True)
            if not isinstance(reversible, bool):
                raise PolicyError(f"{where}: reversible must be true or false")
            actions[name] = ActionRule(
                name=name, risk=risk, params=tuple(params), description=description, limits=limits,
                timeout_seconds=_number(spec.get("timeout_seconds", default_timeout), f"{where}: timeout_seconds"),
                reversible=reversible,
            )

        environments = {}
        for env, spec in _table(raw, "environments", "the policy").items():
            where = f"environment {env!r}"
            spec = _as_table(spec, where)
            _keys(where, spec, {"raise_risk"})
            if "raise_risk" not in spec:
                raise PolicyError(f"{where}: raise_risk is required")
            steps = spec["raise_risk"]
            # A negative value would let an environment lower risk, and an off-by-one
            # there could turn "medium" into "forbidden" or "high" into "low".
            if not _is_int(steps) or steps < 0:
                raise PolicyError(f"{where}: raise_risk must be a whole number of 0 or more")
            environments[env] = steps

        roles = {}
        for name, spec in _table(raw, "roles", "the policy").items():
            where = f"role {name!r}"
            spec = _as_table(spec, where)
            _keys(where, spec, {"actions", "environments"})
            role = Role(name, frozenset(_strings(spec.get("actions", []), f"{where}: actions")),
                        frozenset(_strings(spec.get("environments", []), f"{where}: environments")))
            for action in role.actions:
                if action not in actions:
                    raise PolicyError(f"{where} grants unknown action {action!r}")
                if actions[action].risk == "forbidden":
                    raise PolicyError(
                        f"{where} grants forbidden action {action!r}; forbidden means no role may have it"
                    )
            for env in role.environments:
                if env not in environments:
                    raise PolicyError(f"{where} names unknown environment {env!r}")
            roles[name] = role

        agents = dict(_table(raw, "agents", "the policy"))
        for agent, role in agents.items():
            if not isinstance(role, str) or role not in roles:
                raise PolicyError(f"agent {agent!r} has unknown role {role!r}")

        approvals = _table(raw, "approvals", "the policy")
        _keys("[approvals]", approvals, {"approvers", "expires_after_minutes"})
        approvers = frozenset(_strings(approvals.get("approvers", []), "[approvals] approvers"))
        clash = approvers & set(agents)
        if clash:
            raise PolicyError(f"agents cannot be approvers: {sorted(clash)}")
        ttl = approvals.get("expires_after_minutes", 60)
        if not _is_int(ttl) or ttl <= 0:
            raise PolicyError("[approvals] expires_after_minutes must be a whole number above 0")

        return cls(
            actions=actions,
            roles=roles,
            agents=agents,
            environments=environments,
            approvers=approvers,
            approval_ttl_minutes=ttl,
        )


TOP_KEYS = {"environments", "actions", "execution", "roles", "agents", "approvals"}
ACTION_KEYS = {"risk", "params", "description", "limits", "timeout_seconds", "reversible"}


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _keys(where: str, table: dict[str, Any], allowed: set[str]) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {', '.join(map(repr, unknown))}; allowed: {sorted(allowed)}")


def _as_table(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PolicyError(f"{where} must be a table")
    return value


def _table(parent: dict[str, Any], key: str, where: str) -> dict[str, Any]:
    return _as_table(parent.get(key, {}), f"{where}: {key!r}")


def _strings(value: Any, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise PolicyError(f"{where} must be a list of names, got {value!r}")
    return value


def _number(value: Any, where: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= 3600:
        raise PolicyError(f"{where} must be a number of seconds above 0 (at most 3600)")
    return float(value)


def _raise(risk: str, steps: int) -> str:
    """Move a change up by `steps`, but never into 'forbidden'. Reads (low) stay low."""
    if risk in ("low", "forbidden"):
        return risk
    return TIERS[min(TIERS.index(risk) + steps, TIERS.index("high"))]


def _label(value: Any) -> str:
    """Something safe to put in the audit trail for a value that may be malformed."""
    return value[:MAX_TEXT] if isinstance(value, str) else f"<{type(value).__name__}>"


def _hidden(text: str) -> bool:
    """True if text holds characters that change how a line is shown: newlines, escapes, direction marks."""
    return any(unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for ch in text)


def request_problem(agent: Any, action: Any, params: Any) -> str | None:
    """Why a request is malformed, or None. Bounds sizes so nothing downstream can choke."""
    if not isinstance(agent, str) or not isinstance(action, str):
        return "agent and action must be text"
    if len(agent) > MAX_TEXT or len(action) > MAX_TEXT:
        return f"agent and action must be at most {MAX_TEXT} characters"
    # An approver reads this text, so it must not be able to draw extra lines or hide any.
    if _hidden(agent) or _hidden(action):
        return "agent and action must not contain control or invisible characters"
    if not isinstance(params, dict):
        return f"inputs must be a set of key=value pairs, got {type(params).__name__}"
    for key, value in params.items():
        if not isinstance(key, str) or len(key) > MAX_TEXT:
            return "input names must be short text"
        if _hidden(key):
            return "input names must not contain control or invisible characters"
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            return f"input {key!r} must be text or a whole number, got {type(value).__name__}"
        if isinstance(value, str) and len(value) > MAX_TEXT:
            return f"input {key!r} is longer than {MAX_TEXT} characters"
        if isinstance(value, str) and _hidden(value):
            return f"input {key!r} must not contain control or invisible characters"
        if isinstance(value, int) and abs(value) > MAX_INT:
            return f"input {key!r} is outside the range -{MAX_INT} to {MAX_INT}"
    return None


def decide(policy: Policy, agent: str, action: str, params: dict[str, Any]) -> Decision:
    """Check one request against the policy. The order of checks is the order a reviewer reads."""

    def deny(reason: str, risk: str | None = None) -> Decision:
        return Decision(Outcome.DENY, agent, action, dict(params), risk, (reason,))

    # Everything here comes from an agent, so check its shape before using it:
    # a malformed request is refused with a reason, never a crash.
    problem = request_problem(agent, action, params)
    if problem:
        return Decision(Outcome.DENY, _label(agent), _label(action), {}, None, (problem,))

    role_name = policy.agents.get(agent)
    if role_name is None:
        return deny(f"unknown agent {agent!r}: only agents listed in the policy can act")

    rule = policy.actions.get(action)
    if rule is None:
        return deny(f"{action!r} is not in the action catalog: agents can only use approved actions")

    if rule.risk == "forbidden":
        return deny(f"{action!r} is forbidden for every agent", risk="forbidden")

    role = policy.roles[role_name]
    if action not in role.actions:
        return deny(f"role {role_name!r} does not allow {action!r}", risk=rule.risk)

    missing = [p for p in rule.params if p not in params]
    extra = [p for p in params if p not in rule.params]
    if missing:
        return deny(f"missing input(s): {', '.join(missing)}", risk=rule.risk)
    if extra:
        return deny(f"unexpected input(s): {', '.join(extra)}", risk=rule.risk)

    env = params.get("env")
    if env not in policy.environments:
        return deny(f"unknown environment {env!r}", risk=rule.risk)
    if env not in role.environments:
        return deny(f"role {role_name!r} may not act in {env!r}", risk=rule.risk)

    for key, (lo, hi) in rule.limits.items():
        raw_value = params[key]
        if isinstance(raw_value, str) and not re.fullmatch(r"-?[0-9]{1,9}", raw_value):
            return deny(f"{key} must be a whole number, got {raw_value!r}", risk=rule.risk)
        value = int(raw_value)
        if not lo <= value <= hi:
            return deny(f"{key}={value} is outside the allowed range {lo}-{hi}", risk=rule.risk)

    risk = _raise(rule.risk, policy.environments[env])
    reasons = [f"role {role_name!r} allows {action!r} in {env!r}"]
    if risk != rule.risk:
        reasons.append(f"risk raised from {rule.risk} to {risk} because the target is {env}")

    if risk == "high":
        reasons.append("high risk: a human must approve before it runs")
        return Decision(Outcome.NEEDS_APPROVAL, agent, action, dict(params), risk, tuple(reasons))
    reasons.append(f"{risk} risk: runs right away")
    return Decision(Outcome.ALLOW, agent, action, dict(params), risk, tuple(reasons))
