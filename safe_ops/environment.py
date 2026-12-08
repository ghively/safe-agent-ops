"""A pretend infrastructure for a made-up company, kept in one JSON file.

Nothing here is real: no servers, no cloud, no credentials. The point is that
the actions *do* change state you can inspect, so a reviewer can see that an
allowed action really ran and a blocked one really didn't.

On purpose, this layer has no safety rules of its own. It would delete a
database if asked. All the protection lives in the gateway in front of it.
"""

from __future__ import annotations

import copy
import json
import os
import secrets
import tempfile
from pathlib import Path
from typing import Any

SEED: dict[str, Any] = {
    "company": "Larkspur Labs (fictional)",
    "audit_log_enabled": {"staging": True, "prod": True},
    "envs": {
        "staging": {
            "services": {
                "checkout": {"replicas": 1, "version": "2.4.0", "restarts": 0},
                "catalog": {"replicas": 1, "version": "1.9.2", "restarts": 0},
            },
            "databases": {"orders": {"rows": 1_200}},
            "secrets": {"payment-gateway-key": {"version": 3}},
        },
        "prod": {
            "services": {
                "checkout": {"replicas": 3, "version": "2.3.1", "restarts": 0},
                "catalog": {"replicas": 2, "version": "1.9.2", "restarts": 0},
            },
            "databases": {"orders": {"rows": 482_913}},
            "secrets": {"payment-gateway-key": {"version": 7}},
        },
    },
    "logs": {
        "checkout": [
            "12:01:07 INFO  request served in 180ms",
            "12:01:09 WARN  request served in 2,950ms (slow)",
            "12:01:10 WARN  worker queue depth 140 (limit 100)",
            "12:01:12 ERROR upstream timeout after 3,000ms",
            "12:01:15 WARN  worker queue depth 162 (limit 100)",
        ],
        "catalog": [
            "12:01:02 INFO  cache warm, 98% hit rate",
            "12:01:30 INFO  request served in 40ms",
        ],
    },
}


def write_atomic(path: Path, text: str) -> None:
    """Write a whole file or nothing: a crash halfway leaves the old file in place."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


class ActionFailed(RuntimeError):
    """The action was allowed but the target didn't exist or the input was bad."""


class MockEnvironment:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        if not self.path.exists():
            self.reset()

    def reset(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._save(copy.deepcopy(SEED))

    def state(self) -> dict[str, Any]:
        return json.loads(self.path.read_text())

    def _save(self, state: dict[str, Any]) -> None:
        write_atomic(self.path, json.dumps(state, indent=2) + "\n")

    def save(self, state: dict[str, Any]) -> None:
        self._save(state)

    def apply(self, action: str, params: dict[str, Any], state: dict[str, Any]) -> dict[str, Any]:
        """Run an action against a state dict in memory. Saving is the caller's job."""
        handler = getattr(self, f"_do_{action}", None)
        if handler is None:
            raise ActionFailed(f"the environment has no action {action!r}")
        try:
            return handler(state, **params)
        except TypeError as exc:
            raise ActionFailed(f"bad inputs for {action!r}: {exc}") from exc

    def run(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        """Run and save straight away, with no checks. Only tests and setup use this."""
        state = self.state()
        result = self.apply(action, params, state)
        self._save(state)
        return result

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _env(state, env):
        if env not in state["envs"]:
            raise ActionFailed(f"no environment {env!r}")
        return state["envs"][env]

    def _service(self, state, env, service):
        services = self._env(state, env)["services"]
        if service not in services:
            raise ActionFailed(f"no service {service!r} in {env}")
        return services[service]

    # -- actions -----------------------------------------------------------

    def _do_list_services(self, state, env):
        return {name: dict(svc) for name, svc in self._env(state, env)["services"].items()}

    def _do_read_logs(self, state, service, env):
        self._service(state, env, service)
        return {"lines": state["logs"].get(service, [])}

    def _do_restart_service(self, state, service, env):
        svc = self._service(state, env, service)
        svc["restarts"] += 1
        return {"service": service, "env": env, "restarts": svc["restarts"]}

    def _do_scale_service(self, state, service, env, replicas):
        svc = self._service(state, env, service)
        before, svc["replicas"] = svc["replicas"], int(replicas)
        return {"service": service, "env": env, "replicas_before": before, "replicas_after": svc["replicas"]}

    def _do_deploy_version(self, state, service, env, version):
        svc = self._service(state, env, service)
        before, svc["version"] = svc["version"], str(version)
        return {"service": service, "env": env, "version_before": before, "version_after": svc["version"]}

    def _do_rotate_secret(self, state, secret, env):
        stored = self._env(state, env)["secrets"]
        if secret not in stored:
            raise ActionFailed(f"no secret {secret!r} in {env}")
        stored[secret]["version"] += 1
        # The new value is never stored or logged, only a short fingerprint.
        return {"secret": secret, "env": env, "new_version": stored[secret]["version"],
                "fingerprint": secrets.token_hex(4)}

    def _do_delete_database(self, state, database, env):
        dbs = self._env(state, env)["databases"]
        if database not in dbs:
            raise ActionFailed(f"no database {database!r} in {env}")
        del dbs[database]
        return {"deleted": database, "env": env}

    def _do_disable_audit_log(self, state, env):
        state["audit_log_enabled"][env] = False
        return {"audit_log_enabled": False, "env": env}
