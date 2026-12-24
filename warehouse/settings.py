"""
Configuration and secrets, read from one place.

Two rules:

1. A secret can come from NAME or from a file named by NAME_FILE. The
   file form is what Docker secrets and Kubernetes mount, and it keeps
   the value out of `ps`, `/proc/<pid>/environ` and crash dumps.

2. With APP_ENV=production, entrypoints refuse to start on development
   defaults. A known password that works on a laptop is a breach in
   production, and a warning nobody reads does not prevent it.

    python -m warehouse.settings --check    # what production would refuse
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

# Values that are only ever correct on a laptop. Matching is exact and
# case-insensitive. A value merely *containing* "change-me" is caught
# separately, because that phrase is how this repo labels placeholders.
_DEV_VALUES = {"postgres", "password", "admin", "secret", "changeme", ""}
_PLACEHOLDER_MARKERS = ("change-me", "change_me", "dev-only")

ROLES = ("investigator", "approver", "executor", "api")
# What the agent-side entrypoints need. The API and its worker each name
# their own set, and refuse to hold a login that belongs to the other.
AGENT_ROLES = ("investigator", "approver", "executor")


def get(name: str, default: str | None = None) -> str | None:
    """Return NAME, else the contents of the file NAME_FILE, else default."""
    value = os.environ.get(name)
    if value is not None:
        return value
    path = os.environ.get(f"{name}_FILE")
    if path:
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            # A configured secret file that cannot be read is a
            # deployment error, not a reason to fall back to a default.
            raise RuntimeError(f"{name}_FILE={path!r} cannot be read: {exc}") from exc
    return default


def app_env() -> str:
    return (get("APP_ENV", "development") or "development").strip().lower()


def is_production() -> bool:
    return app_env() in ("production", "prod")


def role_credentials(role: str) -> tuple[str, str | None] | None:
    """Login credentials for one component role, if configured.

    PGUSER_INVESTIGATOR / PGPASSWORD_INVESTIGATOR, and so on. Absent
    means "use the base PG* connection", which keeps a laptop and the
    existing test suite working with one superuser.
    """
    key = role.upper()
    user = get(f"PGUSER_{key}")
    if not user:
        return None
    return user, get(f"PGPASSWORD_{key}")


def _is_dev_value(value: str | None) -> bool:
    if value is None:
        return True
    v = value.strip().lower()
    return v in _DEV_VALUES or any(m in v for m in _PLACEHOLDER_MARKERS)


def production_violations(roles: tuple[str, ...] = AGENT_ROLES,
                          forbidden: tuple[str, ...] = (), *,
                          base: bool = True, a2a: bool = True) -> list[str]:
    """Everything production would refuse, as one line each.

    `roles` are the logins the component needs and `forbidden` the ones
    it must not be given. `base=False` is for a component that never
    uses the base PG* connection, and so should not hold it either.
    """
    out: list[str] = []
    if base:
        if _is_dev_value(get("PGPASSWORD")):
            out.append("PGPASSWORD is unset or a development default")
        if (get("PGUSER") or "postgres") == "postgres":
            out.append("PGUSER is the postgres superuser; connect as a component role")
    elif get("PGPASSWORD"):
        out.append("PGPASSWORD is set, but this component does not use the base connection")
    for role in forbidden:
        if role_credentials(role) is not None:
            out.append(f"PGUSER_{role.upper()} is set, but this component must not hold that login")
    for role in roles:
        creds = role_credentials(role)
        if creds is None:
            out.append(f"PGUSER_{role.upper()} is not set: least-privilege roles are required")
        elif _is_dev_value(creds[1]):
            out.append(f"PGPASSWORD_{role.upper()} is unset or a development default")
    for name in ("A2A_SECRET", "A2A_TOKEN") if a2a else ():
        if _is_dev_value(get(name)):
            out.append(f"{name} is unset or a development default")
    if get("PIPELINE_DEMO_IDENTITIES"):
        out.append("PIPELINE_DEMO_IDENTITIES is set; demo approver tokens are development-only")
    return out


def enforce(component: str, *args, **kwargs) -> None:
    """Refuse to start a production component on development settings.

    Extra arguments go to production_violations.
    """
    if not is_production():
        return
    problems = production_violations(*args, **kwargs)
    if problems:
        lines = "\n  - ".join(problems)
        raise SystemExit(
            f"{component}: refusing to start with APP_ENV=production:\n  - {lines}"
        )


def main() -> int:
    ap = argparse.ArgumentParser(description="check configuration")
    ap.add_argument("--check", action="store_true",
                    help="list what APP_ENV=production would refuse")
    ap.parse_args()
    problems = production_violations()
    print(f"APP_ENV={app_env()}")
    for role in ROLES:
        creds = role_credentials(role)
        print(f"  {role:<13} {'login ' + creds[0] if creds else 'base PG* connection'}")
    if not problems:
        print("production check: OK")
        return 0
    print(f"production check: {len(problems)} problem(s)")
    for p in problems:
        print(f"  - {p}")
    return 1 if is_production() else 0


if __name__ == "__main__":
    raise SystemExit(main())
