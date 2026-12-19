"""
Manage API users. Admin only: it uses the base PG* connection.

    python -m api.users --create priya --name "Priya Raman" --role operator --approver priya.raman
    python -m api.users --create sam --name "Sam Lee"          # a viewer
    python -m api.users --set-password priya                   # also ends their sessions
    python -m api.users --deactivate priya
    python -m api.users --list

The password is read from API_USER_PASSWORD (or API_USER_PASSWORD_FILE)
or prompted for, never taken as an argument.

This is a CLI and not an endpoint on purpose. Linking a user to an
approver grants approval authority, so nothing reachable over HTTP can
do it, not even a compromised API process.
"""

from __future__ import annotations

import argparse
import getpass

import psycopg

from api import passwords
from ops.approve import _interactive
from warehouse import db, settings


def create(username: str, display_name: str, password: str, role: str = "viewer",
           approver: str | None = None) -> None:
    passwords.check_strength(password)
    salt = passwords.new_salt()
    db.execute("INSERT INTO app.users (username, display_name, role, approver_username, "
               "salt, verifier) VALUES (%s,%s,%s,%s,%s,%s)",
               (username, display_name, role, approver, salt,
                passwords.verifier(password, salt)))


def _end_sessions(username: str) -> None:
    db.execute("UPDATE app.sessions SET revoked_at=now() "
               "WHERE username=%s AND revoked_at IS NULL", (username,))


def set_password(username: str, password: str) -> bool:
    passwords.check_strength(password)
    salt = passwords.new_salt()
    found = db.execute(
        "UPDATE app.users SET salt=%s, verifier=%s, failed_logins=0, locked_until=NULL, "
        "password_changed_at=now() WHERE username=%s",
        (salt, passwords.verifier(password, salt), username))
    _end_sessions(username)
    return bool(found)


def deactivate(username: str) -> bool:
    found = db.execute("UPDATE app.users SET is_active=false WHERE username=%s", (username,))
    _end_sessions(username)
    return bool(found)


def _read_password() -> str:
    value = settings.get("API_USER_PASSWORD")
    if value:
        return value
    if not _interactive():
        raise SystemExit("set API_USER_PASSWORD, or run this in a terminal to be prompted")
    value = getpass.getpass("password: ")
    if value != getpass.getpass("again: "):
        raise SystemExit("the passwords do not match")
    return value


def main() -> int:
    ap = argparse.ArgumentParser(description="manage API users")
    what = ap.add_mutually_exclusive_group(required=True)
    what.add_argument("--create", metavar="USERNAME")
    what.add_argument("--set-password", metavar="USERNAME")
    what.add_argument("--deactivate", metavar="USERNAME")
    what.add_argument("--list", action="store_true")
    ap.add_argument("--name", help="display name (default: the username)")
    ap.add_argument("--role", choices=("viewer", "operator"), default="viewer")
    ap.add_argument("--approver", metavar="APPROVER",
                    help="the ops.approvers entry this person is")
    args = ap.parse_args()

    if args.list:
        for u in db.query("SELECT username, role, approver_username, is_active, "
                          "COALESCE(locked_until > now(), false) AS locked "
                          "FROM app.users ORDER BY username"):
            print(f"  {u['username']:<20} {u['role']:<9} "
                  f"approver={u['approver_username'] or '-':<20} "
                  f"{'active' if u['is_active'] else 'INACTIVE'}"
                  f"{' LOCKED' if u['locked'] else ''}")
        return 0
    try:
        if args.create:
            create(args.create, args.name or args.create, _read_password(),
                   args.role, args.approver)
            print(f"created {args.create}")
            return 0
        name = args.set_password or args.deactivate
        done = (set_password(name, _read_password()) if args.set_password
                else deactivate(name))
    except (ValueError, psycopg.IntegrityError) as exc:
        print(f"REFUSED: {str(exc).splitlines()[0]}")
        return 2
    print(f"updated {name}" if done else f"no such user: {name}")
    return 0 if done else 1


if __name__ == "__main__":
    raise SystemExit(main())
