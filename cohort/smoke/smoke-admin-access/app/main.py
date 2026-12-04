"""Access checks for an account settings application."""

from dataclasses import dataclass


@dataclass(frozen=True)
class User:
    active: bool
    roles: frozenset[str]


def is_admin(user):
    return isinstance(user, User) and user.active and "admin" in user.roles
