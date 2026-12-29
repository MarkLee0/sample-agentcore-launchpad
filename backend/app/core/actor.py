"""Who is acting, by immutable account id (design §3.6, §5.8, §5.10).

The console names an actor by username everywhere (`requested_by`, `signed_by`,
`audit_events.actor`…). A username can be re-registered after its account is
deleted; a `users.id` cannot. So the writers that record a person also record the
id beside the name, and the separation-of-duties checks compare ids when both sides
carry one, else the names exactly as before.

The id comes from the request: `auth_middleware` sets the caller once per request,
and `user_id_for(actor)` answers only when the actor being recorded IS that caller
(the same username) — a worker thread, a system actor, or a name passed through from
some other row gets None rather than the wrong person's id. The built-in admin has
no `users` row, so its id is always None.

The same middleware sets the request's channel (`set_current_via`): a request the
companion MCP server signed carries `mcp tool:<tool> request:<request>`, and
`record_audit_event` writes it beside the actor, so a journal row shows the person AND
that the call came through the MCP. Reset at the start of every request.
"""

import re
from collections.abc import Mapping
from contextvars import ContextVar

_CURRENT_ACTOR: ContextVar[tuple[str, str | None] | None] = ContextVar(
    "launchpad_current_actor", default=None
)
# The channel the request came through when it is not the browser: the MCP server's
# `mcp tool:<tool> request:<request>` marker (`mcp_via`), recorded on every journal row
# written while handling it (`audit_events.via`). None for a browser session.
_CURRENT_VIA: ContextVar[str | None] = ContextVar("launchpad_current_via", default=None)

VIA_MAX = 160
# one value of the marker: no space, so a value cannot forge a `request:` part
_VIA_VALUE_UNSAFE = re.compile(r"[^A-Za-z0-9._:/-]")


def set_current_actor(username: str | None, user_id: str | None) -> None:
    """Set for the rest of the current context (one request's task)."""
    _CURRENT_ACTOR.set((username, user_id) if username else None)


def mcp_via(act: Mapping[str, str] | None) -> str:
    """The journal marker of a request the MCP server signed, from its assertion's
    `act` claim: `mcp tool:<tool> request:<request>`, each value cut to
    `[A-Za-z0-9._:/-]` and the whole to VIA_MAX characters."""
    act = act or {}

    def value(key: str) -> str:
        raw = act.get(key)
        return _VIA_VALUE_UNSAFE.sub("_", raw)[:64] if isinstance(raw, str) and raw else "-"

    return f"mcp tool:{value('tool')} request:{value('request')}"[:VIA_MAX]


def set_current_via(via: str | None) -> None:
    """Set for the rest of the current context (one request's task); None = browser."""
    _CURRENT_VIA.set(via or None)


def current_via() -> str | None:
    return _CURRENT_VIA.get()


def user_id_for(actor: str | None, explicit: str | None = None) -> str | None:
    """The `users.id` to record beside `actor`: `explicit` when given, else the
    request caller's when `actor` is the caller's username, else None."""
    if explicit:
        return explicit
    current = _CURRENT_ACTOR.get()
    if not actor or current is None or current[0] != actor:
        return None
    return current[1]


def same_actor(
    name_a: str | None, user_id_a: str | None, name_b: str | None, user_id_b: str | None
) -> bool:
    """True when two recorded actors are the same person (the SoD comparison).

    Both ids known → the ids decide (a re-registered username is someone else).
    Otherwise the names, as before the ids existed; an empty name matches nothing.
    """
    if user_id_a and user_id_b:
        return user_id_a == user_id_b
    return bool(name_a) and name_a == name_b
