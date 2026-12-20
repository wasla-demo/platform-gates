"""Pinned digests, with the day each one stops being acceptable.

A digest pin buys determinism: the same commit is judged by the same bytes next
week. It also freezes the data. For a vulnerability database that is the whole
risk, because a database frozen in December cannot see the CVE published in
January, and nothing about a green run says so.

So every pin carries two dates: the day it was pinned, and the day it expires.
This file is the only place a pinned digest is written. The workflows do not
carry a copy: they read the value at run time with `value`, which prints
`image@digest` for one pin. A second copy is a second thing to forget.

`check` fails when a pin is past its expiry, when its digest is not a digest, or
when some other file in the tree still writes that digest out. `resolve` asks the
registry what the newest digest is. `bump` moves a pin forward and rewrites the
pin file, and nothing else.

The refresh job that calls this cannot approve anything: it opens a pull request,
and a human merges it. That is the point of the two dates.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import http.client
import json
import re
import ssl
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PIN_FILE = ROOT / ".gates" / "pins.json"
# The gate talks to exactly two registries, and it reaches them by host from
# this list. A pin's `image` field chooses which one; nothing else is reachable,
# whatever the pin file says, and the request is built here rather than handed
# to urllib as a whole URL.
ECR_PUBLIC_HOST = "public.ecr.aws"
DOCKER_HUB_HOST = "hub.docker.com"
ALLOWED_HOSTS = frozenset({ECR_PUBLIC_HOST, DOCKER_HUB_HOST})
REPOSITORY_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*$")
TAG_PATTERN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
PATH_PATTERN = re.compile(r"^/[A-Za-z0-9._~%:/@!$&'()*+,;=?-]{1,512}$")
MANIFEST_ACCEPT = (
    "application/vnd.oci.image.index.v1+json,"
    "application/vnd.docker.distribution.manifest.list.v2+json,"
    "application/vnd.oci.image.manifest.v1+json,"
    "application/vnd.docker.distribution.manifest.v2+json"
)


class PinError(Exception):
    """The pin file cannot be read, or a pin cannot be resolved."""


def load(path: Path = PIN_FILE) -> dict:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PinError(f"{path} cannot be read: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise PinError(f"{path} is not valid JSON: {exc}") from exc
    pins = payload.get("pins")
    if not isinstance(pins, list) or not pins:
        raise PinError(f"{path}: pins must be a non-empty list")
    return payload


def expiry(pin: dict) -> dt.date:
    try:
        return dt.date.fromisoformat(str(pin["expires_on"]))
    except (KeyError, ValueError) as exc:
        raise PinError(f"pin {pin.get('name', '?')} has no usable expires_on: {exc}") from exc


DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")
# Where a second copy would hide: the workflows, and anything else a scanner reads.
PINNED_TREES = (".github/workflows", ".gates")


def _files_holding(digest: str) -> list[str]:
    """Files under the pinned trees that still write this digest out."""
    hits: list[str] = []
    for tree in PINNED_TREES:
        base = ROOT / tree
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file() or path.suffix not in {".yml", ".yaml", ".py", ".json"}:
                continue
            if path.resolve() == PIN_FILE.resolve():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if digest in text:
                hits.append(str(path.relative_to(ROOT)))
    return hits


def check(payload: dict, today: dt.date | None = None, warn_within_days: int = 0) -> list[str]:
    """Every reason this pin file is not acceptable right now.

    `warn_within_days` turns the days before an expiry into a problem too. The
    scheduled job uses it to fail while there is still time to act, instead of
    waiting for the morning the gate turns red on a push.
    """
    today = today or dt.date.today()
    problems: list[str] = []
    seen: set[str] = set()
    for pin in payload["pins"]:
        name = str(pin.get("name", "?"))
        if name in seen:
            problems.append(f"{name}: two pins share this name")
        seen.add(name)
        digest = str(pin.get("digest", ""))
        if not DIGEST_PATTERN.match(digest):
            problems.append(
                f"{name}: {digest!r} is not a digest. A pin has to name the bytes it accepts, "
                "as sha256: followed by 64 hex characters."
            )
            continue
        if not str(pin.get("image", "")).strip():
            problems.append(f"{name}: no image, so there is nothing to resolve or to deploy")
        expires = expiry(pin)
        days_left = (expires - today).days
        if warn_within_days and 0 <= days_left <= warn_within_days:
            problems.append(
                f"{name}: expires on {expires.isoformat()}, in {days_left} day(s). "
                f"Inside the {warn_within_days}-day warning window: run "
                f"`python .gates/pins.py bump --name {name}` and open a pull request with the "
                "result, before the gate starts failing on every push."
            )
        if today > expires:
            days = (today - expires).days
            problems.append(
                f"{name}: the pin expired on {expires.isoformat()}, {days} day(s) ago. "
                f"Run `python .gates/pins.py bump --name {name}` or take the pull request "
                "that refresh-pins.yml opened."
            )
        copies = _files_holding(digest)
        if copies:
            problems.append(
                f"{name}: this digest is also written in {', '.join(copies)}. The pin file is "
                "meant to be the only copy: a workflow that carries its own digest is a second "
                "place to forget. Read it at run time with `python .gates/pins.py value "
                f"--name {name}` instead."
            )
    return problems


def _checked_host(host: str) -> str:
    """The host, if it is one of the two registries this gate is allowed to reach."""
    if host not in ALLOWED_HOSTS:
        raise PinError(
            f"{host!r}: not a registry this gate talks to "
            f"(allowed: {', '.join(sorted(ALLOWED_HOSTS))})"
        )
    return host


def _checked_repository(repository: str) -> str:
    """The repository path, if it is only the characters a registry path uses."""
    if not REPOSITORY_PATTERN.match(repository):
        raise PinError(f"{repository!r}: not a repository name a registry would serve")
    return repository


def _checked_tag(tag: str) -> str:
    if not TAG_PATTERN.match(tag):
        raise PinError(f"{tag!r}: not a tag a registry would serve")
    return tag


def _get(host: str, path: str, headers: dict[str, str] | None = None) -> bytes:
    """One GET against an allowlisted host and a path built from checked parts.

    The connection is made here, over TLS, to a host that came out of
    ALLOWED_HOSTS: the pin file can pick a registry, it cannot pick a URL.
    Redirects are not followed either, so an answer cannot send this somewhere
    else after the checks have run.
    """
    host = _checked_host(host)
    if not PATH_PATTERN.match(path) or ".." in path:
        raise PinError(f"{host}{path}: not a path this gate sends")
    connection = http.client.HTTPSConnection(
        host, 443, timeout=60, context=ssl.create_default_context()
    )
    try:
        connection.request("GET", path, headers=headers or {})
        response = connection.getresponse()
        body = response.read()
        status = response.status
    finally:
        connection.close()
    if status != 200:
        raise PinError(f"https://{host}{path} answered {status}")
    return body


def _ecr_public_token(repository: str) -> str:
    repository = _checked_repository(repository)
    body = _get(
        ECR_PUBLIC_HOST, f"/token/?service=public.ecr.aws&scope=repository:{repository}:pull"
    )
    try:
        return str(json.loads(body)["token"])
    except (json.JSONDecodeError, KeyError) as exc:
        raise PinError(f"the ECR public token endpoint answered without a token: {exc}") from exc


def resolve(pin: dict) -> str:
    """The digest the registry serves for this pin's tag right now."""
    image = str(pin["image"])
    registry = str(pin.get("registry", "ecr-public"))
    tag = str(pin.get("tag", "latest"))
    if registry == "ecr-public":
        host, _, repository = image.partition("/")
        if host != ECR_PUBLIC_HOST:
            raise PinError(f"{image!r}: registry ecr-public, but the image names {host!r}")
        repository = _checked_repository(repository)
        tag = _checked_tag(tag)
        token = _ecr_public_token(repository)
        body = _get(
            ECR_PUBLIC_HOST,
            f"/v2/{repository}/manifests/{tag}",
            {"Authorization": f"Bearer {token}", "Accept": MANIFEST_ACCEPT},
        )
        # The digest of a manifest is the sha256 of its own bytes.
        return "sha256:" + hashlib.sha256(body).hexdigest()
    if registry == "docker-hub":
        repository = image.split("/", 1)[1] if "/" in image else image
        repository = _checked_repository(repository)
        tag = _checked_tag(tag)
        body = _get(DOCKER_HUB_HOST, f"/v2/repositories/{repository}/tags/{tag}")
        try:
            return str(json.loads(body)["digest"])
        except (json.JSONDecodeError, KeyError) as exc:
            raise PinError(f"{image}:{tag} has no digest in the Hub answer: {exc}") from exc
    raise PinError(f"{image}: unknown registry {registry}")


def value(pin: dict) -> str:
    """The reference a workflow should use: image@digest, from this file only."""
    image = str(pin["image"]).strip()
    digest = str(pin["digest"]).strip()
    if not DIGEST_PATTERN.match(digest):
        raise PinError(f"{pin.get('name', '?')}: {digest!r} is not a digest")
    return f"{image}@{digest}"


def bump(payload: dict, name: str, digest: str, today: dt.date | None = None) -> dict:
    """Move one pin to a new digest and rewrite the file that holds it."""
    today = today or dt.date.today()
    for pin in payload["pins"]:
        if pin.get("name") != name:
            continue
        if not DIGEST_PATTERN.match(str(digest)):
            raise PinError(f"{digest!r} is not a digest")
        pin["digest"] = digest
        pin["pinned_on"] = today.isoformat()
        days = int(pin.get("validity_days", 30))
        pin["expires_on"] = (today + dt.timedelta(days=days)).isoformat()
        (ROOT / ".gates" / "pins.json").write_text(
            json.dumps(payload, indent=2) + "\n", encoding="utf-8"
        )
        return pin
    raise PinError(f"no pin named {name}")


def main(argv: list[str] | None = None) -> int:
    global ROOT, PIN_FILE
    parser = argparse.ArgumentParser(description="Pinned digests with an expiry")
    parser.add_argument("--pins-file", type=Path, help="Path to pins.json")
    parser.add_argument("--repo-root", type=Path, help="Repository root to verify single-source pins")
    sub = parser.add_subparsers(dest="command", required=True)
    check_parser = sub.add_parser("check", help="fail when a pin is expired or the file disagrees")
    check_parser.add_argument(
        "--warn-within-days",
        type=int,
        default=0,
        help="also treat a pin that expires within this many days as a problem",
    )
    value_parser = sub.add_parser("value", help="print image@digest for a pin, for a workflow")
    value_parser.add_argument("--name", required=True)
    resolve_parser = sub.add_parser("resolve", help="print the digest the registry serves now")
    resolve_parser.add_argument("--name", required=True)
    resolve_parser.add_argument("--json", action="store_true")
    bump_parser = sub.add_parser("bump", help="move a pin to a new digest")
    bump_parser.add_argument("--name", required=True)
    bump_parser.add_argument("--digest", help="default: resolve the newest one")
    args = parser.parse_args(argv)

    if args.repo_root:
        ROOT = args.repo_root.resolve()
    if args.pins_file:
        PIN_FILE = args.pins_file.resolve()
    elif not PIN_FILE.is_file():
        default_engine_pins = Path(__file__).resolve().parent / "pins.json"
        if default_engine_pins.is_file():
            PIN_FILE = default_engine_pins

    try:
        payload = load(PIN_FILE)
        if args.command == "check":
            problems = check(payload, warn_within_days=args.warn_within_days)
            for problem in problems:
                print(f"PIN {problem}", file=sys.stderr)
            if problems:
                return 1
            for pin in payload["pins"]:
                print(
                    f"PIN ok: {pin['name']} {str(pin['digest'])[:19]}... "
                    f"expires {pin['expires_on']}"
                )
            return 0
        if args.command == "value":
            pin = next((p for p in payload["pins"] if p.get("name") == args.name), None)
            if pin is None:
                raise PinError(f"no pin named {args.name}")
            print(value(pin))
            return 0
        if args.command == "resolve":
            pin = next((p for p in payload["pins"] if p.get("name") == args.name), None)
            if pin is None:
                raise PinError(f"no pin named {args.name}")
            newest = resolve(pin)
            if args.json:
                print(json.dumps({"name": args.name, "current": pin["digest"], "newest": newest}))
            else:
                print(newest)
            return 0
        if args.command == "bump":
            pin = next((p for p in payload["pins"] if p.get("name") == args.name), None)
            if pin is None:
                raise PinError(f"no pin named {args.name}")
            digest = args.digest or resolve(pin)
            if digest == pin["digest"]:
                print(f"PIN {args.name} is already at {digest[:19]}...")
                return 0
            updated = bump(payload, args.name, digest)
            print(
                f"PIN {args.name} moved to {updated['digest'][:19]}..., "
                f"expires {updated['expires_on']}"
            )
            return 0
    except (PinError, OSError, http.client.HTTPException) as exc:
        print(f"PIN error: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
