"""Menta version family (plan 6.3): <upstream>-<debian revision>mentaN[<target suffix>], ordered by dpkg only."""
from __future__ import annotations

import re

from debian.debian_support import Version

from .debian import compare_versions

_MENTA = re.compile(r"^(?P<deb>[0-9][0-9A-Za-z.+~]*?)menta(?P<n>[0-9]+)$")


def split(version: str) -> tuple[str, str, str]:
    """(epoch-prefix incl. colon or '', upstream, revision) using Debian's own parser."""
    v = Version(version)
    return (f"{v.epoch}:" if v.epoch else ""), v.upstream_version, v.debian_revision or ""


def _strip_suffix(rev: str, suffixes: list[str]) -> str:
    for s in sorted(suffixes, key=len, reverse=True):
        if s and rev.endswith(s):
            return rev[: -len(s)]
    return rev


def candidate_version(changelog_version: str, upstream: str, suffix: str, accepted: tuple[str, ...] = (),
                      all_suffixes: tuple[str, ...] = ()) -> str:
    """Deterministic, monotonically increasing version for a candidate.

    - same upstream as the packaging changelog: keep the maintainer's revision (they control it);
    - new upstream: revision restarts at '<debrev>menta1' keeping the Debian revision base and epoch;
    - always strictly greater than every accepted version of the same family (bump N), never lower.
    """
    epoch, up_cl, rev_cl = split(changelog_version)
    rev_cl = _strip_suffix(rev_cl, list(all_suffixes))
    m = _MENTA.match(rev_cl)
    deb, n = (m.group("deb"), int(m.group("n"))) if m else ((rev_cl or "1"), 0)
    if up_cl == upstream:
        n = max(n, 1) if m else 1
    else:
        n = 1
    while True:
        cand = f"{epoch}{upstream}-{deb}menta{n}{suffix}"
        if all(compare_versions(cand, "gt", a) for a in accepted):
            return cand
        n += 1
