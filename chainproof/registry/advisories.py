"""Bounded, optional advisory enrichment for an exact registry target."""

import json
import re
from io import BytesIO
from typing import Literal

from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError

from chainproof.registry.http import RegistryHTTP
from chainproof.schemas.models import (
    AdvisoryLookup,
    CVSSSeverity,
    DependencyChange,
    Ecosystem,
    VulnerabilityAdvisory,
)
from chainproof.services.scan import ScanError

OSV_HOSTS = frozenset({"api.osv.dev"})
OSV_QUERY = "https://api.osv.dev/v1/query"
ADVISORY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
CVSSVersion = Literal["2.0", "3.0", "3.1", "4.0"]


def parse_cvss(entry: object) -> CVSSSeverity | None:
    if not isinstance(entry, dict):
        return None
    vector = entry.get("score")
    if not isinstance(vector, str) or not 1 <= len(vector) <= 512:
        return None
    kind = entry.get("type")
    version: CVSSVersion
    try:
        if kind == "CVSS_V4" and vector.startswith("CVSS:4.0/"):
            version, parsed = "4.0", CVSS4(vector)
        elif kind == "CVSS_V3" and vector.startswith("CVSS:3.0/"):
            version, parsed = "3.0", CVSS3(vector)
        elif kind == "CVSS_V3" and vector.startswith("CVSS:3.1/"):
            version, parsed = "3.1", CVSS3(vector)
        elif kind == "CVSS_V2":
            version, parsed = "2.0", CVSS2(vector.removeprefix("CVSS2#"))
        else:
            return None
        return CVSSSeverity(
            version=version,
            vector=vector,
            score=parsed.scores()[0],
            score_source="calculated_from_published_vector",
        )
    except CVSSError:
        return None


def _advisory(item: dict, change: DependencyChange) -> VulnerabilityAdvisory:
    advisory_id = item["id"]
    aliases = item.get("aliases")
    ids = {advisory_id}
    if isinstance(aliases, list):
        ids.update(alias for alias in aliases if isinstance(alias, str))
    published = item.get("severity")
    scores = {}
    if isinstance(published, list):
        for severity in published:
            if parsed := parse_cvss(severity):
                scores[parsed.vector] = parsed
    return VulnerabilityAdvisory(
        advisory_id=advisory_id,
        cve_ids=sorted(alias for alias in ids if CVE_ID.fullmatch(alias)),
        ecosystem=change.ecosystem,
        package=change.package,
        version=change.new,
        reference_url=f"https://osv.dev/vulnerability/{advisory_id}",
        cvss=list(scores.values()),
    )


class OSVClient:
    def __init__(self, http: RegistryHTTP | None = None):
        self.http = http if http is not None else RegistryHTTP(timeout=3, retries=0)

    def lookup(self, change: DependencyChange) -> AdvisoryLookup:
        body = json.dumps(
            {
                "package": {
                    "name": change.package,
                    "ecosystem": "npm" if change.ecosystem == Ecosystem.NPM else "PyPI",
                },
                "version": change.new,
            }
        ).encode()
        sink = BytesIO()
        try:
            self.http.post_json(OSV_QUERY, OSV_HOSTS, sink, 1024 * 1024, body)
            response = json.loads(sink.getvalue())
        except (ScanError, ValueError, RecursionError):
            return AdvisoryLookup(status="unavailable")
        if not isinstance(response, dict) or (
            "vulns" not in response and response and "next_page_token" not in response
        ):
            return AdvisoryLookup(status="unavailable")
        records = response.get("vulns", [])
        if not isinstance(records, list):
            return AdvisoryLookup(status="unavailable")
        partial = bool(response.get("next_page_token")) or len(records) > 100
        advisories = {}
        for item in records[:100]:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("id"), str)
                or not ADVISORY_ID.fullmatch(item["id"])
            ):
                partial = True
                continue
            if not item.get("withdrawn"):
                advisories[item["id"]] = _advisory(item, change)
        return AdvisoryLookup(
            status="partial" if partial else "complete",
            advisories=[advisories[key] for key in sorted(advisories)],
        )
