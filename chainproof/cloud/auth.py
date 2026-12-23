"""Validate app sessions against the configured Supabase Auth project."""

import http.client
import json
import re
from uuid import UUID

from chainproof.services.scan import ScanError


class SupabaseAuth:
    def __init__(self, project_ref: str, publishable_key: str):
        if not re.fullmatch(r"[a-z0-9]{20}", project_ref):
            raise ValueError("Supabase project reference is invalid.")
        if not re.fullmatch(r"sb_publishable_[A-Za-z0-9_-]{16,200}", publishable_key):
            raise ValueError("A Supabase publishable key is required.")
        self.hostname = f"{project_ref}.supabase.co"
        self.key = publishable_key

    def __call__(self, authorization: str | None) -> UUID:
        if not authorization or not re.fullmatch(
            r"(?i:Bearer) [A-Za-z0-9_.-]{20,8192}", authorization
        ):
            raise ScanError("AUTH_REQUIRED", "Sign in to access ChainProof scans.")
        try:
            with_auth = http.client.HTTPSConnection(self.hostname, timeout=5)
            try:
                with_auth.request(
                    "GET",
                    "/auth/v1/user",
                    headers={
                        "apikey": self.key,
                        "Authorization": authorization,
                        "Accept": "application/json",
                    },
                )
                with with_auth.getresponse() as reply:
                    if reply.status in {401, 403}:
                        raise ScanError("AUTH_REQUIRED", "The session is invalid or expired.")
                    if reply.status != 200:
                        raise ValueError("Authentication provider returned an unexpected status.")
                    raw = reply.read(65537)
                    if len(raw) > 65536:
                        raise ValueError("Authentication response exceeds its bound.")
                return UUID(json.loads(raw)["id"])
            finally:
                with_auth.close()
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            http.client.HTTPException,
        ):
            raise ScanError(
                "AUTH_UNAVAILABLE", "Authentication is temporarily unavailable."
            ) from None
