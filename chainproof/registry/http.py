"""Bounded HTTPS reads from explicitly approved registry hosts."""

import http.client
import ipaddress
import socket
import ssl
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from threading import BoundedSemaphore, Timer
from time import monotonic, sleep
from typing import BinaryIO
from urllib.parse import SplitResult, urljoin, urlsplit

from chainproof.services.scan import ScanError

REDIRECTS = {301, 302, 303, 307, 308}
TRANSIENT = {408, 429, 500, 502, 503, 504}
DNS_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="registry-dns")
DNS_SLOTS = BoundedSemaphore(4)


def approved_url(url: str, hosts: frozenset[str]) -> SplitResult:
    try:
        if len(url) > 4096 or "\\" in url or any(ord(ch) <= 32 or ord(ch) >= 127 for ch in url):
            raise ValueError
        parts = urlsplit(url)
        if (
            parts.scheme != "https"
            or parts.hostname not in hosts
            or parts.netloc.lower() not in {parts.hostname, f"{parts.hostname}:443"}
            or not parts.path.startswith("/")
            or parts.query
            or parts.fragment
        ):
            raise ValueError
    except ValueError:
        raise ScanError(
            "UNSAFE_REGISTRY_URL", "Registry host or destination is not allowed."
        ) from None
    return parts


def _public_ipv4(host: str, timeout: float) -> str:
    if not DNS_SLOTS.acquire(blocking=False):
        raise TimeoutError
    future = DNS_POOL.submit(socket.getaddrinfo, host, 443, socket.AF_INET, socket.SOCK_STREAM)
    future.add_done_callback(lambda _: DNS_SLOTS.release())
    addresses = [ipaddress.IPv4Address(row[4][0]) for row in future.result(timeout=timeout)]
    if not addresses or any(not ip.is_global or ip.is_multicast for ip in addresses):
        raise ScanError("UNSAFE_REGISTRY_URL", "Registry DNS returned a non-public address.")
    return str(addresses[0])


class _RegistryStatus(Exception):
    def __init__(self, status: int):
        self.status = status


class RegistryHTTP:
    def __init__(self, timeout: float = 12, retries: int = 2):
        self.timeout = timeout
        self.retries = retries
        self.tls = ssl.create_default_context()

    @contextmanager
    def _open(
        self, parts: SplitResult, deadline: float, body: bytes | None = None
    ) -> Iterator[tuple[http.client.HTTPResponse, ssl.SSLSocket]]:
        def remaining() -> float:
            seconds = deadline - monotonic()
            if seconds <= 0:
                raise TimeoutError
            return seconds

        host = parts.hostname
        assert host is not None
        address = _public_ipv4(host, remaining())
        connection = http.client.HTTPSConnection(host, context=self.tls, timeout=remaining())
        # Connect to the checked address. TLS still authenticates the official host.
        with socket.create_connection((address, 443), timeout=remaining()) as tcp:
            tcp.settimeout(remaining())
            with self.tls.wrap_socket(tcp, server_hostname=host) as sock:

                def interrupt() -> None:
                    with suppress(OSError):
                        sock.shutdown(socket.SHUT_RDWR)

                timer = Timer(remaining(), interrupt)
                timer.daemon = True
                timer.start()
                connection.sock = sock
                try:
                    headers = {"Accept-Encoding": "identity", "User-Agent": "ChainProof/0.1"}
                    if body is not None:
                        headers["Content-Type"] = "application/json"
                    connection.request(
                        "POST" if body is not None else "GET",
                        parts.path,
                        body=body,
                        headers=headers,
                    )
                    with connection.getresponse() as response:
                        yield response, sock
                finally:
                    timer.cancel()
                    connection.close()

    def get(
        self,
        url: str,
        hosts: frozenset[str],
        sink: BinaryIO,
        limit: int,
        *,
        allow_redirects: bool = True,
    ) -> str:
        """Stream one resource into a seekable sink, returning the final approved host."""
        return self._read_url(url, hosts, sink, limit, allow_redirects=allow_redirects)

    def post_json(
        self, url: str, hosts: frozenset[str], sink: BinaryIO, limit: int, body: bytes
    ) -> None:
        self._read_url(url, hosts, sink, limit, body=body)

    def _read_url(
        self,
        url: str,
        hosts: frozenset[str],
        sink: BinaryIO,
        limit: int,
        *,
        body: bytes | None = None,
        allow_redirects: bool = True,
    ) -> str:
        for attempt in range(self.retries + 1):
            sink.seek(0)
            sink.truncate()
            deadline = monotonic() + self.timeout
            current = url
            try:
                for _ in range(4):
                    parts = approved_url(current, hosts)
                    stream = (
                        self._open(parts, deadline)
                        if body is None
                        else self._open(parts, deadline, body)
                    )
                    with stream as (response, sock):
                        if response.status in REDIRECTS:
                            if body is not None or not allow_redirects:
                                raise ScanError(
                                    "UNSAFE_REGISTRY_URL",
                                    "Redirects are disabled for this request.",
                                )
                            location = response.getheader("Location")
                            if not location or any(ord(char) <= 32 for char in location):
                                raise ScanError(
                                    "INVALID_REGISTRY_METADATA", "Invalid redirect target."
                                )
                            current = urljoin(current, location)
                            continue
                        if response.status != 200:
                            raise _RegistryStatus(response.status)
                        self._read(response, sock, sink, limit, deadline)
                        return parts.hostname or ""
                raise ScanError("INVALID_REGISTRY_METADATA", "Too many registry redirects.")
            except _RegistryStatus as exc:
                if exc.status == 404:
                    raise ScanError(
                        "PACKAGE_OR_VERSION_NOT_FOUND", "Package or exact version not found."
                    ) from None
                if exc.status not in TRANSIENT or attempt == self.retries:
                    code = "REGISTRY_RATE_LIMITED" if exc.status == 429 else "REGISTRY_UNAVAILABLE"
                    raise ScanError(code, "The registry request could not be completed.") from None
            except ssl.SSLError:
                raise ScanError(
                    "REGISTRY_UNAVAILABLE", "Registry TLS verification failed."
                ) from None
            except (OSError, http.client.HTTPException) as exc:
                if attempt == self.retries:
                    timeout = isinstance(exc, TimeoutError) or monotonic() >= deadline
                    code = "REGISTRY_TIMEOUT" if timeout else "REGISTRY_UNAVAILABLE"
                    raise ScanError(
                        code, "The registry connection could not be completed."
                    ) from None
            sleep(0.15 * (attempt + 1))
        raise AssertionError("unreachable retry state")

    @staticmethod
    def _read(response, sock, sink: BinaryIO, limit: int, deadline: float) -> None:
        length = response.getheader("Content-Length")
        if length is not None and (
            not length.isascii() or not length.isdecimal() or len(length) > 12
        ):
            raise ScanError("INVALID_REGISTRY_METADATA", "Invalid registry response length.")
        if length is not None and int(length) > limit:
            raise ScanError("ARTIFACT_TOO_LARGE", "Registry response exceeds its byte limit.")
        if response.getheader("Content-Encoding", "identity").lower() != "identity":
            raise ScanError(
                "INVALID_REGISTRY_METADATA", "Encoded registry responses are unsupported."
            )
        count = 0
        while True:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError
            sock.settimeout(remaining)
            chunk = response.read1(min(65536, limit + 1 - count))
            if not chunk:
                if length is not None and count != int(length):
                    raise http.client.IncompleteRead(b"")
                return
            count += len(chunk)
            if count > limit:
                raise ScanError("ARTIFACT_TOO_LARGE", "Registry response exceeds its byte limit.")
            sink.write(chunk)
