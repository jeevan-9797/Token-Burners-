import base64
import gzip
import hashlib
import io
import json
import stat
import tarfile
import zipfile
from contextlib import contextmanager

import pytest

from chainproof.registry import http
from chainproof.registry.client import NPM_HOSTS, RegistryClient
from chainproof.registry.extraction import ArchiveLimits, extract_artifact
from chainproof.schemas.models import Ecosystem
from chainproof.services.scan import ScanError


def sri(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


def npm_tar(files: dict[str, bytes], *, member: tuple[str, bytes] | None = None) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path, data in files.items():
            info = tarfile.TarInfo(path)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        if member:
            info = tarfile.TarInfo(member[0])
            info.type = member[1]
            info.linkname = "package/index.js"
            archive.addfile(info)
    return buffer.getvalue()


@pytest.mark.parametrize("packed", [False, True])
def test_scoped_published_package_root_is_extracted(tmp_path, packed):
    archive = tmp_path / "package.tar.gz"
    archive.write_bytes(
        npm_tar(
            {"is-number/package.json": b'{"name":"@types/is-number"}'},
            member=("is-number", tarfile.DIRTYPE),
        )
    )
    root = tmp_path / "snapshot"
    extract_artifact(
        archive, root, Ecosystem.NPM, ArchiveLimits(), package="@types/is-number", packed=packed
    )
    if packed:
        with zipfile.ZipFile(root) as snapshot:
            assert snapshot.namelist() == ["package.json"]
            assert snapshot.read("package.json") == b'{"name":"@types/is-number"}'
    else:
        assert (root / "package.json").read_bytes() == b'{"name":"@types/is-number"}'


@pytest.mark.parametrize(
    "files",
    [
        {"unrelated/package.json": b"{}"},
        {"is-number/index.d.ts": b"sample", "package/package.json": b"{}"},
        {"is-number/../outside": b"sample"},
    ],
)
def test_named_npm_root_cannot_accept_other_roots_or_unsafe_paths(tmp_path, files):
    archive = tmp_path / "package.tar.gz"
    archive.write_bytes(npm_tar(files))
    root = tmp_path / "snapshot"
    with pytest.raises(ScanError, match="unsafe or conflicting"):
        extract_artifact(archive, root, Ecosystem.NPM, ArchiveLimits(), package="@types/is-number")
    assert not root.exists()


def wheel_zip(files: dict[str, bytes], *, link: bool = False) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, data in files.items():
            archive.writestr(path, data)
        if link:
            info = zipfile.ZipInfo("unsafe")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, "index.py")
    return buffer.getvalue()


class Response(io.BytesIO):
    def __init__(self, body=b"", status=200, headers=None):
        super().__init__(body)
        self.status = status
        self.headers = headers or {}

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def settimeout(self, seconds):
        assert seconds > 0


def mock_http(monkeypatch, replies):
    requests = []

    @contextmanager
    def open_response(self, parts, deadline):
        url = f"https://{parts.hostname}{parts.path}"
        requests.append(url)
        value = replies[url]
        if isinstance(value, Exception):
            raise value
        if isinstance(value, tuple):
            code, headers = value
            response = Response(status=code, headers=headers)
        else:
            response = Response(value)
        with response:
            yield response, response

    monkeypatch.setattr(http.RegistryHTTP, "_open", open_response)
    monkeypatch.setattr(http, "sleep", lambda _: None)
    return requests


def npm_metadata(name, version, url, content):
    return {
        "name": name,
        "version": version,
        "repository": "https://example.invalid/project",
        "maintainers": [{"name": "example"}],
        "dist": {"tarball": url, "integrity": sri(content)},
    }


def pypi_metadata(name, version, url, content):
    return {
        "info": {
            "name": name,
            "version": version,
            "maintainer": "example",
            "project_urls": {"Source": "https://example.invalid/project"},
        },
        "urls": [
            {
                "filename": f"{name.replace('-', '_')}-{version}-py3-none-any.whl",
                "packagetype": "bdist_wheel",
                "url": url,
                "digests": {"sha256": hashlib.sha256(content).hexdigest()},
            }
        ],
    }


def test_scoped_npm_success_and_integrity_comparison(monkeypatch, tmp_path):
    body = npm_tar({"package/index.js": b"export const v = 1;"})
    url = "https://registry.npmjs.org/@scope/demo/-/demo-1.0.0.tgz"
    meta = npm_metadata("@scope/demo", "1.0.0", url, body)
    requests = mock_http(
        monkeypatch,
        {
            "https://registry.npmjs.org/@scope%2Fdemo/1.0.0": json.dumps(meta).encode(),
            url: body,
        },
    )
    client = RegistryClient(http.RegistryHTTP(), 1_000_000)
    release = client.release(Ecosystem.NPM, "@scope/demo", "1.0.0")
    filename = tmp_path / "artifact"
    record = client.acquire(release, filename, sri(body))
    assert record.verified_against == ["registry", "lockfile"]
    assert record.sha256 == hashlib.sha256(body).hexdigest()
    assert requests[-1] == url
    extract_artifact(filename, tmp_path / "snapshot", Ecosystem.NPM, ArchiveLimits())
    assert (tmp_path / "snapshot/index.js").read_bytes() == b"export const v = 1;"


def test_pypi_selects_non_yanked_portable_wheel_deterministically(monkeypatch, tmp_path):
    body = wheel_zip({"demo_pkg.py": b"def answer(): return 1"})
    url = "https://files.pythonhosted.org/demo_pkg-1.0-py3-none-any.whl"
    meta = pypi_metadata("demo-pkg", "1.0", url, body)
    selected = meta["urls"][0]
    meta["urls"][:0] = [
        {**selected, "filename": "demo_pkg-1.0-cp311-cp311-win_amd64.whl"},
        {**selected, "yanked": True, "url": "https://example.invalid/yanked"},
        {"packagetype": "sdist"},
    ]
    mock_http(
        monkeypatch,
        {
            "https://pypi.org/pypi/demo-pkg/1.0/json": json.dumps(meta).encode(),
            url: body,
        },
    )
    client = RegistryClient(http.RegistryHTTP(), 1_000_000)
    release = client.release(Ecosystem.PYPI, "Demo_Pkg", "1.0")
    filename = tmp_path / "artifact"
    record = client.acquire(release, filename)
    assert record.package == "demo-pkg" and record.integrity == "verified"
    extract_artifact(filename, tmp_path / "snapshot", Ecosystem.PYPI, ArchiveLimits())
    assert (tmp_path / "snapshot/demo_pkg.py").is_file()


@pytest.mark.parametrize(
    ("mode", "code"),
    [
        ("missing", "MISSING_INTEGRITY"),
        ("wrong", "INTEGRITY_MISMATCH"),
        ("lock", "INTEGRITY_MISMATCH"),
        ("size", "ARTIFACT_TOO_LARGE"),
    ],
)
def test_artifact_failures_leave_no_download(monkeypatch, tmp_path, mode, code):
    url = "https://registry.npmjs.org/demo/-/demo.tgz"
    meta = npm_metadata("demo", "1.0.0", url, b"trusted bytes")
    body = b"trusted bytes" if mode != "wrong" else b"other"
    if mode == "missing":
        meta["dist"].pop("integrity")
    mock_http(
        monkeypatch,
        {
            "https://registry.npmjs.org/demo/1.0.0": json.dumps(meta).encode(),
            url: body,
        },
    )
    client = RegistryClient(http.RegistryHTTP(), 5 if mode == "size" else 1024)
    release = client.release(Ecosystem.NPM, "demo", "1.0.0")
    path = tmp_path / "artifact"
    with pytest.raises(ScanError) as exc:
        client.acquire(release, path, sri(b"other") if mode == "lock" else None)
    assert exc.value.code == code
    assert not path.exists()


@pytest.mark.parametrize(
    ("value", "code", "attempts"),
    [
        ((404, {}), "PACKAGE_OR_VERSION_NOT_FOUND", 1),
        ((429, {}), "REGISTRY_RATE_LIMITED", 3),
        (TimeoutError(), "REGISTRY_TIMEOUT", 3),
        ((302, {"Location": "https://127.0.0.1/private"}), "UNSAFE_REGISTRY_URL", 1),
    ],
)
def test_network_failures_are_bounded(monkeypatch, value, code, attempts):
    url = "https://registry.npmjs.org/demo/1.0.0"
    requests = mock_http(monkeypatch, {url: value})
    with pytest.raises(ScanError) as exc:
        http.RegistryHTTP().get(url, NPM_HOSTS, io.BytesIO(), 100)
    assert exc.value.code == code
    assert requests == [url] * attempts


def test_dns_rejects_non_public_destination(monkeypatch):
    monkeypatch.setattr(
        http.socket, "getaddrinfo", lambda *args: [(None, None, None, None, ("10.0.0.1", 443))]
    )
    with pytest.raises(ScanError, match="non-public"):
        http._public_ipv4("registry.npmjs.org", 1)


@pytest.mark.parametrize(
    "url",
    [
        "https://registry.npmjs.org@127.0.0.1/a",
        "http://registry.npmjs.org/a",
        "https://registry.npmjs.org:444/a",
        "https://registry.npmjs.org/a?token=x",
        "https://registry.npmjs.org.evil.invalid/a",
    ],
)
def test_url_allowlist(url):
    with pytest.raises(ScanError):
        http.approved_url(url, NPM_HOSTS)


@pytest.mark.parametrize(
    ("name", "version"),
    [
        ("../foo", "1.0.0"),
        ("foo", "latest"),
        ("foo", "^1.0.0"),
    ],
)
def test_invalid_package_version(monkeypatch, name, version):
    requests = mock_http(monkeypatch, {})
    with pytest.raises(ScanError) as exc:
        RegistryClient(http.RegistryHTTP(), 1024).release(Ecosystem.NPM, name, version)
    assert exc.value.code == "INVALID_PACKAGE_VERSION"
    assert not requests


def test_invalid_release_metadata(monkeypatch):
    mock_http(monkeypatch, {"https://registry.npmjs.org/demo/1.0.0": b'{"name":"wrong"}'})
    with pytest.raises(ScanError) as exc:
        RegistryClient(http.RegistryHTTP(), 1024).release(Ecosystem.NPM, "demo", "1.0.0")
    assert exc.value.code == "INVALID_REGISTRY_METADATA"


def test_sdist_only_is_explicitly_unsupported(monkeypatch):
    meta = {"info": {"name": "demo", "version": "1.0"}, "urls": [{"packagetype": "sdist"}]}
    mock_http(monkeypatch, {"https://pypi.org/pypi/demo/1.0/json": json.dumps(meta).encode()})
    with pytest.raises(ScanError) as exc:
        RegistryClient(http.RegistryHTTP(), 1024).release(Ecosystem.PYPI, "demo", "1.0")
    assert exc.value.code == "UNSUPPORTED_DISTRIBUTION"


@pytest.mark.parametrize(
    ("archive", "ecosystem", "code"),
    [
        (npm_tar({"package/../bad": b"x"}), Ecosystem.NPM, "UNSAFE_ARCHIVE"),
        (npm_tar({"/absolute": b"x"}), Ecosystem.NPM, "UNSAFE_ARCHIVE"),
        (npm_tar({}, member=("package/link", tarfile.SYMTYPE)), Ecosystem.NPM, "UNSAFE_ARCHIVE"),
        (npm_tar({}, member=("package/link", tarfile.LNKTYPE)), Ecosystem.NPM, "UNSAFE_ARCHIVE"),
        (npm_tar({}, member=("package/device", tarfile.CHRTYPE)), Ecosystem.NPM, "UNSAFE_ARCHIVE"),
        (wheel_zip({"../bad.py": b"x"}), Ecosystem.PYPI, "UNSAFE_ARCHIVE"),
        (wheel_zip({}, link=True), Ecosystem.PYPI, "UNSAFE_ARCHIVE"),
        (wheel_zip({"A.py": b"x", "a.py": b"y"}), Ecosystem.PYPI, "UNSAFE_ARCHIVE"),
        (wheel_zip({"node": b"x", "node/child": b"y"}), Ecosystem.PYPI, "UNSAFE_ARCHIVE"),
        (wheel_zip({"CON.py": b"x"}), Ecosystem.PYPI, "UNSAFE_ARCHIVE"),
        (wheel_zip({"bad:stream": b"x"}), Ecosystem.PYPI, "UNSAFE_ARCHIVE"),
        (wheel_zip({"large.py": b"01234567890"}), Ecosystem.PYPI, "ARCHIVE_LIMIT"),
        (wheel_zip({"1": b"123456", "2": b"123456"}), Ecosystem.PYPI, "ARCHIVE_LIMIT"),
        (wheel_zip({"1": b"", "2": b"", "3": b""}), Ecosystem.PYPI, "ARCHIVE_LIMIT"),
        (gzip.compress(b"x" * 512), Ecosystem.NPM, "MALFORMED_ARCHIVE"),
        (b"corrupt", Ecosystem.PYPI, "MALFORMED_ARCHIVE"),
    ],
)
@pytest.mark.parametrize("packed", [False, True])
def test_archive_rejection_and_cleanup(tmp_path, archive, ecosystem, code, packed):
    source = tmp_path / "archive"
    source.write_bytes(archive)
    destination = tmp_path / "published"
    with pytest.raises(ScanError) as exc:
        extract_artifact(source, destination, ecosystem, ArchiveLimits(10, 10, 2), packed=packed)
    assert exc.value.code == code
    assert list(tmp_path.iterdir()) == [source]
