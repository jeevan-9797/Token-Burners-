import json

import pytest

from chainproof.delta import ManifestError, compare_npm_lockfiles, compare_pypi_requirements
from chainproof.schemas.models import Change, Coverage


def lockfile(packages, *, version=3):
    return json.dumps({"lockfileVersion": version, "packages": {"": {}, **packages}})


def test_npm_delta_preserves_scoped_names_and_nested_copies():
    base = lockfile(
        {
            "node_modules/same": {"version": "1.0.0"},
            "node_modules/@scope/lib": {"version": "1.0.0"},
            "node_modules/z/node_modules/@scope/lib": {"version": "2.0.0"},
            "node_modules/removed": {"version": "1.0.0"},
        }
    )
    head = lockfile(
        {
            "node_modules/z/node_modules/@scope/lib": {"version": "1.9.0"},
            "node_modules/@scope/lib": {"version": "1.1.0"},
            "node_modules/same": {"version": "1.0.0"},
            "node_modules/added": {"version": "2.0.0"},
        }
    )
    result = compare_npm_lockfiles(base, head)
    assert result.coverage == Coverage.COMPLETE
    assert result.issues == ()
    assert [
        (item.package_id, item.install_path, item.change, item.old, item.new)
        for item in result.changes
    ] == [
        ("npm:@scope/lib", "node_modules/@scope/lib", Change.UPGRADE, "1.0.0", "1.1.0"),
        (
            "npm:@scope/lib",
            "node_modules/z/node_modules/@scope/lib",
            Change.DOWNGRADE,
            "2.0.0",
            "1.9.0",
        ),
        ("npm:added", "node_modules/added", Change.ADDED, None, "2.0.0"),
    ]


def test_npm_alias_and_prerelease_comparison():
    path = "packages/app/node_modules/alias"
    base = lockfile({path: {"name": "@vendor/lib", "version": "2.0.0-rc.2"}})
    head = lockfile({path: {"name": "@vendor/lib", "version": "2.0.0-rc.10"}})
    (change,) = compare_npm_lockfiles(base, head).changes
    assert change.package_id == "npm:@vendor/lib"
    assert change.install_path == path
    assert change.change == Change.UPGRADE


def test_npm_unsupported_entries_and_build_metadata_mark_partial():
    base = lockfile(
        {
            "node_modules/link": {"link": True},
            "node_modules/build": {"version": "1.0.0+old"},
            "node_modules/range": {"version": "^1.0.0"},
            "node_modules/moved": {"version": "1.0.0"},
        }
    )
    head = lockfile(
        {
            "node_modules/link": {"version": "1.0.0"},
            "node_modules/build": {"version": "1.0.0+new"},
            "node_modules/range": {"version": "1.0.0"},
            "node_modules/moved": {"version": "1.1.0"},
        }
    )
    result = compare_npm_lockfiles(base, head)
    assert result.coverage == Coverage.PARTIAL
    assert [item.package for item in result.changes] == ["moved"]
    assert [(issue.side, issue.code) for issue in result.issues] == [
        ("base", "UNSUPPORTED_NPM_LINK"),
        ("base", "UNRESOLVED_NPM_VERSION"),
        ("head", "AMBIGUOUS_NPM_VERSION_CHANGE"),
    ]


def test_npm_older_lockfile_has_no_trusted_base_inventory():
    result = compare_npm_lockfiles(
        lockfile({}, version=2), lockfile({"node_modules/new": {"version": "1.0.0"}})
    )
    assert result.coverage == Coverage.PARTIAL
    assert result.changes == ()
    assert result.issues[0].code == "UNSUPPORTED_LOCKFILE_VERSION"


@pytest.mark.parametrize(
    "source",
    [
        "{",
        '{"lockfileVersion":3,"lockfileVersion":2,"packages":{}}',
        '{"lockfileVersion":3,"packages":{"node_modules/a":{"version":NaN}}}',
        '{"lockfileVersion":true,"packages":{}}',
        '{"lockfileVersion":3,"packages":[]}',
        '{"lockfileVersion":3,"packages":{"node_modules/a":{"version":12}}}',
        '{"lockfileVersion":3,"packages":{"../node_modules/a":{"version":"1.0.0"}}}',
    ],
)
def test_malformed_npm_lockfiles(source):
    with pytest.raises(ManifestError, match="base package-lock.json"):
        compare_npm_lockfiles(source, lockfile({}))


def test_pypi_normalization_and_pep440_comparison():
    base = "# base\nExample.Lib==2.0rc1\nOther==2!1.0\nsame==1.0\n"
    head = "\ufeffsame==1.0.0\nOther == 1!99\nEXAMPLE_lib==2.0 # release\n\nnew==1.0.post1\n"
    result = compare_pypi_requirements(base, head)
    assert result.coverage == Coverage.COMPLETE
    assert [
        (item.package_id, item.package, item.change, item.old, item.new) for item in result.changes
    ] == [
        ("pypi:example-lib", "EXAMPLE_lib", Change.UPGRADE, "2.0rc1", "2.0"),
        ("pypi:new", "new", Change.ADDED, None, "1.0.post1"),
        ("pypi:other", "Other", Change.DOWNGRADE, "2!1.0", "1!99"),
    ]
    assert all(item.install_path is None for item in result.changes)


def test_pypi_known_unresolved_packages_are_never_reported_as_added():
    base = "one>=1\nTWO==2.*\nthree\nfour @ https://example.com/four.whl#sha256=abc\n"
    head = "one==2\ntwo==2.1\nthree==3\nfour==1\nfive==1\n"
    result = compare_pypi_requirements(base, head)
    assert result.coverage == Coverage.PARTIAL
    assert [item.package_id for item in result.changes] == ["pypi:five"]
    assert [issue.location for issue in result.issues] == ["line 1", "line 2", "line 3", "line 4"]


def test_pypi_opaque_syntax_with_continuations_preserves_known_comparisons():
    base = "-r child.txt\nfoo==1\nfiles/pkg.whl\nhash==1 \\\n    --hash=sha256:abc\n"
    result = compare_pypi_requirements(base, "new==1\nfoo==2\nhash==2\n")
    assert result.coverage == Coverage.PARTIAL
    assert [item.package_id for item in result.changes] == ["pypi:foo"]
    assert [issue.location for issue in result.issues] == ["line 1", "line 3", "line 4"]


@pytest.mark.parametrize("syntax", ["foo>=1", "foo==1.*", "foo[x]==1", 'foo==1; os_name=="nt"'])
def test_pypi_unresolved_head_pin_is_excluded(syntax):
    result = compare_pypi_requirements("foo==2\n", syntax)
    assert result.coverage == Coverage.PARTIAL
    assert result.changes == ()


@pytest.mark.parametrize("source", ["foo==", "foo==bad", "foo==1\nFOO==2\n"])
def test_malformed_pypi_manifests(source):
    with pytest.raises(ManifestError, match="head requirements.txt"):
        compare_pypi_requirements("", source)
