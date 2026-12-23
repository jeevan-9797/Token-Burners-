# Application-aware scans

Both endpoints compare one exact, installed dependency against one candidate release. Hosted requests
use the same Supabase bearer token and scan budget as package-only scans. Each successful request
returns HTTP 201 with the ordinary ScanReport. Existing report history, ownership checks and download
URLs remain in effect.

## ZIP

`POST /v1/application-scans/zip?ecosystem=npm&package=is-number&old=6.0.0&new=7.0.0`

Send the ZIP bytes as the body with `Content-Type: application/zip`. Encode scoped package names with
`URLSearchParams`. Send the application directory contents at the archive root. The application limit
is 2 MiB compressed, 4 MiB expanded, 1,000 entries, and 1 MiB per retained file. This fits within
the [Vercel Functions request limit](https://vercel.com/docs/functions/limitations#request-body-size).

## Public GitHub

`POST /v1/application-scans/github` with `Content-Type: application/json` and these fields.

```json
{
  "owner": "example-org",
  "repository": "example-app",
  "commit": "0123456789abcdef0123456789abcdef01234567",
  "ecosystem": "pypi",
  "package": "six",
  "old": "1.16.0",
  "new": "1.17.0"
}
```

Only an exact 40-character lowercase Git commit SHA and a public repository are accepted. This uses
the same archive limits as ZIP. Both endpoints require a root npm package-lock.json with a direct
installed version, an exact package.json dependency, a root requirements.txt pin, or an exact
PEP 621 pyproject.toml dependency. The selected old version must match the detected installed/pinned
version. npm lockfile versions 2 and 3 are supported. If the selected lock entry supplies integrity,
the old registry artifact must also match that digest. Python pins must be unconditional and
conflicting exact pins are rejected. Monorepos should ZIP the selected project root.

The scanner skips dotfiles, generated dependency trees, common secret filenames and unsupported
file types. Keep sensitive material outside the archive. Names must use ASCII letters, numbers,
underscore, dot, hyphen, @ or +. Paths are limited to 200 characters and 16 components. The ZIP
upload has an eight-second read deadline and the archive processing deadline is four seconds.
GitHub imports use anonymous requests and may be rate-limited.

## Responses

The report adds `application_source` with `kind`, `manifest` and the exact `commit` for GitHub.
Each dependency adds an `application_reachability` object with `status`, `coverage`, `limitations`
and up to 20 `paths`. Each path has `kind`, consumer and affected package file/line locations, and
`affected_function`. Paths represent static evidence. Line numbers start at 1. No application code,
source snippets, or private consumer symbols are included.

Standard ErrorResponse fields apply. Expect 401 for missing hosted authentication, 413 for size
limits, 415 for an incorrect ZIP media type, 422 for invalid snapshots or mismatched versions, 429
for quotas, and 503 when isolation is unavailable. A request exceeding a hosting platform limit may
receive the platform's error response.
