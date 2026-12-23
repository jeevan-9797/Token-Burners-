# Application analyzer contract

The worker receives verified old/new dependency artifacts and a filtered, read-only application
snapshot at the existing app input location. The application is parsed as source. Package and
application code, dependency installers and build scripts are never executed.

The optional `AnalyzerResult.application_reachability` field is produced for an application-aware
request. The package-only wire format and existing AnalyzerResult fields remain compatible.

| Status | Meaning |
| --- | --- |
| `confirmed_static` | A static import or call links an application location to an introduced package finding. |
| `no_detected_path` | The supported static model found no path to an introduced capability. |
| `unknown` | Unresolved or unparsed source prevents a conclusive result. |
| `install` | The package introduces an install-time capability independent of imports. |

Each path has two source locations and the affected dependency function or `<module>`.
No raw source, source arguments, consumer symbol, or absolute path belongs in the result. The
analysis is bounded and does not prove runtime reachability or safety. Python source and JavaScript
including JSX are supported. TypeScript in an npm snapshot makes application coverage partial.
Dynamic imports, parser limits and package resolution heuristics restrict certainty. The worker links
static import sites and call sites to package findings using the existing resolver and one-hop
package call model.

The existing risk weights, thresholds, separate advisory lookup and partial-coverage WARN floor
apply. Confirmed calls and install-time behavior retain `R=100` and `E=100` even for dev dependencies.
In the controlled PyPI comparison, a confirmed call yields `R=100`, a package import without a path
to the changed function yields `R=50`, and an unresolved dynamic import yields `R=0` with partial
coverage. An unknown application path retains full exposure when a package risk signal exists.

Worker revisions that do not emit application context remain usable for package-only scans. An
application-aware request requires a worker revision that supports this contract.
