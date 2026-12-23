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

Each path has two source locations and the affected public dependency function or `<module>`.
No raw source, source arguments, consumer symbol, or absolute path belongs in the result. The
analysis is bounded and does not prove runtime reachability or safety. The existing risk formula,
separate advisory lookup, and conservative partial coverage floors remain authoritative.

Worker revisions that do not emit application context remain usable for package-only scans. An
application-aware request requires a worker revision that supports this contract.
