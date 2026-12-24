import { useEffect, useRef, useState, type DragEvent, type FormEvent } from "react";
import { ApiError, runApplicationGitHubScan, runApplicationZipScan } from "../api/client";
import type { ApplicationSelection } from "../api/types";
import { Icon } from "../components/Icon";
import { ScanModes } from "../components/ScanModes";
import { Loading } from "../components/ScanStates";
import { readRepository, readZip, type Application, type Dependency } from "../lib/application";
import { ecosystemName } from "../lib/presentation";
import { errorText } from "../lib/report";
import { useScan } from "../lib/useScan";
import { useTitle } from "../lib/useTitle";
import { validate } from "./NewScanPage";

type Kind = "zip" | "github";
const keyOf = (item: Dependency) => `${item.ecosystem}:${item.name}`;
const FILTER_FROM = 12;
const STEPS = [
  "Confirms the installed version",
  "Downloads both package versions",
  "Checks their checksums",
  "Finds what the new one can do",
  "Looks for a path from your code",
];

export function ApplicationScanPage() {
  useTitle("Application scan");
  const [kind, setKind] = useState<Kind>("zip");
  const [repository, setRepository] = useState("");
  const [revision, setRevision] = useState("");
  const [application, setApplication] = useState<Application | null>(null);
  const [reading, setReading] = useState(false);
  const [readError, setReadError] = useState<ApiError | null>(null);
  const [selected, setSelected] = useState("");
  const [filter, setFilter] = useState("");
  const [version, setVersion] = useState("");
  const [versionError, setVersionError] = useState("");
  const current = useRef<AbortController | null>(null);
  const [dragging, setDragging] = useState(false);
  const picker = useRef<HTMLDivElement>(null);
  const versionInput = useRef<HTMLInputElement>(null);
  const { state, start, cancel } = useScan();

  useEffect(() => () => current.current?.abort(), []);

  // Brings the next step into view once the project has been read.
  useEffect(() => {
    if (!application) return;
    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    picker.current?.scrollIntoView?.({ behavior: reduced ? "auto" : "smooth", block: "center" });
  }, [application]);

  const reset = () => {
    current.current?.abort();
    cancel();
    setApplication(null);
    setReadError(null);
    setReading(false);
    setSelected("");
    setFilter("");
    setVersion("");
    setVersionError("");
  };

  const read = async (load: (signal: AbortSignal) => Promise<Application>) => {
    reset();
    const controller = new AbortController();
    current.current = controller;
    setReading(true);
    try {
      const result = await load(controller.signal);
      if (controller.signal.aborted) return;
      setApplication(result);
      const usable = result.dependencies.filter((item) => item.version);
      if (usable.length === 1) setSelected(keyOf(usable[0]!));
    } catch (error) {
      if (controller.signal.aborted) return;
      setReadError(
        error instanceof ApiError
          ? error
          : new ApiError("UNKNOWN", "This project could not be read.", 0),
      );
    }
    setReading(false);
  };

  const dependency = application?.dependencies.find((item) => keyOf(item) === selected);

  const scan = () => {
    if (!application || !dependency?.version) return;
    const selection: ApplicationSelection = {
      ecosystem: dependency.ecosystem,
      package: dependency.name,
      old: dependency.version,
      new: version.trim(),
    };
    const invalid = validate(selection).new;
    setVersionError(invalid ?? "");
    if (invalid) {
      versionInput.current?.focus();
      return;
    }
    const { source } = application;
    void start(
      `${selection.package} ${selection.old} → ${selection.new}, in ${application.label}`,
      (signal) =>
        source.kind === "zip"
          ? runApplicationZipScan(source.content, selection, signal)
          : runApplicationGitHubScan(source.revision, selection, signal),
    );
  };

  if (state.status === "running") {
    return (
      <Loading
        label={state.label}
        title="Following the update into your code…"
        steps={STEPS}
        onCancel={cancel}
      />
    );
  }

  const dependencies = application?.dependencies ?? [];
  const usable = dependencies.filter((item) => item.version);
  const shown = dependencies.filter((item) =>
    item.name.toLowerCase().includes(filter.trim().toLowerCase()),
  );

  const drop = (event: DragEvent) => {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer.files[0];
    if (file) void read(() => readZip(file));
  };

  return (
    <main>
      <div className="signal hero">
        <div className="wrap">
          <ScanModes />
          <h1 className="display">Does this update reach your code?</h1>
          <section className="hero-task" aria-label="Your application">
            <div className="hero-controls">
              <h2>Add your application</h2>
              <p>ChainProof reads your code and the update. It never runs either one.</p>
              <fieldset className="choices">
                <legend className="sr-only">Application source</legend>
                {(
                  [
                    ["zip", "ZIP file"],
                    ["github", "Public GitHub repository"],
                  ] as const
                ).map(([id, label]) => (
                  <label key={id}>
                    <input
                      type="radio"
                      name="application-source"
                      checked={kind === id}
                      onChange={() => {
                        reset();
                        setKind(id);
                      }}
                    />
                    <span>{label}</span>
                  </label>
                ))}
              </fieldset>
            </div>

            <div className="intake">
              {kind === "zip" ? (
                <div
                  className={`dropzone ${dragging ? "dragging" : ""}`}
                  onDragOver={(event) => {
                    event.preventDefault();
                    setDragging(true);
                  }}
                  onDragLeave={() => setDragging(false)}
                  onDrop={drop}
                >
                  <label htmlFor="application-zip">Project ZIP</label>
                  <p className="dropzone-title" aria-hidden="true">
                    {dragging ? "Let go to read it" : "Drop your ZIP here"}
                  </p>
                  <span className="button dropzone-button" aria-hidden="true">
                    Choose a ZIP
                  </span>
                  <input
                    id="application-zip"
                    type="file"
                    accept=".zip,application/zip"
                    aria-describedby="application-zip-help"
                    onChange={(event) => {
                      const file = event.target.files?.[0];
                      // Clearing the input lets the same file be chosen again after a fix.
                      event.target.value = "";
                      if (file) void read(() => readZip(file));
                    }}
                  />
                </div>
              ) : (
                <form
                  className="repository"
                  noValidate
                  onSubmit={(event: FormEvent) => {
                    event.preventDefault();
                    void read((signal) => readRepository(repository, revision, signal));
                  }}
                >
                  <div className="field">
                    <label htmlFor="repository">Repository</label>
                    <input
                      id="repository"
                      value={repository}
                      placeholder="github.com/owner/project"
                      autoComplete="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      onChange={(event) => {
                        reset();
                        setRepository(event.target.value);
                      }}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="revision">Branch, tag or commit</label>
                    <input
                      id="revision"
                      value={revision}
                      autoComplete="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      aria-describedby="revision-help"
                      onChange={(event) => {
                        reset();
                        setRevision(event.target.value);
                      }}
                    />
                    <p id="revision-help" className="field-hint">
                      Leave empty for the default branch
                    </p>
                  </div>
                  <button type="submit" className="button">
                    Find dependencies
                  </button>
                </form>
              )}
              <div className="intake-result">
                {reading && <p role="status">Reading the project…</p>}
                {readError && (
                  <p role="alert" className="with-icon">
                    <Icon name="alert" />
                    <span>{errorText(readError)}</span>
                  </p>
                )}
                {application && (
                  <p role="status" className="with-icon">
                    <Icon name="ALLOW" />
                    <span>
                      <code>{application.label}</code> {application.detail}
                    </span>
                  </p>
                )}
                {!reading && !readError && !application && kind === "zip" && (
                  <p id="application-zip-help">
                    npm or Python project. Hidden files, node_modules and files named like secrets
                    or tokens are removed in your browser before upload.
                  </p>
                )}
              </div>
            </div>
          </section>
        </div>
      </div>

      <div className="wrap page">
        {state.status === "failed" && (
          <section className="notice" role="alert">
            <p className="with-icon error-icon">
              <Icon name="alert" />
              {state.error.code === "VALIDATION_ERROR"
                ? "The server could not validate this application scan request. If the problem persists, contact the ChainProof team."
                : errorText(state.error)}{" "}
              No verdict was produced.
            </p>
            <div className="actions">
              <button type="button" className="button primary" onClick={scan}>
                Retry
              </button>
            </div>
          </section>
        )}

        {application && (
          <div className="pick" ref={picker}>
            <section>
              <h2>Choose a dependency</h2>
              {dependencies.length === 0 ? (
                <p className="lead">This project does not list any direct dependencies.</p>
              ) : (
                <>
                  <p className="lead">
                    {usable.length} of {dependencies.length} direct dependencies can be scanned.
                  </p>
                  {application.source.kind === "zip" && application.source.typescript && (
                    <p className="with-icon warn-icon">
                      <Icon name="alert" />
                      <span>
                        This project has TypeScript files. The scanner cannot read them yet, so the
                        result will be partial.
                      </span>
                    </p>
                  )}
                  {dependencies.length >= FILTER_FROM && (
                    <div className="field">
                      <label htmlFor="dependency-filter">Find a dependency</label>
                      <input
                        id="dependency-filter"
                        type="search"
                        value={filter}
                        autoComplete="off"
                        onChange={(event) => setFilter(event.target.value)}
                      />
                    </div>
                  )}
                  <fieldset className="dependencies">
                    <legend className="sr-only">Detected dependencies</legend>
                    {shown.map((item) => (
                      <label key={keyOf(item)} className={item.version ? undefined : "disabled"}>
                        <input
                          type="radio"
                          name="dependency"
                          disabled={!item.version}
                          checked={selected === keyOf(item)}
                          onChange={() => {
                            setSelected(keyOf(item));
                            setVersionError("");
                          }}
                        />
                        <span>
                          <code>
                            {item.name}
                            {item.version && ` ${item.version}`}
                          </code>
                          <small>
                            {item.problem ??
                              `${ecosystemName[item.ecosystem]}${item.development ? ", development" : ""}, ${item.manifest}`}
                          </small>
                        </span>
                      </label>
                    ))}
                    {shown.length === 0 && <p>No dependency matches.</p>}
                  </fieldset>
                </>
              )}
            </section>

            <section className={`version ${dependency?.version ? "" : "waiting"}`}>
              {dependency?.version ? (
                <form
                  noValidate
                  onSubmit={(event: FormEvent) => {
                    event.preventDefault();
                    scan();
                  }}
                >
                  <h2>Choose the new version</h2>
                  <div className="field">
                    <label htmlFor="new-version">New version of {dependency.name}</label>
                    <input
                      id="new-version"
                      ref={versionInput}
                      value={version}
                      autoComplete="off"
                      spellCheck={false}
                      aria-invalid={Boolean(versionError)}
                      aria-describedby="new-version-help"
                      onChange={(event) => {
                        setVersion(event.target.value);
                        setVersionError("");
                      }}
                    />
                    <p id="new-version-help" className={versionError ? "field-error" : "field-hint"}>
                      {versionError || `Your project uses ${dependency.version}`}
                    </p>
                  </div>
                  <button type="submit" className="button primary large">
                    Scan application
                  </button>
                </form>
              ) : (
                <p className="lead">Pick a dependency to choose its new version.</p>
              )}
            </section>
          </div>
        )}
      </div>
    </main>
  );
}
