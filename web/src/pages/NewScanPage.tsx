import { useRef, useState, type FormEvent } from "react";
import { runDemoScan, runRegistryScan } from "../api/client";
import type { DemoCase, Ecosystem, RegistryScanRequest } from "../api/types";
import { AnswerGuide } from "../components/AnswerGuide";
import { CodeReveal } from "../components/CodeReveal";
import { Icon } from "../components/Icon";
import { Loading, ScanFailed } from "../components/ScanStates";
import { ScanModes } from "../components/ScanModes";
import { DEMO_FILES } from "../lib/demoFiles";
import { ecosystemName } from "../lib/presentation";
import { errorText } from "../lib/report";
import { useScan } from "../lib/useScan";
import { useTitle } from "../lib/useTitle";

const CASES: { id: DemoCase; text: string }[] = [
  { id: "hook", text: "New install script" },
  { id: "review", text: "New network call" },
  { id: "clean", text: "Version number only" },
  { id: "hook_fixed", text: "Install script removed" },
];

const DEMO_STEPS = [
  "Reads both versions as text",
  "Finds what the new one can do",
  "Checks whether it can run",
  "Gives a decision with proof",
];
const REGISTRY_STEPS = ["Downloads both versions", "Checks their checksums", ...DEMO_STEPS];

type Fields = { ecosystem: Ecosystem; package: string; old: string; new: string };
const SAMPLES: Fields[] = [
  { ecosystem: "npm", package: "is-number", old: "6.0.0", new: "7.0.0" },
  { ecosystem: "npm", package: "axios", old: "1.6.0", new: "1.7.0" },
  { ecosystem: "npm", package: "lodash", old: "4.17.19", new: "4.17.20" },
  { ecosystem: "pypi", package: "requests", old: "2.31.0", new: "2.32.3" },
];
type FieldErrors = Partial<Record<keyof Fields, string>>;

// Early hints only. The server makes the final decision about names and versions.
export const EXACT = {
  npm: /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/,
  pypi: /^v?\d[0-9A-Za-z.!+_-]*$/,
};

export function validate(fields: Fields): FieldErrors {
  const errors: FieldErrors = {};
  const exact = EXACT[fields.ecosystem];
  if (!fields.package) errors.package = "Enter a package name";
  if (fields.old && !exact.test(fields.old)) errors.old = "Enter an exact version";
  if (!exact.test(fields.new)) errors.new = "Enter an exact version";
  else if (fields.old === fields.new) errors.new = "Enter a different version";
  return errors;
}

export function NewScanPage() {
  useTitle("New scan");
  const [demo, setDemo] = useState<DemoCase>("hook");
  const [fields, setFields] = useState<Fields>({
    ecosystem: "npm",
    package: "is-number",
    old: "6.0.0",
    new: "7.0.0",
  });
  const [errors, setErrors] = useState<FieldErrors>({});
  const [kind, setKind] = useState<"demo" | "registry">("demo");
  const demoHeading = useRef<HTMLHeadingElement>(null);
  const form = useRef<HTMLFormElement>(null);
  const { state, start, cancel } = useScan();

  const runDemo = () => {
    setKind("demo");
    void start(`Demo case: ${demo}`, (signal) => runDemoScan(demo, signal));
  };

  const runRegistry = () => {
    const input: RegistryScanRequest = {
      ecosystem: fields.ecosystem,
      package: fields.package.trim(),
      old: fields.old.trim() || null,
      new: fields.new.trim(),
    };
    const found = validate({ ...input, old: input.old ?? "" });
    setErrors(found);
    const firstInvalid = Object.keys(found)[0];
    if (firstInvalid) {
      form.current?.querySelector<HTMLElement>(`[name="${firstInvalid}"]`)?.focus();
      return;
    }
    setKind("registry");
    const versions = input.old ? `${input.old} → ${input.new}` : `${input.new} (new package)`;
    void start(`${input.package} ${versions}, ${ecosystemName[input.ecosystem]}`, (signal) =>
      runRegistryScan(input, signal),
    );
  };

  if (state.status === "running") {
    return (
      <Loading
        label={state.label}
        steps={kind === "demo" ? DEMO_STEPS : REGISTRY_STEPS}
        onCancel={cancel}
      />
    );
  }
  if (state.status === "failed" && kind === "demo") {
    return <ScanFailed label={state.label} error={state.error} onRetry={runDemo} onBack={cancel} />;
  }

  const field = (name: "package" | "old" | "new", label: string, hint?: string) => (
    <div className="field">
      <label htmlFor={name}>{label}</label>
      <input
        id={name}
        name={name}
        value={fields[name]}
        autoComplete="off"
        autoCapitalize="none"
        spellCheck={false}
        aria-invalid={Boolean(errors[name])}
        aria-describedby={errors[name] || hint ? `${name}-help` : undefined}
        onChange={(event) => {
          setFields({ ...fields, [name]: event.target.value });
          setErrors({ ...errors, [name]: undefined });
        }}
      />
      {(errors[name] || hint) && (
        <p id={`${name}-help`} className={errors[name] ? "field-error" : "field-hint"}>
          {errors[name] ?? hint}
        </p>
      )}
    </div>
  );

  return (
    <main>
      <div className="signal hero">
        <div className="wrap">
          <ScanModes />
          <h1 className="display">Should this update merge?</h1>
          <section className="hero-task" aria-label="Demo scan">
            <div className="hero-controls">
              <h2 ref={demoHeading} tabIndex={-1}>
                Try a demo case
              </h2>
              <p>Drag across the code to see what the update changed. Then ask ChainProof.</p>
              <fieldset className="choices">
                <legend className="sr-only">Demo cases</legend>
                {CASES.map(({ id, text }) => (
                  <label key={id}>
                    <input
                      type="radio"
                      name="demo-case"
                      value={id}
                      checked={demo === id}
                      onChange={() => setDemo(id)}
                    />
                    <span>{text}</span>
                  </label>
                ))}
              </fieldset>
              <button type="button" className="button primary large" onClick={runDemo}>
                Run scan
              </button>
            </div>
            <CodeReveal key={demo} file={DEMO_FILES[demo]} />
          </section>
        </div>
      </div>

      <div className="wrap page">
        {state.status === "failed" && (
          <section className="notice" role="alert">
            <p className="with-icon error-icon">
              <Icon name="alert" />
              {errorText(state.error)} No verdict was produced.
            </p>
            {state.error.mappings.map((mapping) => (
              <p key={mapping.identifier} className="notice-mapping">
                Related standard: {mapping.framework}, {mapping.identifier} {mapping.title}
              </p>
            ))}
            <div className="actions">
              <button type="button" className="button primary" onClick={runRegistry}>
                Retry
              </button>
              <button
                type="button"
                className="button"
                onClick={() => {
                  cancel();
                  demoHeading.current?.focus();
                }}
              >
                Try a demo case
              </button>
            </div>
          </section>
        )}

        <section className="compare">
          <div>
            <h2>Compare a package</h2>
            <p className="lead">Checks two real versions from npm or PyPI.</p>
            <div className="samples" role="group" aria-label="Fill in a real update">
              <span>Fill in an example</span>
              {SAMPLES.map((sample) => (
                <button
                  key={sample.package}
                  type="button"
                  className="button small"
                  onClick={() => {
                    setFields(sample);
                    setErrors({});
                  }}
                >
                  {sample.package}
                </button>
              ))}
            </div>
          </div>
          <form
            ref={form}
            noValidate
            onSubmit={(event: FormEvent) => {
              event.preventDefault();
              runRegistry();
            }}
          >
            <div className="fields">
              <div className="field">
                <label htmlFor="ecosystem">Ecosystem</label>
                <select
                  id="ecosystem"
                  value={fields.ecosystem}
                  onChange={(event) =>
                    setFields({ ...fields, ecosystem: event.target.value as Ecosystem })
                  }
                >
                  <option value="npm">npm</option>
                  <option value="pypi">PyPI</option>
                </select>
              </div>
              {field("package", "Package name")}
              {field("old", "Old version", "Leave empty for a new package")}
              {field("new", "New version")}
            </div>
            <button type="submit" className="button primary large">
              Compare versions
            </button>
          </form>
        </section>
      </div>

      <AnswerGuide />
    </main>
  );
}
