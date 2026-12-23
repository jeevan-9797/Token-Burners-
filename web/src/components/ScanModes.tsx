import { NavLink } from "react-router-dom";

export function ScanModes() {
  return (
    <nav className="modes" aria-label="Scan type">
      <NavLink to="/" end>
        <strong>Package scan</strong>
        <span>Compare two versions of a package</span>
      </NavLink>
      <NavLink to="/application">
        <strong>Application scan</strong>
        <span>Check whether an update reaches your code</span>
      </NavLink>
    </nav>
  );
}
