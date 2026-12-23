import { NavLink } from "react-router-dom";

export function ScanModes() {
  return (
    <nav className="modes" aria-label="Scan type">
      <NavLink to="/" end>
        Package scan
      </NavLink>
      <NavLink to="/application">Application scan</NavLink>
    </nav>
  );
}
