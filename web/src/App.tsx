import { Link, NavLink, Route, Routes, useLocation } from "react-router-dom";
import { apiConfigured } from "./api/client";
import { hosted } from "./api/session";
import { SignInGate } from "./components/SignInGate";
import { BenchmarkPage } from "./pages/BenchmarkPage";
import { HistoryPage } from "./pages/HistoryPage";
import { InvitePage } from "./pages/InvitePage";
import { NewScanPage } from "./pages/NewScanPage";
import { ReportPage } from "./pages/ReportPage";

export function App() {
  const { pathname, hash } = useLocation();
  const fragment = new URLSearchParams(hash.slice(1));
  if (
    hosted &&
    (pathname === "/auth/invite" ||
      (pathname === "/" && (fragment.get("type") === "invite" || fragment.has("error_code"))))
  ) {
    return <InvitePage fragment={hash} />;
  }

  return (
    <>
      <header className="nav">
        <div className="wrap">
          <Link className="brand" to="/">
            ChainProof
          </Link>
          <nav aria-label="Primary">
            <NavLink to="/" end>
              New scan
            </NavLink>
            <NavLink to="/history">History</NavLink>
            <NavLink to="/benchmark">Benchmark</NavLink>
          </nav>
        </div>
      </header>
      <Routes>
        <Route path="/" element={apiConfigured ? <SignInGate><NewScanPage /></SignInGate> : (
          <main className="wrap page">
            <h1 className="display">Hosted dashboard preview</h1>
            <p className="lead">
              The scan service is not connected. You can view the controlled benchmark while
              live comparisons and report history are unavailable.
            </p>
            <Link to="/benchmark">View benchmark</Link>
          </main>
        )} />
        <Route path="/history" element={apiConfigured ? <SignInGate><HistoryPage /></SignInGate> : <HistoryPage />} />
        <Route path="/benchmark" element={<BenchmarkPage />} />
        <Route path="/scans/:scanId" element={apiConfigured ? <SignInGate><ReportPage /></SignInGate> : <ReportPage />} />
        <Route
          path="*"
          element={
            <main className="wrap page">
              <h1 className="display">Page not found</h1>
              <p>
                <Link to="/">New scan</Link>
              </p>
            </main>
          }
        />
      </Routes>
    </>
  );
}
