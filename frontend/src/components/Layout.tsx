import { ShieldAlert, Scale, Upload } from "lucide-react";
import type { ReactNode } from "react";
import { NavLink } from "react-router-dom";

export function Layout({ children }: { children: ReactNode }) {
  return (
    <div>
      <header className="topbar">
        <div className="topbar-inner">
          <NavLink to="/" className="brand">
            <ShieldAlert size={22} />
            <span>APK Vulnerability Scanner &amp; Remediation Advisor</span>
          </NavLink>
          <nav className="nav-links">
            <NavLink
              to="/"
              end
              className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}
            >
              <span className="row" style={{ gap: "0.35rem" }}>
                <Upload size={15} /> Upload &amp; Scans
              </span>
            </NavLink>
            <NavLink
              to="/ethics"
              className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}
            >
              <span className="row" style={{ gap: "0.35rem" }}>
                <Scale size={15} /> Ethics &amp; Scope
              </span>
            </NavLink>
          </nav>
        </div>
      </header>
      <main className="container">{children}</main>
    </div>
  );
}
