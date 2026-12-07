
import { useState } from "react";
import {
  NavLink,
  useNavigate,
} from "react-router-dom";
import { useAuth } from "../context/AuthContext";

export default function Navbar({ backendStatus = "" }) {
  const navigate = useNavigate();
  const { user, logout } = useAuth();
  const [menuOpen, setMenuOpen] = useState(false);

  function handleLogout() {
    setMenuOpen(false);
    logout();
    navigate("/login", { replace: true });
  }

  function closeMenu() {
    setMenuOpen(false);
  }

  return (
    <header className="top-navbar">
      <div className="navbar-inner">

        <button
          className="navbar-logo"
          onClick={() => navigate("/dashboard")}
        >
          <span className="logo-mark">L</span>
          <span className="logo-text">
            <strong>LogHub</strong>
            <small>INTELLIGENT LOG ANALYSIS</small>
          </span>
        </button>

        <button
          className="mobile-menu-toggle"
          aria-label="Toggle navigation"
          aria-expanded={menuOpen}
          onClick={() => setMenuOpen(!menuOpen)}
        >
          <span />
          <span />
          <span />
        </button>

        <div className={`navbar-menu ${menuOpen ? "open" : ""}`}>

          <nav className="navbar-links">
            <NavLink
              to="/dashboard"
              onClick={closeMenu}
              className={({ isActive }) =>
                isActive ? "navbar-link active" : "navbar-link"
              }
            >
              Dashboard
            </NavLink>

            <NavLink
              to="/reports"
              onClick={closeMenu}
              className={({ isActive }) =>
                isActive ? "navbar-link active" : "navbar-link"
              }
            >
              My Reports
            </NavLink>
          </nav>

          <div className="navbar-right">

            {backendStatus && (
              <div className="navbar-status">
                <span
                  className={`status-dot ${
                    backendStatus.toLowerCase().includes("unavailable")
                      ? "offline"
                      : "online"
                  }`}
                />
                <span>{backendStatus}</span>
              </div>
            )}

            <div className="navbar-profile">
              <div className="profile-avatar">
                {(user?.name || user?.email || "U")
                  .charAt(0)
                  .toUpperCase()}
              </div>

              <div className="profile-info">
                <strong>{user?.name || "User"}</strong>
                <span>{user?.email || "Logged in"}</span>
              </div>
            </div>

            <button
              className="navbar-logout"
              onClick={handleLogout}
            >
              Logout <span>↗</span>
            </button>

          </div>
        </div>
      </div>
    </header>
  );
}
