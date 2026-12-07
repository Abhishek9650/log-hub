import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";

export default function Login() {
  const navigate = useNavigate();
  const { login } = useAuth();

  const [formData, setFormData] = useState({
    email: "",
    password: "",
  });

  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [showPassword, setShowPassword] = useState(false);

  function handleChange(event) {
    const { name, value } = event.target;

    setFormData((previous) => ({
      ...previous,
      [name]: value,
    }));
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");

    const email = formData.email.trim().toLowerCase();

    if (!email || !formData.password) {
      setError("Please enter your email and password.");
      return;
    }

    setLoading(true);

    try {
      await login(email, formData.password);
      navigate("/dashboard", { replace: true });
    } catch (err) {
      setError(err.message || "Unable to log in. Please try again.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="auth-page">
      {/* Left branding panel */}
      <section className="auth-visual">
        <div className="auth-brand">
          <div className="auth-logo">L</div>
          <span>LogHub</span>
        </div>

        <div className="auth-visual-content">
          <span className="auth-tag">
            INTELLIGENT LOG ANALYSIS
          </span>

          <h1>
            See beyond
            <br />
            your <span>logs.</span>
          </h1>

          <p>
            Monitor system activity, detect anomalies and
            investigate security threats with intelligent
            log analysis.
          </p>

          <div className="auth-feature-list">
            <div className="auth-feature">
              <span className="feature-icon">01</span>
              <div>
                <strong>Multi-layer detection</strong>
                <p>Rules, machine learning and AI analysis</p>
              </div>
            </div>

            <div className="auth-feature">
              <span className="feature-icon">02</span>
              <div>
                <strong>Security intelligence</strong>
                <p>Identify unusual and suspicious activity</p>
              </div>
            </div>

            <div className="auth-feature">
              <span className="feature-icon">03</span>
              <div>
                <strong>Centralized reports</strong>
                <p>Access and download your analysis history</p>
              </div>
            </div>
          </div>
        </div>

        <div className="auth-visual-footer">
          LOGHUB · INTELLIGENT MONITORING PLATFORM
        </div>
      </section>

      {/* Right login panel */}
      <section className="auth-form-section">
        <div className="auth-form-container">
          <div className="auth-mobile-brand">
            <div className="auth-logo">L</div>
            <span>LogHub</span>
          </div>

          <div className="auth-heading">
            <span className="auth-tag">WELCOME BACK</span>
            <h2>Sign in to LogHub</h2>
            <p>
              Enter your credentials to access your workspace.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="auth-form">
            <div className="form-group">
              <label htmlFor="email">Email address</label>

              <input
                id="email"
                type="email"
                name="email"
                placeholder="you@example.com"
                value={formData.email}
                onChange={handleChange}
                autoComplete="email"
                required
              />
            </div>

            <div className="form-group">
              <label htmlFor="password">Password</label>

              <div className="password-wrapper">
                <input
                  id="password"
                  type={showPassword ? "text" : "password"}
                  name="password"
                  placeholder="Enter your password"
                  value={formData.password}
                  onChange={handleChange}
                  autoComplete="current-password"
                  required
                />

                <button
                  type="button"
                  className="password-toggle"
                  onClick={() => setShowPassword((value) => !value)}
                >
                  {showPassword ? "Hide" : "Show"}
                </button>
              </div>
            </div>

            {error && (
              <div className="auth-error" role="alert">
                <span>!</span>
                {error}
              </div>
            )}

            <button
              type="submit"
              className="auth-submit-button"
              disabled={loading}
            >
              {loading ? (
                <>
                  <span className="auth-spinner" />
                  Signing in...
                </>
              ) : (
                <>
                  Sign in
                  <span>→</span>
                </>
              )}
            </button>
          </form>

          <div className="auth-divider">
            <span>SECURE ACCESS</span>
          </div>

          <p className="auth-switch">
            Don't have an account?
            <Link to="/signup"> Create account</Link>
          </p>

          <div className="auth-security-note">
            <span>◈</span>
            Your account and reports are protected by
            authenticated access.
          </div>
        </div>

        <footer className="auth-footer">
          © {new Date().getFullYear()} LogHub. All rights reserved.
        </footer>
      </section>
    </div>
  );
}
