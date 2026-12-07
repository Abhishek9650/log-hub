
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";

export default function Signup() {
  const navigate = useNavigate();
  const { signup } = useAuth();

  const [formData, setFormData] = useState({
    name: "",
    email: "",
    password: "",
    confirmPassword: "",
  });

  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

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

    const name = formData.name.trim();
    const email = formData.email.trim().toLowerCase();

    if (!name || !email || !formData.password) {
      setError("Please complete all required fields.");
      return;
    }

    if (formData.password.length < 8) {
      setError("Password must contain at least 8 characters.");
      return;
    }

    if (formData.password !== formData.confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    setLoading(true);

    try {
      await signup(name, email, formData.password);
      navigate("/dashboard", { replace: true });
    } catch (err) {
      setError(err.message || "Could not create your account.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="auth-page">
      {/* Branding panel */}
      <section className="auth-visual">
        <div className="auth-brand">
          <div className="auth-logo">L</div>
          <span>LogHub</span>
        </div>

        <div className="auth-visual-content">
          <span className="auth-tag">
            YOUR LOGS. YOUR INTELLIGENCE.
          </span>

          <h1>
            Take control
            <br />
            of your <span>systems.</span>
          </h1>

          <p>
            Create your workspace and bring your server logs,
            anomaly detection and security insights together.
          </p>

          <div className="auth-feature-list">
            <div className="auth-feature">
              <span className="feature-icon">01</span>
              <div>
                <strong>Your own workspace</strong>
                <p>Keep your analysis and reports associated with your account.</p>
              </div>
            </div>

            <div className="auth-feature">
              <span className="feature-icon">02</span>
              <div>
                <strong>Intelligent detection</strong>
                <p>Investigate unusual patterns across your logs.</p>
              </div>
            </div>

            <div className="auth-feature">
              <span className="feature-icon">03</span>
              <div>
                <strong>Report history</strong>
                <p>Access your previous analyses whenever you need them.</p>
              </div>
            </div>
          </div>
        </div>

        <div className="auth-visual-footer">
          LOGHUB · INTELLIGENT MONITORING PLATFORM
        </div>
      </section>

      {/* Signup form */}
      <section className="auth-form-section">
        <div className="auth-form-container">
          <div className="auth-mobile-brand">
            <div className="auth-logo">L</div>
            <span>LogHub</span>
          </div>

          <div className="auth-heading">
            <span className="auth-tag">GET STARTED</span>
            <h2>Create your account</h2>
            <p>
              Set up your personal LogHub workspace.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="auth-form">
            <div className="form-group">
              <label htmlFor="name">Full name</label>
              <input
                id="name"
                type="text"
                name="name"
                placeholder="Enter your name"
                value={formData.name}
                onChange={handleChange}
                autoComplete="name"
                maxLength={100}
                required
              />
            </div>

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
                  placeholder="Minimum 8 characters"
                  value={formData.password}
                  onChange={handleChange}
                  autoComplete="new-password"
                  minLength={8}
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

            <div className="form-group">
              <label htmlFor="confirmPassword">Confirm password</label>

              <div className="password-wrapper">
                <input
                  id="confirmPassword"
                  type={showConfirmPassword ? "text" : "password"}
                  name="confirmPassword"
                  placeholder="Re-enter your password"
                  value={formData.confirmPassword}
                  onChange={handleChange}
                  autoComplete="new-password"
                  required
                />

                <button
                  type="button"
                  className="password-toggle"
                  onClick={() =>
                    setShowConfirmPassword((value) => !value)
                  }
                >
                  {showConfirmPassword ? "Hide" : "Show"}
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
                  Creating account...
                </>
              ) : (
                <>
                  Create account
                  <span>→</span>
                </>
              )}
            </button>
          </form>

          <div className="auth-divider">
            <span>SECURE REGISTRATION</span>
          </div>

          <p className="auth-switch">
            Already have an account?
            <Link to="/login"> Sign in</Link>
          </p>

          <div className="auth-security-note">
            <span>◈</span>
            Your password is securely hashed by the backend.
          </div>
        </div>

        <footer className="auth-footer">
          © {new Date().getFullYear()} LogHub. All rights reserved.
        </footer>
      </section>
    </div>
  );
}
