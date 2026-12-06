import Logo from './Logo.jsx'

// Two-column layout for log in, sign up and reset password (A-01, A-02, A-05, A-06):
// navy brand panel on the left, form on the right.
export default function AuthLayout({ children }) {
  return (
    <div className="auth">
      <section className="auth-aside">
        <Logo tone="light" to="/login" />
        <div>
          <h1>
            Detect intrusions.
            <br />
            Let analysts decide.
          </h1>
          <p>
            Machine learning flags suspicious network traffic as it happens. Your team confirms or
            dismisses each alert, and every decision makes detection better.
          </p>
        </div>
      </section>
      <main className="auth-main">{children}</main>
    </div>
  )
}

// Single centred card for the check email and account activated pages (A-03, A-04, E-04).
export function CenteredCard({ children }) {
  return (
    <div className="centered">
      <header className="centered-top">
        <Logo small to="/login" />
      </header>
      <main className="centered-body">
        <section className="card centered-card">{children}</section>
      </main>
    </div>
  )
}
