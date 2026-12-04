import { BASE } from "../lib.js";
import { Alert, Logo } from "../ui.jsx";

const Brand = () => <div class="auth-brand"><Logo /><span>Gripen</span></div>;
const Code = () => (
  <label class="field"><span>Authenticator code</span>
    <input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" maxlength="7" required placeholder="123 456" /></label>
);

export function Login({ d }) {
  return (
    <div class="auth-card">
      <Brand />
      {!d.SetUp ? (
        <>
          <h1>Not set up yet</h1>
          <p class="muted">Open the setup link printed by <code>sudo gripen install</code>. Lost it? Run <code>sudo gripen admin-reset</code> on the server to get a new one.</p>
        </>
      ) : (
        <>
          <h1>Sign in</h1>
          <Alert>{d.Error}</Alert>
          <form method="post" action={BASE + "/login"} class="stack">
            <label class="field"><span>Username</span>
              <input name="name" autocomplete="username" autocapitalize="none" required autofocus defaultValue={d.Name || ""} /></label>
            <label class="field"><span>Password</span>
              <input name="password" type="password" autocomplete="current-password" required /></label>
            <Code />
            <button class="btn primary block">Sign in</button>
          </form>
        </>
      )}
    </div>
  );
}

export function Setup({ d }) {
  if (d.BadToken) return (
    <div class="auth-card wide">
      <Brand />
      <h1>Setup link invalid</h1>
      <p class="muted">Use the exact link printed by <code>sudo gripen install</code>, or run <code>sudo gripen admin-reset</code> on the server for a new one.</p>
    </div>
  );
  return (
    <div class="auth-card wide">
      <Brand />
      <div class="stack">
        <h1>Welcome to Gripen</h1>
        <p class="muted">Create your admin account. Sign-in uses a password and an authenticator app.</p>
      </div>
      <Alert>{d.Error}</Alert>
      <form method="post" action={BASE + "/setup"} class="stack">
        <input type="hidden" name="token" value={d.Token} />
        <input type="hidden" name="secret" value={d.Secret} />
        <span class="section-label">1 · Account</span>
        <label class="field"><span>Username</span>
          <input name="name" defaultValue={d.Name || ""} autocomplete="username" autocapitalize="none" required pattern="[a-z][a-z0-9_.\-]{1,31}" /></label>
        <div class="grid2">
          <label class="field"><span>Password</span>
            <input name="password" type="password" autocomplete="new-password" minlength="12" maxlength="72" required />
            <small>At least 12 characters.</small></label>
          <label class="field"><span>Confirm password</span>
            <input name="confirm" type="password" autocomplete="new-password" minlength="12" maxlength="72" required /></label>
        </div>
        <span class="section-label">2 · Authenticator</span>
        <div class="totp">
          {d.QR && <img src={d.QR} alt="QR code to add Gripen to your authenticator app" />}
          <div>
            <p>Scan this with your authenticator app, or enter the key by hand:</p>
            <code class="secret">{d.Secret}</code>
          </div>
        </div>
        <Code />
        <button class="btn primary block lg">Create account</button>
      </form>
    </div>
  );
}
