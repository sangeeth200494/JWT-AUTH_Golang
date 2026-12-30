// Base API URL configuration
const API_BASE = window.location.port === '4000' ? '' : 'http://localhost:4000';

// Safe session metadata cache (never holds raw JWT credentials)
let currentSession = null;
let sessionExpiryTimer = null;

// Forgot-password flow state (in-memory only)
let resetSession = { email: '', token: '', expired: false };
let resendTimer = null;
let expiryTimer = null;

// View routing between auth workspace and dashboard workspace
function showView(viewName) {
  const validViews = ['login', 'register', 'forgot', 'dashboard'];
  const view = validViews.includes(viewName) ? viewName : 'login';

  const authShell = document.getElementById('auth-shell');
  const dashboardView = document.getElementById('dashboard-view');

  ['login', 'register', 'forgot'].forEach(name => {
    const section = document.getElementById(name + '-view');
    if (section) section.classList.toggle('hidden', name !== view);
  });

  document.getElementById('top-link-login')?.classList.toggle('active', view === 'login');
  document.getElementById('top-link-register')?.classList.toggle('active', view === 'register');

  if (view === 'dashboard') {
    if (authShell) authShell.classList.add('hidden');
    if (dashboardView) dashboardView.classList.remove('hidden');
    clearForgotTimers();
    loadDashboardSession();
  } else {
    if (dashboardView) dashboardView.classList.add('hidden');
    if (authShell) authShell.classList.remove('hidden');
    stopSessionCountdown();
    if (view === 'forgot') {
      resetForgotFlow();
    } else {
      clearForgotTimers();
    }
  }

  const nextUrl = view === 'login' ? '/login' : '/' + view;
  if (window.location.pathname !== nextUrl) {
    history.replaceState(null, '', nextUrl);
  }
}

// Accessible, XSS-safe alert banner renderer
function showAlert(containerId, message, type = 'info') {
  const container = document.getElementById(containerId);
  if (!container) return;

  const wrapper = document.createElement('div');
  wrapper.className = `alert alert-${type}`;
  wrapper.appendChild(createAlertIcon(type));

  const text = document.createElement('span');
  text.textContent = message;
  wrapper.appendChild(text);

  container.innerHTML = '';
  container.appendChild(wrapper);
  container.classList.remove('hidden');
}

function createAlertIcon(type) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('width', '15');
  svg.setAttribute('height', '15');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('class', 'alert-icon');
  svg.setAttribute('aria-hidden', 'true');

  const circle = document.createElementNS(ns, 'circle');
  circle.setAttribute('cx', '12');
  circle.setAttribute('cy', '12');
  circle.setAttribute('r', '10');
  svg.appendChild(circle);

  if (type === 'success') {
    const check = document.createElementNS(ns, 'polyline');
    check.setAttribute('points', '9 12 11 14 15 10');
    svg.appendChild(check);
  } else if (type === 'danger') {
    const l1 = document.createElementNS(ns, 'line');
    l1.setAttribute('x1', '12'); l1.setAttribute('y1', '8'); l1.setAttribute('x2', '12'); l1.setAttribute('y2', '12');
    const l2 = document.createElementNS(ns, 'line');
    l2.setAttribute('x1', '12'); l2.setAttribute('y1', '16'); l2.setAttribute('x2', '12.01'); l2.setAttribute('y2', '16');
    svg.append(l1, l2);
  } else {
    const l1 = document.createElementNS(ns, 'line');
    l1.setAttribute('x1', '12'); l1.setAttribute('y1', '16'); l1.setAttribute('x2', '12'); l1.setAttribute('y2', '12');
    const l2 = document.createElementNS(ns, 'line');
    l2.setAttribute('x1', '12'); l2.setAttribute('y1', '8'); l2.setAttribute('x2', '12.01'); l2.setAttribute('y2', '8');
    svg.append(l1, l2);
  }
  return svg;
}

function clearAlert(containerId) {
  const container = document.getElementById(containerId);
  if (!container) return;
  container.innerHTML = '';
  container.classList.add('hidden');
}

function togglePassword(inputId, button) {
  const input = document.getElementById(inputId);
  if (!input) return;
  const showing = input.type === 'text';
  input.type = showing ? 'password' : 'text';
  button.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
  button.innerHTML = showing
    ? '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle></svg>'
    : '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"></path><line x1="1" y1="1" x2="23" y2="23"></line></svg>';
}

// Sign In — relies strictly on HttpOnly cookie established by backend
async function handleLogin(e) {
  if (e) e.preventDefault();
  clearAlert('login-alert');

  const email = document.getElementById('login-email').value.trim();
  const password = document.getElementById('login-password').value;

  if (!email || !password) {
    showAlert('login-alert', 'Enter both your email address and password.', 'danger');
    return;
  }

  const submitBtn = document.getElementById('btn-login-submit');
  submitBtn.textContent = 'Signing in...';
  submitBtn.disabled = true;

  try {
    const res = await fetch(`${API_BASE}/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({ email, password })
    });
    const data = await res.json();

    if (res.ok && data.code === 200) {
      document.getElementById('login-password').value = '';
      showView('dashboard');
    } else {
      showAlert('login-alert', data.details || data.message || 'Invalid email or password.', 'danger');
    }
  } catch (err) {
    showAlert('login-alert', `Could not reach the server: ${err.message}.`, 'danger');
  } finally {
    submitBtn.textContent = 'Sign in';
    submitBtn.disabled = false;
  }
}

// Register
async function handleRegister(e) {
  if (e) e.preventDefault();
  clearAlert('register-alert');

  const username = document.getElementById('reg-username').value.trim();
  const email = document.getElementById('reg-email').value.trim();
  const password = document.getElementById('reg-password').value;
  const full_name = document.getElementById('reg-fullname').value.trim();
  const phone_number = document.getElementById('reg-phone').value.trim();

  if (!username || !email || !password) {
    showAlert('register-alert', 'Username, email, and password are required.', 'danger');
    return;
  }
  if (password.length < 8 || password.length > 72 || !/[A-Za-z]/.test(password) || !/\d/.test(password)) {
    showAlert('register-alert', 'Password must be 8–72 characters and include a letter and a number.', 'danger');
    return;
  }

  const submitBtn = document.getElementById('btn-register-submit');
  submitBtn.textContent = 'Creating account...';
  submitBtn.disabled = true;

  try {
    const res = await fetch(`${API_BASE}/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, email, password, full_name, phone_number })
    });
    const data = await res.json();

    if (res.ok && data.code === 201) {
      document.getElementById('form-register').reset();
      updateRegisterPasswordHints();
      document.getElementById('login-email').value = email;
      document.getElementById('login-password').value = '';
      showView('login');
      showAlert('login-alert', 'Account created. Sign in with your new credentials.', 'success');
    } else {
      showAlert('register-alert', data.details || data.message || 'Could not create account.', 'danger');
    }
  } catch (err) {
    showAlert('register-alert', `Could not reach the server: ${err.message}.`, 'danger');
  } finally {
    submitBtn.textContent = 'Create account';
    submitBtn.disabled = false;
  }
}

function updateRegisterPasswordHints() {
  const password = document.getElementById('reg-password')?.value || '';
  document.getElementById('reg-req-length')?.classList.toggle('met', password.length >= 8 && password.length <= 72);
  document.getElementById('reg-req-letter')?.classList.toggle('met', /[A-Za-z]/.test(password));
  document.getElementById('reg-req-number')?.classList.toggle('met', /\d/.test(password));
}

// Demo session initializer (uses HttpOnly cookie)
async function handleDemoToken() {
  clearAlert('login-alert');
  const btn = document.getElementById('btn-demo-login');
  const originalHTML = btn.innerHTML;
  btn.disabled = true;
  btn.textContent = 'Starting session...';

  try {
    const res = await fetch(`${API_BASE}/demo-token`, {
      credentials: 'same-origin'
    });
    const data = await res.json();
    if (res.ok && data.code === 200) {
      showView('dashboard');
    } else {
      showAlert('login-alert', data.details || data.message || 'Failed to start demo session.', 'danger');
    }
  } catch (err) {
    showAlert('login-alert', `Could not reach the server: ${err.message}.`, 'danger');
  } finally {
    btn.disabled = false;
    btn.innerHTML = originalHTML;
  }
}

// Dynamic Session Loader — fetches safe metadata only (never raw JWT)
async function loadDashboardSession() {
  try {
    const res = await fetch(`${API_BASE}/api/v1/auth/session`, {
      method: 'GET',
      credentials: 'same-origin'
    });

    if (res.status === 401 || !res.ok) {
      currentSession = null;
      renderUnauthenticatedDashboard();
      showView('login');
      showAlert('login-alert', 'Your session is inactive or expired. Please sign in.', 'danger');
      return;
    }

    const data = await res.json();
    if (data.authenticated) {
      currentSession = data;
      renderAuthenticatedDashboard(data);
      testProtectedEndpoint();
    } else {
      currentSession = null;
      showView('login');
    }
  } catch (err) {
    currentSession = null;
    showView('login');
    showAlert('login-alert', `Unable to verify session: ${err.message}.`, 'danger');
  }
}

function formatReadableDate(date) {
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit'
  });
}

function renderAuthenticatedDashboard(session) {
  const user = session.user || {};
  const displayName = user.username || 'User';
  const role = user.role || 'user';
  const initial = displayName.charAt(0).toUpperCase();

  document.getElementById('dash-welcome-user').textContent = displayName;
  document.getElementById('dash-chip-name').textContent = displayName;
  document.getElementById('dash-avatar').textContent = initial;
  document.getElementById('dash-avatar-sm').textContent = initial;
  document.getElementById('dash-hero-name').textContent = displayName;
  document.getElementById('dash-hero-meta').textContent = `Account ID #${user.id ?? '—'} · ${role}`;
  document.getElementById('dash-role-header').textContent = role;
  document.getElementById('dash-user-id').textContent = `#${user.id ?? '—'}`;
  document.getElementById('dash-username').textContent = displayName;
  document.getElementById('dash-role').textContent = role;
  document.getElementById('dash-status').textContent = user.status || 'active';

  const isActive = session.session_status === 'active';
  const statusBadge = document.getElementById('auth-status-badge');
  statusBadge.className = `status-badge ${isActive ? 'active' : 'inactive'}`;
  statusBadge.innerHTML = `<span class="status-dot ${isActive ? 'ok' : 'err'}"></span>${isActive ? 'Active' : 'Inactive'}`;

  document.getElementById('auth-token-type').textContent = session.token_type || 'Bearer JWT';
  document.getElementById('auth-masked-token').textContent = session.masked_token || '••••••••••••••••';

  const isValid = session.token_status === 'Valid';
  const tokenStatusBadge = document.getElementById('auth-token-status');
  tokenStatusBadge.textContent = session.token_status || (isValid ? 'Valid' : 'Expired');
  tokenStatusBadge.className = `status-badge ${isValid ? 'valid' : 'expired'}`;

  if (session.expires_at) {
    const expDate = new Date(session.expires_at);
    document.getElementById('auth-expiration').textContent = formatReadableDate(expDate);
    startSessionCountdown(expDate, isActive);
  } else {
    document.getElementById('auth-expiration').textContent = '—';
    document.getElementById('metric-time-left').textContent = '—';
    stopSessionCountdown();
  }
}

function renderUnauthenticatedDashboard() {
  stopSessionCountdown();
  const statusBadge = document.getElementById('auth-status-badge');
  statusBadge.className = 'status-badge inactive';
  statusBadge.innerHTML = '<span class="status-dot err"></span>Inactive';
  document.getElementById('auth-masked-token').textContent = '••••••••••••••••';
  document.getElementById('auth-token-status').textContent = 'Missing';
  document.getElementById('auth-token-status').className = 'status-badge expired';
  document.getElementById('auth-expiration').textContent = 'No active session';
  document.getElementById('metric-time-left').textContent = '—';
}

function startSessionCountdown(expiryDate, isActive) {
  stopSessionCountdown();
  const el = document.getElementById('metric-time-left');
  const pill = document.getElementById('header-session-pill');
  const pillText = document.getElementById('header-session-text');

  const tick = () => {
    const diffSec = Math.max(0, Math.floor((expiryDate.getTime() - Date.now()) / 1000));
    if (diffSec === 0) {
      el.textContent = 'Expired';
      pill.className = 'session-pill inactive';
      pill.innerHTML = '<span class="status-dot err"></span><span>Session expired</span>';
      stopSessionCountdown();
      return;
    }
    const hrs = Math.floor(diffSec / 3600);
    const mins = Math.floor((diffSec % 3600) / 60);
    const secs = diffSec % 60;
    const label = hrs > 0
      ? `${hrs}h ${String(mins).padStart(2, '0')}m`
      : `${mins}m ${String(secs).padStart(2, '0')}s`;
    el.textContent = `in ${label}`;
    pill.className = `session-pill${isActive ? '' : ' inactive'}`;
    if (pillText && pill.contains(pillText)) {
      pillText.textContent = `${isActive ? 'Active' : 'Inactive'} · ${label} left`;
    } else {
      pill.innerHTML = `<span class="status-dot ${isActive ? 'ok' : 'err'}"></span><span>${isActive ? 'Active' : 'Inactive'} · ${label} left</span>`;
    }
  };
  tick();
  sessionExpiryTimer = setInterval(tick, 1000);
}

function stopSessionCountdown() {
  if (sessionExpiryTimer) {
    clearInterval(sessionExpiryTimer);
    sessionExpiryTimer = null;
  }
}

// XSS-safe JSON syntax highlighter using DOM spans
function renderHighlightedJSON(container, obj) {
  const formatted = JSON.stringify(obj, null, 2);
  container.textContent = '';

  const tokenRe = /("(?:\\u[\da-fA-F]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g;
  let lastIndex = 0;
  let match;

  while ((match = tokenRe.exec(formatted)) !== null) {
    if (match.index > lastIndex) {
      container.appendChild(document.createTextNode(formatted.slice(lastIndex, match.index)));
    }
    const tok = match[0];
    const span = document.createElement('span');
    if (tok.startsWith('"')) {
      span.className = match[2] ? 'json-key' : 'json-str';
    } else if (tok === 'true' || tok === 'false' || tok === 'null') {
      span.className = 'json-bool';
    } else {
      span.className = 'json-num';
    }
    span.textContent = tok;
    container.appendChild(span);
    lastIndex = tokenRe.lastIndex;
  }
  if (lastIndex < formatted.length) {
    container.appendChild(document.createTextNode(formatted.slice(lastIndex)));
  }
}

// Live Protected Route Check
async function testProtectedEndpoint() {
  const resultBox = document.getElementById('protected-endpoint-result');
  const meta = document.getElementById('protected-http-meta');
  resultBox.textContent = 'Sending GET /protected...';
  meta.classList.add('hidden');

  const started = performance.now();
  try {
    const res = await fetch(`${API_BASE}/protected`, {
      method: 'GET',
      credentials: 'same-origin'
    });
    const elapsed = Math.round(performance.now() - started);
    const data = await res.json();

    meta.textContent = `${res.status} ${res.ok ? 'OK' : 'Error'} · ${elapsed} ms`;
    meta.className = `http-meta ${res.ok ? 'ok' : 'err'}`;
    renderHighlightedJSON(resultBox, data);
  } catch (err) {
    meta.textContent = 'Network error';
    meta.className = 'http-meta err';
    resultBox.textContent = `Request failed: ${err.message}`;
  }
}

// Sign Out
async function handleLogout() {
  try {
    await fetch(`${API_BASE}/api/v1/auth/logout`, {
      method: 'POST',
      credentials: 'same-origin'
    });
  } catch (e) {
    console.error('Logout error:', e);
  }

  currentSession = null;
  renderUnauthenticatedDashboard();
  showView('login');
  showAlert('login-alert', 'You have been signed out.', 'info');
}

// ===========================
// FORGOT PASSWORD / RECOVERY
// ===========================
function clearForgotTimers() {
  if (resendTimer) {
    clearInterval(resendTimer);
    resendTimer = null;
  }
  if (expiryTimer) {
    clearInterval(expiryTimer);
    expiryTimer = null;
  }
}

function resetForgotFlow() {
  clearForgotTimers();
  resetSession = { email: '', token: '', expired: false };
  clearAlert('forgot-alert');
  setForgotStep(1);

  document.getElementById('forgot-title').textContent = 'Reset your password';
  document.getElementById('forgot-subtitle').textContent = "Enter your email and we'll send a 6-digit verification code.";
  document.getElementById('form-forgot-email').classList.remove('hidden');
  document.getElementById('form-forgot-code').classList.add('hidden');
  document.getElementById('form-forgot-password').classList.add('hidden');
  document.getElementById('forgot-done').classList.add('hidden');
  document.getElementById('forgot-back-link').classList.remove('hidden');

  const emailBtn = document.getElementById('btn-forgot-email');
  emailBtn.disabled = false;
  emailBtn.textContent = 'Send verification code';

  const verifyBtn = document.getElementById('btn-forgot-verify');
  verifyBtn.disabled = false;
  verifyBtn.textContent = 'Verify code';

  const resendBtn = document.getElementById('btn-forgot-resend');
  resendBtn.disabled = false;
  resendBtn.textContent = 'Resend code';

  document.querySelectorAll('.otp-box').forEach(box => { box.value = ''; box.disabled = false; });
  document.getElementById('forgot-new-password').value = '';
  document.getElementById('forgot-confirm-password').value = '';
  document.getElementById('confirm-hint').classList.add('hidden');

  const expPill = document.getElementById('forgot-expiry-timer');
  if (expPill) {
    expPill.textContent = '10:00';
    expPill.classList.remove('expired');
  }
  updatePasswordHints();
}

function restartForgotEmail() {
  const prevEmail = resetSession.email;
  resetForgotFlow();
  if (prevEmail) {
    const emailInput = document.getElementById('forgot-email');
    emailInput.value = prevEmail;
    emailInput.focus();
  }
}

function setForgotStep(step) {
  ['email', 'code', 'password'].forEach((name, index) => {
    const item = document.getElementById('step-' + name);
    if (!item) return;
    item.classList.toggle('active', index + 1 === step);
    item.classList.toggle('done', index + 1 < step);
  });
  const fill = document.getElementById('stepper-fill');
  if (fill) {
    const pct = step <= 1 ? 0 : step === 2 ? 50 : 100;
    fill.style.width = pct + '%';
    fill.style.background = step >= 4 ? '#10b981' : '#1d4ed8';
  }
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, ch => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[ch]));
}

async function handleForgotEmail(e) {
  if (e) e.preventDefault();
  const email = document.getElementById('forgot-email').value.trim();
  if (!email) {
    showAlert('forgot-alert', 'Enter your email address.', 'danger');
    return;
  }
  await requestResetCode(email, false);
}

async function handleForgotResend() {
  if (!resetSession.email) return;
  await requestResetCode(resetSession.email, true);
}

async function requestResetCode(email, isResend) {
  clearAlert('forgot-alert');
  const button = document.getElementById(isResend ? 'btn-forgot-resend' : 'btn-forgot-email');
  const original = isResend ? 'Resend code' : 'Send verification code';
  button.disabled = true;
  button.textContent = 'Sending...';

  try {
    const res = await fetch(`${API_BASE}/forgot-password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email })
    });
    const data = await res.json();

    if (res.ok && data.code === 200) {
      resetSession.email = email;
      resetSession.expired = false;

      document.getElementById('form-forgot-email').classList.add('hidden');
      document.getElementById('form-forgot-code').classList.remove('hidden');
      document.getElementById('forgot-title').textContent = 'Check your email';
      document.getElementById('forgot-subtitle').textContent = 'Enter the 6-digit verification code to continue.';
      document.getElementById('forgot-destination').innerHTML =
        `Sent to <strong>${escapeHtml(data.masked_email || email)}</strong>`;
      setForgotStep(2);

      document.querySelectorAll('.otp-box').forEach(box => { box.value = ''; box.disabled = false; });
      const verifyBtn = document.getElementById('btn-forgot-verify');
      verifyBtn.disabled = false;
      verifyBtn.textContent = 'Verify code';

      const note = data.delivery === 'console'
        ? 'Development mail mode is active. Check the server terminal for your 6-digit code.'
        : 'A 6-digit code has been sent to your email address.';
      showAlert('forgot-alert', note, 'info');

      startResendCooldown(60);
      startCodeExpiryTimer(data.expires_in_seconds || 600);
      document.querySelector('.otp-box')?.focus();
    } else if (res.status === 429 && data.retry_after_seconds) {
      showAlert('forgot-alert', data.message || 'Please wait before requesting another code.', 'info');
      if (isResend) {
        startResendCooldown(data.retry_after_seconds);
      } else {
        button.disabled = false;
        button.textContent = original;
      }
    } else {
      showAlert('forgot-alert', data.message || 'Could not send a verification code.', 'danger');
      button.disabled = false;
      button.textContent = original;
    }
  } catch (err) {
    showAlert('forgot-alert', `Could not reach the server: ${err.message}.`, 'danger');
    button.disabled = false;
    button.textContent = original;
  }
}

function startResendCooldown(seconds) {
  const button = document.getElementById('btn-forgot-resend');
  if (!button) return;
  if (resendTimer) clearInterval(resendTimer);

  let left = Math.max(1, Math.ceil(seconds));
  button.disabled = true;
  button.textContent = `Resend in ${left}s`;

  resendTimer = setInterval(() => {
    left -= 1;
    if (left <= 0) {
      clearInterval(resendTimer);
      resendTimer = null;
      button.disabled = false;
      button.textContent = 'Resend code';
      return;
    }
    button.textContent = `Resend in ${left}s`;
  }, 1000);
}

function startCodeExpiryTimer(seconds) {
  const pill = document.getElementById('forgot-expiry-timer');
  if (!pill) return;
  if (expiryTimer) clearInterval(expiryTimer);

  let left = Math.max(0, Math.floor(seconds));
  pill.classList.remove('expired');

  const render = () => {
    const mins = Math.floor(left / 60);
    const secs = left % 60;
    pill.textContent = `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
  };
  render();

  expiryTimer = setInterval(() => {
    left -= 1;
    if (left <= 0) {
      clearInterval(expiryTimer);
      expiryTimer = null;
      resetSession.expired = true;
      pill.textContent = 'Expired';
      pill.classList.add('expired');
      document.querySelectorAll('.otp-box').forEach(box => { box.disabled = true; });
      document.getElementById('btn-forgot-verify').disabled = true;
      showAlert('forgot-alert', 'This code has expired. Click "Resend code" to get a new one.', 'danger');
      return;
    }
    render();
  }, 1000);
}

function bindOtpInputs() {
  const boxes = Array.from(document.querySelectorAll('.otp-box'));
  boxes.forEach((box, index) => {
    box.addEventListener('input', () => {
      box.value = box.value.replace(/\D/g, '').slice(-1);
      if (box.value && boxes[index + 1]) boxes[index + 1].focus();
    });
    box.addEventListener('keydown', event => {
      if (event.key === 'Backspace' && !box.value && boxes[index - 1]) {
        boxes[index - 1].focus();
      } else if (event.key === 'ArrowLeft' && boxes[index - 1]) {
        boxes[index - 1].focus();
      } else if (event.key === 'ArrowRight' && boxes[index + 1]) {
        boxes[index + 1].focus();
      }
    });
    box.addEventListener('paste', event => {
      const pasted = (event.clipboardData.getData('text') || '').replace(/\D/g, '').slice(0, 6);
      if (!pasted) return;
      event.preventDefault();
      pasted.split('').forEach((digit, digitIndex) => {
        if (boxes[digitIndex]) boxes[digitIndex].value = digit;
      });
      boxes[Math.min(pasted.length, boxes.length) - 1].focus();
    });
  });
}

function otpValue() {
  return Array.from(document.querySelectorAll('.otp-box')).map(box => box.value).join('');
}

async function handleForgotVerify(e) {
  if (e) e.preventDefault();
  clearAlert('forgot-alert');

  if (resetSession.expired) {
    showAlert('forgot-alert', 'This code has expired. Request a new one.', 'danger');
    return;
  }

  const code = otpValue();
  if (code.length !== 6) {
    showAlert('forgot-alert', 'Enter all 6 digits of your verification code.', 'danger');
    return;
  }

  const button = document.getElementById('btn-forgot-verify');
  button.disabled = true;
  button.textContent = 'Verifying...';

  try {
    const res = await fetch(`${API_BASE}/forgot-password/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: resetSession.email, code })
    });
    const data = await res.json();

    if (res.ok && data.reset_token) {
      clearForgotTimers();
      resetSession.token = data.reset_token;
      document.getElementById('form-forgot-code').classList.add('hidden');
      document.getElementById('form-forgot-password').classList.remove('hidden');
      document.getElementById('forgot-title').textContent = 'Set new password';
      document.getElementById('forgot-subtitle').textContent = 'Choose a strong password you have not used on this account.';
      setForgotStep(3);
      clearAlert('forgot-alert');
      document.getElementById('forgot-new-password').focus();
    } else if (res.status === 410 || res.status === 429) {
      resetSession.expired = true;
      document.querySelectorAll('.otp-box').forEach(box => { box.disabled = true; });
      button.textContent = 'Verify code';
      showAlert('forgot-alert', data.message || 'This code is no longer valid. Request a new one.', 'danger');
    } else {
      const remaining = Number.isInteger(data.attempts_remaining)
        ? ` (${data.attempts_remaining} attempt${data.attempts_remaining === 1 ? '' : 's'} remaining)`
        : '';
      showAlert('forgot-alert', (data.message || 'Incorrect verification code.') + remaining, 'danger');
      button.disabled = false;
      button.textContent = 'Verify code';
    }
  } catch (err) {
    showAlert('forgot-alert', `Could not reach the server: ${err.message}.`, 'danger');
    button.disabled = false;
    button.textContent = 'Verify code';
  }
}

function updatePasswordHints() {
  const password = document.getElementById('forgot-new-password')?.value || '';
  const checks = {
    'req-length': password.length >= 8 && password.length <= 72,
    'req-letter': /[A-Za-z]/.test(password),
    'req-number': /\d/.test(password)
  };
  Object.entries(checks).forEach(([id, met]) => {
    document.getElementById(id)?.classList.toggle('met', met);
  });

  const score = Object.values(checks).filter(Boolean).length;
  const color = score === 0 ? '' : score === 1 ? '#ef4444' : score === 2 ? '#f59e0b' : '#10b981';
  for (let i = 1; i <= 3; i++) {
    const bar = document.getElementById(`sbar-${i}`);
    if (bar) bar.style.background = i <= score ? color : '#e2e8f0';
  }
  const label = document.getElementById('strength-label');
  if (label) {
    label.textContent = score === 0 ? 'Enter password' : score === 1 ? 'Weak' : score === 2 ? 'Fair' : 'Strong';
    label.style.color = score === 0 ? '#64748b' : color;
  }
  updateConfirmHint();
}

function updateConfirmHint() {
  const password = document.getElementById('forgot-new-password')?.value || '';
  const confirm = document.getElementById('forgot-confirm-password')?.value || '';
  const hint = document.getElementById('confirm-hint');
  if (!hint) return;
  if (!confirm) {
    hint.classList.add('hidden');
    return;
  }
  hint.classList.remove('hidden');
  if (password === confirm) {
    hint.textContent = 'Passwords match.';
    hint.className = 'field-hint ok';
  } else {
    hint.textContent = 'Passwords do not match.';
    hint.className = 'field-hint error';
  }
}

async function handleForgotReset(e) {
  if (e) e.preventDefault();
  clearAlert('forgot-alert');

  const password = document.getElementById('forgot-new-password').value;
  const confirmPassword = document.getElementById('forgot-confirm-password').value;
  if (password !== confirmPassword) {
    showAlert('forgot-alert', 'Passwords do not match.', 'danger');
    return;
  }
  if (password.length < 8 || password.length > 72 || !/[A-Za-z]/.test(password) || !/\d/.test(password)) {
    showAlert('forgot-alert', 'Use 8–72 characters with at least one letter and one number.', 'danger');
    return;
  }

  const button = document.getElementById('btn-forgot-reset');
  button.disabled = true;
  button.textContent = 'Updating...';

  try {
    const res = await fetch(`${API_BASE}/forgot-password/reset`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({
        reset_token: resetSession.token,
        password,
        confirm_password: confirmPassword
      })
    });
    const data = await res.json();

    if (res.ok && data.code === 200) {
      document.getElementById('form-forgot-password').classList.add('hidden');
      document.getElementById('forgot-done').classList.remove('hidden');
      document.getElementById('forgot-back-link').classList.add('hidden');
      document.getElementById('forgot-title').textContent = 'All set';
      document.getElementById('forgot-subtitle').textContent = 'Account recovery completed successfully.';
      setForgotStep(4);
      document.getElementById('login-email').value = resetSession.email;
      document.getElementById('login-password').value = '';
      resetSession.token = '';
      clearAlert('forgot-alert');
    } else if (res.status === 401 || res.status === 410) {
      showAlert('forgot-alert', data.message || 'Reset session expired. Start again.', 'danger');
    } else {
      showAlert('forgot-alert', data.message || 'Could not update your password.', 'danger');
    }
  } catch (err) {
    showAlert('forgot-alert', `Could not reach the server: ${err.message}.`, 'danger');
  } finally {
    button.disabled = false;
    button.textContent = 'Update password';
  }
}

// App Initialization
document.addEventListener('DOMContentLoaded', async () => {
  bindOtpInputs();

  const newPassword = document.getElementById('forgot-new-password');
  if (newPassword) newPassword.addEventListener('input', updatePasswordHints);

  const confirmPassword = document.getElementById('forgot-confirm-password');
  if (confirmPassword) confirmPassword.addEventListener('input', updateConfirmHint);

  const regPassword = document.getElementById('reg-password');
  if (regPassword) regPassword.addEventListener('input', updateRegisterPasswordHints);

  const hash = window.location.hash;
  const path = window.location.pathname;

  if (hash === '#forgot' || path === '/forgot') {
    showView('forgot');
    return;
  }

  if (hash === '#register' || path === '/register') {
    showView('register');
    return;
  }

  try {
    const res = await fetch(`${API_BASE}/api/v1/auth/session`, {
      credentials: 'same-origin'
    });
    if (res.ok) {
      const data = await res.json();
      if (data.authenticated) {
        currentSession = data;
        showView('dashboard');
        return;
      }
    }
  } catch (e) {
    // No active session
  }

  showView('login');
});
