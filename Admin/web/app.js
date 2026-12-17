const state = { data: null, busy: false };
const $ = (id) => document.getElementById(id);

function esc(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;').replaceAll("'", '&#39;');
}

function fmt(unix) {
  if (!unix) return '—';
  return new Date(unix * 1000).toLocaleString();
}

let toastTimer = null;
function toast(message, isError = false) {
  const el = $('toast');
  el.textContent = message;
  el.className = 'toast show' + (isError ? ' error' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = 'toast'; }, 4200);
}

async function post(path, body, confirmText) {
  if (state.busy) return;
  if (confirmText && !confirm(confirmText)) return;
  state.busy = true;
  try {
    const res = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    toast('Done. Action signed and sent to relays.');
    await loadState(true);
  } catch (err) {
    toast(err.message || 'Action failed', true);
  } finally {
    state.busy = false;
  }
}

function badge(text, kind) {
  return `<span class="badge ${kind}">${esc(text)}</span>`;
}

function renderAccounts(data) {
  const body = $('users-body');
  if (!data.accounts.length) {
    body.innerHTML = '<tr><td colspan="5" class="empty">No accounts found on the connected relays yet.</td></tr>';
    return;
  }
  body.innerHTML = data.accounts.map(a => {
    const statusBadge = a.banned
      ? badge(a.permanent ? 'Permanently banned' : 'Temporarily banned', 'danger')
      : badge('Active', 'ok');
    const until = a.banUntilUtc ? `<br><small class="muted">until ${esc(fmt(a.banUntilUtc))}</small>` : '';
    const durations = [
      [1, '1 hour'], [6, '6 hours'], [24, '1 day'], [72, '3 days'], [168, '7 days'], [720, '30 days'],
    ].map(([h, label]) => `<option value="${h}">${label}</option>`).join('');
    return `<tr>
      <td><strong>${esc(a.username)}</strong><br><small class="mono muted">${esc(a.accountId)}</small></td>
      <td class="mono password">${esc(a.password)}</td>
      <td>${statusBadge}${until}${a.banReason && a.banned ? `<br><small class="muted">${esc(a.banReason)}</small>` : ''}</td>
      <td>${esc(fmt(a.createdAtUtc))}</td>
      <td>
        <div class="actions">
          ${a.permanent ? '' : `<button class="btn danger" data-action="ban-permanent" data-id="${esc(a.accountId)}">Ban permanently</button>`}
          ${a.permanent ? '' : `<select data-temp-for="${esc(a.accountId)}">${durations}</select>
          <button class="btn" data-action="ban-temp" data-id="${esc(a.accountId)}">Temp ban</button>`}
          ${a.banned ? `<button class="btn secondary" data-action="unban" data-id="${esc(a.accountId)}">Unban</button>` : ''}
        </div>
      </td>
    </tr>`;
  }).join('');
}

function renderDomains(data) {
  const body = $('domains-body');
  if (!data.domains.length) {
    body.innerHTML = '<tr><td colspan="5" class="empty">No claimed domains found on the connected relays yet.</td></tr>';
    return;
  }
  const kind = (s) => s === 'banned' ? 'danger' : s === 'revoked' ? 'warn' : s === 'hosted' ? 'ok' : 'info';
  const label = (s) => s === 'banned' ? 'Banned forever' : s === 'revoked' ? 'Revoked' : s === 'hosted' ? 'Hosted' : s === 'claimed' ? 'Claimed' : s;
  body.innerHTML = data.domains.map(d => {
    const canRevoke = !d.banned && !d.revoked && d.status !== 'available' && d.status !== 'revoked';
    const revokeNote = d.revoked && d.revokedAtUtc ? `<br><small class="muted">revoked ${esc(fmt(d.revokedAtUtc))}</small>` : '';
    return `<tr>
      <td><strong class="mono">${esc(d.domain)}</strong>${d.revoked ? `<br><small class="muted">available to claim again</small>` : ''}</td>
      <td>${esc(d.ownerUsername)}${d.ownerAccountId ? `<br><small class="mono muted">${esc(d.ownerAccountId)}</small>` : ''}</td>
      <td>${badge(label(d.status), kind(d.status))}${revokeNote}${d.status === 'hosted' ? `<br><small class="muted">${d.siteGatewayCount} relay${d.siteGatewayCount === 1 ? '' : 's'}</small>` : ''}</td>
      <td>${esc(fmt(d.updatedAtUtc))}</td>
      <td>
        <div class="actions">
          <button class="btn danger" data-domain-action="ban" data-domain="${esc(d.domain)}" ${d.banned ? 'disabled' : ''}>Ban forever</button>
          <button class="btn" data-domain-action="revoke" data-domain="${esc(d.domain)}" ${canRevoke ? '' : 'disabled'}>Revoke claim</button>
        </div>
      </td>
    </tr>`;
  }).join('');
}

function renderModeration(data) {
  const body = $('moderation-body');
  if (!data.moderation.length) {
    body.innerHTML = '<tr><td colspan="3" class="empty">No admin actions yet.</td></tr>';
    return;
  }
  const labels = {
    'user-ban': 'Permanent user ban',
    'user-temp-ban': 'Temporary user ban',
    'user-unban': 'User unban',
    'domain-ban': 'Permanent domain ban',
    'domain-revoke': 'Domain revocation',
  };
  body.innerHTML = data.moderation.map(m => `<tr>
    <td>${esc(fmt(m.createdAtUtc))}</td>
    <td>${esc(labels[m.type] || m.type)}${m.untilUtc ? `<br><small class="muted">until ${esc(fmt(m.untilUtc))}</small>` : ''}</td>
    <td class="mono">${esc(m.target)}${m.username ? ` <small class="muted">(${esc(m.username)})</small>` : ''}</td>
  </tr>`).join('');
}

function render(data) {
  $('mode').textContent = data.mode;
  const bannedUsers = data.accounts.filter(a => a.banned).length;
  const bannedDomains = data.domains.filter(d => d.banned).length;
  $('stats').innerHTML = [
    ['Accounts', data.accounts.length],
    ['Banned users', bannedUsers],
    ['Claimed domains', data.domains.length],
    ['Banned domains', bannedDomains],
    ['Connected relays', data.peers],
    ['Relay port', data.listenPort],
  ].map(([label, value]) => `<div class="stat"><div class="label">${esc(label)}</div><div class="value">${esc(value)}</div></div>`).join('');
  renderAccounts(data);
  renderDomains(data);
  renderModeration(data);
}

async function loadState(showError = false) {
  try {
    const res = await fetch('/api/state', { cache: 'no-store' });
    if (!res.ok) throw new Error(`Admin server returned ${res.status}`);
    state.data = await res.json();
    render(state.data);
  } catch (err) {
    $('mode').textContent = 'Offline';
    if (showError) toast(err.message || 'Could not load state', true);
  }
}

document.addEventListener('click', (event) => {
  const target = event.target.closest('button');
  if (!target) return;
  const userId = target.dataset.id;
  if (userId) {
    const account = state.data?.accounts.find(a => a.accountId === userId);
    const name = account ? account.username : userId;
    const action = target.dataset.action;
    if (action === 'ban-permanent') {
      post('/api/users/ban', { accountId: userId, mode: 'permanent' },
        `Permanently ban ${name}? This account will never be able to claim domains again until unbanned.`);
    } else if (action === 'ban-temp') {
      const select = document.querySelector(`select[data-temp-for="${CSS.escape(userId)}"]`);
      const hours = select ? Number(select.value) : 24;
      post('/api/users/ban', { accountId: userId, mode: 'temporary', hours },
        `Temporarily ban ${name} for ${hours} hour(s)?`);
    } else if (action === 'unban') {
      post('/api/users/unban', { accountId: userId }, `Remove the ban on ${name}?`);
    }
    return;
  }
  const domainAction = target.dataset.domainAction;
  if (domainAction) {
    const domain = target.dataset.domain;
    if (domainAction === 'ban') {
      post('/api/domains/ban', { domain },
        `Ban ${domain} forever? Nobody will ever be able to claim or open this domain again.`);
    } else {
      post('/api/domains/revoke', { domain },
        `Revoke ${domain}? The current owner loses the domain immediately and it becomes available for anyone to claim.`);
    }
  }
});

$('refresh').addEventListener('click', () => loadState(true));
loadState();
setInterval(() => { if (!state.busy) loadState(); }, 6000);
