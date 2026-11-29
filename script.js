/* ===================== LOGIN / USERS (stored in this browser) ===================== */
var GOOGLE_CLIENT_ID = '';   // optional: paste your Google OAuth Client ID here to enable "Continue with Google"
var EL_USERS_KEY = 'edgeledger_users_v1', EL_SESSION_KEY = 'edgeledger_session_v1';
var EL_USER = null, EL_NS = '';
(function () {
  var $ = function (id) { return document.getElementById(id); };
  function loadUsers() { try { var u = JSON.parse(localStorage.getItem(EL_USERS_KEY) || '[]'); return Array.isArray(u) ? u : []; } catch (e) { return []; } }
  function saveUsers(u) { try { localStorage.setItem(EL_USERS_KEY, JSON.stringify(u)); return true; } catch (e) { return false; } }
  function hex(bytes) { return Array.prototype.map.call(bytes, function (b) { return ('0' + b.toString(16)).slice(-2); }).join(''); }
  function rand(n) {
    var a = new Uint8Array(n);
    if (window.crypto && crypto.getRandomValues) crypto.getRandomValues(a); else for (var i = 0; i < n; i++) a[i] = Math.floor(Math.random() * 256);
    return hex(a);
  }
  function cyrb(s) {
    var h1 = 0xdeadbeef, h2 = 0x41c6ce57;
    for (var i = 0; i < s.length; i++) { var ch = s.charCodeAt(i); h1 = Math.imul(h1 ^ ch, 2654435761); h2 = Math.imul(h2 ^ ch, 1597334677); }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16);
  }
  function hashPw(pw, salt, method) {
    if (method !== 'f' && window.crypto && crypto.subtle && window.TextEncoder) {
      var enc = new TextEncoder();
      return crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits'])
        .then(function (k) { return crypto.subtle.deriveBits({ name: 'PBKDF2', salt: enc.encode(salt), iterations: 100000, hash: 'SHA-256' }, k, 256); })
        .then(function (bits) { return { method: 'p', hash: hex(new Uint8Array(bits)) }; });
    }
    return Promise.resolve({ method: 'f', hash: cyrb(salt + pw) + cyrb(pw + salt) });   // fallback if Web Crypto is unavailable
  }
  function legacyKeys() {
    var out = [];
    for (var i = 0; i < localStorage.length; i++) {
      var k = localStorage.key(i);
      if (k && k.indexOf('edgeledger_') === 0 && k !== EL_USERS_KEY && k !== EL_SESSION_KEY && k.indexOf('edgeledger_u_') !== 0) out.push(k);
    }
    return out;
  }
  function migrateLegacy(uid) {      // first account claims the data that existed before logins
    var ns = 'edgeledger_u_' + uid + '_';
    legacyKeys().forEach(function (k) { try { localStorage.setItem(ns + k, localStorage.getItem(k)); localStorage.removeItem(k); } catch (e) {} });
  }
  function loginAs(user) { try { localStorage.setItem(EL_SESSION_KEY, user.id); } catch (e) {} location.reload(); }

  var users = loadUsers(), sid = null;
  try { sid = localStorage.getItem(EL_SESSION_KEY); } catch (e) {}
  var me = users.filter(function (u) { return u.id === sid; })[0];
  if (me) { EL_USER = me; EL_NS = 'edgeledger_u_' + me.id + '_'; return; }

  /* ----- not signed in: show the login screen ----- */
  document.body.classList.add('locked');
  $('authScreen').classList.remove('hidden');
  var mode = 'in', busy = false;
  function setErr(m) { $('authErr').textContent = m || ''; }
  function setMode(m) {
    mode = m; setErr('');
    document.querySelectorAll('#authTabs button').forEach(function (b) { b.classList.toggle('active', b.getAttribute('data-auth') === m); });
    $('authConfirmField').classList.toggle('hidden', m !== 'up');
    $('authSubmit').textContent = m === 'up' ? 'Create Account' : 'Sign In';
    $('authPass').setAttribute('autocomplete', m === 'up' ? 'new-password' : 'current-password');
    $('authLegacy').classList.toggle('hidden', !(m === 'up' && !users.length && legacyKeys().length));
  }
  document.querySelectorAll('#authTabs button').forEach(function (b) { b.addEventListener('click', function () { setMode(b.getAttribute('data-auth')); }); });
  setMode(users.length ? 'in' : 'up');

  $('authForm').addEventListener('submit', function (e) {
    e.preventDefault();
    if (busy) return;
    var raw = ($('authUser').value || '').trim(), uname = raw.toLowerCase(), pw = $('authPass').value || '';
    if (!/^[a-z0-9._-]{3,24}$/.test(uname)) { setErr('Username must be 3–24 characters: letters, numbers, dot, dash or underscore.'); return; }
    if (pw.length < 6) { setErr('Password must be at least 6 characters.'); return; }
    busy = true; setErr('');
    if (mode === 'up') {
      if (pw !== $('authPass2').value) { busy = false; setErr('Passwords do not match.'); return; }
      if (users.some(function (u) { return u.username === uname; })) { busy = false; setErr('This username is already taken.'); return; }
      var salt = rand(8);
      hashPw(pw, salt).then(function (r) {
        var u = { id: 'u' + rand(6), username: uname, name: raw, provider: 'local', salt: salt, method: r.method, hash: r.hash, created: Date.now() };
        var first = !users.length;
        users.push(u);
        if (!saveUsers(users)) { busy = false; setErr('Could not save the account — browser storage is full or blocked.'); return; }
        if (first) migrateLegacy(u.id);
        loginAs(u);
      });
    } else {
      var u = users.filter(function (x) { return x.username === uname && x.hash; })[0];
      if (!u) { busy = false; setErr('Wrong username or password.'); return; }
      hashPw(pw, u.salt, u.method).then(function (r) {
        busy = false;
        if (r.hash === u.hash) loginAs(u); else setErr('Wrong username or password.');
      });
    }
  });

  $('btnGoogle').addEventListener('click', function () {
    if (!GOOGLE_CLIENT_ID) { setErr('Google sign-in is not set up yet: add your Google Client ID to GOOGLE_CLIENT_ID at the top of script.js.'); return; }
    if (!(window.google && google.accounts && google.accounts.oauth2)) { setErr('Google sign-in could not load. Check your internet connection and open the app from http://localhost or your website (not a file).'); return; }
    google.accounts.oauth2.initTokenClient({
      client_id: GOOGLE_CLIENT_ID, scope: 'openid email profile',
      callback: function (resp) {
        if (!resp || !resp.access_token) { setErr('Google sign-in was cancelled.'); return; }
        fetch('https://www.googleapis.com/oauth2/v3/userinfo', { headers: { Authorization: 'Bearer ' + resp.access_token } })
          .then(function (r) { return r.json(); })
          .then(function (p) {
            if (!p || !p.sub) throw new Error('no profile');
            var id = 'g' + p.sub, u = users.filter(function (x) { return x.id === id; })[0];
            if (!u) {
              var first = !users.length;
              u = { id: id, username: (p.email || id).toLowerCase(), name: p.name || p.email || 'Google user', provider: 'google', email: p.email || '', created: Date.now() };
              users.push(u);
              if (!saveUsers(users)) { setErr('Could not save the account — browser storage is full or blocked.'); return; }
              if (first) migrateLegacy(u.id);
            }
            loginAs(u);
          })
          .catch(function () { setErr('Could not read your Google profile. Please try again.'); });
      }
    }).requestAccessToken();
  });
})();

if (EL_USER) (function () {
  'use strict';

  /* ===================== CONFIG / STATE ===================== */
  var TRADES_KEY = EL_NS + 'edgeledger_trades_v1';
  var MAX_KEY = EL_NS + 'edgeledger_max_trades_v1';
  var THEME_KEY = EL_NS + 'edgeledger_theme_v1';
  var STRAT_KEY = EL_NS + 'edgeledger_strategies_v1';
  var BAL_KEY = EL_NS + 'edgeledger_balance_v1';

  var now = new Date();
  var pad = function (n) { return String(n).padStart(2, '0'); };
  var TODAY_ISO = now.getFullYear() + '-' + pad(now.getMonth() + 1) + '-' + pad(now.getDate());

  var activeYear = now.getFullYear();
  var activeMonth = now.getMonth();
  var currentTab = 'dashboard';
  var bannerDismissedFor = -1;
  var charts = { equity: null, daily: null, session: null, wave: null };
  var confirmCallback = null;
  var toastTimer = null;

  function $(id) { return document.getElementById(id); }

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function newId() { return Date.now() * 1000 + Math.floor(Math.random() * 1000); }

  function sessionOf(t) {
    var s = String(t.session || '').split('•')[0].trim();
    return s || 'Other';
  }

  function fmt(n) {
    var sign = n > 0 ? '+' : n < 0 ? '-' : '';
    return sign + CUR + Math.abs(n).toFixed(2);
  }

var SYMS = { USD: '$', EUR: '€', GBP: '£', AUD: 'A$', CAD: 'C$' };
  var CUR = '$';

  function curBalance() { return startBalance + trades.reduce(function (s, t) { return s + t.pnl; }, 0); }

  function money(n) {
    return CUR + Number(n).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }

  function r2(n) { return String(Number(Number(n).toFixed(2))); }

  function cssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  /* ===================== DATA ===================== */

  function normalize(t, i) {
    return {
      id: t && t.id != null ? t.id : newId() + i,
      date: (t && t.date) || TODAY_ISO,
      symbol: String((t && t.symbol) || 'PAIR').toUpperCase(),
      side: t && t.side === 'SELL' ? 'SELL' : 'BUY',
      entry: Number(t && t.entry) || 0,
      exit: Number(t && t.exit) || 0,
      rr: (t && t.rr) || '-',
      sl: Number(t && t.sl) || 0,
      lot: Number(t && t.lot) || 0,
      img: (t && typeof t.img === 'string' && t.img.indexOf('data:image') === 0) ? t.img : '',
      news: !!(t && t.news),
      tp: Number(t && t.tp) || 0,
      rMult: (t && t.rMult != null && t.rMult !== '' && isFinite(Number(t.rMult))) ? Number(t.rMult) : null,
      riskUsd: Number(t && t.riskUsd) || 0,
      riskPct: Number(t && t.riskPct) || 0,
      plannedR: (t && t.plannedR != null && isFinite(Number(t.plannedR))) ? Number(t.plannedR) : null,
      pnl: Number(t && t.pnl) || 0,
      setup: (t && t.setup) || '—',
      session: (t && t.session) || '—',
      mistake: (t && t.mistake) || 'Followed Plan',
      notes: (t && t.notes) || ''
    };
  }

  function sortTrades(list) {
    return list.sort(function (a, b) {
      var d = a.date.localeCompare(b.date);
      return d !== 0 ? d : String(a.id).localeCompare(String(b.id), undefined, { numeric: true });
    });
  }

  function loadTrades() {
    try {
      var raw = localStorage.getItem(tradesKey(activeId));
      if (!raw) return [];
      var parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      return sortTrades(parsed.filter(function (t) { return !(t && t.id >= 101 && t.id <= 108); }).map(normalize));  // drops old demo trades
    } catch (e) {
      return [];
    }
  }

  var trades = [];
  var cap = 3;
  try { cap = parseInt(localStorage.getItem(MAX_KEY), 10) || 3; } catch (e) {}
  var startBalance = 10000;
  try {
    var sb = parseFloat(localStorage.getItem(BAL_KEY));
    if (isFinite(sb) && sb >= 0) startBalance = sb;
  } catch (e) {}

  /* ===================== ACCOUNTS ===================== */
  var ACC_KEY = EL_NS + 'edgeledger_accounts_v1', ACTIVE_KEY = EL_NS + 'edgeledger_active_acc_v1';
  var accounts = [], activeId = 'main', acctEditId = null;
  function tradesKey(id) { return id === 'main' ? TRADES_KEY : TRADES_KEY + '_' + id; }
  function saveAccounts() { try { localStorage.setItem(ACC_KEY, JSON.stringify(accounts)); } catch (e) {} }
  function acc() { return accounts.filter(function (a) { return a.id === activeId; })[0]; }
  (function () {
    try { var a = JSON.parse(localStorage.getItem(ACC_KEY) || 'null'); if (Array.isArray(a) && a.length) accounts = a; } catch (e) {}
    if (!accounts.length) { accounts = [{ id: 'main', name: 'My Account', type: 'REAL', currency: 'USD', balance: 0, cap: 3, pending: true }]; }
    accounts.forEach(function (a) { if (!SYMS[a.currency]) a.currency = 'USD'; });   // old PKR accounts fall back to USD
    accounts.forEach(function (a) {
      if (a.locked !== undefined || a.pending) return;
      var empty = false;
      if (a.id === 'main' && a.name === 'Main Account') {   // old auto-created default account
        try {
          var rw = JSON.parse(localStorage.getItem(tradesKey('main')) || '[]');
          empty = !Array.isArray(rw) || !rw.filter(function (t) { return !(t.id >= 101 && t.id <= 108); }).length;
        } catch (e) { empty = true; }
      }
      if (empty) { a.pending = true; a.balance = 0; } else a.locked = true;
    });
    saveAccounts();
    try { var id = localStorage.getItem(ACTIVE_KEY); activeId = accounts.some(function (x) { return x.id === id; }) ? id : accounts[0].id; } catch (e) { activeId = accounts[0].id; }
    cap = acc().cap || 3; startBalance = acc().balance || 0; trades = loadTrades(); setCur();
  })();

  function loadActive() {
    try { localStorage.setItem(ACTIVE_KEY, activeId); } catch (e) {}
    trades = loadTrades(); cap = acc().cap || 3; startBalance = acc().balance || 0; bannerDismissedFor = -1; setCur();
  }
  function setCur() {
    CUR = SYMS[acc().currency] || '$';
    document.querySelectorAll('.cur').forEach(function (e) { e.textContent = CUR.trim(); });
  }
  function switchAccount(id) {
    if (id === activeId) { closeAcctMenu(); return; }
    activeId = id; loadActive(); closeAcctMenu(); renderAll(); toast('Switched to ' + acc().name);
  }
  function closeAcctMenu() { $('acctMenu').classList.add('hidden'); }
  function renderAcct() {
    var a = acc();
    $('acctName').textContent = a.name;
    $('acctTag').textContent = a.type === 'FUNDED' ? 'FUNDED' : 'REAL';
    $('acctAvatar').textContent = a.name.charAt(0).toUpperCase();
    $('acctList').innerHTML = accounts.map(function (x) {
      return '<div class="acct-item ' + (x.id === activeId ? 'active' : '') + '" data-acc="' + esc(x.id) + '">' +
        '<span class="acct-av">' + esc(x.name.charAt(0).toUpperCase()) + '</span><span class="acct-nm">' + esc(x.name) + '</span><b class="acct-tag">' + (x.type === 'FUNDED' ? 'FUNDED' : 'REAL') + '</b>' +
        '<button type="button" class="acct-act" data-acc-ren="' + esc(x.id) + '" title="Edit account">Edit</button>' +
        '<button type="button" class="acct-act" data-acc-del="' + esc(x.id) + '" title="Delete">✕</button>' + '</div>';
    }).join('');
  }
  var acctType = 'REAL';
  function setAcctType(t) {
    acctType = t;
    document.querySelectorAll('#acctTypeSeg button').forEach(function (b) { b.classList.toggle('active', b.getAttribute('data-type') === t); });
    $('fundedFields').classList.toggle('hidden', t !== 'FUNDED');
  }
  function openAcctModal(id) {
    acctEditId = id || null; closeAcctMenu();
    var a = id ? accounts.filter(function (x) { return x.id === id; })[0] : null, r = (a && a.rules) || {};
    var setup = !!(a && a.pending), balOpen = !a || setup;
    $('acctModalTitle').textContent = setup ? 'Set Up Your Account' : a ? 'Edit Account' : 'Add New Account';
    $('inpAcctName').value = a && !setup ? a.name : '';
    $('inpAcctCur').value = a && SYMS[a.currency] ? a.currency : 'USD';
    $('inpAcctBal').value = a && !setup ? a.balance : 10000;
    $('inpAcctBal').disabled = !balOpen;
    $('balLockNote').textContent = balOpen
      ? 'Choose carefully: the starting balance cannot be changed after you save.'
      : 'Starting balance is locked. To use a different balance, create a new account and delete this one.';
    $('btnAcctClose').style.display = $('btnAcctCancel').style.display = setup ? 'none' : '';
    $('inpAcctCap').value = a ? (a.cap || 3) : 3;
    $('inpMaxRisk').value = a && a.maxRisk ? a.maxRisk : '';
    $('inpMaxDD').value = r.maxDD != null ? r.maxDD : 10;
    $('inpDailyDD').value = r.dailyDD != null ? r.dailyDD : 5;
    $('inpConsist').value = r.consistency != null ? r.consistency : 30;
    $('ruleNews').checked = !!r.news; $('ruleWeekend').checked = !!r.weekend; $('ruleSL').checked = !!r.sl;
    $('ruleMaxTrades').checked = !!r.maxTrades; $('ruleLot').checked = !!r.lot;
    $('inpLotCap').value = r.lotCap || '';
    $('inpTarget').value = r.target ? r.target.value : '';
    $('inpTargetUnit').value = (r.target && r.target.unit) || 'PCT';
    setAcctType(a && a.type === 'FUNDED' ? 'FUNDED' : 'REAL');
    $('acctModal').classList.remove('hidden');
    setTimeout(function () { $('inpAcctName').focus(); }, 30);
  }
  function closeAcctModal() { var a = acc(); if (a && a.pending) return; $('acctModal').classList.add('hidden'); }
  function saveAcct() {
    var name = ($('inpAcctName').value || '').replace(/\s+/g, ' ').trim().slice(0, 24);
    if (!name) { toast('Enter an account name', true); return; }
    var dup = accounts.some(function (a) { return a.id !== acctEditId && a.name.toLowerCase() === name.toLowerCase(); });
    if (dup) { toast('An account with this name already exists', true); return; }
    var bal = parseFloat($('inpAcctBal').value), lim = parseInt($('inpAcctCap').value, 10);
    var editAc = acctEditId ? accounts.filter(function (a) { return a.id === acctEditId; })[0] : null;
    var balOpen = !editAc || editAc.pending;
    if (balOpen && (!isFinite(bal) || bal <= 0)) { toast('Enter a starting balance greater than 0', true); return; }
    if (!isFinite(lim) || lim < 1 || lim > 50) { toast('Daily trade limit must be 1–50', true); return; }
    var rules = null;
    if (acctType === 'FUNDED') {
      var pc = function (id) { var v = parseFloat($(id).value); return isFinite(v) && v > 0 ? Math.min(v, 100) : 0; };
      rules = { maxDD: pc('inpMaxDD'), dailyDD: pc('inpDailyDD'), consistency: pc('inpConsist'),
        news: $('ruleNews').checked, weekend: $('ruleWeekend').checked, sl: $('ruleSL').checked,
        maxTrades: $('ruleMaxTrades').checked, lot: $('ruleLot').checked, lotCap: parseFloat($('inpLotCap').value) || 0,
        target: parseFloat($('inpTarget').value) > 0 ? { value: parseFloat($('inpTarget').value), unit: $('inpTargetUnit').value } : null };
      if (rules.lot && !rules.lotCap) { toast('Enter a lot size cap or untick the rule', true); return; }
    }
    var data = { name: name, type: acctType, currency: $('inpAcctCur').value, cap: lim,
      maxRisk: Math.min(100, Math.max(0, parseFloat($('inpMaxRisk').value) || 0)) };
    if (balOpen) data.balance = bal;
    if (acctEditId) {
      var ac = accounts.filter(function (a) { return a.id === acctEditId; })[0];
      Object.keys(data).forEach(function (k) { ac[k] = data[k]; });
      if (rules) ac.rules = rules; else delete ac.rules;
      if (ac.pending) { ac.locked = true; delete ac.pending; }
      saveAccounts(); closeAcctModal();
      if (ac.id === activeId) { cap = ac.cap; startBalance = ac.balance; setCur(); }
      renderAll(); toast('Account updated'); return;
    }
    var id = 'a' + Date.now().toString(36);
    data.id = id; data.locked = true; if (rules) data.rules = rules;
    accounts.push(data);
    saveAccounts(); closeAcctModal(); activeId = id; loadActive(); renderAll(); toast('Account created: ' + name);
  }
  function deleteAccount(id) {
    var a = accounts.filter(function (x) { return x.id === id; })[0];
    closeAcctMenu();
    askConfirm('Delete account?', '"' + a.name + '" and all its trades will be permanently deleted.' + (accounts.length < 2 ? ' You will then set up a new account.' : ''), 'Delete', function () {
      accounts = accounts.filter(function (x) { return x.id !== id; });
      try { localStorage.removeItem(tradesKey(id)); } catch (e) {}
      if (!accounts.length) {   // last account deleted: start fresh with a new setup
        accounts = [{ id: 'a' + Date.now().toString(36), name: 'My Account', type: 'REAL', currency: 'USD', balance: 0, cap: 3, pending: true }];
      }
      saveAccounts();
      if (activeId === id || !accounts.some(function (x) { return x.id === activeId; })) { activeId = accounts[0].id; loadActive(); }
      renderAll(); toast('Account deleted');
      if (acc().pending) openAcctModal(activeId);
    });
  }

  /* ===================== R-MULTIPLE / MAX DRAWDOWN / WAVESCORE ===================== */
  function realizedR(c, risk, pnl) {
    risk = parseFloat(risk);
    if (isFinite(risk) && risk > 0 && isFinite(pnl)) return Number((pnl / risk).toFixed(2));   // Net P&L / Initial Risk ($)
    if (c && c.realized != null) return Number(c.realized.toFixed(2));
    return null;
  }
  function maxDD(list) {
    var eq = startBalance, peak = eq, best = { pct: 0, amt: 0 };
    list.forEach(function (t) {
      eq += t.pnl; if (eq > peak) peak = eq;
      var amt = peak - eq, pct = peak > 0 ? (amt / peak) * 100 : 0;
      if (pct > best.pct) best = { pct: pct, amt: amt };
    });
    return best;
  }
  function renderWave(list) {
    var n = list.length, clamp = function (v) { return Math.max(0, Math.min(100, v)); };
    var wins = list.filter(function (t) { return t.pnl > 0; }), losses = list.filter(function (t) { return t.pnl < 0; });
    var gw = wins.reduce(function (s, t) { return s + t.pnl; }, 0), gl = Math.abs(losses.reduce(function (s, t) { return s + t.pnl; }, 0));
    var winRate = n ? (wins.length / n) * 100 : 0;
    var pf = gl > 0 ? gw / gl : (gw > 0 ? 3 : 0);
    var payoff = (wins.length && losses.length) ? (gw / wins.length) / (gl / losses.length) : (wins.length ? 3 : 0);
    var dd = maxDD(list).pct;
    var disc = n ? (list.filter(function (t) { return t.mistake === 'Followed Plan'; }).length / n) * 100 : 0;
    var days = {}; list.forEach(function (t) { days[t.date] = (days[t.date] || 0) + t.pnl; });
    var dk = Object.keys(days), cons = dk.length ? (dk.filter(function (k) { return days[k] > 0; }).length / dk.length) * 100 : 0;
    var m = [
      ['Win Rate', clamp(winRate / 60 * 100), winRate.toFixed(1) + '%'],
      ['Profit Factor', clamp(pf / 3 * 100), pf.toFixed(2)],
      ['Avg Win/Loss', clamp(payoff / 3 * 100), payoff.toFixed(2)],
      ['Drawdown', clamp(100 - dd * 5), dd.toFixed(1) + '%'],
      ['Discipline', clamp(disc), disc.toFixed(0) + '%'],
      ['Consistency', clamp(cons), cons.toFixed(0) + '%']
    ];
    var score = n ? Math.round(m.reduce(function (s, x) { return s + x[1]; }, 0) / m.length) : 0;
    var el = $('waveScore'); el.textContent = score;
    el.style.color = !n ? cssVar('--text-3') : score >= 70 ? cssVar('--green') : score >= 40 ? cssVar('--amber') : cssVar('--red');
    $('waveList').innerHTML = m.map(function (x) {
      return '<div class="breakdown-row"><span>' + x[0] + '</span><strong class="mono">' + x[2] + ' <span class="muted-sm">(' + Math.round(x[1]) + ')</span></strong></div>';
    }).join('');
    if (typeof Chart === 'undefined') return;
    if (!n) { showChartMsg('waveCanvas', 'No trades match this filter'); return; }
    showChartMsg('waveCanvas', null);
    var v = cssVar('--violet'), grid = cssVar('--grid-line');
    charts.wave = new Chart($('waveCanvas').getContext('2d'), {
      type: 'radar',
      data: { labels: m.map(function (x) { return x[0]; }), datasets: [{ data: m.map(function (x) { return Math.round(x[1]); }),
        borderColor: v, backgroundColor: v + '33', borderWidth: 2.5, pointBackgroundColor: v, pointRadius: 4 }] },
      options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } },
        scales: { r: { min: 0, max: 100, ticks: { stepSize: 25, display: false, backdropColor: 'transparent' }, grid: { color: grid }, angleLines: { color: grid },
          pointLabels: { color: cssVar('--text-2'), font: { size: 12, weight: '600' } } } } }
    });
  }


  function save() {
    try { localStorage.setItem(tradesKey(activeId), JSON.stringify(trades)); return true; } catch (e) { return false; }
  }

  /* ===================== AUTO R:R CALCULATOR ===================== */
  /* Risk = |Entry - SL|.  Planned R:R = reward(TP) / risk.  Result R = (Exit - Entry) / risk (direction ke saath) */
  function calcRR(side, entry, sl, tp, exit) {
    entry = parseFloat(entry); sl = parseFloat(sl); tp = parseFloat(tp); exit = parseFloat(exit);
    if (!isFinite(entry) || !isFinite(sl)) return null;
    var risk = Math.abs(entry - sl);
    if (risk === 0) return null;
    var dir = side === 'SELL' ? -1 : 1;
    var out = {
      risk: risk,
      badSL: (dir === 1 && sl > entry) || (dir === -1 && sl < entry),
      badTP: false,
      planned: null,
      realized: null,
      rrText: ''
    };
    if (isFinite(tp)) {
      out.planned = ((tp - entry) * dir) / risk;
      if (out.planned <= 0) out.badTP = true;
    }
    if (isFinite(exit)) out.realized = ((exit - entry) * dir) / risk;

    if (out.planned != null && !out.badTP) out.rrText = '1:' + r2(out.planned);
    else if (out.realized != null) out.rrText = '1:' + r2(Math.abs(out.realized));
    return out;
  }

  function updateRR() {
    var c = calcRR($('inpSide').value, $('inpEntry').value, $('inpSL').value, $('inpTP').value, $('inpExit').value);
    var rr = $('inpRR'), box = $('rrPreview'), bits = [], warn = false;
    var rl = realizedR(c, $('inpRisk').value, parseFloat($('inpPnl').value));
    if (c && c.badSL) { warn = true; bits.push('Stop Loss is on the wrong side — for BUY it must be below entry, for SELL above.'); }
    else if (c && c.badTP) { warn = true; bits.push('Take Profit is on the wrong side — for BUY it must be above entry, for SELL below.'); }
    else {
      if (c) {
        bits.push('<span>Risk: <b class="mono">' + r2(c.risk) + '</b> pts</span>');
        if (c.planned != null) bits.push('<span>Planned R:R <b class="mono">1:' + r2(c.planned) + '</b></span>');
      }
      if (rl != null) bits.push('<span>Realized R: <b class="mono ' + (rl >= 0 ? 'pos' : 'neg') + '">' + (rl > 0 ? '+' : '') + r2(rl) + 'R</b></span>');
    }
    var rkv = parseFloat($('inpRisk').value), bnow = curBalance();
    if (rkv > 0 && bnow > 0) {
      var rp = rkv / bnow * 100, mr = acc().maxRisk || 0;
      bits.push('<span>Risk: <b class="mono ' + (mr > 0 && rp > mr ? 'neg' : '') + '">' + r2(rp) + '%</b> of balance</span>');
      if (mr > 0 && rp > mr) { warn = true; bits.push('<span>Above your ' + r2(mr) + '% max risk per trade</span>'); }
    }
    box.classList.toggle('hidden', !bits.length);
    box.classList.toggle('warn', warn);
    box.innerHTML = bits.join('');
    if (!rr.dataset.manual) rr.value = c ? c.rrText : '';
  }

  function renderBalance() {
    var net = trades.reduce(function (s, t) { return s + t.pnl; }, 0);
    var cur = startBalance + net;
    var el = $('statBalance');
    el.textContent = money(cur);
    el.className = 'stat-value mono ' + (net > 0 ? 'pos' : net < 0 ? 'neg' : '');
    var pct = startBalance > 0 ? (net / startBalance) * 100 : null;
    $('statBalanceSub').textContent = 'Start ' + money(startBalance) +
      (pct == null ? '' : ' • ' + (pct >= 0 ? '+' : '') + pct.toFixed(2) + '%');
    $('balanceNow').textContent = 'Current balance: ' + money(cur);
    $('lockTag').textContent = acc().locked ? 'LOCKED' : 'NOT SET';
    $('acctBal').textContent = money(cur);
    var inp = $('inpStartBalance');
    if (document.activeElement !== inp) inp.value = startBalance;
  }

  /* ===================== FUNDED COMPLIANCE ===================== */
  function ruleCheckTrade(t) {
    var a = acc(), v = [];
    if (a.type !== 'FUNDED' || !a.rules) return v;
    var r = a.rules, d = new Date(t.date + 'T00:00:00').getDay();
    if (r.news && t.news) v.push('news trade');
    if (r.weekend && (d === 0 || d === 6)) v.push('weekend trade');
    if (r.sl && !t.sl) v.push('no stop loss');
    if (r.lot && r.lotCap > 0 && t.lot > r.lotCap) v.push('lot above cap');
    if (r.maxTrades && trades.filter(function (x) { return x.date === t.date; }).length > cap) v.push('daily trade limit exceeded');
    return v;
  }
  function renderFunded() {
    var a = acc(), panel = $('fundedPanel');
    if (a.type !== 'FUNDED') { panel.classList.add('hidden'); return; }
    panel.classList.remove('hidden');
    var r = a.rules || {};
    var net = trades.reduce(function (s, t) { return s + t.pnl; }, 0), eq = startBalance + net;
    var today = trades.filter(function (t) { return t.date === TODAY_ISO; }).reduce(function (s, t) { return s + t.pnl; }, 0);
    var ddUsed = startBalance > 0 ? Math.max(0, (startBalance - eq) / startBalance * 100) : 0;
    var dayStart = eq - today, dUsed = dayStart > 0 ? Math.max(0, -today / dayStart * 100) : 0;
    var byDay = {}; trades.forEach(function (t) { byDay[t.date] = (byDay[t.date] || 0) + t.pnl; });
    var best = 0; Object.keys(byDay).forEach(function (k) { if (byDay[k] > best) best = byDay[k]; });
    var share = net > 0 ? best / net * 100 : 0, worst = 'ok';
    var meter = function (label, used, limit, sub) {
      var u = limit > 0 ? used / limit * 100 : 0, s = u >= 100 ? 'bad' : u >= 70 ? 'warn' : 'ok';
      if (s === 'bad') worst = 'bad'; else if (s === 'warn' && worst !== 'bad') worst = 'warn';
      return '<div class="meter ' + s + '"><div class="meter-top"><span>' + label + '</span><b class="mono">' + used.toFixed(2) + '% <small>/ ' + limit + '%</small></b></div>' +
        '<div class="bar"><i style="width:' + Math.min(100, u).toFixed(1) + '%"></i></div><small class="sub">' + sub + '</small></div>';
    };
    var m = '';
    if (r.maxDD > 0) m += meter('Max Drawdown', ddUsed, r.maxDD, 'Down ' + money(Math.max(0, startBalance - eq)) + ' from start balance');
    if (r.dailyDD > 0) m += meter('Daily Drawdown', dUsed, r.dailyDD, "Today's P&L: " + fmt(today));
    if (r.consistency > 0) m += meter('Consistency (best day)', share, r.consistency, net > 0 ? 'Best day ' + fmt(best) + ' of ' + fmt(net) + ' total profit' : 'No net profit yet');
    if (r.target && r.target.value > 0) {
      var tgt = r.target.unit === 'PCT' ? startBalance * r.target.value / 100 : r.target.value;
      var prof = Math.max(0, net), tp = tgt > 0 ? prof / tgt * 100 : 0;
      m = '<div class="meter target ' + (tp >= 100 ? 'done' : '') + '"><div class="meter-top"><span>Profit Target</span><b class="mono">' + money(prof) + ' <small>/ ' + money(tgt) + '</small></b></div>' +
        '<div class="bar"><i style="width:' + Math.min(100, tp).toFixed(1) + '%"></i></div><small class="sub">' +
        (tp >= 100 ? 'Target reached' : tp.toFixed(0) + '% complete • ' + money(tgt - prof) + ' to go') + '</small></div>' + m;
    }
    var rows = [], dayOf = function (t) { return new Date(t.date + 'T00:00:00').getDay(); };
    var add = function (on, label, n, unit) { if (on) rows.push({ label: label, bad: n > 0, detail: n > 0 ? n + ' ' + unit : 'Clear' }); };
    add(r.news, 'No news trading', trades.filter(function (t) { return t.news; }).length, 'violation(s)');
    add(r.weekend, 'No weekend trading / holding', trades.filter(function (t) { return dayOf(t) === 0 || dayOf(t) === 6; }).length, 'violation(s)');
    add(r.sl, 'Stop loss compulsory', trades.filter(function (t) { return !t.sl; }).length, 'without SL');
    add(r.maxTrades, 'Max ' + cap + ' trades / day', Object.keys(byDay).filter(function (k) { return trades.filter(function (t) { return t.date === k; }).length > cap; }).length, 'day(s) over');
    add(r.lot && r.lotCap > 0, 'Lot size cap (' + r.lotCap + ')', trades.filter(function (t) { return t.lot > r.lotCap; }).length, 'over cap');
    if (rows.some(function (x) { return x.bad; })) worst = 'bad';
    $('fundedMeters').innerHTML = m || '<div class="muted-sm">No drawdown or consistency limits set. Use Edit on this account to add them.</div>';
    $('fundedRules').innerHTML = rows.map(function (x) {
      return '<div class="rrow ' + (x.bad ? 'bad' : '') + '"><span class="dot"></span><span>' + esc(x.label) + '</span><em>' + x.detail + '</em></div>';
    }).join('');
    var b = $('fundedBadge');
    b.textContent = worst === 'bad' ? 'RULE BREACH' : worst === 'warn' ? 'NEAR LIMIT' : 'ON TRACK';
    b.style.color = worst === 'bad' ? 'var(--red)' : worst === 'warn' ? 'var(--amber)' : 'var(--green)';
  }

  /* ===================== WEEK / MONTH SUMMARY ===================== */
  var periodMode = 'WEEK';
  function renderPeriod(list) {
    var d = new Date(), from, to, label;
    if (periodMode === 'WEEK') {
      var s = new Date(d); s.setDate(d.getDate() - ((d.getDay() + 6) % 7));          // Monday
      var e = new Date(s); e.setDate(s.getDate() + 6);
      from = isoDate(s); to = isoDate(e); label = 'This week • ' + from + ' to ' + to;
    } else {
      from = isoDate(new Date(d.getFullYear(), d.getMonth(), 1)); to = isoDate(new Date(d.getFullYear(), d.getMonth() + 1, 0));
      label = d.toLocaleDateString('en-US', { month: 'long', year: 'numeric' });
    }
    $('periodRange').textContent = label;
    var rows = list.filter(function (t) { return t.date >= from && t.date <= to; });
    var group = function (keyFn, skip) {
      var m = {};
      rows.forEach(function (t) { if (skip && skip(t)) return; var k = keyFn(t); if (!m[k]) m[k] = { k: k, pnl: 0, n: 0 }; m[k].pnl += t.pnl; m[k].n++; });
      return Object.keys(m).map(function (k) { return m[k]; });
    };
    var top = function (a) { return a.slice().sort(function (x, y) { return y.pnl - x.pnl; })[0]; };
    var low = function (a) { return a.slice().sort(function (x, y) { return x.pnl - y.pnl; })[0]; };
    var card = function (title, g, emptyText) {
      if (!g) return '<div class="pcard"><span class="pl">' + title + '</span><b>—</b><span class="pv">' + emptyText + '</span></div>';
      return '<div class="pcard"><span class="pl">' + title + '</span><b class="mono">' + esc(g.k) + '</b><span class="pv"><span class="mono ' + (g.pnl >= 0 ? 'pos' : 'neg') + '">' + fmt(g.pnl) + '</span> • ' + g.n + (g.n === 1 ? ' trade' : ' trades') + '</span></div>';
    };
    var net = rows.reduce(function (s, t) { return s + t.pnl; }, 0), w = rows.filter(function (t) { return t.pnl > 0; }).length;
    $('periodBody').innerHTML =
      '<div class="pcard"><span class="pl">Period P&amp;L</span><b class="mono ' + (net >= 0 ? 'pos' : 'neg') + '">' + fmt(net) + '</b><span class="pv">' + rows.length + ' trades' + (rows.length ? ' • ' + (w / rows.length * 100).toFixed(0) + '% win' : '') + '</span></div>' +
      card('Best Pair', top(group(function (t) { return t.symbol; })), 'No trades yet') +
      card('Best Session', top(group(sessionOf)), 'No trades yet') +
      (function () {
        var g = low(group(function (t) { return t.mistake; }, function (t) { return t.mistake === 'Followed Plan'; }));
        return g ? card('Worst Mistake', g, '') : '<div class="pcard"><span class="pl">Worst Mistake</span><b>None</b><span class="pv ' + (rows.length ? 'pos' : '') + '">' + (rows.length ? 'No mistakes tagged — clean!' : 'No trades yet') + '</span></div>';
      })();
  }
  document.querySelectorAll('#periodSeg button').forEach(function (b) {
    b.addEventListener('click', function () {
      periodMode = b.getAttribute('data-p');
      document.querySelectorAll('#periodSeg button').forEach(function (x) { x.classList.toggle('active', x === b); });
      renderPeriod(getFiltered());
    });
  });

  /* ===================== CUSTOM STRATEGIES ===================== */
  var DEFAULT_STRATS = ['ICT / SMC', 'Breakout', 'Supply & Demand', 'Trend Pullback'];
  var customStrats = [];
  try {
    var cs = JSON.parse(localStorage.getItem(STRAT_KEY) || '[]');
    if (Array.isArray(cs)) {
      customStrats = cs.filter(function (s) { return typeof s === 'string' && s.trim(); });
    }
  } catch (e) {}

  function saveStrats() {
    try { localStorage.setItem(STRAT_KEY, JSON.stringify(customStrats)); } catch (e) {}
  }

  function optHtml(s) { return '<option value="' + esc(s) + '">' + esc(s) + '</option>'; }

  function findStrat(name) {
    var l = name.toLowerCase();
    var all = DEFAULT_STRATS.concat(customStrats);
    for (var i = 0; i < all.length; i++) {
      if (all[i].toLowerCase() === l) return all[i];
    }
    return null;
  }

  function updateStratDelBtn() {
    $('btnStratDel').disabled = customStrats.indexOf($('inpSetup').value) === -1;
  }

  function renderStrategySelect(selected) {
    var sel = $('inpSetup');
    var html = '<optgroup label="Default">' + DEFAULT_STRATS.map(optHtml).join('') + '</optgroup>';
    if (customStrats.length) {
      html += '<optgroup label="My Strategies">' + customStrats.map(optHtml).join('') + '</optgroup>';
    }
    sel.innerHTML = html;
    if (selected) sel.value = selected;
    updateStratDelBtn();
  }

  /* Trades Log ka strategy filter (purane trades ke naam bhi shamil) */
  function renderSetupFilter() {
    var sel = $('filterSetup');
    var cur = sel.value;
    var names = DEFAULT_STRATS.concat(customStrats);
    trades.forEach(function (t) { if (names.indexOf(t.setup) === -1) names.push(t.setup); });
    sel.innerHTML = '<option value="ALL">All Strategies</option>' + names.map(optHtml).join('');
    sel.value = names.indexOf(cur) > -1 ? cur : 'ALL';
  }

  function openStratBox() {
    $('stratAddBox').classList.remove('hidden');
    setTimeout(function () { $('inpNewStrat').focus(); }, 30);
  }
  function closeStratBox() {
    $('stratAddBox').classList.add('hidden');
    $('inpNewStrat').value = '';
  }

  function addStrategy() {
    var name = ($('inpNewStrat').value || '').replace(/\s+/g, ' ').trim();
    if (!name) { toast('Enter a strategy name', true); return; }
    if (name.length > 30) name = name.slice(0, 30);

    var existing = findStrat(name);
    if (existing) {
      renderStrategySelect(existing);
      toast('This strategy already exists, selected it');
    } else {
      customStrats.push(name);
      saveStrats();
      renderStrategySelect(name);
      renderSetupFilter();
      toast('Strategy added: ' + name);
    }
    closeStratBox();
  }

  function removeStrategy() {
    var name = $('inpSetup').value;
    if (customStrats.indexOf(name) === -1) return;
    var used = trades.filter(function (t) { return t.setup === name; }).length;
    askConfirm(
      'Remove this strategy?',
      '"' + name + '" will be removed from the list.' + (used ? ' The ' + used + ' existing trades will keep this name.' : ''),
      'Remove',
      function () {
        customStrats = customStrats.filter(function (s) { return s !== name; });
        saveStrats();
        renderStrategySelect();
        renderSetupFilter();
        renderAll();
        toast('Strategy removed');
      }
    );
  }

  /* Trades after the global Result + Session filters */
  function getFiltered() {
    var r = $('gfResult').value;
    var s = $('gfSession').value, gm = $('gfMistake').value;
    return trades.filter(function (t) {
      var okR = r === 'ALL' || (r === 'WIN' && t.pnl > 0) || (r === 'LOSS' && t.pnl < 0);
      var okS = s === 'ALL' || sessionOf(t) === s;
      return okR && okS && (gm === 'ALL' || t.mistake === gm);
    });
  }

  /* ===================== UI HELPERS ===================== */
  function toast(msg, isError) {
    var el = $('toast');
    el.textContent = msg;
    el.classList.toggle('error', !!isError);
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.classList.add('hidden'); }, isError ? 4500 : 2400);
  }

  function askConfirm(title, text, yesLabel, cb) {
    $('confirmTitle').textContent = title;
    $('confirmText').textContent = text;
    $('confirmYes').textContent = yesLabel || 'Confirm';
    confirmCallback = cb;
    $('confirmModal').classList.remove('hidden');
  }
  function closeConfirm() {
    $('confirmModal').classList.add('hidden');
    confirmCallback = null;
  }

  function openModal() {
    $('inpDate').value = TODAY_ISO;
    $('tradeModal').classList.remove('hidden');
    setTimeout(function () { $('inpSymbol').focus(); }, 30);
  }
  function closeModal() {
    $('tradeModal').classList.add('hidden');
    $('newTradeForm').reset();
    closeStratBox();
    updateStratDelBtn();
    delete $('inpRR').dataset.manual;
    setShot('');
    $('symList').classList.add('hidden');
    $('rrPreview').classList.add('hidden');
  }

  function switchTab(tab) {
    currentTab = tab;
    var titles = { dashboard: 'Dashboard', calendar: 'P&L Calendar', trades: 'Trades Log' };
    ['dashboard', 'calendar', 'trades'].forEach(function (v) {
      $('view-' + v).classList.toggle('hidden', v !== tab);
    });
    document.querySelectorAll('.nav-item').forEach(function (b) {
      b.classList.toggle('active', b.getAttribute('data-tab') === tab);
    });
    $('headerTitle').textContent = titles[tab] || 'Dashboard';
    if (tab === 'dashboard') renderCharts();
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    $('themeLabel').textContent = theme === 'dark' ? 'Light Mode' : 'Dark Mode';
    $('themeIcon').innerHTML = theme === 'dark'
      ? '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>'
      : '<path d="M21 12.8A9 9 0 1111.2 3a7 7 0 009.8 9.8z"/>';
    try { localStorage.setItem(THEME_KEY, theme); } catch (e) {}
  }

  /* ===================== ACTIONS ===================== */
  function addTrade(e) {
    e.preventDefault();
    var pnl = parseFloat($('inpPnl').value);
    if (isNaN(pnl)) { toast('Enter a valid P&L number', true); return; }

    var calc = calcRR($('inpSide').value, $('inpEntry').value, $('inpSL').value, $('inpTP').value, $('inpExit').value);
    if (calc && calc.badSL) { toast('Stop Loss is on the wrong side (BUY: below entry, SELL: above)', true); return; }
    var rrTyped = ($('inpRR').value || '').trim();
    var rrFinal = rrTyped || (calc && calc.rrText) || '-';
    var rkUsd = parseFloat($('inpRisk').value), balNow = curBalance();
    var riskPct = rkUsd > 0 && balNow > 0 ? Number((rkUsd / balNow * 100).toFixed(2)) : 0;

    var t = normalize({
      id: newId(),
      date: $('inpDate').value || TODAY_ISO,
      symbol: ($('inpSymbol').value || 'PAIR').trim(),
      side: $('inpSide').value,
      entry: $('inpEntry').value,
      exit: $('inpExit').value,
      rr: rrFinal,
      sl: $('inpSL').value,
      lot: $('inpLot').value,
      img: shotData,
      news: $('inpNews').checked,
      tp: $('inpTP').value,
      riskUsd: $('inpRisk').value,
      riskPct: riskPct,
      plannedR: calc && calc.planned != null && !calc.badTP ? Number(calc.planned.toFixed(2)) : null,
      rMult: realizedR(calc, $('inpRisk').value, pnl),
      pnl: pnl,
      setup: $('inpSetup').value,
      session: $('inpSession').value,
      mistake: $('inpMistake').value,
      notes: ($('inpNotes').value || '').trim()
    }, 0);

    trades.push(t);
    sortTrades(trades);
    var picLost = false;
    if (!save() && t.img) { t.img = ''; save(); picLost = true; }

    // Taake naya trade filters ki wajah se chhup na jaye
    $('gfResult').value = 'ALL';
    $('gfSession').value = 'ALL';
    $('gfMistake').value = 'ALL';
    $('searchTrade').value = '';
    $('filterMistake').value = 'ALL';
    $('filterSetup').value = 'ALL';
    $('filterPeriod').value = 'ALL'; $('dateFrom').value = ''; $('dateTo').value = '';

    // Calendar us trade ke month pe le jao
    var parts = t.date.split('-');
    activeYear = parseInt(parts[0], 10);
    activeMonth = parseInt(parts[1], 10) - 1;

    bannerDismissedFor = -1;
    closeModal();
    renderAll();
    var viol = ruleCheckTrade(t);
    if (acc().maxRisk > 0 && t.riskPct > acc().maxRisk) viol.push('risk ' + t.riskPct + '% is above your ' + acc().maxRisk + '% limit');
    if (viol.length) toast('Saved, but breaks rules: ' + viol.join(', '), true);
    else toast(picLost ? 'Saved without the picture — browser storage is full' : 'Trade saved: ' + t.symbol + ' ' + fmt(t.pnl), picLost);
  }

  function removeTrade(id) {
    var t = trades.filter(function (x) { return String(x.id) === String(id); })[0];
    if (!t) return;
    askConfirm(
      'Delete this trade?',
      t.symbol + ' • ' + t.date + ' • ' + fmt(t.pnl) + ' — this cannot be undone.',
      'Delete',
      function () {
        trades = trades.filter(function (x) { return String(x.id) !== String(id); });
        save();
        renderAll();
        toast('Trade deleted');
      }
    );
  }


  function shiftMonth(step) {
    activeMonth += step;
    if (activeMonth > 11) { activeMonth = 0; activeYear++; }
    else if (activeMonth < 0) { activeMonth = 11; activeYear--; }
    renderCalendar();
  }

  function clearFilters() {
    $('gfResult').value = 'ALL';
    $('gfSession').value = 'ALL';
    $('gfMistake').value = 'ALL';
    renderAll();
  }

  /* ===================== RENDER: STATS ===================== */
  function renderStats(list) {
    var total = list.length;
    var wins = list.filter(function (t) { return t.pnl > 0; });
    var losses = list.filter(function (t) { return t.pnl < 0; });
    var gw = wins.reduce(function (s, t) { return s + t.pnl; }, 0);
    var gl = Math.abs(losses.reduce(function (s, t) { return s + t.pnl; }, 0));
    var net = gw - gl;
    var winPct = total ? ((wins.length / total) * 100).toFixed(1) : '0.0';
    var pf = gl > 0 ? (gw / gl).toFixed(2) : gw > 0 ? 'MAX' : '0.00';
    var avgW = wins.length ? Math.round(gw / wins.length) : 0;
    var avgL = losses.length ? Math.round(gl / losses.length) : 0;
    var best = total ? Math.max.apply(null, list.map(function (t) { return t.pnl; })) : 0;
    var days = new Set(list.map(function (t) { return t.date; })).size;
    var perDay = days ? (total / days).toFixed(1) : '0.0';

    var netEl = $('statNetPnl');
    netEl.textContent = fmt(net);
    netEl.className = 'stat-value mono ' + (net > 0 ? 'pos' : net < 0 ? 'neg' : '');

    $('statTradesCount').textContent = total + (total === 1 ? ' trade' : ' trades');
    $('statWinRate').textContent = winPct + '%';
    $('statWinLoss').textContent = wins.length + 'W • ' + losses.length + 'L';
    $('statProfitFactor').textContent = pf;
    $('statAvgWinLoss').textContent = CUR + avgW + ' / ' + CUR + avgL;
    $('statBestTrade').textContent = 'Best: ' + fmt(best);
    $('statAvgDailyTrades').textContent = perDay;
    $('statTradingDays').textContent = days + ' active ' + (days === 1 ? 'day' : 'days');

    var rs = list.filter(function (t) { return t.rMult != null; }), ps = list.filter(function (t) { return t.plannedR != null; });
    var avgR = rs.length ? rs.reduce(function (s, t) { return s + t.rMult; }, 0) / rs.length : null;
    var avgP = ps.length ? ps.reduce(function (s, t) { return s + t.plannedR; }, 0) / ps.length : null;
    var rEl = $('statAvgR');
    rEl.textContent = avgR == null ? '—' : (avgR > 0 ? '+' : '') + r2(avgR) + 'R';
    rEl.className = 'stat-value mono ' + (avgR > 0 ? 'pos' : avgR < 0 ? 'neg' : '');
    $('statAvgRSub').textContent = (avgP == null ? 'Planned avg: —' : 'Planned avg: 1:' + r2(avgP)) + ' • ' + rs.length + ' trades';
    var dd = maxDD(list);
    $('statMaxDD').textContent = dd.pct.toFixed(2) + '%';
    $('statMaxDD').className = 'stat-value mono ' + (dd.pct > 0 ? 'neg' : '');
    $('statMaxDDSub').textContent = money(dd.amt) + ' from peak';
    $('filterInfo').innerHTML = 'Showing <b>' + list.length + '</b> of ' + trades.length + ' trades';
  }

  /* Daily limit uses ALL trades (not affected by filters) */
  function renderLimit() {
    var todayCount = trades.filter(function (t) { return t.date === TODAY_ISO; }).length;
    $('todayTradesText').textContent = todayCount + ' / ' + cap;
    var atLimit = todayCount > 0 && todayCount >= cap;   // never show the banner at 0 trades
    $('todayLimitBadge').classList.toggle('at-limit', atLimit);
    var show = atLimit && bannerDismissedFor !== todayCount;
    $('overtradeBanner').classList.toggle('hidden', !show);
    if (atLimit) {
      $('overtradeMessage').textContent =
        'You have taken ' + todayCount + ' trades today (Daily Cap: ' + cap + '). Step away from execution.';
    }
  }

  /* ===================== RENDER: CHARTS ===================== */
  function chartBase() {
    return {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
        tooltip: {
          backgroundColor: cssVar('--surface'),
          titleColor: cssVar('--text'),
          bodyColor: cssVar('--text-2'),
          borderColor: cssVar('--border'),
          borderWidth: 1,
          padding: 10,
          displayColors: false
        }
      },
      scales: {
        x: {
          grid: { color: cssVar('--grid-line'), drawBorder: false },
          ticks: { color: cssVar('--text-2'), font: { size: 11 }, maxRotation: 0, autoSkip: true }
        },
        y: {
          grid: { color: cssVar('--grid-line'), drawBorder: false },
          ticks: {
            color: cssVar('--text-2'),
            font: { family: 'IBM Plex Mono', size: 11 },
            callback: function (v) { return CUR + v; }
          }
        }
      }
    };
  }

  function showChartMsg(canvasId, msg) {
    var box = $(canvasId).parentElement;
    var el = box.querySelector('.chart-msg');
    if (!msg) { if (el) el.remove(); return; }
    if (!el) {
      el = document.createElement('div');
      el.className = 'chart-msg';
      box.appendChild(el);
    }
    el.textContent = msg;
  }

  function destroyCharts() {
    Object.keys(charts).forEach(function (k) {
      if (charts[k]) { charts[k].destroy(); charts[k] = null; }
    });
  }

  function renderCharts() {
    if (typeof Chart === 'undefined') {
      ['equityCanvas', 'dailyCanvas', 'sessionCanvas'].forEach(function (id) {
        showChartMsg(id, 'Chart failed to load. Check your internet and refresh.');
      });
      return;
    }
    var list = getFiltered();
    destroyCharts();

    Chart.defaults.font.family = "'IBM Plex Sans', sans-serif";
    renderWave(list);

    var green = cssVar('--green'), red = cssVar('--red'), violet = cssVar('--violet');

    /* ---- 1) Equity curve (line) ---- */
    if (!list.length) {
      showChartMsg('equityCanvas', 'No trades match this filter');
    } else {
      showChartMsg('equityCanvas', null);
      var running = 0, labels = ['Start'], values = [0];
      list.forEach(function (t, i) {
        running += t.pnl;
        labels.push('#' + (i + 1) + ' ' + t.symbol);
        values.push(Number(running.toFixed(2)));
      });
      var up = running >= 0;
      var lineColor = up ? green : red;
      var ctx = $('equityCanvas').getContext('2d');
      var grad = ctx.createLinearGradient(0, 0, 0, 280);
      grad.addColorStop(0, lineColor + '55');
      grad.addColorStop(1, lineColor + '00');

      var opt1 = chartBase();
      opt1.plugins.tooltip.callbacks = {
        label: function (c) { return 'Equity: ' + fmt(c.parsed.y); }
      };
      charts.equity = new Chart(ctx, {
        type: 'line',
        data: { labels: labels, datasets: [{
          data: values, borderColor: lineColor, backgroundColor: grad,
          borderWidth: 2.5, fill: true, tension: 0.32,
          pointRadius: 3.5, pointHoverRadius: 6,
          pointBackgroundColor: violet, pointBorderColor: cssVar('--card'), pointBorderWidth: 2
        }] },
        options: opt1
      });
    }

    /* ---- 2) Daily P&L (bar) ---- */
    var byDay = {};
    list.forEach(function (t) {
      if (!byDay[t.date]) byDay[t.date] = { pnl: 0, count: 0 };
      byDay[t.date].pnl += t.pnl;
      byDay[t.date].count++;
    });
    var dayKeys = Object.keys(byDay).sort().slice(-14);
    if (!dayKeys.length) {
      showChartMsg('dailyCanvas', 'No trades match this filter');
    } else {
      showChartMsg('dailyCanvas', null);
      var opt2 = chartBase();
      opt2.plugins.tooltip.callbacks = {
        label: function (c) {
          var d = byDay[dayKeys[c.dataIndex]];
          return [fmt(c.parsed.y), d.count + (d.count === 1 ? ' trade' : ' trades')];
        }
      };
      charts.daily = new Chart($('dailyCanvas').getContext('2d'), {
        type: 'bar',
        data: {
          labels: dayKeys.map(function (k) { return k.slice(5); }),
          datasets: [{
            data: dayKeys.map(function (k) { return Number(byDay[k].pnl.toFixed(2)); }),
            backgroundColor: dayKeys.map(function (k) { return byDay[k].pnl >= 0 ? green : red; }),
            borderRadius: 6, maxBarThickness: 38
          }]
        },
        options: opt2
      });
    }

    /* ---- 3) P&L by session (bar) ---- */
    var bySess = {};
    list.forEach(function (t) {
      var s = sessionOf(t);
      if (!bySess[s]) bySess[s] = { pnl: 0, count: 0, wins: 0 };
      bySess[s].pnl += t.pnl;
      bySess[s].count++;
      if (t.pnl > 0) bySess[s].wins++;
    });
    var sessKeys = Object.keys(bySess);
    if (!sessKeys.length) {
      showChartMsg('sessionCanvas', 'No trades match this filter');
    } else {
      showChartMsg('sessionCanvas', null);
      var opt3 = chartBase();
      opt3.plugins.tooltip.callbacks = {
        label: function (c) {
          var s = bySess[sessKeys[c.dataIndex]];
          return [fmt(c.parsed.y), s.count + ' trades • ' + Math.round((s.wins / s.count) * 100) + '% win'];
        }
      };
      charts.session = new Chart($('sessionCanvas').getContext('2d'), {
        type: 'bar',
        data: {
          labels: sessKeys,
          datasets: [{
            data: sessKeys.map(function (k) { return Number(bySess[k].pnl.toFixed(2)); }),
            backgroundColor: sessKeys.map(function (k) { return bySess[k].pnl >= 0 ? green : red; }),
            borderRadius: 8, maxBarThickness: 70
          }]
        },
        options: opt3
      });
    }
  }

  /* ===================== RENDER: BREAKDOWNS ===================== */
  function renderBreakdowns(list) {
    var bySetup = {}, byMistake = {};
    list.forEach(function (t) {
      bySetup[t.setup] = (bySetup[t.setup] || 0) + t.pnl;
      if (t.mistake !== 'Followed Plan') byMistake[t.mistake] = (byMistake[t.mistake] || 0) + t.pnl;
    });
    var rowHtml = function (cls) {
      return function (kv) {
        return '<div class="breakdown-row ' + cls + '"><span>' + esc(kv[0]) + '</span>' +
          '<strong class="mono ' + (kv[1] >= 0 ? 'pos' : 'neg') + '">' + fmt(kv[1]) + '</strong></div>';
      };
    };
    var s = Object.entries(bySetup), m = Object.entries(byMistake);
    $('setupList').innerHTML = s.length ? s.map(rowHtml('')).join('') : '<div class="muted-sm">No setups yet</div>';
    $('mistakeList').innerHTML = m.length
      ? m.map(rowHtml('mistake-row')).join('')
      : '<div class="muted-sm pos">Clean execution — no mistakes tagged</div>';
  }

  /* ===================== RENDER: TABLES ===================== */
  function tradeRow(t) {
    return '<tr>' +
      '<td class="mono">' + esc(t.date) + '</td>' +
      '<td class="mono"><strong>' + esc(t.symbol) + '</strong>' + (t.lot ? '<div class="muted-sm">' + t.lot + ' lot</div>' : '') + (t.news ? ' <span class="news-tag">NEWS</span>' : '') + '</td>' +
      '<td><span class="pill-side ' + (t.side === 'BUY' ? 'buy' : 'sell') + '">' + esc(t.side) + '</span></td>' +
      '<td class="mono">' + (t.entry || '-') + ' → ' + (t.exit || '-') +
        ((t.sl || t.tp) ? '<div class="muted-sm">SL ' + (t.sl || '-') + ' • TP ' + (t.tp || '-') + '</div>' : '') + '</td>' +
      '<td><div>' + esc(t.setup) + '</div><div class="muted-sm">' + esc(t.session) + '</div></td>' +
      '<td class="mono">' + esc(t.rr) + (t.riskPct ? '<div class="muted-sm">' + t.riskPct + '% risk</div>' : '') +
        (t.rMult != null ? '<div class="rmult ' + (t.rMult >= 0 ? 'pos' : 'neg') + '">' + (t.rMult > 0 ? '+' : '') + r2(t.rMult) + 'R</div>' : '') + '</td>' +
      '<td><span class="pill-tag ' + (t.mistake === 'Followed Plan' ? '' : 'warn') + '">' + esc(t.mistake) + '</span></td>' +
      '<td class="note-cell">' + (esc(t.notes) || '—') + (t.img ? '<img class="thumb" src="' + t.img + '" data-view="' + esc(t.id) + '" alt="Trade screenshot" title="Click to enlarge">' : '') + '</td>' +
      '<td class="text-right mono ' + (t.pnl >= 0 ? 'pos' : 'neg') + '"><strong>' + fmt(t.pnl) + '</strong></td>' +
      '<td class="text-center"><button type="button" class="del-btn" data-del="' + esc(t.id) + '" title="Delete">✕</button></td>' +
      '</tr>';
  }

  function renderTables(list) {
    var desc = list.slice().reverse();

    $('recentTableBody').innerHTML = desc.length
      ? desc.slice(0, 8).map(tradeRow).join('')
      : '<tr><td colspan="10" class="empty-row">No trades found</td></tr>';

    var q = ($('searchTrade').value || '').toLowerCase().trim();
    var mf = $('filterMistake').value;
    var sf = $('filterSetup').value;
    var df = $('dateFrom').value, dt = $('dateTo').value;
    var filtered = desc.filter(function (t) {
      var okQ = !q || t.symbol.toLowerCase().indexOf(q) > -1 || (t.notes || '').toLowerCase().indexOf(q) > -1;
      var okM = mf === 'ALL' || t.mistake === mf;
      var okS = sf === 'ALL' || t.setup === sf;
      var okD = (!df || t.date >= df) && (!dt || t.date <= dt);
      return okQ && okM && okS && okD;
    });

    $('tradeCountBadge').textContent = filtered.length + (filtered.length === 1 ? ' trade' : ' trades');
    logRows = filtered;
    var lrs = filtered.filter(function (t) { return t.rMult != null; });
    var lavg = lrs.length ? lrs.reduce(function (s, t) { return s + t.rMult; }, 0) / lrs.length : null;
    var lnet = filtered.reduce(function (s, t) { return s + t.pnl; }, 0);
    var lw = filtered.filter(function (t) { return t.pnl > 0; }).length;
    $('logSummary').innerHTML = filtered.length
      ? 'Net <b class="mono ' + (lnet >= 0 ? 'pos' : 'neg') + '">' + fmt(lnet) + '</b> • Win rate <b class="mono">' + (lw / filtered.length * 100).toFixed(1) + '%</b>' + (lavg == null ? '' : ' • Avg R <b class="mono ' + (lavg >= 0 ? 'pos' : 'neg') + '">' + (lavg > 0 ? '+' : '') + r2(lavg) + 'R</b>')
      : '';
    $('fullTableBody').innerHTML = filtered.length
      ? filtered.map(tradeRow).join('')
      : '<tr><td colspan="10" class="empty-row">No trades found</td></tr>';
  }

  /* ===================== RENDER: CALENDAR ===================== */
  function renderCalendar() {
    var names = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
    $('calTitle').textContent = names[activeMonth] + ' ' + activeYear;

    var list = getFiltered();
    var start = new Date(activeYear, activeMonth, 1).getDay();
    var total = new Date(activeYear, activeMonth + 1, 0).getDate();

    var map = {}, monthPnl = 0, monthCount = 0;
    var prefix = activeYear + '-' + pad(activeMonth + 1) + '-';
    list.forEach(function (t) {
      if (!map[t.date]) map[t.date] = { pnl: 0, count: 0 };
      map[t.date].pnl += t.pnl;
      map[t.date].count++;
      if (t.date.indexOf(prefix) === 0) { monthPnl += t.pnl; monthCount++; }
    });

    $('calSummary').innerHTML = 'This month: <b class="mono ' + (monthPnl >= 0 ? 'pos' : 'neg') + '">' + fmt(monthPnl) + '</b> • ' + monthCount + (monthCount === 1 ? ' trade' : ' trades');

    var html = '';
    for (var i = 0; i < start; i++) html += '<div class="cal-cell empty"></div>';

    for (var d = 1; d <= total; d++) {
      var iso = prefix + pad(d);
      var s = map[iso];
      var cls = 'cal-cell';
      var body = '<span class="muted-sm">—</span>';
      if (s) {
        var win = s.pnl >= 0;
        var over = s.count > cap;
        cls += win ? ' win-day' : ' loss-day';
        body = '<div><div class="cal-pnl mono ' + (win ? 'pos' : 'neg') + '">' + fmt(s.pnl) + '</div>' +
          '<div class="cal-count mono ' + (over ? 'over' : '') + '">' + s.count + (s.count === 1 ? ' trade' : ' trades') + (over ? ' !' : '') + '</div></div>';
      }
      html += '<div class="' + cls + '"><div><span class="cal-day-num mono ' + (iso === TODAY_ISO ? 'today-mark' : '') + '">' + d + '</span></div>' + body + '</div>';
    }
    $('calGrid').innerHTML = html;
  }

  /* ===================== RENDER ALL ===================== */
  function renderAll() {
    var list = getFiltered();
    renderSetupFilter();
    $('maxTradesRange').value = cap;
    $('maxTradesValue').textContent = cap;
    renderStats(list);
    renderBalance();
    renderAcct();
    renderFunded();
    renderPeriod(list);
    renderLimit();
    renderBreakdowns(list);
    renderTables(list);
    renderCalendar();
    if (currentTab === 'dashboard') renderCharts();
  }

  /* ===================== EVENTS ===================== */
  document.querySelectorAll('[data-tab]').forEach(function (b) {
    b.addEventListener('click', function () { switchTab(b.getAttribute('data-tab')); });
  });

  $('btnAdd').addEventListener('click', openModal);
  $('btnModalClose').addEventListener('click', closeModal);
  $('btnModalCancel').addEventListener('click', closeModal);
  $('newTradeForm').addEventListener('submit', addTrade);

  $('tradeModal').addEventListener('mousedown', function (e) { if (e.target === this) closeModal(); });
  $('confirmModal').addEventListener('mousedown', function (e) { if (e.target === this) closeConfirm(); });

  $('confirmNo').addEventListener('click', closeConfirm);
  $('confirmYes').addEventListener('click', function () {
    var cb = confirmCallback;
    closeConfirm();
    if (cb) cb();
  });

  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape') return;
    if (!$('confirmModal').classList.contains('hidden')) closeConfirm();
    else if (!$('tradeModal').classList.contains('hidden')) closeModal();
  });

  // Delete buttons (dashboard + trades log) — event delegation
  document.addEventListener('click', function (e) {
    var btn = e.target.closest ? e.target.closest('[data-del]') : null;
    if (btn) removeTrade(btn.getAttribute('data-del'));
  });

  $('btnTheme').addEventListener('click', function () {
    var next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    applyTheme(next);
    renderAll();
  });

  $('btnPrev').addEventListener('click', function () { shiftMonth(-1); });
  $('btnNext').addEventListener('click', function () { shiftMonth(1); });
  $('btnToday').addEventListener('click', function () {
    activeYear = now.getFullYear();
    activeMonth = now.getMonth();
    renderCalendar();
  });

  $('btnBannerClose').addEventListener('click', function () {
    bannerDismissedFor = trades.filter(function (t) { return t.date === TODAY_ISO; }).length;
    $('overtradeBanner').classList.add('hidden');
  });

  $('maxTradesRange').addEventListener('input', function () {
    cap = parseInt(this.value, 10) || 3;
    bannerDismissedFor = -1;
    acc().cap = cap; saveAccounts();
    renderAll();
  });

  $('gfResult').addEventListener('change', renderAll);
  $('gfSession').addEventListener('change', renderAll);
  $('gfMistake').addEventListener('change', renderAll);
  $('btnClearFilters').addEventListener('click', clearFilters);

  $('searchTrade').addEventListener('input', function () { renderTables(getFiltered()); });
  $('filterMistake').addEventListener('change', function () { renderTables(getFiltered()); });

/* ===================== BACKUP / RESTORE ===================== */
  function backupData() {
    var tr = {};
    accounts.forEach(function (a) {
      try { tr[a.id] = JSON.parse(localStorage.getItem(tradesKey(a.id)) || '[]'); } catch (e) { tr[a.id] = []; }
    });
    tr[activeId] = trades;
    return { app: 'EdgeLedger', version: 1, exportedAt: new Date().toISOString(), activeId: activeId, accounts: accounts, strategies: customStrats, trades: tr };
  }
  function writeAll(d) {
    localStorage.setItem(ACC_KEY, JSON.stringify(d.accounts));
    localStorage.setItem(ACTIVE_KEY, d.activeId || d.accounts[0].id);
    localStorage.setItem(STRAT_KEY, JSON.stringify(Array.isArray(d.strategies) ? d.strategies : []));
    d.accounts.forEach(function (a) { localStorage.setItem(tradesKey(a.id), JSON.stringify(Array.isArray(d.trades[a.id]) ? d.trades[a.id] : [])); });
  }
  function doRestore(d) {
    var snap = backupData();
    try {
      accounts.forEach(function (a) { localStorage.removeItem(tradesKey(a.id)); });
      writeAll(d);
      location.reload();
    } catch (e) {
      try { writeAll(snap); } catch (e2) {}   // put the old data back
      toast('Restore failed — the file may be too large for browser storage', true);
    }
  }
  $('btnBackup').addEventListener('click', function () {
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([JSON.stringify(backupData())], { type: 'application/json' }));
    a.download = 'edgeledger-backup-' + TODAY_ISO + '.json';
    document.body.appendChild(a); a.click(); a.remove();
    toast('Backup downloaded');
  });
  $('btnRestore').addEventListener('click', function () { $('inpRestore').click(); });
  $('inpRestore').addEventListener('change', function () {
    var f = this.files[0]; this.value = '';
    if (!f) return;
    var fr = new FileReader();
    fr.onload = function () {
      var d;
      try { d = JSON.parse(fr.result); } catch (e) { toast('This is not a valid backup file', true); return; }
      if (!d || d.app !== 'EdgeLedger' || !Array.isArray(d.accounts) || !d.trades) { toast('This is not an EdgeLedger backup', true); return; }
      d.accounts = d.accounts.filter(function (a) { return a && typeof a.id === 'string' && typeof a.name === 'string'; });
      if (!d.accounts.length) { toast('The backup has no accounts', true); return; }
      closeAcctMenu();
      askConfirm('Restore backup?', 'This replaces ALL current accounts and trades with the backup (' + d.accounts.length + ' account' + (d.accounts.length > 1 ? 's' : '') + '). This cannot be undone.', 'Restore', function () { doRestore(d); });
    };
    fr.readAsText(f);
  });

  $('userName').textContent = EL_USER.name;
  $('btnLogout').addEventListener('click', function () { try { localStorage.removeItem(EL_SESSION_KEY); } catch (e) {} location.reload(); });

  /* Account events */
  document.querySelectorAll('#acctTypeSeg button').forEach(function (b) {
    b.addEventListener('click', function () { setAcctType(b.getAttribute('data-type')); });
  });
  $('btnAcct').addEventListener('click', function () { $('acctMenu').classList.toggle('hidden'); });
  $('btnAcctNew').addEventListener('click', function () { openAcctModal(null); });
  $('btnAcctClose').addEventListener('click', closeAcctModal);
  $('btnAcctCancel').addEventListener('click', closeAcctModal);
  $('btnAcctSave').addEventListener('click', saveAcct);
  $('acctModal').addEventListener('mousedown', function (e) { if (e.target === this) closeAcctModal(); });
  ['inpAcctName', 'inpAcctBal'].forEach(function (id) {
    $(id).addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); saveAcct(); } });
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') { closeAcctMenu(); if (!$('acctModal').classList.contains('hidden')) closeAcctModal(); }
  });
  document.addEventListener('click', function (e) {
    var t = e.target; if (!t.closest) return;
    var del = t.closest('[data-acc-del]'), ren = t.closest('[data-acc-ren]'), row = t.closest('[data-acc]');
    if (del) { deleteAccount(del.getAttribute('data-acc-del')); return; }
    if (ren) { openAcctModal(ren.getAttribute('data-acc-ren')); return; }
    if (row) { switchAccount(row.getAttribute('data-acc')); return; }
    if (!t.closest('#acctMenu') && !t.closest('#btnAcct')) closeAcctMenu();
  });

  /* Starting balance + auto R:R events */
  $('inpStartBalance').addEventListener('change', function () {
    var v = parseFloat(this.value);
    if (!isFinite(v) || v < 0) {
      toast('Enter a valid balance', true);
      this.value = startBalance;
      return;
    }
    startBalance = v;
    acc().balance = v; saveAccounts();
    renderAll();
    toast('Starting balance set: ' + money(v));
  });

  ['inpEntry', 'inpSL', 'inpTP', 'inpExit', 'inpRisk', 'inpPnl'].forEach(function (id) {
    $(id).addEventListener('input', updateRR);
  });
  $('inpSide').addEventListener('change', updateRR);
  $('inpRR').addEventListener('input', function () {
    if (this.value.trim()) this.dataset.manual = '1';
    else { delete this.dataset.manual; updateRR(); }
  });

  /* Custom strategy events */
  $('btnStratAdd').addEventListener('click', openStratBox);
  $('btnStratCancel').addEventListener('click', closeStratBox);
  $('btnStratSave').addEventListener('click', addStrategy);
  $('btnStratDel').addEventListener('click', removeStrategy);
  $('inpSetup').addEventListener('change', updateStratDelBtn);
  $('inpNewStrat').addEventListener('keydown', function (e) {
    if (e.key === 'Enter') { e.preventDefault(); addStrategy(); }   // form submit na ho
  });
  $('filterSetup').addEventListener('change', function () { renderTables(getFiltered()); });

/* ===================== TRADE PICTURES ===================== */
  var shotData = '';
  function setShot(d) {
    shotData = d || '';
    $('shotPreview').classList.toggle('hidden', !shotData);
    $('shotImg').src = shotData;
  }
  function readShot(file) {
    if (!file || !/^image\//.test(file.type)) { toast('Please choose an image file', true); return; }
    var fr = new FileReader();
    fr.onload = function () {
      var im = new Image();
      im.onload = function () {                       // shrink + compress so many pictures fit in browser storage
        var r = Math.min(1, 900 / Math.max(im.width, im.height)), cv = document.createElement('canvas');
        cv.width = Math.round(im.width * r); cv.height = Math.round(im.height * r);
        var cx = cv.getContext('2d'); cx.fillStyle = '#fff'; cx.fillRect(0, 0, cv.width, cv.height);
        cx.drawImage(im, 0, 0, cv.width, cv.height);
        setShot(cv.toDataURL('image/jpeg', 0.62));
      };
      im.onerror = function () { toast('Could not read this image', true); };
      im.src = fr.result;
    };
    fr.readAsDataURL(file);
  }
  $('inpShot').addEventListener('change', function () { readShot(this.files[0]); this.value = ''; });
  $('btnShotRemove').addEventListener('click', function () { setShot(''); });
  document.addEventListener('paste', function (e) {
    if ($('tradeModal').classList.contains('hidden')) return;
    var items = (e.clipboardData && e.clipboardData.items) || [];
    for (var i = 0; i < items.length; i++) {
      if (items[i].type.indexOf('image') === 0) { e.preventDefault(); readShot(items[i].getAsFile()); return; }
    }
  });
  function closeImg() { $('imgModal').classList.add('hidden'); $('imgFull').src = ''; }
  document.addEventListener('click', function (e) {
    var el = e.target.closest ? e.target.closest('[data-view]') : null;
    if (!el) return;
    var t = trades.filter(function (x) { return String(x.id) === el.getAttribute('data-view'); })[0];
    if (!t || !t.img) return;
    $('imgFull').src = t.img;
    $('imgCap').textContent = t.symbol + ' • ' + t.side + ' • ' + t.date + ' • ' + fmt(t.pnl);
    $('imgModal').classList.remove('hidden');
  });
  $('btnImgClose').addEventListener('click', closeImg);
  $('imgModal').addEventListener('mousedown', function (e) { if (e.target === this) closeImg(); });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeImg(); });

  /* ===================== PAIR SUGGESTIONS ===================== */
  var PAIRS = (function () {
    var L = [], add = function (str, tag) { str.split(' ').forEach(function (s) { L.push({ s: s, t: tag }); }); };
    add('EURUSD GBPUSD USDJPY USDCHF AUDUSD NZDUSD USDCAD', 'FOREX');
    add('EURGBP EURJPY EURCHF EURAUD EURCAD EURNZD GBPJPY GBPCHF GBPAUD GBPCAD GBPNZD AUDJPY AUDCHF AUDCAD AUDNZD NZDJPY NZDCHF NZDCAD CADJPY CADCHF CHFJPY', 'FOREX');
    add('USDSGD USDZAR USDMXN USDTRY USDSEK USDNOK', 'FOREX');
    add('XAUUSD XAUEUR XAUGBP XAUAUD XAUCHF XAUJPY XAGUSD XAGEUR', 'METAL');
    'BTC ETH BNB SOL XRP ADA DOGE LTC AVAX DOT LINK TRX SHIB BCH ATOM XLM UNI'.split(' ').forEach(function (b) {
      L.push({ s: b + 'USD', t: 'CRYPTO' }); L.push({ s: b + 'USDT', t: 'CRYPTO' });
    });
    add('BTCEUR ETHBTC', 'CRYPTO');
    add('US30 NAS100 SPX500 GER40 UK100 JP225', 'INDEX');
    add('USOIL UKOIL', 'COMMODITY');
    return L;
  })();
  var ALIASES = { gold: 'XAU', silver: 'XAG', bitcoin: 'BTC', ethereum: 'ETH', ether: 'ETH', ripple: 'XRP', solana: 'SOL', dogecoin: 'DOGE',
    litecoin: 'LTC', oil: 'OIL', crude: 'OIL', dow: 'US30', nasdaq: 'NAS100', sp500: 'SPX500', dax: 'GER40', ftse: 'UK100', nikkei: 'JP225',
    euro: 'EUR', pound: 'GBP', yen: 'JPY', dollar: 'USD' };

  function suggestPairs(raw) {
    var q = String(raw || '').toUpperCase().replace(/[^A-Z0-9]/g, ''), low = String(raw || '').toLowerCase().trim();
    if (!q) return [];
    var terms = [q];
    if (low.length >= 2) Object.keys(ALIASES).forEach(function (k) { if (k.indexOf(low) === 0) terms.push(ALIASES[k]); });
    var a = [], b = [];
    PAIRS.forEach(function (p) {
      if (terms.some(function (t) { return p.s.indexOf(t) === 0; })) a.push(p);
      else if (q.length >= 2 && terms.some(function (t) { return t.length >= 3 && p.s.indexOf(t) > 0; })) b.push(p);
    });
    return a.concat(b).slice(0, 8);
  }

  var symIdx = 0, symItems = [];
  function renderSym() {
    var box = $('symList'), q = $('inpSymbol').value.toUpperCase().replace(/[^A-Z0-9]/g, '');
    symItems = suggestPairs($('inpSymbol').value);
    if (!symItems.length || (symItems.length === 1 && symItems[0].s === q)) { box.classList.add('hidden'); return; }
    symIdx = 0;
    box.innerHTML = symItems.map(function (p, i) {
      return '<div class="ac-item ' + (i === 0 ? 'active' : '') + '" data-i="' + i + '"><b class="mono">' + p.s + '</b><em>' + p.t + '</em></div>';
    }).join('');
    box.classList.remove('hidden');
  }
  function pickSym(i) {
    var p = symItems[i]; if (!p) return;
    $('inpSymbol').value = p.s; $('symList').classList.add('hidden');
  }
  $('inpSymbol').addEventListener('input', renderSym);
  $('inpSymbol').addEventListener('focus', function () { if (this.value) renderSym(); });
  $('inpSymbol').addEventListener('blur', function () { setTimeout(function () { $('symList').classList.add('hidden'); }, 120); });
  $('inpSymbol').addEventListener('keydown', function (e) {
    var box = $('symList');
    if (box.classList.contains('hidden')) return;
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      symIdx = (symIdx + (e.key === 'ArrowDown' ? 1 : -1) + symItems.length) % symItems.length;
      box.querySelectorAll('.ac-item').forEach(function (el, i) { el.classList.toggle('active', i === symIdx); });
    } else if (e.key === 'Enter' || e.key === 'Tab') {
      if (e.key === 'Enter') e.preventDefault();
      pickSym(symIdx);
    } else if (e.key === 'Escape') {
      e.stopPropagation(); box.classList.add('hidden');
    }
  });
  $('symList').addEventListener('mousedown', function (e) {
    var it = e.target.closest('.ac-item');
    if (it) { e.preventDefault(); pickSym(parseInt(it.getAttribute('data-i'), 10)); }
  });

  /* Trades Log: date filter, export, sidebar */
  var logRows = [];
  function isoDate(d) { return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()); }
  function applyPeriod() {
    var p = $('filterPeriod').value, d = new Date(), f = '', t = '', a;
    if (p === 'TODAY') { f = t = TODAY_ISO; }
    else if (p === '7D') { a = new Date(d); a.setDate(a.getDate() - 6); f = isoDate(a); t = TODAY_ISO; }
    else if (p === '30D') { a = new Date(d); a.setDate(a.getDate() - 29); f = isoDate(a); t = TODAY_ISO; }
    else if (p === 'MONTH') { f = isoDate(new Date(d.getFullYear(), d.getMonth(), 1)); t = isoDate(new Date(d.getFullYear(), d.getMonth() + 1, 0)); }
    if (p !== 'CUSTOM') { $('dateFrom').value = f; $('dateTo').value = t; }
    renderTables(getFiltered());
  }
  $('filterPeriod').addEventListener('change', applyPeriod);
  ['dateFrom', 'dateTo'].forEach(function (id) {
    $(id).addEventListener('change', function () {
      $('filterPeriod').value = ($('dateFrom').value || $('dateTo').value) ? 'CUSTOM' : 'ALL';
      renderTables(getFiltered());
    });
  });
  $('btnLogClear').addEventListener('click', function () {
    $('searchTrade').value = ''; $('filterMistake').value = 'ALL'; $('filterSetup').value = 'ALL';
    $('filterPeriod').value = 'ALL'; $('dateFrom').value = ''; $('dateTo').value = '';
    renderTables(getFiltered());
  });
  $('btnExport').addEventListener('click', function () {
    if (!logRows.length) { toast('No trades to export', true); return; }
    var cols = ['date', 'symbol', 'side', 'entry', 'sl', 'tp', 'exit', 'rr', 'riskUsd', 'rMult', 'pnl', 'setup', 'session', 'mistake', 'notes'];
    var q = function (v) { v = String(v == null ? '' : v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
    var csv = cols.join(',') + '\n' + logRows.map(function (t) { return cols.map(function (k) { return q(t[k]); }).join(','); }).join('\n');
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
    a.download = 'edgeledger-' + acc().name.replace(/\W+/g, '-').toLowerCase() + '-' + TODAY_ISO + '.csv';
    document.body.appendChild(a); a.click(); a.remove();
    toast('Exported ' + logRows.length + ' trades');
  });


  /* Shortcut: press N to add a trade */
  document.addEventListener('keydown', function (e) {
    var tag = (e.target.tagName || '').toLowerCase();
    if (e.key.toLowerCase() !== 'n' || e.ctrlKey || e.metaKey || e.altKey || tag === 'input' || tag === 'textarea' || tag === 'select') return;
    if (['tradeModal', 'confirmModal', 'acctModal'].some(function (id) { return !$(id).classList.contains('hidden'); })) return;
    e.preventDefault(); openModal();
  });

  /* ===================== INIT ===================== */
  var savedTheme = 'dark';
  try { savedTheme = localStorage.getItem(THEME_KEY) || 'dark'; } catch (e) {}
  applyTheme(savedTheme);

  $('headerDate').textContent = now.toLocaleDateString('en-US', {
    weekday: 'long', year: 'numeric', month: 'long', day: 'numeric'
  });

  document.querySelectorAll('.nav-item').forEach(function (b) { b.title = b.textContent.trim(); });
  renderStrategySelect();
  renderAll();
  if (acc().pending) openAcctModal(acc().id);   // first run: must set up an account
})();
