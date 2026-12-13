// Show Sheet: one-page printable buy/sell guide driven by live spot (/api/metals).
(function () {
  'use strict';
  var OZT_PER_GRAM = 1 / 31.1034768;
  var STORE_KEY = 'bdp_show_sheet_v1';

  // [label, fine troy oz per coin, metal]
  var COINS = [
    ['Gold — 1 oz', 1, 'XAU'],
    ['Silver — 1 oz', 1, 'XAG'],
    ['Morgan / Peace Dollar (90%)', 0.77344, 'XAG'],
    ['Dime (90%)', 0.07234, 'XAG'],
    ['Quarter (90%)', 0.18084, 'XAG'],
    ['Half Dollar (90%)', 0.36169, 'XAG'],
    ['Kennedy Half 1965–70 (40%)', 0.14792, 'XAG'],
    ['War Nickel (35%)', 0.05626, 'XAG'],
    ['Ike Dollar (40%)', 0.31610, 'XAG']
  ];
  // [label, coins per roll, fine troy oz per coin]
  var ROLLS = [
    ['Dime roll — $5 face (50)', 50, 0.07234],
    ['Quarter roll — $10 face (40)', 40, 0.18084],
    ['Half roll — $10 face (20)', 20, 0.36169],
    ['40% Kennedy roll (20)', 20, 0.14792],
    ['War Nickel roll (40)', 40, 0.05626]
  ];
  // [label, purity]
  var KARATS = [['10K', 10 / 24], ['14K', 14 / 24], ['18K', 18 / 24], ['22K', 22 / 24], ['24K', 1]];

  var spot = { XAU: null, XAG: null };
  var asOf = null, stale = false;

  function $(id) { return document.getElementById(id); }
  function money(n) {
    return '$' + Number(n).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }
  function pct(id, fallback) {
    var v = parseFloat($(id).value);
    return isFinite(v) && v >= 0 ? v / 100 : fallback;
  }
  function cell(text, cls) {
    var td = document.createElement('td');
    td.textContent = text;
    if (cls) td.className = cls;
    return td;
  }
  function row(label, melt, buy, sell, cls) {
    var tr = document.createElement('tr');
    if (cls) tr.className = cls;
    tr.appendChild(cell(label, 'item'));
    tr.appendChild(cell(money(melt), 'melt'));
    tr.appendChild(cell(money(buy), 'buy'));
    tr.appendChild(cell(money(sell), 'sell'));
    return tr;
  }
  function fill(tbody, rows) {
    tbody.textContent = '';
    rows.forEach(function (r) { tbody.appendChild(r); });
  }

  function loadSettings() {
    try {
      var s = JSON.parse(localStorage.getItem(STORE_KEY) || '{}');
      if (s.buy != null) $('buyPct').value = s.buy;
      if (s.sell != null) $('sellPct').value = s.sell;
      if (s.rolls != null) $('showRolls').checked = !!s.rolls;
      if (s.gold != null) $('showGold').checked = !!s.gold;
    } catch (e) { /* storage unavailable: use defaults */ }
  }
  function saveSettings() {
    try {
      localStorage.setItem(STORE_KEY, JSON.stringify({
        buy: $('buyPct').value, sell: $('sellPct').value,
        rolls: $('showRolls').checked, gold: $('showGold').checked
      }));
    } catch (e) { /* ignore */ }
  }

  function render() {
    var buy = pct('buyPct', 0.9), sell = pct('sellPct', 1.1);
    $('terms').textContent = Math.round(buy * 100) + '% / ' + Math.round(sell * 100) + '%';
    $('rollTable').hidden = !$('showRolls').checked;
    $('goldTable').hidden = !$('showGold').checked;

    if (spot.XAU == null || spot.XAG == null) return;
    $('spotGold').textContent = money(spot.XAU);
    $('spotSilver').textContent = money(spot.XAG);

    fill($('coinRows'), COINS.map(function (c, i) {
      var m = c[1] * spot[c[2]];
      return row(c[0], m, m * buy, m * sell, i === 0 ? 'gold-row' : i === 1 ? 'silver-row' : '');
    }));
    fill($('rollRows'), ROLLS.map(function (r) {
      var m = r[1] * r[2] * spot.XAG;
      return row(r[0], m, m * buy, m * sell);
    }));
    fill($('goldRows'), KARATS.map(function (k) {
      var m = spot.XAU * OZT_PER_GRAM * k[1];
      return row(k[0] + ' per gram', m, m * buy, m * sell);
    }));
  }

  function stamp() {
    var d = asOf ? new Date(asOf) : new Date();
    var when = d.toLocaleString('en-US', {
      weekday: 'long', month: 'long', day: 'numeric', year: 'numeric',
      hour: 'numeric', minute: '2-digit', timeZoneName: 'short'
    });
    $('asOf').textContent = 'Spot as of ' + when;
  }

  function fetchOne(sym) {
    return fetch('/api/metals/' + sym, { cache: 'no-store' }).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    });
  }

  function refresh() {
    $('refreshBtn').disabled = true;
    $('warn').hidden = true;
    Promise.all([fetchOne('XAU'), fetchOne('XAG')]).then(function (res) {
      var g = Number(res[0].price), s = Number(res[1].price);
      if (!(g > 0) || !(s > 0)) throw new Error('Bad price');
      spot.XAU = g; spot.XAG = s;
      stale = !!(res[0].stale || res[1].stale);
      var times = [res[0].asOf, res[1].asOf].filter(Boolean).map(function (t) { return Date.parse(t); });
      asOf = times.length ? Math.min.apply(null, times) : Date.now();
      stamp();
      if (stale) {
        $('warn').textContent = 'Showing the last known price. The live feed is refreshing; click Refresh prices in a minute before printing.';
        $('warn').hidden = false;
      }
      render();
    }).catch(function () {
      $('asOf').textContent = 'Live prices unavailable';
      $('warn').textContent = 'Could not load live spot prices. Check your connection and click Refresh prices. Do not print until prices appear.';
      $('warn').hidden = false;
    }).then(function () { $('refreshBtn').disabled = false; });
  }

  loadSettings();
  ['buyPct', 'sellPct', 'showRolls', 'showGold'].forEach(function (id) {
    $(id).addEventListener('input', function () { saveSettings(); render(); });
    $(id).addEventListener('change', function () { saveSettings(); render(); });
  });
  $('refreshBtn').addEventListener('click', refresh);
  $('printBtn').addEventListener('click', function () {
    if (spot.XAU == null) { $('warn').hidden = false; return; }
    window.print();
  });
  render();
  refresh();
})();
