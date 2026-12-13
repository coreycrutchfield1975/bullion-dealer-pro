// Show Sheet: one-page printable buy/sell guide driven by live spot (/api/metals).
(function () {
  'use strict';
  var G_PER_OZT = 31.1034768;
  var DWT_PER_OZT = 20;
  var STORE_KEY = 'bdp_show_sheet_v2';

  // Each section: id, title, metal (XAU/XAG), default on/off, rows of [label, fine troy oz].
  var SECTIONS = [
    { id: 'coins', title: 'Item', metal: null, main: true, rows: [
      ['Gold — 1 oz', 1, 'XAU', 'gold-row'],
      ['Silver — 1 oz', 1, 'XAG', 'silver-row'],
      ['Morgan / Peace Dollar (90%)', 0.77344, 'XAG'],
      ['Dime (90%)', 0.07234, 'XAG'],
      ['Quarter (90%)', 0.18084, 'XAG'],
      ['Half Dollar (90%)', 0.36169, 'XAG'],
      ['Kennedy Half 1965–70 (40%)', 0.14792, 'XAG'],
      ['War Nickel (35%)', 0.05626, 'XAG'],
      ['Ike Dollar (40%)', 0.31610, 'XAG']
    ] },
    { id: 'agGram', title: 'Silver per gram', toggle: 'Silver per gram', metal: 'XAG', on: true, rows: [
      ['.999 Fine', 0.999 / G_PER_OZT],
      ['.925 Sterling', 0.925 / G_PER_OZT],
      ['.900 Coin silver', 0.900 / G_PER_OZT],
      ['.800 Silver', 0.800 / G_PER_OZT]
    ] },
    { id: 'rolls', title: 'Silver rolls', toggle: 'Rolls', metal: 'XAG', on: true, rows: [
      ['Dimes $5 face (50)', 50 * 0.07234],
      ['Quarters $10 (40)', 40 * 0.18084],
      ['Halves $10 (20)', 20 * 0.36169],
      ['40% Kennedys (20)', 20 * 0.14792],
      ['War Nickels (40)', 40 * 0.05626]
    ] },
    { id: 'auGram', title: 'Gold per gram', toggle: 'Gold per gram', metal: 'XAU', on: true, rows: [
      ['10K (.417)', (10 / 24) / G_PER_OZT],
      ['14K (.583)', (14 / 24) / G_PER_OZT],
      ['18K (.750)', (18 / 24) / G_PER_OZT],
      ['22K (.917)', (22 / 24) / G_PER_OZT],
      ['24K (.999)', 0.999 / G_PER_OZT]
    ] },
    { id: 'auDwt', title: 'Gold per dwt', toggle: 'Gold per dwt', metal: 'XAU', on: false, rows: [
      ['10K (.417)', (10 / 24) / DWT_PER_OZT],
      ['14K (.583)', (14 / 24) / DWT_PER_OZT],
      ['18K (.750)', (18 / 24) / DWT_PER_OZT],
      ['22K (.917)', (22 / 24) / DWT_PER_OZT],
      ['24K (.999)', 0.999 / DWT_PER_OZT]
    ] },
    { id: 'fracGold', title: 'Fractional gold', toggle: 'Fractional gold', metal: 'XAU', on: true, rows: [
      ['1/10 oz', 0.1],
      ['1/4 oz', 0.25],
      ['1/2 oz', 0.5],
      ['1 gram bar', 1 / G_PER_OZT]
    ] },
    { id: 'pre33', title: 'Pre-1933 U.S. gold', toggle: 'Pre-1933 gold', metal: 'XAU', on: true, rows: [
      ['$2.50 Quarter Eagle', 0.12094],
      ['$5 Half Eagle', 0.24187],
      ['$10 Eagle', 0.48375],
      ['$20 Double Eagle', 0.96750]
    ] }
  ];

  var spot = { XAU: null, XAG: null };
  var asOf = null;

  function $(id) { return document.getElementById(id); }
  function money(n) {
    return '$' + Number(n).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }
  function pctVal(id, fallback) {
    var v = parseFloat($(id).value);
    return isFinite(v) && v >= 0 ? v / 100 : fallback;
  }
  function terms(metal) {
    return metal === 'XAU'
      ? { buy: pctVal('auBuy', 0.9), sell: pctVal('auSell', 1.1) }
      : { buy: pctVal('agBuy', 0.9), sell: pctVal('agSell', 1.1) };
  }
  function el(tag, text, cls) {
    var e = document.createElement(tag);
    if (text != null) e.textContent = text;
    if (cls) e.className = cls;
    return e;
  }

  function buildTable(sec) {
    var t = el('table', null, 'prices' + (sec.main ? ' main' : ''));
    var hr = el('tr');
    [sec.title, 'Melt', 'We Buy', 'We Sell'].forEach(function (h) { hr.appendChild(el('th', h)); });
    var thead = el('thead'); thead.appendChild(hr); t.appendChild(thead);
    var tb = el('tbody');
    sec.rows.forEach(function (r) {
      var metal = r[2] || sec.metal, tm = terms(metal);
      var m = r[1] * spot[metal];
      var tr = el('tr', null, r[3] || '');
      tr.appendChild(el('td', r[0], 'item'));
      tr.appendChild(el('td', money(m), 'melt'));
      tr.appendChild(el('td', money(m * tm.buy), 'buy'));
      tr.appendChild(el('td', money(m * tm.sell), 'sell'));
      tb.appendChild(tr);
    });
    t.appendChild(tb);
    return t;
  }

  function buildToggles() {
    var host = $('toggles');
    host.appendChild(el('b', 'Show:'));
    SECTIONS.forEach(function (s) {
      if (!s.toggle) return;
      var lab = el('label', null, 'chk');
      var cb = el('input'); cb.type = 'checkbox'; cb.id = 'show_' + s.id; cb.checked = !!s.on;
      lab.appendChild(cb); lab.appendChild(document.createTextNode(' ' + s.toggle));
      host.appendChild(lab);
    });
  }

  function inputs() {
    var ids = ['agBuy', 'agSell', 'auBuy', 'auSell'];
    SECTIONS.forEach(function (s) { if (s.toggle) ids.push('show_' + s.id); });
    return ids;
  }

  function loadSettings() {
    try {
      var s = JSON.parse(localStorage.getItem(STORE_KEY) || 'null');
      if (!s) {
        // carry over buy/sell % from the first version of this page
        var old = JSON.parse(localStorage.getItem('bdp_show_sheet_v1') || '{}');
        if (old.buy != null) { $('agBuy').value = old.buy; $('auBuy').value = old.buy; }
        if (old.sell != null) { $('agSell').value = old.sell; $('auSell').value = old.sell; }
        return;
      }
      inputs().forEach(function (id) {
        if (s[id] == null) return;
        if ($(id).type === 'checkbox') $(id).checked = !!s[id]; else $(id).value = s[id];
      });
    } catch (e) { /* storage unavailable: use defaults */ }
  }
  function saveSettings() {
    try {
      var s = {};
      inputs().forEach(function (id) { s[id] = $(id).type === 'checkbox' ? $(id).checked : $(id).value; });
      localStorage.setItem(STORE_KEY, JSON.stringify(s));
    } catch (e) { /* ignore */ }
  }

  function render() {
    var au = terms('XAU'), ag = terms('XAG');
    $('termsAu').textContent = 'Buy ' + Math.round(au.buy * 100) + '% · Sell ' + Math.round(au.sell * 100) + '%';
    $('termsAg').textContent = 'Buy ' + Math.round(ag.buy * 100) + '% · Sell ' + Math.round(ag.sell * 100) + '%';
    if (spot.XAU == null || spot.XAG == null) return;
    $('spotGold').textContent = money(spot.XAU);
    $('spotSilver').textContent = money(spot.XAG);
    $('ratio').textContent = (spot.XAU / spot.XAG).toFixed(1) + ' : 1';

    var main = $('mainTable'), extra = $('extraTables');
    main.textContent = ''; extra.textContent = '';
    SECTIONS.forEach(function (s) {
      if (s.main) { main.appendChild(buildTable(s)); return; }
      if ($('show_' + s.id).checked) extra.appendChild(buildTable(s));
    });
  }

  function stamp() {
    var d = new Date(asOf || Date.now());
    $('asOf').textContent = 'Spot as of ' + d.toLocaleString('en-US', {
      weekday: 'long', month: 'long', day: 'numeric', year: 'numeric',
      hour: 'numeric', minute: '2-digit', timeZoneName: 'short'
    });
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
      var times = [res[0].asOf, res[1].asOf].filter(Boolean).map(function (t) { return Date.parse(t); });
      asOf = times.length ? Math.min.apply(null, times) : Date.now();
      stamp();
      if (res[0].stale || res[1].stale) {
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

  buildToggles();
  loadSettings();
  inputs().forEach(function (id) {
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
