const sidebar=document.getElementById('sidebar');
const sideNav=document.getElementById('sideNav');
const menuBtn=document.getElementById('menuBtn');
const marketStrip=document.getElementById('marketStrip');
const page=document.getElementById('page');
const utilityBackdrop=document.getElementById('utilityBackdrop');
const utilityPanel=document.getElementById('utilityPanel');
const utilityTitle=document.getElementById('utilityTitle');
const utilityBody=document.getElementById('utilityBody');
const engineBackdrop=document.getElementById('engineBackdrop');
const engineDrawer=document.getElementById('engineDrawer');
const engineTitle=document.getElementById('engineTitle');
const engineOpenTab=document.getElementById('engineOpenTab');
const engineFrame=document.getElementById('engineFrame');

const nav=[
["dashboard","i-grid","Dashboard","","dashboard"],["markets","i-chart","Live Markets","","markets"],["gold","i-bars","Gold Center","","gold"],["silver","i-coins","Silver Center","","silver"],["coins","i-coin","Coins","","coins"],["goldbacks","i-note","Goldbacks","","goldbacks"],["calculators","i-calc","Calculators","","calculators"],["dealer","i-tools","Dealer Tools","PRO","dealer"],["inventory","i-box","Inventory","PRO","inventory"],["alerts","i-bell","Alerts","","alerts"],["news","i-news","News","","news"],["resources","i-book","Resources","","resources"],["account","i-user","Account","","account"]];
const marketDefs=[["XAU","GOLD"],["XAG","SILVER"],["XPT","PLATINUM"],["XPD","PALLADIUM"],["RATIO","GOLD/SILVER"]];
const referencePrices={XAU:2387.45,XAG:28.74,XPT:978.50,XPD:1021.35,XCU:4.28};
let prices={...referencePrices};
let feedState={
 XAU:{state:'reference'},XAG:{state:'reference'},XPT:{state:'reference'},XPD:{state:'reference'},XCU:{state:'reference'}
};
let lastMarketRefresh=0;
const fmt=n=>'$'+Number(n||0).toLocaleString(undefined,{minimumFractionDigits:2,maximumFractionDigits:2});
function marketBasis(sym){return sym==='XCU'?'USD / LB':sym==='RATIO'?'RATIO':'USD / OZT'}
function feedPct(sym){
 const f=feedState[sym]; if(!f||!Number(f.prev)||!Number(prices[sym]))return null;
 return ((Number(prices[sym])-Number(f.prev))/Number(f.prev))*100;
}
function feedChangeText(sym){
 const f=feedState[sym];
 if(!f||f.state==='reference')return 'REFERENCE VALUE · WAITING FOR LIVE FEED';
 if(f.state==='stale')return 'STALE · LAST SUCCESSFUL PRICE';
 const pct=feedPct(sym),ch=Number(f.ch||0);
 if(pct===null)return 'LIVE PRICE';
 return `${ch>=0?'+':''}${fmt(ch)} (${pct>=0?'+':''}${pct.toFixed(2)}%) ${ch>=0?'↗':'↘'}`;
}
function feedChangeMarkup(sym){
 const f=feedState[sym];
 if(!f||f.state!=='live')return `<span class="feed-state ${f?.state==='stale'?'feed-stale':'feed-reference'}">${f?.state==='stale'?'STALE':'REFERENCE'}</span>`;
 const pct=feedPct(sym);
 return `<span class="${Number(pct)>=0?'up':'down'}">${pct===null?'LIVE':`${pct>=0?'+':''}${pct.toFixed(2)}%`}</span>`;
}
function feedBadge(sym){
 const state=feedState[sym]?.state||'reference';
 return `<span class="feed-badge feed-${state}">${state==='live'?'● LIVE':state==='stale'?'● STALE':'◇ REFERENCE'}</span>`;
}
function sessionMoveSVG(sym){
 const f=feedState[sym];
 if(!f||f.state==='reference'||!Number(f.prev)||!Number(prices[sym])){
  return `<div class="session-chart session-offline"><div><b>SESSION MOVE</b><span>Waiting for market API data.</span></div></div>`;
 }
 const prev=Number(f.prev),cur=Number(prices[sym]),up=cur>=prev;
 const y1=up?105:35,y2=up?35:105;
 return `<div class="session-chart"><svg viewBox="0 0 500 140" preserveAspectRatio="none"><line x1="18" y1="${y1}" x2="482" y2="${y2}" class="${up?'move-up':'move-down'}"/><circle cx="18" cy="${y1}" r="5"/><circle cx="482" cy="${y2}" r="5"/></svg><div class="session-label left"><small>PREV CLOSE</small><b>${fmt(prev)}</b></div><div class="session-label right"><small>${f.state==='stale'?'LAST PRICE':'CURRENT'}</small><b>${fmt(cur)}</b></div></div>`;
}
function ratioPct(){
 const g=feedState.XAU,s=feedState.XAG;
 if(g?.state!=='live'||s?.state!=='live'||!Number(g.prev)||!Number(s.prev))return null;
 const prevRatio=Number(g.prev)/Number(s.prev),cur=prices.XAU/prices.XAG;
 return ((cur-prevRatio)/prevRatio)*100;
}
function goldbackWorkingRate(){
 const apiOne=goldbackApi?.rates?.find(r=>String(r.label||'').startsWith('1 Goldback'));
 if(apiOne&&Number(apiOne.marketValue||apiOne.rate))return Number(apiOne.marketValue||apiOne.rate);
 return (prices.XAU/1000)*1.94;
}
function icon(id){return `<svg><use href="#${id}"/></svg>`}
function buildNav(){
 sideNav.innerHTML=nav.map(n=>`<a href="#${n[0]}" class="nav-item" data-page="${n[0]}"><span class="nav-photo-wrap"><img class="nav-photo" src="/img/nav/nav-${n[4]}.png" alt="" aria-hidden="true" loading="eager" decoding="async">${icon(n[1])}</span><span class="nav-label">${n[2]}</span>${n[3]?`<b class="badge">${n[3]}</b>`:''}</a>`).join('');
}
async function getMetal(sym){
 try{const r=await fetch('/api/metals/'+sym);if(!r.ok)throw 0;return await r.json()}catch(e){return null}
}
async function loadMarkets(){
 const syms=['XAU','XAG','XPT','XPD','XCU'];
 const vals=await Promise.all(syms.map(getMetal));
 vals.forEach((v,i)=>{
  const sym=syms[i];
  if(v&&Number(v.price)){
   prices[sym]=Number(v.price);
   feedState[sym]={state:'live',prev:Number(v.prev_close_price||v.price),ch:Number(v.ch||0),updated:Date.now()};
  }else{
   feedState[sym]={...(feedState[sym]||{}),state:feedState[sym]?.updated?'stale':'reference'};
  }
 });
 lastMarketRefresh=Date.now();
 drawMarket();
 if(utilityPanel?.classList.contains('open')&&utilityTitle?.textContent==='WATCHLIST')renderWatchlist();
 const current=location.hash.replace('#','')||'dashboard';
 if(current==='gold')renderGold();
 else if(current==='silver')silverRefreshPrices();
 else if(current==='calculators')renderCalculators();
 else if(current==='dealer')renderDealer();
 else if(current==='markets')renderMarkets();
 else if(current==='coins')renderCoins();
 else if(current==='goldbacks')renderGoldbacks();
 else if(current==='dashboard')renderDashboard();
 else if(current==='inventory')renderInventory();
 else if(current==='alerts')renderAlerts();
}
const MARKET_ART={XAU:'/img/newlook/mkt-gold.png',XAG:'/img/newlook/mkt-silver.png',XPT:'/img/newlook/mkt-platinum.png',XPD:'/img/newlook/mkt-palladium.png',XCU:'/img/newlook/mkt-copper.png',RATIO:'/img/newlook/mkt-ratio.png'};
function drawMarket(){
 const ratio=prices.XAU/prices.XAG;
 marketStrip.innerHTML=marketDefs.map(([s,n],idx)=>{
  const val=s==='RATIO'?ratio:prices[s];
  let change;
  if(s==='RATIO'){
   const pct=ratioPct();
   change=pct===null?`<span class="feed-state feed-reference">REFERENCE</span>`:`<span class="${pct>=0?'up':'down'}">${pct>=0?'+':''}${pct.toFixed(2)}%</span>`;
  }else change=feedChangeMarkup(s);
  return `<div class="market-command-card market-strip-card" style="--market-art:url('${MARKET_ART[s]}')" onclick="go('${s==='RATIO'?'markets':s.toLowerCase()}')"><small>${n}</small><strong>${s==='RATIO'?val.toFixed(2):fmt(val)}</strong>${change}<div class="micro-spark">${miniSpark(idx)}</div></div>`;
 }).join('');
}

const WATCH_KEY='bdp-v3-watchlist';
let lastUtilityFocus=null;
let lastEngineFocus=null;
function toggleUtilMenu(e){
 e.stopPropagation();
 const dd=document.getElementById('utilMenuDropdown');
 const btn=document.querySelector('.util-menu-btn');
 const was=dd.classList.contains('open');
 dd.classList.toggle('open');btn.setAttribute('aria-expanded',!was);
}
function closeUtilMenu(){
 const dd=document.getElementById('utilMenuDropdown');
 if(dd)dd.classList.remove('open');
 const btn=document.querySelector('.util-menu-btn');
 if(btn)btn.setAttribute('aria-expanded','false');
}
document.addEventListener('click',e=>{
 const m=document.getElementById('utilMenu');
 if(m&&!m.contains(e.target))closeUtilMenu();
});
function openUtility(type){
 lastUtilityFocus=document.activeElement;
 utilityTitle.textContent=type==='converter'?'WEIGHT CONVERTER':'WATCHLIST';
 utilityPanel.classList.add('open');utilityBackdrop.classList.add('open');utilityPanel.setAttribute('aria-hidden','false');
 if(type==='converter')renderConverter(); else renderWatchlist();
 utilityPanel.focus({preventScroll:true});
}
function closeUtility(){
 const wasOpen=utilityPanel.classList.contains('open');
 utilityPanel.classList.remove('open');utilityBackdrop.classList.remove('open');utilityPanel.setAttribute('aria-hidden','true');
 if(wasOpen&&lastUtilityFocus&&typeof lastUtilityFocus.focus==='function')lastUtilityFocus.focus({preventScroll:true});
 lastUtilityFocus=null;
}
function watchlistItems(){
 try{const a=JSON.parse(localStorage.getItem(WATCH_KEY)||'["XAU","XAG"]');return Array.isArray(a)?a:["XAU","XAG"]}catch(e){return ["XAU","XAG"]}
}
function toggleWatch(sym){
 let a=watchlistItems();a=a.includes(sym)?a.filter(x=>x!==sym):[...a,sym];localStorage.setItem(WATCH_KEY,JSON.stringify(a));renderWatchlist();
}
function renderWatchlist(){
 const syms=[['XAU','Gold'],['XAG','Silver'],['XPT','Platinum'],['XPD','Palladium'],['XCU','Copper']];
 const selected=watchlistItems();
 utilityBody.innerHTML=`<p class="utility-copy">Choose the metals you want at a glance. Watchlist preferences stay in this browser.</p><div class="watch-grid">${syms.map(([s,n])=>`<button class="${selected.includes(s)?'selected':''}" onclick="toggleWatch('${s}')"><span>${selected.includes(s)?'★':'☆'}</span><div><small>${n.toUpperCase()} · ${marketBasis(s)}</small><strong>${fmt(prices[s])}</strong>${feedChangeMarkup(s)}</div></button>`).join('')}</div><div class="utility-foot">Market labels show LIVE only after a successful BDP API response.</div>`;
}
const UNIT_TO_GRAMS={g:1,ozt:31.1034768,dwt:1.55517384,grain:.06479891,kg:1000,oz:28.349523125,lb:453.59237,tola:11.6638038,baht:15.244,tael:37.429,ct:.2,mg:.001};
const UNIT_NAMES={g:'Grams',ozt:'Troy Ounces',dwt:'Pennyweight',grain:'Grains',kg:'Kilograms',oz:'Ounces (Avoirdupois)',lb:'Pounds (Avoirdupois)',tola:'Tola',baht:'Baht',tael:'Tael',ct:'Carats',mg:'Milligrams'};
function renderConverter(){
 utilityBody.innerHTML=`<p class="utility-copy">Precious-metals weight converter. Troy ounces are used—not avoirdupois ounces.</p><div class="converter-box"><label>AMOUNT<input id="cvAmount" type="number" value="1" min="0" step="any" oninput="convertWeight()"></label><div class="converter-units"><label>FROM<select id="cvFrom" onchange="convertWeight()">${Object.entries(UNIT_NAMES).map(([v,n])=>`<option value="${v}">${n}</option>`).join('')}</select></label><span>→</span><label>TO<select id="cvTo" onchange="convertWeight()">${Object.entries(UNIT_NAMES).map(([v,n])=>`<option value="${v}" ${v==='g'?'selected':''}>${n}</option>`).join('')}</select></label></div><div class="converter-result"><small>CONVERTED VALUE</small><strong id="cvResult">—</strong><span id="cvFormula"></span></div></div>`;
 convertWeight();
}
function convertWeight(){
 const amount=Math.max(0,Number(document.querySelector('#cvAmount')?.value||0)),from=document.querySelector('#cvFrom')?.value||'ozt',to=document.querySelector('#cvTo')?.value||'g';
 const grams=amount*UNIT_TO_GRAMS[from],result=grams/UNIT_TO_GRAMS[to];
 const resultEl=document.querySelector('#cvResult'),formulaEl=document.querySelector('#cvFormula');
 if(resultEl)resultEl.textContent=Number(result).toLocaleString(undefined,{maximumFractionDigits:6});
 if(formulaEl)formulaEl.textContent=`${amount} ${UNIT_NAMES[from]} = ${Number(result).toLocaleString(undefined,{maximumFractionDigits:6})} ${UNIT_NAMES[to]}`;
}

function chartSVG(){
 return `<div class="chart"><svg viewBox="0 0 500 150" preserveAspectRatio="none"><path class="area" d="M0 125 L25 118 50 122 75 100 100 108 125 86 150 92 175 58 200 80 225 72 250 96 275 82 300 67 325 62 350 48 375 60 400 42 425 34 450 40 475 22 500 16 L500 150 L0 150Z"/><path class="line" d="M0 125 L25 118 50 122 75 100 100 108 125 86 150 92 175 58 200 80 225 72 250 96 275 82 300 67 325 62 350 48 375 60 400 42 425 34 450 40 475 22 500 16"/></svg></div>`
}
function setActive(p){
 const meta = pageMeta[p];
 const label = document.getElementById('currentCenterLabel');
 if(label) label.textContent = meta ? meta.title : (p==='gold'?'GOLD CENTER':'BULLION DEALER PRO');
 document.querySelectorAll('.nav-item').forEach(a=>{
  const active=a.dataset.page===p;
  a.classList.toggle('active',active);
  if(active)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current');
 });
 sidebar.classList.remove('open');
 menuBtn.setAttribute('aria-expanded','false');
}
function go(p){location.hash=p}
function scrollToModule(id){const el=document.getElementById(id);if(el)el.scrollIntoView({behavior:'smooth',block:'center'})}
window.onhashchange=render;
function render(){
 const p=location.hash.replace('#','')||'dashboard';
 setActive(p);
 if(p==='gold')renderGold();
 else if(p==='silver')renderSilver();
 else if(p==='calculators')renderCalculators();
 else if(p==='dealer')renderDealer();
 else if(p==='markets')renderMarkets();
 else if(p==='coins')renderCoins();
 else if(p==='goldbacks')renderGoldbacks();
 else if(p==='dashboard')renderDashboard();
 else if(p==='inventory')renderInventory();
 else if(p==='alerts')renderAlerts();
 else if(p==='account')renderAccount();
 else if(p==='news')renderNews();
 else if(p==='resources')renderResources();
 else renderGeneric(p);
}
function renderGold(){
 const au=prices.XAU, gram=au/31.1034768, auFeed=feedState.XAU, auPrev=Number(auFeed.prev||au), auCh=Number(auFeed.ch||0), gbPreviewRate=goldbackWorkingRate();
 const karats=[[24,.9999],[22,.9167],[18,.75],[14,.5833],[10,.4167]];
 page.innerHTML=`<section class="hero" style="--hero:url('/bdp-mountain-bullion-banner-v328.png')"><h1>GOLD CENTER</h1><p>Real-time gold prices, calculators, Goldbacks, and tools to help you buy, sell and profit with confidence.</p></section>
 <div class="page">
  <div class="grid one">
   <section class="card intel-card"><div class="card-head">GOLD BY PURITY <small>(MELT PER GRAM)</small></div><div class="card-body">
    <img class="card-bg" src="/img/newlook/mkt-gold.png" alt="">
    <div class="trend-overlay"><table><thead><tr><th>KARAT</th><th>PURITY</th><th>GRAM PRICE</th><th>OZT PRICE</th></tr></thead><tbody>${karats.map(k=>`<tr><td>${k[0]}K</td><td>${(k[1]*100).toFixed(2)}%</td><td>${fmt(gram*k[1])}</td><td>${fmt(au*k[1])}</td></tr>`).join('')}</tbody></table></div>
   </div></section>
  </div>
  <div class="grid one" style="margin-top:12px">
   <section class="card intel-card"><div class="card-head">ALL GOLDBACK DENOMINATIONS</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-goldbacks.png" alt="">
    <div class="trend-overlay"><div class="goldback-strip">${GOLDBACK_DENOMS.map(d=>`<div class="image-tile"><img src="/img/newlook/card-goldbacks.png" alt="${d.label} Goldback"><b>${d.label} GB</b><small>${fmt(d.n*gbPreviewRate)}</small></div>`).join('')}</div><button class="module-open" onclick="go('goldbacks')">FULL GOLDBACK CENTER →</button></div>
   </div></section>
  </div>
 </div>`;
}
function goldCalc(){
 const w=Number(document.querySelector('#gWeight')?.value||0),k=Number(document.querySelector('#gKarat')?.value||.5833),pay=Number(document.querySelector('#gPay')?.value||80)/100,u=document.querySelector('#gUnit')?.value;
 const grams=u==='Troy Ounces'?w*31.1034768:w,melt=grams*(prices.XAU/31.1034768)*k,payout=melt*pay;
 const meltEl=document.querySelector('#rMelt'),payEl=document.querySelector('#rPay'),spreadEl=document.querySelector('#rSpread');
 if(meltEl){meltEl.textContent=fmt(melt);payEl.textContent=fmt(payout);spreadEl.textContent=fmt(melt-payout)}
}

const CLASSIC_ENGINE='/app-classic.html';

function openClassic(hash='',title='Working BDP Tool'){
 lastEngineFocus=document.activeElement;
 const url=CLASSIC_ENGINE+(hash||'');
 engineTitle.textContent=title;
 engineFrame.src=url;
 engineOpenTab.href=url;
 engineDrawer.classList.add('open');
 engineBackdrop.classList.add('open');
 engineDrawer.setAttribute('aria-hidden','false');
 document.body.classList.add('drawer-open');
 engineDrawer.focus({preventScroll:true});
}
function closeClassic(){
 const wasOpen=engineDrawer.classList.contains('open');
 engineDrawer.classList.remove('open');
 engineBackdrop.classList.remove('open');
 engineDrawer.setAttribute('aria-hidden','true');
 document.body.classList.remove('drawer-open');
 setTimeout(()=>{if(!engineDrawer.classList.contains('open'))engineFrame.src='about:blank'},220);
 if(wasOpen&&lastEngineFocus&&typeof lastEngineFocus.focus==='function')lastEngineFocus.focus({preventScroll:true});
 lastEngineFocus=null;
}
document.addEventListener('keydown',e=>{
 if(e.key==='Escape'){
  closeClassic();closeUtility();
  sidebar.classList.remove('open');
  menuBtn.setAttribute('aria-expanded','false');
  menuBtn.setAttribute('aria-label','Open navigation');
 }
});
document.addEventListener('click',e=>{
 const el=e.target.closest('[data-classic]');
 if(el){e.preventDefault();openClassic(el.dataset.classic||'',el.dataset.title||el.textContent.trim())}
});

var coins_data,rolls_data;
function renderSilver(){
 const ag=prices.XAG, agFeed=feedState.XAG, agCh=Number(agFeed.ch||0);
 const coins=[
  ['Barber / Mercury / Roosevelt Dime (90%)',0.07234],
  ['Barber / Standing Liberty / Washington Quarter (90%)',0.18084],
  ['Barber / Walking Liberty / Franklin Half (90%)',0.36169],
  ['Kennedy Half — 1964 (90%)',0.36169],
  ['Kennedy Half — 1965–1970 (40%)',0.14792],
  ['War Nickel — 1942–1945 (35%)',0.05626],
  ['Morgan / Peace Silver Dollar (90%)',0.77344],
  ['Eisenhower Silver Dollar — collector issue (40%)',0.31610]
 ];
 const rolls=[
  ['90% Dime Roll',50,0.07234],['90% Quarter Roll',40,0.18084],
  ['90% Half Dollar Roll',20,0.36169],['40% Kennedy Half Roll',20,0.14792],
  ['35% War Nickel Roll',40,0.05626],['Morgan / Peace Dollar Roll',20,0.77344],
  ['40% Eisenhower Dollar Roll',20,0.31610]
 ];
 coins_data=coins; rolls_data=rolls;
 page.innerHTML=`<section class="hero" style="--hero:url('/bdp-mountain-bullion-banner-v328.png')"><h1>SILVER CENTER</h1><p>Live silver, constitutional values, rolls, bullion and dealer pricing in one compact workspace.</p><p><a class="btn primary" href="/show-sheet" target="_blank" rel="noopener" style="display:inline-block;margin-top:8px;padding:8px 14px;border-radius:6px;background:#d4a017;color:#111827;font-weight:700;text-decoration:none">PRINT SHOW SHEET</a></p></section>
 <div class="page">
  <div class="grid one">
   <section class="card intel-card" id="silverConstitutional"><div class="card-head">CONSTITUTIONAL SILVER</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-silver.png" alt="">
    <div class="trend-overlay"><table><thead><tr><th>TYPE</th><th>FINE OZT</th><th>FINE GRAMS</th><th>MELT</th><th>10% UNDER</th><th>10% OVER</th></tr></thead><tbody id="silverCoinTable">${coins.map(c=>`<tr><td>${c[0]}</td><td>${c[1].toFixed(5)}</td><td>${(c[1]*31.1034768).toFixed(3)} g</td><td class="melt-col">${fmt(c[1]*ag)}</td><td class="under-col">${fmt(c[1]*ag*.90)}</td><td class="over-col">${fmt(c[1]*ag*1.10)}</td></tr>`).join('')}</tbody></table></div>
   </div></section>
  </div>
  <div class="grid one" style="margin-top:12px">
   <section class="card intel-card" id="silverRolls"><div class="card-head">ROLL VALUES</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-silver.png" alt="">
    <div class="trend-overlay"><table><thead><tr><th>ROLL</th><th>COINS</th><th>FINE OZT</th><th>FINE GRAMS</th><th>MELT</th></tr></thead><tbody id="silverRollTable">${rolls.map(r=>{const ozt=r[1]*r[2];return `<tr><td>${r[0]}</td><td>${r[1]}</td><td>${ozt.toFixed(4)}</td><td>${(ozt*31.1034768).toFixed(2)} g</td><td class="melt-col">${fmt(ozt*ag)}</td></tr>`}).join('')}</tbody></table></div>
   </div></section>
  </div>
  <div class="grid one" style="margin-top:12px">
   <section class="card intel-card" id="bullionCalcCard"><div class="card-head">BULLION CALCULATOR</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-silver.png" alt="">
    <div class="trend-overlay">
    <p class="module-copy" style="margin:0 0 10px">For .999 fine silver bars, rounds and bullion coins.</p>
    <div class="form-row">
     <div class="field"><label>SILVER WEIGHT</label><input id="sWeight" type="number" min="0" step="any" value="10" oninput="silverCalc()"></div>
     <div class="field"><label>WEIGHT UNIT</label><select id="sUnit" onchange="silverCalc()"><option value="ozt">Troy Ounces</option><option value="g">Grams</option></select></div>
    </div>
    <div class="form-row"><div class="field"><label>SILVER SPOT / TROY OZ</label><input id="sSpot" type="number" value="${ag.toFixed(2)}" oninput="silverCalc()"></div><div class="field"><label>SPOT / GRAM</label><input id="sGramSpot" type="text" value="${(ag/31.1034768).toFixed(4)}" readonly></div></div>
    <div class="form-row"><div class="field"><label>BUY % UNDER</label><input id="sUnder" type="number" value="10" oninput="silverCalc()"></div><div class="field"><label>SELL % OVER</label><input id="sOver" type="number" value="10" oninput="silverCalc()"></div></div>
    <div class="silver-weight-conversion">
     <div><small>TROY OUNCES</small><strong id="sOztEquivalent">—</strong></div>
     <div><small>GRAMS</small><strong id="sGramEquivalent">—</strong></div>
     <div><small>PRICE / GRAM</small><strong id="sPerGram">—</strong></div>
    </div>
    <div class="calc-result"><div><small>MELT</small><strong id="sMelt">—</strong></div><div><small>BUY TARGET</small><strong id="sBuy" class="up">—</strong></div><div><small>SELL TARGET</small><strong id="sSell" style="color:var(--gold2)">—</strong></div></div>
    </div>
   </div></section>
  </div>
  <div class="grid one" style="margin-top:12px">
   <section class="card intel-card" id="usCoinCalcCard"><div class="card-head">US COIN CALCULATOR</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-silver.png" alt="">
    <div class="trend-overlay">
    <p class="module-copy" style="margin:0 0 10px">Pick a US silver coin type, enter quantity, get melt and buy/sell targets.</p>
    <div class="form-row">
     <div class="field"><label>COIN TYPE</label><select id="usCoinType" onchange="usCoinCalc()">
      <option value="0.07234">90% Dime — Barber / Mercury / Roosevelt</option>
      <option value="0.18084">90% Quarter — Barber / Standing Liberty / Washington</option>
      <option value="0.36169">90% Half Dollar — Barber / Walking Liberty / Franklin / 1964 Kennedy</option>
      <option value="0.77344">90% Silver Dollar — Morgan / Peace</option>
      <option value="0.14792">40% Half Dollar — Kennedy (1965-1970)</option>
      <option value="0.31610">40% Eisenhower Dollar — collector issue</option>
      <option value="0.05626">35% War Nickel — (1942-1945)</option>
     </select></div>
     <div class="field"><label>QUANTITY</label><input id="usCoinQty" type="number" min="0" step="1" value="10" oninput="usCoinCalc()"></div>
    </div>
    <div class="form-row"><div class="field"><label>SILVER SPOT / TROY OZ</label><input id="usCoinSpot" type="number" value="${ag.toFixed(2)}" oninput="usCoinCalc()"></div><div class="field"><label>BUY % UNDER</label><input id="usCoinUnder" type="number" value="10" oninput="usCoinCalc()"></div><div class="field"><label>SELL % OVER</label><input id="usCoinOver" type="number" value="10" oninput="usCoinCalc()"></div></div>
    <div class="calc-result"><div><small>FINE SILVER</small><strong id="usOzt">—</strong></div><div><small>MELT</small><strong id="usMelt">—</strong></div><div><small>BUY TARGET</small><strong id="usBuy" class="up">—</strong></div><div><small>SELL TARGET</small><strong id="usSell" style="color:var(--gold2)">—</strong></div></div>
    </div>
   </div></section>
  </div>
  <div class="grid one" style="margin-top:12px">
   <section class="card intel-card" id="foreignCoinCalcCard"><div class="card-head">FOREIGN COIN CALCULATOR</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-silver.png" alt="">
    <div class="trend-overlay">
    <p class="module-copy" style="margin:0 0 10px">For foreign silver coins by purity. Pick a common type or enter custom purity.</p>
    <div class="form-row">
     <div class="field"><label>COIN TYPE</label><select id="fCoinType" onchange="fCoinCalc()">
      <option value="0.80">80% — Canadian silver (pre-1967)</option>
      <option value="0.50">50% — Canadian silver (1967-1968)</option>
      <option value="0.72">72% — British silver (pre-1920)</option>
      <option value="0.5024">50.24% — British silver (1920-1946)</option>
      <option value="0.90">90% — Continental .900 fine</option>
      <option value="0.835">83.5% — Scandinavian silver</option>
      <option value="0.625">62.5% — Mexican silver</option>
      <option value="custom">Custom — enter below</option>
     </select></div>
     <div class="field" id="fPurityWrap" style="display:none"><label>PURITY %</label><input id="fPurityCustom" type="number" min="0" max="100" step=".01" value="80" oninput="fCoinCalc()"></div>
    </div>
    <div class="form-row">
     <div class="field"><label>FACE WEIGHT (OZT)</label><input id="fWeight" type="number" min="0" step="any" value="10" oninput="fCoinCalc()"></div>
     <div class="field"><label>QUANTITY</label><input id="fQty" type="number" min="0" step="1" value="1" oninput="fCoinCalc()"></div>
    </div>
    <div class="form-row"><div class="field"><label>SILVER SPOT / TROY OZ</label><input id="fSpot" type="number" value="${ag.toFixed(2)}" oninput="fCoinCalc()"></div><div class="field"><label>BUY % UNDER</label><input id="fUnder" type="number" value="10" oninput="fCoinCalc()"></div><div class="field"><label>SELL % OVER</label><input id="fOver" type="number" value="10" oninput="fCoinCalc()"></div></div>
    <div class="calc-result"><div><small>FINE SILVER</small><strong id="fOzt">—</strong></div><div><small>MELT</small><strong id="fMelt">—</strong></div><div><small>BUY TARGET</small><strong id="fBuy" class="up">—</strong></div><div><small>SELL TARGET</small><strong id="fSell" style="color:var(--gold2)">—</strong></div></div>
    </div>
   </div></section>
  </div>
 </div>`;
 silverCalc();
 usCoinCalc();
 fCoinCalc();
}
function silverRefreshPrices(){
 const ag=prices.XAG;
 if(document.getElementById('silverCoinTable')){
  document.querySelectorAll('#silverCoinTable tr').forEach((row,i)=>{
   const cells=row.querySelectorAll('td');
   if(cells.length>=6&&coins_data&&coins_data[i]){
    cells[3].textContent=fmt(coins_data[i][1]*ag);
    cells[4].textContent=fmt(coins_data[i][1]*ag*.90);
    cells[5].textContent=fmt(coins_data[i][1]*ag*1.10);
   }
  });
 }
 if(document.getElementById('silverRollTable')){
  document.querySelectorAll('#silverRollTable tr').forEach((row,i)=>{
   const cells=row.querySelectorAll('td');
   if(cells.length>=5&&rolls_data&&rolls_data[i]){
    const ozt=rolls_data[i][1]*rolls_data[i][2];
    cells[4].textContent=fmt(ozt*ag);
   }
  });
 }
 const ss=document.getElementById('sSpot'); if(ss) ss.value=ag.toFixed(2);
 const uss=document.getElementById('usCoinSpot'); if(uss) uss.value=ag.toFixed(2);
 const fs=document.getElementById('fSpot'); if(fs) fs.value=ag.toFixed(2);
 silverCalc(); usCoinCalc(); fCoinCalc();
 }
 function constitutionalCalc(){
 const perCoin=Math.max(0,Number(document.querySelector('#csType')?.value||0));
 const qty=Math.max(0,Number(document.querySelector('#csQty')?.value||0));
 const ozt=perCoin*qty,grams=ozt*31.1034768,melt=ozt*Number(prices.XAG||0);
 const el=document.querySelector('#csOzt');
 if(el){
  el.textContent=ozt.toLocaleString(undefined,{maximumFractionDigits:6})+' ozt';
  document.querySelector('#csGrams').textContent=grams.toLocaleString(undefined,{maximumFractionDigits:4})+' g';
  document.querySelector('#csMelt').textContent=fmt(melt);
  document.querySelector('#csRange').textContent=`${fmt(melt*.90)} / ${fmt(melt*1.10)}`;
 }
}
function silverCalc(){
 const rawWeight=Math.max(0,Number(document.getElementById('sWeight')?.value||0));
 const unit=document.getElementById('sUnit')?.value||'ozt';
 const spotv=Math.max(0,Number(document.getElementById('sSpot')?.value||prices.XAG));
 const under=Math.min(100,Math.max(0,Number(document.getElementById('sUnder')?.value||0)));
 const over=Number(document.getElementById('sOver')?.value||0);
 const grams=unit==='g'?rawWeight:rawWeight*31.1034768;
 const oz=unit==='g'?rawWeight/31.1034768:rawWeight;
 const perGram=spotv/31.1034768;
 const melt=oz*spotv;
 const meltEl=document.getElementById('sMelt');
 if(meltEl){
  meltEl.textContent=fmt(melt);
  document.getElementById('sBuy').textContent=fmt(melt*(1-under/100));
  document.getElementById('sSell').textContent=fmt(melt*(1+over/100));
  document.getElementById('sOztEquivalent').textContent=oz.toLocaleString(undefined,{maximumFractionDigits:6})+' ozt';
  document.getElementById('sGramEquivalent').textContent=grams.toLocaleString(undefined,{maximumFractionDigits:4})+' g';
  document.getElementById('sPerGram').textContent=fmt(perGram);
  document.getElementById('sGramSpot').value=perGram.toFixed(4);
 }
}
function usCoinCalc(){
 const finePerCoin=Math.max(0,Number(document.getElementById('usCoinType')?.value||0));
 const qty=Math.max(0,Number(document.getElementById('usCoinQty')?.value||0));
 const spotv=Math.max(0,Number(document.getElementById('usCoinSpot')?.value||prices.XAG));
 const under=Math.min(100,Math.max(0,Number(document.getElementById('usCoinUnder')?.value||0)));
 const over=Number(document.getElementById('usCoinOver')?.value||0);
 const ozt=finePerCoin*qty;
 const melt=ozt*spotv;
 const meltEl=document.getElementById('usMelt');
 if(meltEl){
  document.getElementById('usOzt').textContent=ozt.toLocaleString(undefined,{maximumFractionDigits:6})+' ozt';
  meltEl.textContent=fmt(melt);
  document.getElementById('usBuy').textContent=fmt(melt*(1-under/100));
  document.getElementById('usSell').textContent=fmt(melt*(1+over/100));
 }
}
function fCoinCalc(){
 const typeSel=document.getElementById('fCoinType')?.value||'0.80';
 let purity;
 if(typeSel==='custom'){
  purity=Math.min(100,Math.max(0,Number(document.getElementById('fPurityCustom')?.value||100)))/100;
  const w=document.getElementById('fPurityWrap'); if(w) w.style.display='';
 }else{
  purity=Number(typeSel)/100;
  const w=document.getElementById('fPurityWrap'); if(w) w.style.display='none';
 }
 const rawWeight=Math.max(0,Number(document.getElementById('fWeight')?.value||0));
 const qty=Math.max(0,Number(document.getElementById('fQty')?.value||0));
 const spotv=Math.max(0,Number(document.getElementById('fSpot')?.value||prices.XAG));
 const under=Math.min(100,Math.max(0,Number(document.getElementById('fUnder')?.value||0)));
 const over=Number(document.getElementById('fOver')?.value||0);
 const totalWeight=rawWeight*qty;
 const fineOzt=totalWeight*purity;
 const melt=fineOzt*spotv;
 const meltEl=document.getElementById('fMelt');
 if(meltEl){
  document.getElementById('fOzt').textContent=fineOzt.toLocaleString(undefined,{maximumFractionDigits:6})+' ozt';
  meltEl.textContent=fmt(melt);
  document.getElementById('fBuy').textContent=fmt(melt*(1-under/100));
  document.getElementById('fSell').textContent=fmt(melt*(1+over/100));
 }
}


function fxConvertAmount(amount,from,to){
 const rates=fxData?.rates||{};
 const fromRate=from==='USD'?1:Number(rates[from]||0);
 const toRate=to==='USD'?1:Number(rates[to]||0);
 if(!fromRate||!toRate)return null;
 return (Number(amount||0)/fromRate)*toRate;
}
async function loadFxRates(force=false){
 if(fxState==='loading')return;
 if(fxData&&!force){fxState='live';drawFxConverter();return}
 fxState='loading';drawFxConverter();
 try{
  const r=await fetch('/api/fx');
  if(r.status===401){fxState='auth';fxData=null;drawFxConverter();return}
  if(!r.ok)throw new Error('FX unavailable');
  const d=await r.json();
  if(!d||!d.rates)throw new Error('Invalid FX response');
  fxData=d;fxState='live';drawFxConverter();
 }catch(e){
  fxState='error';fxData=null;drawFxConverter();
 }
}
function currencyOptions(selected){
 return FX_CURRENCIES.map(c=>`<option value="${c}" ${c===selected?'selected':''}>${c}</option>`).join('');
}
function drawFxConverter(){
 const host=document.querySelector('#fxConverter');
 if(!host)return;
 if(fxState==='loading'){
  host.innerHTML=`<div class="fx-state"><b>LOADING EXCHANGE RATES</b><span>Using the authenticated BDP currency endpoint.</span></div>`;
  return;
 }
 if(fxState==='auth'){
  host.innerHTML=`<div class="fx-state fx-auth"><b>SIGN IN REQUIRED</b><span>Currency rates are available to authenticated BDP accounts.</span><a href="/login">SIGN IN ↗</a></div>`;
  return;
 }
 if(fxState==='error'){
  host.innerHTML=`<div class="fx-state fx-error"><b>EXCHANGE RATES UNAVAILABLE</b><span>No conversion is being estimated or fabricated.</span><button onclick="loadFxRates(true)">RETRY</button></div>`;
  return;
 }
 if(fxState!=='live'||!fxData){
  host.innerHTML=`<button class="gold-btn" onclick="loadFxRates()">LOAD CURRENCY RATES</button>`;
  return;
 }
 host.innerHTML=`<div class="fx-form">
   <div class="field"><label>AMOUNT</label><input id="fxAmount" type="number" min="0" step="any" value="100" oninput="calcFx()"></div>
   <div class="fx-pair">
    <div class="field"><label>FROM</label><select id="fxFrom" onchange="calcFx()">${currencyOptions('USD')}</select></div>
    <button class="fx-swap" onclick="swapFx()" title="Swap currencies">⇄</button>
    <div class="field"><label>TO</label><select id="fxTo" onchange="calcFx()">${currencyOptions('EUR')}</select></div>
   </div>
   <div class="fx-result"><small>CONVERTED VALUE</small><strong id="fxResult">—</strong><span id="fxRateLine">—</span></div>
   <div class="fx-meta"><span>BDP authenticated FX endpoint</span><span>${fxData.timestamp?'Updated '+new Date(fxData.timestamp*1000).toLocaleString():'Rate timestamp unavailable'}</span></div>
  </div>`;
 calcFx();
}
function calcFx(){
 if(!fxData)return;
 const amount=Math.max(0,Number(document.querySelector('#fxAmount')?.value||0));
 const from=document.querySelector('#fxFrom')?.value||'USD';
 const to=document.querySelector('#fxTo')?.value||'EUR';
 const result=fxConvertAmount(amount,from,to);
 const one=fxConvertAmount(1,from,to);
 const resultEl=document.querySelector('#fxResult'),lineEl=document.querySelector('#fxRateLine');
 if(resultEl)resultEl.textContent=result===null?'—':`${Number(result).toLocaleString(undefined,{maximumFractionDigits:6})} ${to}`;
 if(lineEl)lineEl.textContent=one===null?'Rate unavailable':`1 ${from} = ${Number(one).toLocaleString(undefined,{maximumFractionDigits:6})} ${to}`;
}
function swapFx(){
 const from=document.querySelector('#fxFrom'),to=document.querySelector('#fxTo');
 if(!from||!to)return;
 const a=from.value;from.value=to.value;to.value=a;calcFx();
}

const PURITY_PRESETS=[
 {id:'custom',group:'Manual',label:'Custom / enter percentage',metal:'',purity:null,note:'Use for tested or unusual material.'},
 {id:'gold9999',group:'Gold bullion',label:'.9999 fine gold bullion',metal:'XAU',purity:99.99,note:'Gold Buffalo, Maple Leaf and many modern bars.'},
 {id:'gold999',group:'Gold bullion',label:'.999 fine gold bullion',metal:'XAU',purity:99.9,note:'Common investment-grade bars and coins.'},
 {id:'gold22k',group:'Gold bullion',label:'22k gold alloy / Eagle / Krugerrand',metal:'XAU',purity:91.67,note:'Use only with actual gross scale weight. If entering the coin’s stated fine-gold weight, use 100%.'},
 {id:'gold18k',group:'Gold & jewelry',label:'18k gold',metal:'XAU',purity:75,note:'750 fineness.'},
 {id:'gold14k',group:'Gold & jewelry',label:'14k gold',metal:'XAU',purity:58.33,note:'Common U.S. jewelry alloy.'},
 {id:'gold10k',group:'Gold & jewelry',label:'10k gold',metal:'XAU',purity:41.67,note:'Minimum U.S. karat designation.'},
 {id:'silver9999',group:'Silver bullion',label:'.9999 fine silver bullion',metal:'XAG',purity:99.99,note:'Some modern government bullion.'},
 {id:'silver999',group:'Silver bullion',label:'.999 silver / American Silver Eagle',metal:'XAG',purity:99.9,note:'Common rounds, bars and U.S. Silver Eagles.'},
 {id:'silver925',group:'Silver & flatware',label:'Sterling silver',metal:'XAG',purity:92.5,note:'925 hallmark.'},
 {id:'silver90',group:'U.S. constitutional silver',label:'90% U.S. silver coinage',metal:'XAG',purity:90,note:'Pre-1965 dimes, quarters and halves; Morgan and Peace dollars.'},
 {id:'silver40',group:'U.S. constitutional silver',label:'40% Kennedy half / collector Eisenhower',metal:'XAG',purity:40,note:'Kennedy halves 1965–1970; only specified silver-clad Eisenhower issues.'},
 {id:'silver35',group:'U.S. constitutional silver',label:'35% wartime nickel',metal:'XAG',purity:35,note:'Jefferson nickels dated 1942–1945 with large reverse mintmark.'},
 {id:'platinum9995',group:'Platinum & palladium',label:'.9995 platinum bullion',metal:'XPT',purity:99.95,note:'Common platinum bullion fineness.'},
 {id:'palladium9995',group:'Platinum & palladium',label:'.9995 palladium bullion',metal:'XPD',purity:99.95,note:'Common palladium bullion fineness.'},
 {id:'copper95',group:'Copper',label:'95% copper U.S. cent',metal:'XCU',purity:95,note:'Most U.S. cents dated 1909–1982; verify 1982 by weight.'}
];
function purityPresetOptions(){let group='';return PURITY_PRESETS.map(x=>{const head=x.group!==group?(group=x.group,`</optgroup><optgroup label="${group}">`):'';return `${head}<option value="${x.id}">${x.label}</option>`}).join('').replace('</optgroup>','')+'</optgroup>'}
function applyPurityPreset(prefix,calcFn){const preset=PURITY_PRESETS.find(x=>x.id===document.querySelector(`#${prefix}Preset`)?.value);if(!preset)return;const purity=document.querySelector(`#${prefix}Purity`),metal=document.querySelector(`#${prefix}Metal`),note=document.querySelector(`#${prefix}PurityNote`);if(preset.purity!==null&&purity)purity.value=preset.purity;if(preset.metal&&metal?.querySelector(`option[value="${preset.metal}"]`))metal.value=preset.metal;if(note)note.textContent=preset.note;calcFn();if(prefix==='c')updateCalcBasis()}
function purityReferenceTable(){return `<div class="purity-reference"><div class="purity-reference-head"><div><small>FINENESS REFERENCE</small><h3>Not sure which percentage to use?</h3></div><span>Choose any row to load it into the calculator.</span></div><div class="purity-reference-grid">${PURITY_PRESETS.filter(x=>x.purity!==null).map(x=>`<button onclick="loadReferencePreset('${x.id}')"><b>${x.label}</b><strong>${x.purity}%</strong><span>${x.note}</span></button>`).join('')}</div><p>Reference values describe metal composition, not collectible value. Dates and special issues matter—verify questionable pieces before buying or selling. Reference: <a href="https://www.usmint.gov/learn/coins-and-medals/circulating-coins/coin-specifications" target="_blank" rel="noopener">U.S. Mint coin specifications ↗</a></p></div>`}
function loadReferencePreset(id){const select=document.querySelector('#cPreset');if(!select)return;select.value=id;applyPurityPreset('c',multiCalc);document.querySelector('#universalCalc')?.scrollIntoView({behavior:'smooth',block:'start'})}
function renderCalculators(){
 page.innerHTML=`<section class="hero" style="--hero:url('/bdp-mountain-bullion-banner-v328.png')"><h1>CALCULATOR CENTER</h1><p>One universal workspace for metal value, purity, buying targets and selling targets.</p></section>
 <div class="page"><div class="grid one">
  <section class="card intel-card" id="universalCalc"><div class="card-head">UNIVERSAL METAL VALUE</div><div class="card-body">
   <img class="card-bg" src="/img/newlook/card-gold.png" alt="">
   <div class="trend-overlay">
   <div class="form-row"><div class="field"><label>METAL</label><select id="cMetal" onchange="multiCalc();updateCalcBasis()"><option value="XAU">Gold</option><option value="XAG">Silver</option><option value="XPT">Platinum</option><option value="XPD">Palladium</option><option value="XCU">Copper</option></select><small id="cBasis" class="input-basis">SPOT BASIS: USD / OZT</small></div><div class="field"><label>WEIGHT</label><input id="cWeight" type="number" value="1" oninput="multiCalc()"></div></div>
   <div class="field"><label>COIN / BULLION PURITY PRESET</label><select id="cPreset" onchange="applyPurityPreset('c',multiCalc)">${purityPresetOptions()}</select><small id="cPurityNote" class="input-basis">Choose a common item or enter a custom percentage below.</small></div>
   <div class="form-row"><div class="field"><label>UNIT</label><select id="cUnit" onchange="multiCalc()">${Object.entries(UNIT_NAMES).map(([v,n])=>`<option value="${v}" ${v==='ozt'?'selected':''}>${n}</option>`).join('')}</select></div><div class="field"><label>PURITY %</label><input id="cPurity" type="number" min="0" max="100" step=".01" value="100" oninput="document.querySelector('#cPreset').value='custom';multiCalc()"></div></div>
   <div class="form-row"><div class="field"><label>BUY % UNDER</label><input id="cUnder" type="number" value="5" oninput="multiCalc()"></div><div class="field"><label>SELL % OVER</label><input id="cOver" type="number" value="5" oninput="multiCalc()"></div></div>
   <div class="calc-result four-result"><div><small>MELT</small><strong id="cMelt">—</strong></div><div><small>BUY</small><strong id="cBuy" class="up">—</strong></div><div><small>SELL</small><strong id="cSell">—</strong></div><div><small>SPREAD</small><strong id="cSpread">—</strong></div></div>
   <button class="gold-btn" onclick="multiCalc()">CALCULATE</button>
   </div>
  </div></section>${purityReferenceTable()}
 </div>`;

 const coinGrid = `<div class="grid one" style="margin-top:16px"><section class="card intel-card" id="coinWeightCalc"><div class="card-head">COIN WEIGHT &amp; MIXED BAG</div><div class="card-body">
   <img class="card-bg" src="/img/newlook/card-silver.png" alt="">
   <div class="trend-overlay">
   <div class="calc-tabs" style="display:flex;gap:4px;margin-bottom:12px;flex-wrap:wrap">
    <button class="seg active" onclick="coinWeightTab('individual',this)">🪙 Per Coin</button>
    <button class="seg" onclick="coinWeightTab('mixed',this)">📦 Mixed Bag</button>
    <button class="seg" onclick="coinWeightTab('reverse',this)">🔄 Reverse</button>
    <button class="seg" onclick="coinWeightTab('table',this)">📋 Reference</button>
   </div>
   <div id="cwIndividual"><div class="form-row"><div class="field"><label>COIN TYPE</label><select id="cwType" onchange="coinWeightCalc()${COIN_WEIGHT_OPTIONS}</select></div><div class="field"><label>QUANTITY</label><input id="cwQty" type="number" min="0" step="1" value="1" oninput="coinWeightCalc()"></div></div>
   <div class="calc-result four-result"><div><small>TOTAL WEIGHT (OZT)</small><strong id="cwTotalOz">—</strong></div><div><small>PURE SILVER (OZT)</small><strong id="cwSilverOz">—</strong></div><div><small>TOTAL WEIGHT (G)</small><strong id="cwTotalG">—</strong></div><div><small>FACE VALUE</small><strong id="cwFace">—</strong></div></div>
   <button class="gold-btn" onclick="coinWeightCalc()">CALCULATE WEIGHT</button>
   </div>
   <div id="cwMixed" style="display:none"><div class="form-row"><div class="field"><label>90% DIMES</label><input class="cw-mixed-input" id="cwMDime" type="number" min="0" step="1" value="0" oninput="coinWeightMixed()"></div><div class="field"><label>90% QUARTERS</label><input class="cw-mixed-input" id="cwMQuarter" type="number" min="0" step="1" value="0" oninput="coinWeightMixed()"></div><div class="field"><label>90% HALVES</label><input class="cw-mixed-input" id="cwMHalf" type="number" min="0" step="1" value="0" oninput="coinWeightMixed()"></div></div>
   <div class="form-row"><div class="field"><label>90% DOLLARS</label><input class="cw-mixed-input" id="cwMDollar" type="number" min="0" step="1" value="0" oninput="coinWeightMixed()"></div><div class="field"><label>40% KENNEDY HALVES</label><input class="cw-mixed-input" id="cwMHalf40" type="number" min="0" step="1" value="0" oninput="coinWeightMixed()"></div><div class="field"><label>WAR NICKELS</label><input class="cw-mixed-input" id="cwMNickel" type="number" min="0" step="1" value="0" oninput="coinWeightMixed()"></div></div>
   <div class="calc-result four-result"><div><small>TOTAL COINS</small><strong id="cwMTotalCoins">—</strong></div><div><small>TOTAL WEIGHT (OZT)</small><strong id="cwMTotalOz">—</strong></div><div><small>PURE SILVER (OZT)</small><strong id="cwMTotalAg">—</strong></div><div><small>COMBINED FACE</small><strong id="cwMFace">—</strong></div></div>
   <button class="gold-btn" onclick="coinWeightMixed()">CALCULATE BATCH</button>
   </div>
   <div id="cwReverse" style="display:none"><div class="form-row"><div class="field"><label>COIN TYPE</label><select id="cwRType" onchange="coinWeightReverse()">${COIN_WEIGHT_OPTIONS}</select></div><div class="field"><label>TOTAL WEIGHT (OZT)</label><input id="cwRWeight" type="number" min="0" step="any" value="10" oninput="coinWeightReverse()"></div></div>
   <div class="calc-result four-result"><div><small>ESTIMATED COUNT</small><strong id="cwRCount">—</strong></div><div><small>PURE SILVER (OZT)</small><strong id="cwRSilver">—</strong></div><div><small>MELT VALUE</small><strong id="cwRMelt">—</strong></div><div><small>$/OZT PAID</small><strong id="cwRRate">—</strong></div></div>
   <button class="gold-btn" onclick="coinWeightReverse()">CALCULATE</button>
   </div>
   <div id="cwTable" style="display:none"><div class="cw-ref-table-wrap"><table><thead><tr><th>COIN</th><th>COMP.</th><th>WT (OZT)</th><th>WT (G)</th><th>SILVER OZT</th><th>FACE</th></tr></thead>
   <tbody>${COIN_WEIGHT_ROWS.map(r=>`<tr><td>${r[0]}</td><td>${r[1]}</td><td>${r[2]}</td><td>${r[3]}</td><td>${r[4]}</td><td>$${r[5]}</td></tr>`).join('')}</tbody></table></div>
   <p style="font-size:12px;color:var(--muted);margin-top:8px">Total weight includes both precious metal and base metal content.</p>
   </div>
   </div>
  </div></section></div>`;

 page.innerHTML+=coinGrid; multiCalc();updateCalcBasis(); coinWeightCalc();
}
function updateCalcBasis(){const el=document.querySelector('#cBasis'),m=document.querySelector('#cMetal')?.value;if(el)el.textContent=`SPOT BASIS: ${marketBasis(m)}`}

const COIN_WEIGHT_DATA={
 dime_90:{silverOz:.07234,purity:.9,face:.10,label:'Dime 90%'},
 quarter_90:{silverOz:.18084,purity:.9,face:.25,label:'Quarter 90%'},
 half_90:{silverOz:.36169,purity:.9,face:.50,label:'Half Dollar 90%'},
 dollar_90:{silverOz:.77344,purity:.9,face:1.00,label:'Morgan/Peace Dollar 90%'},
 half_40:{silverOz:.14792,purity:.4,face:.50,label:'Kennedy Half 40%'},
 nickel_35:{silverOz:.05626,purity:.35,face:.05,label:'War Nickel 35%'}
};
const COIN_WEIGHT_OPTIONS=Object.entries(COIN_WEIGHT_DATA).map(([k,v])=>`<option value="${k}">${v.label}</option>`).join('');
const COIN_WEIGHT_ROWS=[
 ['Dime 90%','90% Ag / 10% Cu','0.08038','2.500','0.07234','0.10'],
 ['Quarter 90%','90% Ag / 10% Cu','0.20093','6.250','0.18084','0.25'],
 ['Half Dollar 90%','90% Ag / 10% Cu','0.40188','12.500','0.36169','0.50'],
 ['Morgan/Peace $ 90%','90% Ag / 10% Cu','0.85938','26.730','0.77344','1.00'],
 ['Kennedy Half 40%','40% Ag / 60% Cu','0.36980','11.500','0.14792','0.50'],
 ['War Nickel 35%','35% Ag / 56% Cu / 9% Mn','0.16074','5.000','0.05626','0.05']
];
function coinWeightTab(tab,btn){
 ['individual','mixed','reverse','table'].forEach(k=>{
  const e=document.querySelector('#cw'+k.charAt(0).toUpperCase()+k.slice(1));
  if(e)e.style.display=tab===k?'':'none';
 });
 if(btn){
  btn.closest('.calc-tabs').querySelectorAll('.seg').forEach(b=>b.classList.remove('active'));
  btn.classList.add('active');
 }
}
function coinWeightCalc(){
 const t=document.querySelector('#cwType')?.value||'half_90';
 const q=Math.max(0,Number(document.querySelector('#cwQty')?.value||0))||1;
 const d=COIN_WEIGHT_DATA[t]||COIN_WEIGHT_DATA.half_90;
 const totalOz=(d.silverOz/d.purity)*q;
 const silverOz=d.silverOz*q;
 const totalG=totalOz*31.1034768;
 const face=d.face*q;
 ['cwTotalOz','cwSilverOz','cwTotalG','cwFace'].forEach(id=>{
  const e=document.querySelector('#'+id);
  if(!e)return;
  if(id==='cwTotalOz')e.textContent=totalOz.toFixed(5)+' ozt';
  else if(id==='cwSilverOz')e.textContent=silverOz.toFixed(5)+' ozt';
  else if(id==='cwTotalG')e.textContent=totalG.toFixed(2)+' g';
  else if(id==='cwFace')e.textContent='$'+face.toFixed(2);
 });
}
function coinWeightMixed(){
 const items=[
  {id:'cwMDime',key:'dime_90'},{id:'cwMQuarter',key:'quarter_90'},
  {id:'cwMHalf',key:'half_90'},{id:'cwMDollar',key:'dollar_90'},
  {id:'cwMHalf40',key:'half_40'},{id:'cwMNickel',key:'nickel_35'}
 ];
 let totalCoins=0,totalOz=0,totalAg=0,totalFace=0;
 items.forEach(({id,key})=>{
  const q=Math.max(0,Number(document.querySelector('#'+id)?.value||0));
  if(q>0){const d=COIN_WEIGHT_DATA[key];totalCoins+=q;totalOz+=(d.silverOz/d.purity)*q;totalAg+=d.silverOz*q;totalFace+=d.face*q;}
 });
 ['cwMTotalCoins','cwMTotalOz','cwMTotalAg','cwMFace'].forEach(id=>{
  const e=document.querySelector('#'+id);
  if(!e)return;
  if(id==='cwMTotalCoins')e.textContent=totalCoins;
  else if(id==='cwMTotalOz')e.textContent=totalOz.toFixed(4)+' ozt';
  else if(id==='cwMTotalAg')e.textContent=totalAg.toFixed(4)+' ozt';
  else if(id==='cwMFace')e.textContent='$'+totalFace.toFixed(2);
 });
}
function coinWeightReverse(){
 const t=document.querySelector('#cwRType')?.value||'half_90';
 const w=Math.max(0,Number(document.querySelector('#cwRWeight')?.value||0))||10;
 const d=COIN_WEIGHT_DATA[t]||COIN_WEIGHT_DATA.half_90;
 const perCoinTotal=d.silverOz/d.purity;
 const count=w/perCoinTotal;
 const silver=w*d.purity;
 const ag=prices.XAG||0;
 const melt=silver*ag;
 const rate=melt&&w?melt/w:0;
 ['cwRCount','cwRSilver','cwRMelt','cwRRate'].forEach(id=>{
  const e=document.querySelector('#'+id);
  if(!e)return;
  if(id==='cwRCount')e.textContent=Math.round(count)+' (~'+count.toFixed(2)+')';
  else if(id==='cwRSilver')e.textContent=silver.toFixed(5)+' ozt';
  else if(id==='cwRMelt')e.textContent=fmt(melt);
  else if(id==='cwRRate')e.textContent=fmt(rate)+'/ozt';
 });
}
function multiCalc(){
 const metal=document.querySelector('#cMetal')?.value||'XAU';
 const raw=Math.max(0,Number(document.querySelector('#cWeight')?.value||0));
 const unit=document.querySelector('#cUnit')?.value||'ozt';
 const purity=Math.min(100,Math.max(0,Number(document.querySelector('#cPurity')?.value||100)))/100;
 const under=Math.min(100,Math.max(0,Number(document.querySelector('#cUnder')?.value||0)));
 const over=Number(document.querySelector('#cOver')?.value||0);
 const spotv=prices[metal]||0;
 const grams=raw*Number(UNIT_TO_GRAMS[unit]||31.1034768);
 let melt;
 if(metal==='XCU'){
  melt=(grams/453.59237)*spotv*purity;
 }else{
  const ozt=grams/31.1034768;
  melt=ozt*spotv*purity;
 }
 const buy=melt*(1-under/100), sell=melt*(1+over/100);
 const meltEl=document.querySelector('#cMelt'),buyEl=document.querySelector('#cBuy'),sellEl=document.querySelector('#cSell'),spreadEl=document.querySelector('#cSpread');
 if(meltEl){
  meltEl.textContent=fmt(melt); buyEl.textContent=fmt(buy); sellEl.textContent=fmt(sell); spreadEl.textContent=fmt(sell-buy);
 }
}


function calcCopperPennies(){
 const qty=Math.max(0,Number(document.querySelector('#cpQty')?.value||0));
 const copperLb=Math.max(0,Number(document.querySelector('#cpSpot')?.value||prices.XCU||0));
 const each=copperLb*.00220462262*3.11*.95;
 const total=each*qty;
 const totalWeight=3.11*qty;
 const copperWeight=totalWeight*.95;
 const eachEl=document.querySelector('#cpEach');
 if(eachEl){
  eachEl.textContent=fmt(each);
  document.querySelector('#cpTotal').textContent=fmt(total);
  document.querySelector('#cpWeight').textContent=totalWeight.toLocaleString(undefined,{maximumFractionDigits:2})+' g';
  document.querySelector('#cpCopperWeight').textContent=copperWeight.toLocaleString(undefined,{maximumFractionDigits:2})+' g';
 }
}

function renderDealer(){
 const au=prices.XAU,ag=prices.XAG;
 page.innerHTML=`<section class="hero" style="--hero:url('/bdp-mountain-bullion-banner-v328.png')"><h1>DEALER TOOLS</h1><p>Quote a deal, check margins, compare benchmarks and jump directly into the working dealer engine.</p></section>
 <div class="page">
 <div class="grid three">
   <section class="card" id="dealerDealSheet"><div class="card-head">QUICK DEAL SHEET</div><div class="card-body">
    <div class="field"><label>COIN / BULLION PURITY PRESET</label><select id="dPreset" onchange="applyPurityPreset('d',dealerCalc)">${purityPresetOptions()}</select><small id="dPurityNote" class="input-basis">Choose a common item or use manual purity.</small></div>
    <div class="form-row"><div class="field"><label>METAL</label><select id="dMetal" onchange="dealerCalc()"><option value="XAU">Gold</option><option value="XAG">Silver</option><option value="XPT">Platinum</option><option value="XPD">Palladium</option></select></div><div class="field"><label>WEIGHT</label><input id="dWeight" type="number" min="0" step="any" value="1" oninput="dealerCalc()"></div></div>
    <div class="form-row"><div class="field"><label>WEIGHT UNIT</label><select id="dUnit" onchange="dealerCalc()"><option value="ozt">Troy Ounces</option><option value="g">Grams</option></select></div><div class="field"><label>PURITY %</label><input id="dPurity" type="number" min="0" max="100" step=".01" value="100" oninput="document.querySelector('#dPreset').value='custom';dealerCalc()"></div></div>
    <div class="dealer-weight-conversion"><span><small>TROY OUNCES</small><b id="dOztEquivalent">—</b></span><span><small>GRAMS</small><b id="dGramEquivalent">—</b></span></div>
    <div class="form-row"><div class="field"><label>BUY % UNDER</label><input id="dUnder" type="number" value="5" oninput="dealerCalc()"></div><div class="field"><label>SELL % OVER</label><input id="dOver" type="number" value="5" oninput="dealerCalc()"></div></div>
    <div class="calc-result"><div><small>MELT</small><strong id="dMelt">—</strong></div><div><small>BUY TARGET</small><strong id="dBuy" class="up">—</strong></div><div><small>SELL TARGET</small><strong id="dSell">—</strong></div></div>
    <div class="dealer-profit"><small>PROJECTED GROSS SPREAD</small><strong id="dProfit">—</strong></div>
   </div></section>
   <section class="card"><div class="card-head">GOLD BENCHMARKS</div><div class="card-body">${benchmarkTable('Gold',au)}</div></section>
   <section class="card"><div class="card-head">SILVER BENCHMARKS</div><div class="card-body">${benchmarkTable('Silver',ag)}</div></section>
  </div>
  <div class="grid two dealer-workbench" style="margin-top:12px">
   <section class="card"><div class="card-head">SCRAP BUYER</div><div class="card-body"><p class="module-copy">Price scrap gold with the complete karat, weight, purity and payout workflow.</p><button class="gold-btn" onclick="go('gold')">OPEN GOLD / SCRAP CALCULATOR →</button></div></section>
   <section class="card" id="dealerCompareCard"><div class="card-head">COMPARE DEALER QUOTES <span class="manual-badge">MANUAL INPUT</span></div><div class="card-body">
    <p class="module-copy">Enter quotes you already have. BDP compares only the numbers you enter here; these are not scraped or live dealer offers.</p>
    <div class="dealer-compare-mode"><label>TRANSACTION</label><select id="dcMode" onchange="dealerCompare()"><option value="buy">Buying from dealer — lowest quote wins</option><option value="sell">Selling to dealer — highest quote wins</option></select></div>
    <div class="dealer-quote-grid">
     ${[1,2,3].map(i=>`<div class="dealer-quote-row"><input id="dcName${i}" placeholder="Dealer ${i}" value="Dealer ${i}" oninput="dealerCompare()"><input id="dcQuote${i}" type="number" min="0" step=".01" placeholder="Quote $" oninput="dealerCompare()"></div>`).join('')}
    </div>
    <div class="dealer-compare-result"><small>BEST ENTERED QUOTE</small><strong id="dcBest">Enter at least one quote</strong><span id="dcSpread"></span></div>
   </div></section>
   <section class="card" id="dealerPremiumCard"><div class="card-head">PREMIUM ANALYZER</div><div class="card-body">
    <div class="field"><label>COIN / BULLION PURITY PRESET</label><select id="pmPreset" onchange="applyPurityPreset('pm',premiumCalc)">${purityPresetOptions()}</select><small id="pmPurityNote" class="input-basis">Choose a common item or use manual purity.</small></div>
    <div class="form-row"><div class="field"><label>METAL</label><select id="pmMetal" onchange="premiumCalc()"><option value="XAU">Gold</option><option value="XAG">Silver</option><option value="XPT">Platinum</option><option value="XPD">Palladium</option></select></div><div class="field"><label>DEALER PRICE</label><input id="pmPrice" type="number" min="0" step=".01" placeholder="Total quoted price" oninput="premiumCalc()"></div></div>
    <div class="form-row"><div class="field"><label>WEIGHT</label><input id="pmWeight" type="number" min="0" step="any" value="1" oninput="premiumCalc()"></div><div class="field"><label>UNIT</label><select id="pmUnit" onchange="premiumCalc()"><option value="ozt">Troy Ounces</option><option value="g">Grams</option></select></div></div>
    <div class="form-row"><div class="field"><label>PURITY %</label><input id="pmPurity" type="number" min="0" max="100" step=".01" value="100" oninput="document.querySelector('#pmPreset').value='custom';premiumCalc()"></div><div class="field"><label>SPOT BASIS</label><input id="pmSpot" type="text" readonly></div></div>
    <div class="premium-results"><div><small>MELT VALUE</small><strong id="pmMelt">—</strong></div><div><small>PREMIUM $</small><strong id="pmDollars">—</strong></div><div><small>PREMIUM %</small><strong id="pmPercent">—</strong></div><div><small>PRICE / OZT</small><strong id="pmPerOzt">—</strong></div></div>
    <p class="local-note">Premium is calculated from the dealer price you enter versus live/reference BDP spot for the selected metal and fine-metal content.</p>
   </div></section>
   <section class="card" id="dealerTradingCard"><div class="card-head">TRADING / PURCHASE SHEET</div><div class="card-body"><p class="module-copy">Use the quick deal sheet above to calculate purchase pricing, target margins and resale value.</p><button class="gold-btn" onclick="scrollToModule('dealerDealSheet')">OPEN DEAL SHEET ↑</button></div></section>
  </div>
 </div>`;
 dealerCalc();premiumCalc();dealerCompare();
}

function premiumMath(price,spot,weight,unit,purityPct){
 const grams=unit==='g'?Number(weight||0):Number(weight||0)*31.1034768;
 const ozt=grams/31.1034768;
 const purity=Math.max(0,Math.min(100,Number(purityPct||0)))/100;
 const fineOzt=ozt*purity;
 const melt=fineOzt*Number(spot||0);
 const premium=Number(price||0)-melt;
 const premiumPct=melt>0?(premium/melt)*100:null;
 const perOzt=ozt>0?Number(price||0)/ozt:null;
 return {grams,ozt,fineOzt,melt,premium,premiumPct,perOzt};
}
function premiumCalc(){
 const metal=document.querySelector('#pmMetal')?.value||'XAU';
 const price=Math.max(0,Number(document.querySelector('#pmPrice')?.value||0));
 const weight=Math.max(0,Number(document.querySelector('#pmWeight')?.value||0));
 const unit=document.querySelector('#pmUnit')?.value||'ozt';
 const purity=Math.max(0,Math.min(100,Number(document.querySelector('#pmPurity')?.value||100)));
 const spot=Number(prices[metal]||0);
 const r=premiumMath(price,spot,weight,unit,purity);
 const basis=document.querySelector('#pmSpot');
 if(basis)basis.value=`${fmt(spot)} / OZT · ${feedState[metal]?.state?.toUpperCase()||'REFERENCE'}`;
 const melt=document.querySelector('#pmMelt');
 if(melt){
  melt.textContent=fmt(r.melt);
  document.querySelector('#pmDollars').textContent=(r.premium>=0?'+':'')+fmt(r.premium);
  document.querySelector('#pmDollars').className=r.premium>=0?'up':'down';
  document.querySelector('#pmPercent').textContent=r.premiumPct===null?'—':`${r.premiumPct>=0?'+':''}${r.premiumPct.toFixed(2)}%`;
  document.querySelector('#pmPercent').className=r.premiumPct===null?'':r.premiumPct>=0?'up':'down';
  document.querySelector('#pmPerOzt').textContent=r.perOzt===null?'—':fmt(r.perOzt);
 }
}
function bestDealerQuote(mode,quotes){
 const valid=quotes.filter(x=>Number.isFinite(Number(x.quote))&&Number(x.quote)>0).map(x=>({...x,quote:Number(x.quote)}));
 if(!valid.length)return {best:null,spread:null,count:0};
 const sorted=[...valid].sort((a,b)=>mode==='sell'?b.quote-a.quote:a.quote-b.quote);
 const best=sorted[0];
 const spread=valid.length>1?Math.max(...valid.map(x=>x.quote))-Math.min(...valid.map(x=>x.quote)):0;
 return {best,spread,count:valid.length};
}
function dealerCompare(){
 const mode=document.querySelector('#dcMode')?.value||'buy';
 const quotes=[1,2,3].map(i=>({
  name:(document.querySelector(`#dcName${i}`)?.value||`Dealer ${i}`).trim()||`Dealer ${i}`,
  quote:Number(document.querySelector(`#dcQuote${i}`)?.value||0)
 }));
 const r=bestDealerQuote(mode,quotes);
 const best=document.querySelector('#dcBest'),spread=document.querySelector('#dcSpread');
 if(!best||!spread)return;
 if(!r.best){
  best.textContent='Enter at least one quote';spread.textContent='';return;
 }
 best.textContent=`${r.best.name}: ${fmt(r.best.quote)}`;
 spread.textContent=r.count>1?`Entered quote range: ${fmt(r.spread)}`:'Add another quote to compare spread.';
}

function benchmarkTable(name,spotv){
 return `<table><thead><tr><th>LEVEL</th><th>QUOTE</th></tr></thead><tbody>
 <tr><td>10% UNDER</td><td>${fmt(spotv*.90)}</td></tr>
 <tr><td>5% UNDER</td><td>${fmt(spotv*.95)}</td></tr>
 <tr><td>SPOT</td><td>${fmt(spotv)}</td></tr>
 <tr><td>5% OVER</td><td>${fmt(spotv*1.05)}</td></tr>
 <tr><td>10% OVER</td><td>${fmt(spotv*1.10)}</td></tr></tbody></table>`;
}
function dealerCalc(){
 const metal=document.querySelector('#dMetal')?.value||'XAU';
 const rawWeight=Math.max(0,Number(document.querySelector('#dWeight')?.value||0));
 const unit=document.querySelector('#dUnit')?.value||'ozt';
 const purity=Math.min(100,Math.max(0,Number(document.querySelector('#dPurity')?.value||100)))/100;
 const under=Math.min(100,Math.max(0,Number(document.querySelector('#dUnder')?.value||0)));
 const over=Number(document.querySelector('#dOver')?.value||0);
 const grams=unit==='g'?rawWeight:rawWeight*31.1034768;
 const oz=unit==='g'?rawWeight/31.1034768:rawWeight;
 const melt=oz*(prices[metal]||0)*purity, buy=melt*(1-under/100), sell=melt*(1+over/100);
 const meltEl=document.querySelector('#dMelt');
 if(meltEl){
  meltEl.textContent=fmt(melt);
  document.querySelector('#dBuy').textContent=fmt(buy);
  document.querySelector('#dSell').textContent=fmt(sell);
  document.querySelector('#dProfit').textContent=fmt(sell-buy);
  document.querySelector('#dOztEquivalent').textContent=oz.toLocaleString(undefined,{maximumFractionDigits:6})+' ozt';
  document.querySelector('#dGramEquivalent').textContent=grams.toLocaleString(undefined,{maximumFractionDigits:4})+' g';
 }
}


const GOLDBACK_DENOMS=[
 {n:.25,label:'¼',oz:1/4000},{n:.5,label:'½',oz:1/2000},{n:1,label:'1',oz:1/1000},
 {n:2,label:'2',oz:1/500},{n:5,label:'5',oz:1/200},{n:10,label:'10',oz:1/100},
 {n:25,label:'25',oz:1/40},{n:50,label:'50',oz:1/20},{n:100,label:'100',oz:1/10}
];

function renderMarkets(){
 const ratio=prices.XAU/prices.XAG;
 page.innerHTML=`<section class="hero markets-hero" style="--hero:url('/bdp-mountain-bullion-banner-v328.png')"><h1>LIVE MARKETS</h1><p>Precious-metals pricing, ratios and dealer benchmarks in one high-visibility command center.</p></section>
 <div class="page">
  <div class="grid two markets-main">
   <section class="card intel-card" id="marketTrend"><div class="card-head">PRECIOUS METALS TREND</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-trend.png" alt="">
    <div class="trend-overlay">
     <div class="market-tabs">${[['XAU','GOLD'],['XAG','SILVER'],['XPT','PLATINUM'],['XPD','PALLADIUM']].map((x,i)=>`<button class="${i===0?'active':''}" onclick="selectMarketChart('${x[0]}',this)">${x[1]}</button>`).join('')}</div>
     <div id="marketChartPrice" class="price-big">${fmt(prices.XAU)}</div>
     <div id="marketChart">${sessionMoveSVG('XAU')}</div>
     <div class="market-range-note">CURRENT SESSION · Previous close to latest available price</div>
    </div>
   </div></section>
   <section class="card intel-card" id="marketDealerBoard"><div class="card-head">DEALER MARKET BOARD</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-dealerboard.png" alt="">
    <div class="trend-overlay"><table><thead><tr><th>METAL</th><th>10% UNDER</th><th>5% UNDER</th><th>SPOT</th><th>5% OVER</th><th>10% OVER</th></tr></thead><tbody>
     ${[['Gold',prices.XAU],['Silver',prices.XAG],['Platinum',prices.XPT],['Palladium',prices.XPD]].map(x=>`<tr><td>${x[0]}</td><td>${fmt(x[1]*.90)}</td><td>${fmt(x[1]*.95)}</td><td>${fmt(x[1])}</td><td>${fmt(x[1]*1.05)}</td><td>${fmt(x[1]*1.10)}</td></tr>`).join('')}
    </tbody></table>
    <div class="ratio-panel"><small>GOLD / SILVER RATIO</small><strong>${ratio.toFixed(2)}</strong><span>oz silver per oz gold</span></div>
    </div>
   </div></section>
  </div>
  <section class="card intel-card intel-wide" id="marketIntelligence" style="margin-top:12px"><div class="card-head">MARKET INTELLIGENCE</div><div class="card-body">
   <img class="card-bg" src="/img/newlook/card-intel.png" alt="">
   <div class="intel-overlay">
    <div class="intel-metrics">
     <div><small>GOLD / SILVER</small><strong>${ratio.toFixed(2)}</strong><span>${ratioPct()===null?'—':(ratioPct()>=0?'+':'')+ratioPct().toFixed(2)+'%'}</span></div>
     <div><small>GOLD / PLATINUM</small><strong>${(prices.XAU/prices.XPT).toFixed(2)}</strong><span>oz Au per oz Pt</span></div>
     <div><small>PLATINUM / PALLADIUM</small><strong>${(prices.XPT/prices.XPD).toFixed(2)}</strong><span>oz Pt per oz Pd</span></div>
     <div><small>GOLD / COPPER</small><strong>${(prices.XAU/(prices.XCU*16)).toFixed(0)}</strong><span>oz Au per lb Cu</span></div>
    </div>
    <div class="intel-note">Ratios update live with market feed. Use them to judge relative value between metals before pricing a deal.</div>
   </div>
  </div></section>
 </div>`;
}
function miniSpark(i){
 const sets=[[18,26,21,38,34,48,43,59],[48,44,50,41,53,56,63,70],[60,54,50,56,46,42,49,43],[20,28,25,35,42,39,48,53],[35,36,38,41,40,45,47,50],[20,23,25,29,27,31,35,37]];
 const pts=sets[i].map((v,j)=>`${j*16},${70-v}`).join(' ');
 return `<svg viewBox="0 0 112 55" preserveAspectRatio="none"><polyline points="${pts}"/></svg>`;
}
function selectMarketChart(sym,btn){
 document.querySelectorAll('.market-tabs button').forEach(x=>x.classList.remove('active'));
 btn.classList.add('active');
 const priceEl=document.querySelector('#marketChartPrice'),chartEl=document.querySelector('#marketChart');
 if(priceEl)priceEl.textContent=fmt(prices[sym]||0);
 if(chartEl)chartEl.innerHTML=sessionMoveSVG(sym);
}
function ratioRows(){
 const rows=[
  ['Gold / Silver',prices.XAU/prices.XAG],
  ['Gold / Platinum',prices.XAU/prices.XPT],
  ['Platinum / Palladium',prices.XPT/prices.XPD]
 ];
 return `<table><tbody>${rows.map(r=>`<tr><td>${r[0]}</td><td>${r[1].toFixed(2)}</td></tr>`).join('')}</tbody></table>`;
}

const COIN_LIBRARY=[
 {id:'eagle',name:'American Gold Eagle',metal:'Gold',oz:1,img:'gold-coin-eagle.png',note:'1 troy oz nominal bullion reference'},
 {id:'buffalo',name:'American Gold Buffalo',metal:'Gold',oz:1,img:'gold-coin-buffalo.png',note:'1 troy oz .9999 fine gold'},
 {id:'krugerrand',name:'Krugerrand',metal:'Gold',oz:1,img:'gold-coin-krugerrand.png',note:'1 troy oz gold bullion reference'},
 {id:'maple',name:'Gold Maple Leaf',metal:'Gold',oz:1,img:'gold-coin-maple.png',note:'1 troy oz .9999 fine gold'},
 {id:'silver-eagle',name:'American Silver Eagle',metal:'Silver',oz:1,img:'silver-icon.png',root:true,note:'1 troy oz silver bullion reference'},
 {id:'morgan',name:'Morgan Silver Dollar',metal:'Silver',oz:.77344,img:'coins-hero.png',note:'Common melt reference; collector value varies'},
 {id:'peace',name:'Peace Silver Dollar',metal:'Silver',oz:.77344,img:'coins-hero.png',note:'Common melt reference; collector value varies'},
 {id:'half',name:'90% Silver Half Dollar',metal:'Silver',oz:.36169,img:'card-coins.png',note:'Constitutional silver melt reference'}
];

function renderCoins(){
 page.innerHTML=`<section class="hero" style="--hero:url('/bdp-mountain-bullion-banner-v328.png')"><h1>COIN CENTER</h1><p>Bullion coins, constitutional silver and numismatic reference presented as a visual research workspace.</p></section>
 <div class="page">
  <section class="coin-search-panel">
   <div><small>COIN SEARCH</small><h2>Find a bullion or melt reference</h2></div>
   <div class="coin-search-controls"><input id="coinSearch" placeholder="Search Eagle, Morgan, Buffalo..." oninput="drawCoinLibrary()"><select id="coinMetal" onchange="drawCoinLibrary()"><option value="all">All metals</option><option value="Gold">Gold</option><option value="Silver">Silver</option></select></div>
  </section>
  <div id="coinLibrary" class="coin-library"></div>
  <div class="grid three" style="margin-top:12px">
   <section class="card intel-card"><div class="card-head">MELT VS COLLECTOR VALUE</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-coins.png" alt="">
    <div class="trend-overlay"><p class="module-copy">BDP keeps intrinsic metal value separate from numismatic value. Melt is computed live; collector value should be checked against numismatic references.</p></div>
   </div></section>
   <section class="card intel-card"><div class="card-head">CONSTITUTIONAL SILVER</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-silver.png" alt="">
    <div class="trend-overlay"><table><tbody><tr><td>Dime</td><td>${fmt(prices.XAG*.07234)}</td></tr><tr><td>Quarter</td><td>${fmt(prices.XAG*.18084)}</td></tr><tr><td>Half</td><td>${fmt(prices.XAG*.36169)}</td></tr><tr><td>Silver Dollar</td><td>${fmt(prices.XAG*.77344)}</td></tr></tbody></table></div>
   </div></section>
   <section class="card intel-card"><div class="card-head">COIN TOOLS</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-intel.png" alt="">
    <div class="trend-overlay"><div class="tool-grid" style="grid-template-columns:1fr 1fr">${[
     ['i-calc','Coin Melt','go','silver'],
     ['i-book','Grading','scroll','coinGradingHub'],
     ['i-tools','Dealer Spread','go','dealer'],
     ['i-chart','Live Markets','go','markets']
    ].map(t=>t[2]==='scroll'?`<button class="tool tool-button" onclick="scrollToModule('${t[3]}')">${icon(t[0])}<span>${t[1]}</span></button>`:`<button class="tool tool-button" onclick="go('${t[3]}')">${icon(t[0])}<span>${t[1]}</span></button>`).join('')}</div></div>
   </div></section>
  </div>
  <div class="grid two" style="margin-top:12px">
   <section class="card intel-card" id="coinGradingHub"><div class="card-head">GRADING & ATTRIBUTION SOURCES</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-dealerboard.png" alt="">
    <div class="trend-overlay"><div class="coin-source-grid">
    <a href="https://www.pcgs.com/photograde" target="_blank" rel="noopener"><small>PCGS</small><b>Photograde</b><span>Visual grading reference ↗</span></a>
    <a href="https://www.ngccoin.com/resources/grading-standards/" target="_blank" rel="noopener"><small>NGC</small><b>Grading Standards</b><span>Official grading reference ↗</span></a>
    <a href="https://www.pcgs.com/coinfacts" target="_blank" rel="noopener"><small>PCGS</small><b>CoinFacts</b><span>Coin and variety reference ↗</span></a>
    <a href="https://en.numista.com" target="_blank" rel="noopener"><small>NUMISTA</small><b>Catalog</b><span>World coin catalog ↗</span></a>
    </div></div>
   </div></section>
   <section class="card intel-card" id="coinReferenceHub"><div class="card-head">BDP NUMISMATIC DATABASE</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-portfolio.png" alt="">
    <div class="trend-overlay"><p class="module-copy">Use BDP's deeper key-date, series, grading, error, specification and coin-value reference library.</p><button class="gold-btn" onclick="go('resources')">OPEN BDP RESOURCE CENTER ↗</button></div>
   </div></section>
  </div>
 </div>`;
 drawCoinLibrary();
}
function drawCoinLibrary(){
 const q=(document.querySelector('#coinSearch')?.value||'').toLowerCase();
 const metal=document.querySelector('#coinMetal')?.value||'all';
 const data=COIN_LIBRARY.filter(c=>(metal==='all'||c.metal===metal)&&(!q||c.name.toLowerCase().includes(q)));
 const host=document.querySelector('#coinLibrary');
 if(!host)return;
 host.innerHTML=data.map(c=>{
  const spotv=c.metal==='Gold'?prices.XAU:prices.XAG;
  const melt=spotv*c.oz;
  return `<article class="coin-card"><div class="coin-art"><img src="${c.root?'/'+c.img:'/img/newlook/'+c.img}" alt="${c.name}"></div><div class="coin-copy"><small>${c.metal.toUpperCase()} · ${c.oz.toFixed(5).replace(/0+$/,'').replace(/\.$/,'')} OZT</small><h3>${c.name}</h3><p>${c.note}</p><div class="coin-value"><span>INTRINSIC METAL VALUE</span><strong>${fmt(melt)}</strong></div><button onclick="${c.metal==='Gold'?"go('gold')":"scrollToModule('coinReferenceHub')"}">${c.metal==='Gold'?'OPEN GOLD CENTER →':'OPEN COIN REFERENCES →'}</button></div></article>`;
 }).join('') || `<div class="empty-state">No matching coin reference.</div>`;
}


let selectedGoldbackState=localStorage.getItem('bdp-v3-goldback-state')||'Utah';
function selectGoldbackState(state){
 selectedGoldbackState=state;
 localStorage.setItem('bdp-v3-goldback-state',state);
 document.querySelectorAll('.state-grid button[data-gb-state]').forEach(btn=>btn.classList.toggle('active',btn.dataset.gbState===state));
 const label=document.querySelector('#gbSelectedState');
 if(label)label.textContent=state.toUpperCase();
}

function renderGoldbacks(){
 const official=Number(localStorage.getItem('bdp-v3-goldback-rate')||0);
 const mult=Number(localStorage.getItem('bdp-v3-goldback-mult')||1.94);
 const intrinsic=prices.XAU/1000;
 const apiOne=goldbackApi?.rates?.find(r=>String(r.label||'').startsWith('1 Goldback'));
 const estimate=Number(apiOne?.marketValue||apiOne?.rate||intrinsic*mult);
 const working=official>0?official:estimate;
 page.innerHTML=`<section class="hero goldback-hero" style="--hero:url('/bdp-mountain-bullion-banner-v328.png')"><h1>GOLDBACK CENTER</h1><p>Separate intrinsic 24K gold content from the working exchange value, then quote denominations and transactions clearly.</p></section>
 <div class="page">
  <section class="gb-rate-hero" id="goldbackRatePanel">
   <div class="gb-rate-copy"><small>GOLDBACK WORKING RATE</small><h2 id="gbWorking">${fmt(working)} <em>/ 1 GB</em></h2><p id="gbSource">${official>0?'User-entered official daily rate':goldbackApi?'Server-calculated BDP estimate — not the official daily exchange rate':'BDP modeled estimate — not the official daily exchange rate'}</p></div>
   <div class="gb-rate-inputs">
    <label>OFFICIAL 1 GOLDBACK RATE<input id="gbOfficial" type="number" min="0" step=".01" value="${official||''}" placeholder="Enter daily rate" oninput="saveGbRate()"></label>
    <label>BDP ESTIMATE MULTIPLIER<input id="gbMult" type="number" min="1" step=".01" value="${mult.toFixed(2)}" oninput="saveGbRate()"></label>
   </div>
   <div class="gb-rate-stats"><div><small>GOLD SPOT</small><strong>${fmt(prices.XAU)}</strong></div><div><small>1 GB INTRINSIC</small><strong>${fmt(intrinsic)}</strong></div><div><small>BDP ESTIMATE</small><strong>${fmt(estimate)}</strong></div></div>
  </section>
  <section id="goldbackDenoms"><div class="section-line"><span>DENOMINATIONS</span><small>WORKING RATE VS INTRINSIC GOLD</small></div><div id="gbDenoms" class="gb-denom-grid"></div></section>
  <div class="grid two" style="margin-top:12px">
   <section class="card intel-card"><div class="card-head">TRANSACTION CONVERTER</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-goldbacks.png" alt="">
    <div class="trend-overlay">
    <div class="form-row"><div class="field"><label>PURCHASE TOTAL (USD)</label><input id="gbUsd" type="number" value="25" min="0" step=".01" oninput="calcGbTxn()"></div><div class="field"><label>GOLDBACKS TENDERED</label><input id="gbTendered" type="number" value="0" min="0" step=".25" oninput="calcGbTxn()"></div></div>
    <div class="calc-result"><div><small>GOLDBACKS DUE</small><strong id="gbDue">—</strong></div><div><small>TENDER VALUE</small><strong id="gbTenderValue">—</strong></div><div><small>REMAINING / CHANGE</small><strong id="gbBalance">—</strong></div></div>
    </div>
   </div></section>
   <section class="card intel-card"><div class="card-head">STATE / SERIES WORKSPACE <span class="gb-selected-state" id="gbSelectedState">${selectedGoldbackState.toUpperCase()}</span></div><div class="card-body">
    <img class="card-bg" src="/img/newlook/goldback-hero.png" alt="">
    <div class="trend-overlay"><div class="state-grid">${['Utah','Nevada','Wyoming','New Hampshire','South Dakota','Florida','Arizona','Oklahoma'].map(s=>`<button data-gb-state="${s}" class="${selectedGoldbackState===s?'active':''}" onclick="selectGoldbackState('${s}')"><span>${s.slice(0,2).toUpperCase()}</span><b>${s}</b><small>${selectedGoldbackState===s?'SELECTED':'SELECT SERIES'}</small></button>`).join('')}</div></div>
   </div></section>
  </div>
  <div class="grid two" style="margin-top:12px">
   <section class="card"><div class="card-head">EXCHANGE VALUE VS MELT</div><div class="card-body"><p class="module-copy">Goldbacks contain defined fractions of a troy ounce of 24K gold. The intrinsic melt value follows gold spot; the exchange or retail value is shown separately for clear quoting.</p><button class="gold-btn" onclick="go('resources')">OPEN BDP RESOURCE CENTER →</button></div></section>
   <section class="card" id="goldbackRetailerCard"><div class="card-head">RETAILER / DEALER LINKS</div><div class="card-body"><div class="goldback-art"><img src="/img/newlook/card-goldbacks.png" alt="Goldbacks"><div><b>GOLDBACK DEALER WORKSPACE</b><p>Open retailer references and verify the current official exchange rate.</p><div class="gb-link-row"><button onclick="go('resources')">OPEN RETAILERS ↗</button><a href="https://goldback.com/exchange-rates/" target="_blank" rel="noopener">OFFICIAL RATES ↗</a></div></div></div></div></section>
  </div>
 </div>`;
 drawGbDenoms();
 calcGbTxn();
}
function getGbModel(){
 const official=Math.max(0,Number(document.querySelector('#gbOfficial')?.value||localStorage.getItem('bdp-v3-goldback-rate')||0));
 const mult=Math.max(1,Number(document.querySelector('#gbMult')?.value||localStorage.getItem('bdp-v3-goldback-mult')||1.94));
 const intrinsic=prices.XAU/1000;
 const apiOne=goldbackApi?.rates?.find(r=>String(r.label||'').startsWith('1 Goldback'));
 const estimate=Number(apiOne?.marketValue||apiOne?.rate||intrinsic*mult);
 return {official,mult,intrinsic,estimate,working:official>0?official:estimate};
}
function saveGbRate(){
 const m=getGbModel();
 if(m.official>0)localStorage.setItem('bdp-v3-goldback-rate',m.official.toFixed(2)); else localStorage.removeItem('bdp-v3-goldback-rate');
 localStorage.setItem('bdp-v3-goldback-mult',m.mult.toFixed(2));
 const workingEl=document.querySelector('#gbWorking'),sourceEl=document.querySelector('#gbSource');
 if(workingEl)workingEl.innerHTML=`${fmt(m.working)} <em>/ 1 GB</em>`;
 if(sourceEl)sourceEl.textContent=m.official>0?'User-entered official daily rate':goldbackApi?'Server-calculated BDP estimate — not the official daily exchange rate':'BDP modeled estimate — not the official daily exchange rate';
 drawGbDenoms();calcGbTxn();
}
function drawGbDenoms(){
 const host=document.querySelector('#gbDenoms');
 if(!host)return;
 const m=getGbModel();
 host.innerHTML=GOLDBACK_DENOMS.map(d=>`<article class="gb-denom-card"><div class="gb-note-art"><img src="/img/newlook/card-goldbacks.png" alt="${d.label} Goldback"></div><small>${d.oz.toFixed(5)} OZT 24K</small><h3>${d.label} GOLDBACK</h3><strong>${fmt(m.working*d.n)}</strong><span>intrinsic ${fmt(prices.XAU*d.oz)}</span></article>`).join('');
}
function calcGbTxn(){
 const dueEl=document.querySelector('#gbDue'),tenderEl=document.querySelector('#gbTenderValue'),balanceEl=document.querySelector('#gbBalance');
 if(!dueEl||!tenderEl||!balanceEl)return;
 const m=getGbModel();
 const usd=Math.max(0,Number(document.querySelector('#gbUsd')?.value||0));
 const tendered=Math.max(0,Number(document.querySelector('#gbTendered')?.value||0));
 const due=m.working>0?usd/m.working:0, tenderVal=tendered*m.working, diff=usd-tenderVal;
 dueEl.textContent=due.toFixed(2)+' GB';
 tenderEl.textContent=fmt(tenderVal);
 balanceEl.textContent=diff>0?fmt(diff)+' due':diff<0?fmt(Math.abs(diff))+' change':'PAID';
 balanceEl.className=diff>0?'down':diff<0?'up':'up';
}


const INV_KEY='bdp-v3-inventory';
const ALERT_KEY='bdp-v3-alerts';
const TYPESET_KEY='bdp-v3-typesets';
const SLAB_KEY='bdp-v3-slabs';
let currentUser=null;
let cloudSync=null;
let syncMode='local';
let liveNewsItems=[];
let goldbackApi=null;
let fxData=null;
let fxState='idle';
const FX_CURRENCIES=['USD','EUR','GBP','CAD','AUD','JPY','CHF','CNY','MXN'];

function syncSlotForKey(key){return key===INV_KEY?'inventory':key===ALERT_KEY?'alerts':key===TYPESET_KEY?'typesets':key===SLAB_KEY?'slabs':null}
function inventoryEntitled(){return Boolean(currentUser?.isPro)}
function localLoad(key,fallback=[]){
 try{const raw=localStorage.getItem(key);return raw?JSON.parse(raw):fallback}catch(e){return fallback}
}
function loadJson(key,fallback=[]){
 const slot=syncSlotForKey(key);
 if(slot&&cloudSync&&cloudSync[slot]!=null) return cloudSync[slot];
 return localLoad(key,fallback);
}
function saveJson(key,value){
 localStorage.setItem(key,JSON.stringify(value));
 const slot=syncSlotForKey(key);
 if(slot&&cloudSync){
  cloudSync[slot]=value;
  persistCloudSync().catch(()=>{syncMode='cloud-error';updateSyncBadges()});
 }
}
async function persistCloudSync(){
 if(!cloudSync||!currentUser)return;
 const r=await fetch('/api/sync',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(cloudSync)});
 if(!r.ok)throw new Error('cloud sync write failed');
 syncMode='cloud';updateSyncBadges();
}
async function hydrateUserSync(){
 try{
  const me=await fetch('/api/me');
  if(!me.ok){syncMode='local';updateSyncBadges();return}
  currentUser=await me.json();
  const s=await fetch('/api/sync');
  if(!s.ok)throw new Error('sync unavailable');
  cloudSync=await s.json();
  cloudSync.inventory=Array.isArray(cloudSync.inventory)?cloudSync.inventory:[];
  cloudSync.alerts=Array.isArray(cloudSync.alerts)?cloudSync.alerts:[];
  cloudSync.slabs=Array.isArray(cloudSync.slabs)?cloudSync.slabs:[];
  cloudSync.typesets=cloudSync.typesets||{};
  cloudSync.presets=cloudSync.presets||{};
  syncMode='cloud';
  updateSyncBadges();
  const current=location.hash.replace('#','')||'dashboard';
  if(['dashboard','inventory','alerts','account'].includes(current))render();
 }catch(e){
  syncMode=currentUser?'cloud-error':'local';
  updateSyncBadges();
 }
}
function syncBadge(){
 const label=syncMode==='cloud'?'CLOUD SYNC':syncMode==='cloud-error'?'SYNC RETRY':'LOCAL MODE';
 const cls=syncMode==='cloud'?'sync-cloud':syncMode==='cloud-error'?'sync-error':'sync-local';
 return `<span class="sync-badge ${cls}">${label}</span>`;
}
function updateSyncBadges(){
 document.querySelectorAll('[data-sync-badge]').forEach(el=>el.innerHTML=syncBadge());
}
function metalSpot(sym){return sym==='RATIO'?(Number(prices.XAU||0)/Number(prices.XAG||1)):Number(prices[sym]||0)}
function inventoryValue(item){
 const oz=Math.max(0,Number(item.qty||0))*Math.max(0,Number(item.weight||0));
 const purity=Math.max(0,Math.min(100,Number(item.purity||100)))/100;
 return oz*metalSpot(item.metal)*purity;
}
function inventorySummary(){
 if(!inventoryEntitled())return {cost:0,current:0,count:0};
 const inv=loadJson(INV_KEY,[]);
 return inv.reduce((a,x)=>{
  const current=inventoryValue(x),cost=Math.max(0,Number(x.cost||0));
  a.cost+=cost;a.current+=current;a.count+=1;return a;
 },{cost:0,current:0,count:0});
}
function inventoryByMetal(){
 if(!inventoryEntitled())return {};
 const inv=loadJson(INV_KEY,[]);
 const groups={};
 inv.forEach(x=>{
  const name=metalName(x.metal);
  if(!groups[name])groups[name]={count:0,cost:0,current:0};
  groups[name].count+=1;
  groups[name].cost+=Math.max(0,Number(x.cost||0));
  groups[name].current+=inventoryValue(x);
 });
 return groups;
}
function csvCell(v){
 const s=String(v??'');
 return /[",\n]/.test(s)?`"${s.replace(/"/g,'""')}"`:s;
}
function exportInventoryCsv(){
 if(!inventoryEntitled())return;
 const inv=loadJson(INV_KEY,[]);
 if(!inv.length)return;
 const rows=[['Item','Metal','Quantity','Ozt Each','Purity %','Cost Basis','Live Value','P/L']];
 inv.forEach(x=>{
  const live=inventoryValue(x),cost=Math.max(0,Number(x.cost||0));
  rows.push([x.name||'Unnamed',metalName(x.metal),x.qty,x.weight,x.purity,cost.toFixed(2),live.toFixed(2),(live-cost).toFixed(2)]);
 });
 const csv=rows.map(r=>r.map(csvCell).join(',')).join('\n');
 const blob=new Blob([csv],{type:'text/csv;charset=utf-8'});
 const url=URL.createObjectURL(blob);
 const a=document.createElement('a');
 a.href=url;
 a.download=`BDP-Inventory-${new Date().toISOString().slice(0,10)}.csv`;
 document.body.appendChild(a);
 a.click();
 a.remove();
 URL.revokeObjectURL(url);
}

function activeAlertSummary(){
 const alerts=loadJson(ALERT_KEY,[]);
 let triggered=0;alerts.forEach(a=>{if(alertTriggered(a))triggered++});
 return {count:alerts.length,triggered};
}
function alertValueFmt(metal,value){
 return metal==='RATIO'?Number(value||0).toFixed(2):fmt(value);
}
function alertTriggered(a){
 const current=metalSpot(a.metal),target=Number(a.target||0);
 return a.direction==='above'?current>=target:current<=target;
}

function renderDashboard(){
 const inv=inventorySummary(),al=activeAlertSummary(),pnl=inv.current-inv.cost;
 page.innerHTML=`<section class="hero dashboard-hero" style="--hero:url('/bdp-mountain-bullion-banner-v328.png')"><h1>DASHBOARD</h1><p>Your precious-metals command center — live pricing, quick actions, dealer benchmarks, alerts and portfolio value.</p></section>
 <div class="page">
  <div class="grid two">
   <section class="card intel-card"><div class="card-head">QUICK ACTIONS</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-quickactions.png" alt="">
    <div class="trend-overlay">
     <div class="dash-actions" style="display:grid;grid-template-columns:1fr 1fr;gap:8px">${[['i-bars','Gold Deal','gold'],['i-coins','Silver Deal','silver'],['i-calc','Calculators','calculators'],['i-note','Goldbacks','goldbacks'],['i-tools','Dealer Tools','dealer'],['i-box','Inventory','inventory']].map(x=>`<button onclick="go('${x[2]}')">${icon(x[0])}<span>${x[1]}</span></button>`).join('')}</div>
    </div>
   </div></section>
   <section class="card intel-card"><div class="card-head">DEALER OPPORTUNITY</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-dealerboard.png" alt="">
    <div class="trend-overlay"><table><thead><tr><th>METAL</th><th>5% UNDER</th><th>SPOT</th><th>5% OVER</th></tr></thead><tbody><tr><td>Gold</td><td>${fmt(prices.XAU*.95)}</td><td>${fmt(prices.XAU)}</td><td>${fmt(prices.XAU*1.05)}</td></tr><tr><td>Silver</td><td>${fmt(prices.XAG*.95)}</td><td>${fmt(prices.XAG)}</td><td>${fmt(prices.XAG*1.05)}</td></tr><tr><td>Platinum</td><td>${fmt(prices.XPT*.95)}</td><td>${fmt(prices.XPT)}</td><td>${fmt(prices.XPT*1.05)}</td></tr><tr><td>Palladium</td><td>${fmt(prices.XPD*.95)}</td><td>${fmt(prices.XPD)}</td><td>${fmt(prices.XPD*1.05)}</td></tr></tbody></table><button class="gold-btn" onclick="go('dealer')">OPEN DEALER TOOLS ↗</button></div>
   </div></section>
  </div>
  <div class="grid two" style="margin-top:12px">
   <section class="card intel-card"><div class="card-head">PORTFOLIO & PRICE ALERTS</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-portfolio.png" alt="">
    <div class="trend-overlay">
     <div class="dash-duo">
      <div class="dash-panel"><small>METAL VALUE</small><strong>${fmt(inv.current)}</strong><span class="${pnl>=0?'up':'down'}">${pnl>=0?'+':''}${fmt(pnl)} vs cost</span><button class="module-open" onclick="go('inventory')">MANAGE INVENTORY ↗</button></div>
      <div class="dash-panel"><small>ALERTS</small><strong>${al.triggered}<span>/</span>${al.count}</strong><span class="${al.triggered?'down':'up'}">${al.triggered?'triggered':'all clear'}</span><button class="module-open" onclick="go('alerts')">MANAGE ALERTS ↗</button></div>
     </div>
    </div>
   </div></section>
   <section class="card intel-card"><div class="card-head">BDP PRO</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-intel.png" alt="">
    <div class="trend-overlay">
     <div class="pro-dashboard-card"><small>PREMIUM TOOLKIT</small><strong>BDP PRO</strong><span>Inventory, alerts, saved workflow and advanced dealer features.</span><button class="gold-btn" onclick="go('account')">VIEW PRO OPTIONS ↗</button></div>
    </div>
   </div></section>
  </div>
 </div>`;
}

function renderInventory(){
 if(!inventoryEntitled()){
  const signedIn=Boolean(currentUser);
  page.innerHTML=`<section class="hero inventory-hero" style="--hero:url('/bdp-mountain-bullion-banner-v328.png')"><h1>INVENTORY</h1><p>A premium collection workspace for holdings, sets, cost basis and live metal value.</p></section><div class="page"><section class="inventory-paywall"><small>BDP PRO FEATURE</small><h2>Your collection deserves a real workspace.</h2><p>Inventory tracking, collection starters, cloud sync, portfolio value and CSV export are available with BDP Pro. Existing browser and cloud inventory is preserved while access is inactive.</p><div>${signedIn?`<a href="/pricing">VIEW PRO PRICING →</a><button onclick="go('account')">VIEW ACCOUNT</button>`:`<a href="/login">SIGN IN →</a><a href="/pricing">VIEW PRO PRICING</a>`}</div></section></div>`;
  return;
 }
 const inv=loadJson(INV_KEY,[]),sum=inventorySummary(),pnl=sum.current-sum.cost;
 page.innerHTML=`<section class="hero inventory-hero" style="--hero:url('/bdp-mountain-bullion-banner-v328.png')"><h1>INVENTORY</h1><p>Track metal holdings, cost basis and current melt value using live BDP prices.</p></section>
 <div class="inventory-actions"><button class="module-open" onclick="exportInventoryCsv()">⬇ EXPORT CSV</button><span data-sync-badge>${syncBadge()}</span></div>
 <div class="page">
  <section class="collection-library" id="collectionLibrary">
   <div class="collection-library-hero"><div><small>BDP PRO COLLECTION WORKSPACES</small><h2>Build the collection you always wanted.</h2><p>Every set opens into a guided checklist with owned and missing coins, completion progress, and cloud saving.</p></div></div>
   <div class="collection-library-head"><div><small>CHOOSE A COLLECTION</small><h3>Your digital coin albums</h3></div><span>Open any set to view its complete checklist →</span></div>
   <div class="collection-library-grid" id="collectionStarterGrid"></div>
  </section>
  <section class="collection-detail" id="collectionDetail" hidden></section>
  <div class="inventory-summary">${[['ITEMS',sum.count],['COST BASIS',fmt(sum.cost)],['CURRENT VALUE',fmt(sum.current)],['UNREALIZED P/L',fmt(pnl)]].map((x,i)=>`<article><small>${x[0]}</small><strong class="${i===3?(pnl>=0?'up':'down'):''}">${x[1]}</strong></article>`).join('')}</div>
  <div class="inventory-allocation">${Object.entries(inventoryByMetal()).length?Object.entries(inventoryByMetal()).map(([metal,g])=>`<article><small>${metal.toUpperCase()}</small><strong>${fmt(g.current)}</strong><span>${g.count} item${g.count===1?'':'s'} · ${sum.current?((g.current/sum.current)*100).toFixed(1):'0.0'}%</span></article>`).join(''):`<article class="allocation-empty"><small>PORTFOLIO ALLOCATION</small><span>Add holdings to see allocation by metal.</span></article>`}</div>
  <div class="grid two">
   <section class="card" id="inventoryAdd"><div class="card-head">ADD INVENTORY ITEM</div><div class="card-body">
    <div class="form-row"><div class="field"><label>ITEM NAME</label><input id="invName" placeholder="1 oz Gold Eagle"></div><div class="field"><label>METAL</label><select id="invMetal"><option value="XAU">Gold</option><option value="XAG">Silver</option><option value="XPT">Platinum</option><option value="XPD">Palladium</option></select></div></div>
    <div class="form-row"><div class="field"><label>QUANTITY</label><input id="invQty" type="number" min="0" step="1" value="1"></div><div class="field"><label>OZT EACH</label><input id="invWeight" type="number" min="0" step=".00001" value="1"></div></div>
    <div class="form-row"><div class="field"><label>PURITY %</label><input id="invPurity" type="number" min="0" max="100" value="100"></div><div class="field"><label>TOTAL COST BASIS</label><input id="invCost" type="number" min="0" step=".01" placeholder="0.00"></div></div>
    <button class="gold-btn" onclick="addInventory()">ADD TO INVENTORY</button>
    <p class="local-note">Signed-in accounts use BDP cloud sync. Signed-out use is stored locally in this browser.</p>
   </div></section>
   <section class="card"><div class="card-head">PORTFOLIO VALUE</div><div class="card-body">${chartSVG()}<div class="portfolio-big"><small>LIVE METAL VALUE</small><strong>${fmt(sum.current)}</strong><span class="${pnl>=0?'up':'down'}">${pnl>=0?'+':''}${fmt(pnl)} vs cost</span></div></div></section>
  </div>
  <section class="card" id="inventoryHoldings" style="margin-top:12px"><div class="card-head">HOLDINGS</div><div class="card-body"><div class="inventory-table-wrap">${inv.length?`<table><thead><tr><th>ITEM</th><th>METAL</th><th>QTY</th><th>OZT EACH</th><th>PURITY</th><th>COST</th><th>LIVE VALUE</th><th>P/L</th><th></th></tr></thead><tbody>${inv.map((x,i)=>{const v=inventoryValue(x),pl=v-Number(x.cost||0);return `<tr><td>${escapeHtml(x.name||'Unnamed')}</td><td>${metalName(x.metal)}</td><td>${x.qty}</td><td>${Number(x.weight).toFixed(5)}</td><td>${Number(x.purity).toFixed(2)}%</td><td>${fmt(x.cost)}</td><td>${fmt(v)}</td><td class="${pl>=0?'up':'down'}">${fmt(pl)}</td><td><button class="row-delete" onclick="removeInventory(${i})">×</button></td></tr>`}).join('')}</tbody></table>`:`<div class="empty-state">No inventory yet. Add your first holding above. CSV export becomes available when holdings exist.</div>`}</div></div></section>
 </div>`;
 drawCollectionCards();
}

const BUFFALO_REGULAR_ISSUES=(()=>{
 const issues=[];
 const add=(year,mints,type='')=>mints.forEach(mint=>issues.push({id:`bn_${year}_${mint.toLowerCase()}${type?`_${type.toLowerCase()}`:''}`,label:`${year}-${mint}${type?` ${type}`:''}`,year:String(year),mint,type,note:''}));
 add(1913,['P','D','S'],'Type 1');add(1913,['P','D','S'],'Type 2');
 for(let y=1914;y<=1920;y++)add(y,['P','D','S']);
 add(1921,['P','S']);add(1923,['P','S']);
 for(let y=1924;y<=1929;y++)add(y,['P','D','S']);
 add(1930,['P','S']);add(1931,['S']);add(1934,['P','D']);
 for(let y=1935;y<=1937;y++)add(y,['P','D','S']);
 add(1938,['D']);
 return issues;
})();
const BUFFALO_VARIETIES=[
 {id:'bnv_1914_4over3',label:'1914/3',note:'Overdate variety'},
 {id:'bnv_1916_ddo',label:'1916 DDO',note:'Doubled-die obverse'},
 {id:'bnv_1918_7d',label:'1918/7-D',note:'Major overdate'},
 {id:'bnv_1935_ddr',label:'1935 DDR',note:'Doubled-die reverse'},
 {id:'bnv_1936d_3half',label:'1936-D 3½ Legs',note:'Advanced die-polish variety'},
 {id:'bnv_1937d_3leg',label:'1937-D 3-Legged',note:'Famous missing-leg variety'}
];
let collectionFilter='all';
let activeCollection='buffalo';
const COLLECTION_CATALOG=[
 {id:'indian',title:'Indian Head Cents',subtitle:'1859–1909 date set',source:'indian',art:'/img/collections/collection-indian-head-cent.jpg'},
 {id:'lincoln',title:'Lincoln Cents',subtitle:'Key types and issues',source:'lincoln',art:'/img/collections/collection-lincoln-cent.jpg'},
 {id:'buffalo',title:'Buffalo Nickels',subtitle:'64-coin date & mint set',source:'buffalo',art:'/img/newlook/collection-buffalo-nickels-v334.png'},
 {id:'mercury',title:'Mercury Dimes',subtitle:'Key dates & mint issues',source:'mercury',art:'/img/collections/collection-mercury-dime.jpg'},
 {id:'morgan',title:'Morgan Dollars',subtitle:'Mint-by-mint collector set',source:'morgan',art:'/img/collections/collection-morgan-dollar.jpg'},
 {id:'peace',title:'Peace Dollars',subtitle:'1921–1935 date & mint set',source:'peace',art:'/img/collections/collection-peace-dollar.jpg'},
 {id:'eagles',title:'American Eagles',subtitle:'Gold Eagle denominations',source:'gae',art:'/img/newlook/gold-coin-eagle.png'},
 {id:'typeset',title:'U.S. Type Set',subtitle:'20th-century designs',source:'20th',art:'/img/newlook/collection-library-v335.png'},
 {id:'world',title:'World Coins',subtitle:'Custom collecting goals',source:'world',art:'/img/collections/collection-world-coins.jpg'},
 {id:'bullion',title:'Bullion Stack',subtitle:'Custom stack goals',source:'bullion',art:'/img/newlook/card-gold.png'}
];
function indianHeadSet(){
 const coins=[];for(let y=1859;y<=1909;y++)coins.push({id:`ih_${y}`,name:String(y),years:String(y),note:y===1877?'Key date':y===1908||y===1909?'Philadelphia issue':''});
 coins.push({id:'ih_1908s',name:'1908-S',years:'1908-S',note:'First branch-mint cent'},{id:'ih_1909s',name:'1909-S',years:'1909-S',note:'Key final-year issue'});
 return {title:'Indian Head Cent Set',desc:'Complete date set 1859–1909 plus the two San Francisco issues.',sections:[{heading:'Regular Issues',coins}]};
}
function customGoalSet(id){
 const presets=id==='world'?[['North America','United States · Canada · Mexico'],['Europe','United Kingdom · France · Germany · Italy'],['Asia & Pacific','Japan · China · Australia'],['Ancient / Historic','Collector-defined goal']]:[['Gold','Bars · rounds · sovereign bullion'],['Silver','Rounds · bars · government bullion'],['Platinum','Coins · bars'],['Constitutional','90% · 40% · 35% silver']];
 return {title:id==='world'?'World Coin Goals':'Bullion Stack Goals',desc:'Customizable goal categories for an open-ended collection.',sections:[{heading:'Starter Goals',coins:presets.map((x,i)=>({id:`${id}_${i}`,name:x[0],years:x[1],note:'Custom goal'}))}]};
}
function collectionSet(id){
 if(id==='buffalo')return {title:'Buffalo Nickel Set',desc:'Complete 1913–1938 regular date-and-mint set.',sections:[{heading:'Regular Issues',coins:BUFFALO_REGULAR_ISSUES.map(x=>({id:x.id,name:x.label,years:x.year,note:''}))}],varieties:BUFFALO_VARIETIES};
 if(id==='indian')return indianHeadSet();if(id==='world'||id==='bullion')return customGoalSet(id);
 const source=COLLECTION_CATALOG.find(x=>x.id===id)?.source;return window.BDP_COLLECTION_SETS?.[source]||null;
}
function flatCollectionCoins(set){return (set?.sections||[]).flatMap(s=>s.coins||[])}
function collectionOwned(id){const entry=typesetData()[id]||{};return entry.owned&&typeof entry.owned==='object'?entry.owned:entry}
function collectionProgress(id){const set=collectionSet(id),coins=flatCollectionCoins(set),owned=collectionOwned(id),have=coins.filter(x=>owned[x.id]).length;return {have,total:coins.length,pct:coins.length?Math.round(have/coins.length*100):0}}
function collectionRecords(setId,coinId){return loadJson(SLAB_KEY,[]).filter(x=>x.setId===setId&&x.coinId===coinId)}
function collectionRecordTotals(setId){return loadJson(SLAB_KEY,[]).filter(x=>x.setId===setId).reduce((a,x)=>{a.count++;a.cost+=Math.max(0,Number(x.cost||0));a.market+=Math.max(0,Number(x.marketValue||0));return a},{count:0,cost:0,market:0})}
function drawCollectionCards(){const host=document.querySelector('#collectionStarterGrid');if(!host)return;host.innerHTML=COLLECTION_CATALOG.map(c=>{const p=collectionProgress(c.id);return `<button class="collection-library-card" style="--collection-art:url('${c.art}')" onclick="openCollection('${c.id}')"><span><small>${c.subtitle}</small><b>${c.title}</b><em>${p.have} / ${p.total} · ${p.pct}%</em><i><u style="width:${p.pct}%"></u></i></span></button>`}).join('')}
function toggleCollectionIssue(setId,coinId){if(!inventoryEntitled())return;const data=typesetData();data[setId]=data[setId]||{owned:{}};data[setId].owned=data[setId].owned||{};data[setId].owned[coinId]=!data[setId].owned[coinId];saveJson(TYPESET_KEY,data);drawCollectionDetail();drawCollectionCards()}
function drawCollectionDetail(){
 const host=document.querySelector('#collectionDetail'),set=collectionSet(activeCollection),cat=COLLECTION_CATALOG.find(x=>x.id===activeCollection);if(!host||!set||!cat)return;
 const owned=collectionOwned(activeCollection),p=collectionProgress(activeCollection),sections=set.sections||[],totals=collectionRecordTotals(activeCollection);
 const coin=(x,advanced=false)=>{const records=collectionRecords(activeCollection,x.id);return `<button class="collection-coin ${owned[x.id]?'owned':''} ${advanced?'key':''}" onclick="openCoinRecord('${activeCollection}','${x.id}')"><i>${owned[x.id]?'✓':''}</i><span><b>${x.name||x.label}</b><small>${records.length?`${records.length} RECORDED · `:''}${x.note||x.years||'REGULAR ISSUE'}</small></span></button>`};
 host.innerHTML=`<div class="collection-detail-hero" style="--detail-art:url('${cat.art}')"><div><button onclick="closeCollection()">← ALL COLLECTIONS</button><small>${cat.subtitle}</small><h2>${set.title}</h2><p>${set.desc||''}</p></div></div><div class="buffalo-collection-stats"><div><strong>${p.have} <span>/ ${p.total}</span></strong><small>ISSUES OWNED</small></div><div class="collection-progress"><i style="width:${p.pct}%"></i></div><b>${p.pct}% COMPLETE</b><span>${p.total-p.have} remaining</span></div><div class="collection-value-strip"><div><small>DETAILED EXAMPLES</small><b>${totals.count}</b></div><div><small>PURCHASE COST</small><b>${fmt(totals.cost)}</b></div><div><small>COLLECTOR VALUE</small><b>${fmt(totals.market)}</b></div><p>Collector value is user-entered and remains separate from bullion melt value.</p></div><div class="buffalo-checklist"><div class="collection-check-head"><div><small>COLLECTION CHECKLIST</small><h3>${p.total} tracked issues</h3></div><div><button onclick="exportCollectionRecords()">RECORDS CSV ↓</button><button onclick="exportShoppingList()">SHOPPING LIST ↓</button><button class="${collectionFilter==='all'?'active':''}" onclick="setCollectionFilter('all')">ALL</button><button class="${collectionFilter==='missing'?'active':''}" onclick="setCollectionFilter('missing')">MISSING ONLY</button></div></div>${sections.map(s=>`<h4>${s.heading}</h4><div class="collection-coin-grid">${(s.coins||[]).filter(x=>collectionFilter!=='missing'||!owned[x.id]).map(x=>coin(x)).join('')||'<p class="collection-complete">Section complete.</p>'}</div>`).join('')}${set.varieties?`<h4>ADVANCED VARIETIES <span>Tracked separately from regular-set completion</span></h4><div class="collection-coin-grid advanced">${set.varieties.filter(x=>collectionFilter!=='missing'||!owned[x.id]).map(x=>coin(x,true)).join('')}</div>`:''}</div><div id="coinRecordDrawer"></div>`;
}
function collectionCoin(setId,coinId){const set=collectionSet(setId);return [...flatCollectionCoins(set),...(set?.varieties||[])].find(x=>x.id===coinId)}
function certLookupUrl(service,cert){const value=encodeURIComponent(String(cert||'').trim());if(!value)return '';if(service==='PCGS')return `https://www.pcgs.com/cert/${value}`;if(service==='NGC')return `https://www.ngccoin.com/certlookup/${value}/`;return ''}
function openCoinRecord(setId,coinId){
 const host=document.querySelector('#coinRecordDrawer'),coin=collectionCoin(setId,coinId);if(!host||!coin)return;
 const records=collectionRecords(setId,coinId),owned=Boolean(collectionOwned(setId)[coinId]);
 const rows=records.map((r,i)=>{const lookup=certLookupUrl(r.service,r.cert);return `<article><div><b>${escapeHtml(r.grade||'Ungraded')} ${escapeHtml(r.service||'Raw')}</b><span>${r.cert?`Cert ${escapeHtml(r.cert)}`:'No certification number'}</span></div><div><small>COST</small><strong>${fmt(r.cost||0)}</strong></div><div><small>COLLECTOR VALUE</small><strong>${fmt(r.marketValue||0)}</strong></div>${lookup?`<a href="${lookup}" target="_blank" rel="noopener">VERIFY ↗</a>`:''}<button onclick="removeCoinRecord('${setId}','${coinId}','${r.id}')">×</button></article>`}).join('');
 host.innerHTML=`<div class="coin-record-backdrop" onclick="closeCoinRecord(event)"><section class="coin-record-panel" role="dialog" aria-modal="true" aria-label="Coin record"><header><div><small>COLLECTION RECORD</small><h3>${escapeHtml(coin.name||coin.label)}</h3><p>${escapeHtml(coin.note||coin.years||'Regular issue')}</p></div><button onclick="closeCoinRecord()">×</button></header><div class="coin-owned-toggle"><button class="${owned?'active':''}" onclick="toggleCollectionIssue('${setId}','${coinId}');openCoinRecord('${setId}','${coinId}')">${owned?'✓ OWNED':'MARK AS OWNED'}</button><span>Add every example you own below; duplicates are retained separately.</span></div>${rows?`<div class="coin-record-list">${rows}</div>`:'<div class="coin-record-empty">No detailed examples recorded yet.</div>'}<form onsubmit="saveCoinRecord(event,'${setId}','${coinId}')"><h4>ADD AN EXAMPLE</h4><div class="form-row"><div class="field"><label>HOLDER</label><select id="crService"><option value="Raw">Raw / uncertified</option><option value="PCGS">PCGS</option><option value="NGC">NGC</option><option value="CACG">CACG</option><option value="ANACS">ANACS</option><option value="ICG">ICG</option></select></div><div class="field"><label>GRADE</label><input id="crGrade" maxlength="24" placeholder="MS-63, VF-20, Proof"></div></div><div class="form-row"><div class="field"><label>CERTIFICATION NUMBER</label><input id="crCert" maxlength="48" autocomplete="off" placeholder="Optional"></div><div class="field"><label>PURCHASE DATE</label><input id="crDate" type="date"></div></div><div class="form-row"><div class="field"><label>PURCHASE COST</label><input id="crCost" type="number" min="0" step=".01" placeholder="0.00"></div><div class="field"><label>COLLECTOR / MARKET VALUE</label><input id="crMarket" type="number" min="0" step=".01" placeholder="Separate from melt value"></div></div><div class="field"><label>NOTES</label><textarea id="crNotes" maxlength="500" placeholder="Dealer, provenance, toning, condition, location…"></textarea></div><button class="gold-btn" type="submit">SAVE COIN RECORD</button></form></section></div>`;
 document.body.classList.add('record-open');
}
function closeCoinRecord(event){if(event&&event.target!==event.currentTarget)return;document.querySelector('#coinRecordDrawer').innerHTML='';document.body.classList.remove('record-open')}
function saveCoinRecord(event,setId,coinId){
 event.preventDefault();if(!inventoryEntitled())return;const records=loadJson(SLAB_KEY,[]),service=document.querySelector('#crService').value;
 records.push({id:`cr_${Date.now()}_${Math.random().toString(36).slice(2,7)}`,setId,coinId,service,grade:document.querySelector('#crGrade').value.trim(),cert:document.querySelector('#crCert').value.trim(),purchaseDate:document.querySelector('#crDate').value,cost:Math.max(0,Number(document.querySelector('#crCost').value||0)),marketValue:Math.max(0,Number(document.querySelector('#crMarket').value||0)),notes:document.querySelector('#crNotes').value.trim(),createdAt:new Date().toISOString()});
 saveJson(SLAB_KEY,records);const owned=collectionOwned(setId);if(!owned[coinId])toggleCollectionIssue(setId,coinId);else{drawCollectionDetail();drawCollectionCards()}setTimeout(()=>openCoinRecord(setId,coinId),0);
}
function removeCoinRecord(setId,coinId,recordId){if(!inventoryEntitled())return;saveJson(SLAB_KEY,loadJson(SLAB_KEY,[]).filter(x=>x.id!==recordId));drawCollectionDetail();drawCollectionCards();setTimeout(()=>openCoinRecord(setId,coinId),0)}
function exportShoppingList(){
 const set=collectionSet(activeCollection),owned=collectionOwned(activeCollection);if(!set)return;const rows=[['Collection','Section','Issue','Details','Priority']];
 (set.sections||[]).forEach(s=>(s.coins||[]).filter(x=>!owned[x.id]).forEach(x=>rows.push([set.title,s.heading,x.name||x.label,x.note||x.years||'',/key|semi-key/i.test(x.note||'')?'Key / Semi-key':'Regular'])));
 if(rows.length===1)return;const csv=rows.map(r=>r.map(csvCell).join(',')).join('\n'),url=URL.createObjectURL(new Blob([csv],{type:'text/csv;charset=utf-8'})),a=document.createElement('a');a.href=url;a.download=`BDP-${activeCollection}-shopping-list-${new Date().toISOString().slice(0,10)}.csv`;document.body.appendChild(a);a.click();a.remove();URL.revokeObjectURL(url);
}
function exportCollectionRecords(){
 const set=collectionSet(activeCollection),records=loadJson(SLAB_KEY,[]).filter(x=>x.setId===activeCollection);if(!set||!records.length)return;const coins=[...flatCollectionCoins(set),...(set.varieties||[])],rows=[['Collection','Issue','Holder','Grade','Certification','Purchase Date','Cost','Collector Value','Notes']];records.forEach(r=>{const coin=coins.find(x=>x.id===r.coinId);rows.push([set.title,coin?.name||coin?.label||r.coinId,r.service,r.grade,r.cert,r.purchaseDate,Number(r.cost||0).toFixed(2),Number(r.marketValue||0).toFixed(2),r.notes])});const csv=rows.map(r=>r.map(csvCell).join(',')).join('\n'),url=URL.createObjectURL(new Blob([csv],{type:'text/csv;charset=utf-8'})),a=document.createElement('a');a.href=url;a.download=`BDP-${activeCollection}-collection-records-${new Date().toISOString().slice(0,10)}.csv`;document.body.appendChild(a);a.click();a.remove();URL.revokeObjectURL(url);
}
function closeCollection(){document.querySelector('#collectionDetail').hidden=true;document.querySelector('#collectionLibrary').hidden=false;document.querySelector('#collectionLibrary').scrollIntoView({behavior:'smooth',block:'start'})}
function typesetData(){const d=loadJson(TYPESET_KEY,{});return d&&typeof d==='object'?d:{}}
function buffaloOwned(){return typesetData().buffalo?.owned||{}}
function toggleBuffaloIssue(id){
 if(!inventoryEntitled())return;
 const data=typesetData();data.buffalo=data.buffalo||{owned:{}};data.buffalo.owned=data.buffalo.owned||{};
 data.buffalo.owned[id]=!data.buffalo.owned[id];saveJson(TYPESET_KEY,data);drawBuffaloChecklist();drawBuffaloCollectionCard();
}
function openCollection(id){if(!inventoryEntitled()||!collectionSet(id))return;activeCollection=id;collectionFilter='all';document.querySelector('#collectionLibrary').hidden=true;const detail=document.querySelector('#collectionDetail');detail.hidden=false;drawCollectionDetail();detail.scrollIntoView({behavior:'smooth',block:'start'})}
function setCollectionFilter(filter){collectionFilter=filter;drawCollectionDetail()}
function drawBuffaloCollectionCard(){
 const host=document.querySelector('#buffaloCollectionStats');if(!host)return;
 const owned=buffaloOwned(),have=BUFFALO_REGULAR_ISSUES.filter(x=>owned[x.id]).length,total=BUFFALO_REGULAR_ISSUES.length,pct=Math.round(have/total*100);
 const keyIds=['bn_1913_s_type 2','bn_1913_d_type 2','bn_1914_d','bn_1921_s','bn_1924_s','bn_1926_s'];
 host.innerHTML=`<div><strong>${have} <span>/ ${total}</span></strong><small>REGULAR ISSUES OWNED</small></div><div class="collection-progress"><i style="width:${pct}%"></i></div><b>${pct}% COMPLETE</b><span>${keyIds.filter(id=>!owned[id]).length} highlighted key dates missing</span>`;
}
function drawBuffaloChecklist(){
 const host=document.querySelector('#buffaloChecklist');if(!host)return;
 const owned=buffaloOwned(),keyIds=new Set(['bn_1913_s_type 2','bn_1913_d_type 2','bn_1914_d','bn_1921_s','bn_1924_s','bn_1926_s']);
 const renderIssue=(x,advanced=false)=>`<button class="collection-coin ${owned[x.id]?'owned':''} ${keyIds.has(x.id)||advanced?'key':''}" onclick="toggleBuffaloIssue('${x.id}')"><i>${owned[x.id]?'✓':''}</i><span><b>${x.label}</b><small>${advanced?x.note:(keyIds.has(x.id)?'KEY / SEMI-KEY':'REGULAR ISSUE')}</small></span></button>`;
 const regular=BUFFALO_REGULAR_ISSUES.filter(x=>collectionFilter!=='missing'||!owned[x.id]);
 const varieties=BUFFALO_VARIETIES.filter(x=>collectionFilter!=='missing'||!owned[x.id]);
 host.innerHTML=`<div class="collection-check-head"><div><small>COMPLETE DATE &amp; MINT SET</small><h3>1913–1938 · ${BUFFALO_REGULAR_ISSUES.length} regular issues</h3></div><div><button class="${collectionFilter==='all'?'active':''}" onclick="setCollectionFilter('all')">ALL</button><button class="${collectionFilter==='missing'?'active':''}" onclick="setCollectionFilter('missing')">MISSING ONLY</button></div></div><h4>REGULAR ISSUES</h4><div class="collection-coin-grid">${regular.map(x=>renderIssue(x)).join('')||'<p class="collection-complete">Regular set complete.</p>'}</div><h4>ADVANCED VARIETIES <span>Tracked separately from regular-set completion</span></h4><div class="collection-coin-grid advanced">${varieties.map(x=>renderIssue(x,true)).join('')||'<p class="collection-complete">Advanced varieties complete.</p>'}</div>`;
}
function prefillInventory(name){
 if(!inventoryEntitled())return;
 const el=document.querySelector('#invName');if(!el)return;
 el.value=name;document.querySelector('#inventoryAdd')?.scrollIntoView({behavior:'smooth',block:'start'});setTimeout(()=>{el.focus();el.select()},350);
}
function addInventory(){
 if(!inventoryEntitled())return;
 const nameEl=document.querySelector('#invName'),metalEl=document.querySelector('#invMetal'),qtyEl=document.querySelector('#invQty'),weightEl=document.querySelector('#invWeight'),purityEl=document.querySelector('#invPurity'),costEl=document.querySelector('#invCost');
 if(!nameEl||!metalEl||!qtyEl||!weightEl||!purityEl||!costEl)return;
 const item={name:(nameEl.value||'').trim()||'Unnamed item',metal:metalEl.value,qty:Math.max(0,Number(qtyEl.value||0)),weight:Math.max(0,Number(weightEl.value||0)),purity:Math.max(0,Math.min(100,Number(purityEl.value||100))),cost:Math.max(0,Number(costEl.value||0))};
 const inv=loadJson(INV_KEY,[]);inv.push(item);saveJson(INV_KEY,inv);renderInventory();
}
function removeInventory(i){if(!inventoryEntitled())return;const inv=loadJson(INV_KEY,[]);inv.splice(i,1);saveJson(INV_KEY,inv);renderInventory()}
function metalName(sym){return {XAU:'Gold',XAG:'Silver',XPT:'Platinum',XPD:'Palladium',XCU:'Copper',RATIO:'Gold/Silver Ratio'}[sym]||sym}
function escapeHtml(s){return String(s).replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#039;'}[m]))}

function renderAlerts(){
 const alerts=loadJson(ALERT_KEY,[]);
 page.innerHTML=`<section class="hero alerts-hero" style="--hero:url('/bdp-mountain-bullion-banner-v328.png')"><h1>PRICE ALERTS</h1><p>Create simple local price triggers and see exactly how far the market is from your target.</p></section>
 <div class="page"><div class="sync-row"><span>ALERT STORAGE</span><span data-sync-badge>${syncBadge()}</span></div><div class="grid two">
  <section class="card intel-card"><div class="card-head">CREATE ALERT</div><div class="card-body">
   <img class="card-bg" src="/img/newlook/card-intel.png" alt="">
   <div class="trend-overlay">
   <div class="form-row"><div class="field"><label>METAL</label><select id="aMetal" onchange="syncAlertTarget()"><option value="XAU">Gold</option><option value="XAG">Silver</option><option value="XPT">Platinum</option><option value="XPD">Palladium</option><option value="RATIO">Gold / Silver Ratio</option></select></div><div class="field"><label>TRIGGER</label><select id="aDirection"><option value="above">Price rises above</option><option value="below">Price falls below</option></select></div></div>
   <div class="field"><label id="aTargetLabel">TARGET PRICE</label><input id="aTarget" type="number" step=".01" value="${prices.XAU.toFixed(2)}"></div>
   <div class="alert-presets"><small>QUICK TARGETS FROM CURRENT PRICE</small><div><button onclick="applyAlertPreset(-10)">−10%</button><button onclick="applyAlertPreset(-5)">−5%</button><button onclick="applyAlertPreset(5)">+5%</button><button onclick="applyAlertPreset(10)">+10%</button></div></div>
   <div id="alertFormMsg" class="alert-form-msg"></div>
   <button class="gold-btn" onclick="addAlert()">SAVE ALERT</button>
   <p class="local-note">Signed-in alert definitions sync to BDP cloud storage. Trigger evaluation is shown in-app; push/email delivery is not claimed here.</p>
   </div>
  </div></section>
  <section class="card intel-card"><div class="card-head">ALERT OVERVIEW</div><div class="card-body">
   <img class="card-bg" src="/img/newlook/card-trend.png" alt="">
   <div class="trend-overlay"><div class="alert-kpis"><div><small>TOTAL</small><strong>${alerts.length}</strong></div><div><small>TRIGGERED</small><strong class="${alerts.some(alertTriggered)?'down':'up'}">${alerts.filter(alertTriggered).length}</strong></div><div><small>WATCHING</small><strong>${alerts.filter(a=>!alertTriggered(a)).length}</strong></div></div>${chartSVG()}</div>
  </div></section>
 </div>
 <section class="card intel-card" style="margin-top:12px"><div class="card-head">ACTIVE ALERTS</div><div class="card-body">
  <img class="card-bg" src="/img/newlook/card-gold.png" alt="">
  <div class="trend-overlay">${alerts.length?`<div class="alerts-grid">${alerts.map((a,i)=>alertCard(a,i)).join('')}</div>`:`<div class="empty-state">No alerts configured yet.</div>`}</div>
 </div></section>
 </div>`;
}
function syncAlertTarget(){
 const metalEl=document.querySelector('#aMetal'),targetEl=document.querySelector('#aTarget');
 if(!metalEl||!targetEl)return;
 const metal=metalEl.value;
 const spot=metalSpot(metal)||0;
 targetEl.value=spot.toFixed(2);
 const label=document.querySelector('#aTargetLabel');
 if(label)label.textContent=metal==='RATIO'?'TARGET RATIO':'TARGET PRICE';
 const msg=document.querySelector('#alertFormMsg');
 if(msg){msg.textContent='';msg.classList.remove('error')}
}
function applyAlertPreset(pct){
 const spot=metalSpot(document.querySelector('#aMetal')?.value||'XAU');
 const target=spot*(1+Number(pct||0)/100);
 const dir=document.querySelector('#aDirection');
 const targetEl=document.querySelector('#aTarget');
 if(dir)dir.value=pct>=0?'above':'below';
 if(targetEl)targetEl.value=target.toFixed(2);
 const msg=document.querySelector('#alertFormMsg');
 if(msg){msg.classList.remove('error');msg.textContent=`Target set ${pct>=0?'+':''}${pct}% from current ${alertValueFmt(document.querySelector('#aMetal')?.value||'XAU',spot)}.`}
}
function addAlert(){
 const metalEl=document.querySelector('#aMetal'),directionEl=document.querySelector('#aDirection'),targetEl=document.querySelector('#aTarget');
 if(!metalEl||!directionEl||!targetEl)return;
 const alert={metal:metalEl.value,direction:directionEl.value,target:Math.max(0,Number(targetEl.value||0)),created:Date.now()};
 const alerts=loadJson(ALERT_KEY,[]);
 const duplicate=alerts.some(x=>x.metal===alert.metal&&x.direction===alert.direction&&Math.abs(Number(x.target)-alert.target)<.005);
 if(duplicate){
  const msg=document.querySelector('#alertFormMsg');
  if(msg){msg.textContent='That alert already exists.';msg.classList.add('error')}
  return;
 }
 alerts.push(alert);
 saveJson(ALERT_KEY,alerts);
 renderAlerts();
}
function removeAlert(i){const alerts=loadJson(ALERT_KEY,[]);alerts.splice(i,1);saveJson(ALERT_KEY,alerts);renderAlerts()}
function alertCard(a,i){
 const current=metalSpot(a.metal),target=Number(a.target||0),hit=alertTriggered(a),distance=target?Math.abs((current-target)/target*100):0;
 return `<article class="alert-card ${hit?'triggered':''}"><div><small>${metalName(a.metal).toUpperCase()}</small><h3>${a.direction==='above'?'ABOVE':'BELOW'} ${alertValueFmt(a.metal,target)}</h3><p>Current ${alertValueFmt(a.metal,current)} · ${distance.toFixed(2)}% from target</p></div><div class="alert-state"><strong class="${hit?'down':'up'}">${hit?'TRIGGERED':'WATCHING'}</strong><button onclick="removeAlert(${i})">×</button></div></article>`;
}

function renderAccount(){
 const inv=inventorySummary(),alerts=activeAlertSummary();
 page.innerHTML=`<section class="hero account-hero" style="--hero:url('/bdp-mountain-bullion-banner-v328.png')"><h1>ACCOUNT</h1><p>Profile, preferences and BDP Pro access in the same premium workspace.</p></section>
 <div class="page">
  <div class="grid three">
   <section class="card intel-card"><div class="card-head">PROFILE <span data-sync-badge>${syncBadge()}</span></div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-intel.png" alt="">
    <div class="trend-overlay">${currentUser?`<div class="profile-live"><small>SIGNED IN</small><strong>${escapeHtml(currentUser.email||'Account')}</strong><span>Plan: ${escapeHtml(String(currentUser.plan||'free').toUpperCase())}</span></div>`:`<p class="module-copy">Sign in to use the existing secure account system and cloud synchronization.</p>`}<div class="account-buttons" style="margin-top:12px"><a href="/login">LOGIN / SECURITY</a><a href="/pricing">PRICING</a></div></div>
   </div></section>
   <section class="card intel-card pro-pricing-card"><div class="card-head">BDP PRO</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-gold.png" alt="">
    <div class="trend-overlay"><small>CURRENT PLANS &amp; PRICING</small><div class="pro-price">BDP PRO</div><div class="pro-year">See the live pricing page for current options.</div><ul><li>Advanced dealer workflow</li><li>Inventory workspace</li><li>Price alerts</li><li>Saved preferences</li></ul><a href="/pricing">VIEW CURRENT PRICING ↗</a><p class="billing-note">The pricing page is the source of truth for current subscription offers.</p></div>
   </div></section>
   <section class="card intel-card"><div class="card-head">YOUR BDP DATA</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-portfolio.png" alt="">
    <div class="trend-overlay"><div class="account-stats"><div><small>INVENTORY ITEMS</small><strong>${inv.count}</strong></div><div><small>LOCAL ALERTS</small><strong>${alerts.count}</strong></div><div><small>PORTFOLIO VALUE</small><strong>${fmt(inv.current)}</strong></div></div></div>
   </div></section>
  </div>
  <div class="grid two" style="margin-top:12px">
   <section class="card intel-card"><div class="card-head">PREFERENCES</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-quickactions.png" alt="">
    <div class="trend-overlay"><div class="form-row"><div class="field"><label>DEFAULT METAL</label><select id="prefMetal" onchange="savePref()"><option value="XAU">Gold</option><option value="XAG">Silver</option><option value="XPT">Platinum</option><option value="XPD">Palladium</option></select></div><div class="field"><label>DEFAULT PAYOUT %</label><input id="prefPayout" type="number" value="${localStorage.getItem('bdp-v3-pref-payout')||80}" oninput="savePref()"></div></div><p class="local-note">Preferences are currently stored locally; inventory and alert definitions can use BDP cloud sync when signed in.</p></div>
   </div></section>
   <section class="card intel-card"><div class="card-head">SECURITY & BILLING</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-dealerboard.png" alt="">
    <div class="trend-overlay"><p class="module-copy">Authentication and subscription management continue to use BDP's existing secure account pages until the final production integration.</p><div class="account-buttons"><a href="/login">LOGIN / SECURITY</a><a href="/pricing">PRICING</a><a href="/register">CREATE ACCOUNT</a></div></div>
   </div></section>
  </div>
 </div>`;
 const pm=localStorage.getItem('bdp-v3-pref-metal')||'XAU';const prefMetalEl=document.querySelector('#prefMetal');if(prefMetalEl)prefMetalEl.value=pm;
}
function savePref(){
 const metalEl=document.querySelector('#prefMetal'),payoutEl=document.querySelector('#prefPayout');
 if(!metalEl||!payoutEl)return;
 localStorage.setItem('bdp-v3-pref-metal',metalEl.value);
 localStorage.setItem('bdp-v3-pref-payout',String(payoutEl.value||80));
}


async function loadGoldbackApi(){
 try{
  const r=await fetch('/api/goldback-rate');
  const d=await r.json();
  if(r.ok&&d&&Array.isArray(d.rates)){goldbackApi=d}
 }catch(e){}
 if((location.hash.replace('#','')||'dashboard')==='goldbacks')renderGoldbacks();
}
async function loadLiveNews(){
 try{
  const r=await fetch('/api/news');
  const d=await r.json();
  liveNewsItems=Array.isArray(d)?d.filter(x=>x&&x.title&&x.link).slice(0,12):[];
 }catch(e){liveNewsItems=[]}
 if((location.hash.replace('#','')||'dashboard')==='news')renderNews();
}
function safeExternalUrl(u){
 try{const x=new URL(u,location.origin);return /^https?:$/.test(x.protocol)?x.href:'#'}catch(e){return '#'}
}
function newsAge(date){
 const t=Date.parse(date||'');if(!Number.isFinite(t))return 'RECENT';
 const mins=Math.max(0,Math.round((Date.now()-t)/60000));
 if(mins<60)return `${mins} MIN AGO`;
 const hrs=Math.round(mins/60);if(hrs<48)return `${hrs} HR${hrs===1?'':'S'} AGO`;
 return `${Math.round(hrs/24)} DAYS AGO`;
}
function drawLiveNews(){
 const host=document.querySelector('#liveNewsGrid');
 if(!host)return;
 host.innerHTML=liveNewsItems.length?liveNewsItems.map(x=>`<a class="live-news-card" href="${safeExternalUrl(x.link)}" target="_blank" rel="noopener"><small>${newsAge(x.date)}</small><h3>${escapeHtml(x.title)}</h3><span>OPEN ORIGINAL SOURCE ↗</span></a>`).join(''):`<div class="empty-state">Live feed is unavailable right now. Use the trusted source cards below.</div>`;
}
const NEWS_SOURCES=[
 {name:'KITCO',desc:'Metals markets, pricing context and precious-metals coverage.',url:'https://www.kitco.com/',art:'card-market.png',tag:'MARKETS'},
 {name:'APMEX',desc:'Bullion education, product-market context and metals information.',url:'https://www.apmex.com/',art:'card-gold.png',tag:'BULLION'},
 {name:'NGC',desc:'Coin collecting, grading and numismatic reference.',url:'https://www.ngccoin.com/',art:'coins-hero.png',tag:'COINS'},
 {name:'SD BULLION',desc:'Bullion-market commentary and precious-metals education.',url:'https://sdbullion.com/',art:'card-silver.png',tag:'BULLION'},
 {name:'GOLDBACK',desc:'Goldback exchange-rate and product reference.',url:'https://www.goldback.com/',art:'card-goldbacks.png',tag:'GOLDBACKS'},
 {name:'U.S. MINT',desc:'Official coin specifications, programs and product information.',url:'https://www.usmint.gov/',art:'card-coins.png',tag:'COINS'},
 {name:'COINFLATION',desc:'U.S. coin melt values and metal-content reference.',url:'https://www.coinflation.com/',art:'card-silver.png',tag:'COINS'},
 {name:'LBMA',desc:'Global precious-metals market standards and reference material.',url:'https://www.lbma.org.uk/',art:'card-market.png',tag:'MARKETS'},
 {name:'CME GROUP',desc:'Metals futures specifications, calendars and market education.',url:'https://www.cmegroup.com/markets/metals.html',art:'mkt-gold.png',tag:'MARKETS'},
 {name:'NUMISTA',desc:'World coin catalog, specifications and collection reference.',url:'https://en.numista.com/',art:'coins-hero.png',tag:'COINS'}
];
const RESOURCE_GROUPS=[
 {title:'PRECIOUS METALS BASICS',desc:'Live metal values, purity math and practical melt-value tools.',icon:'i-bars',items:[['Gold Center','gold'],['Silver Center','silver'],['Live Markets','markets'],['Calculator Center','calculators']]},
 {title:'COINS & GOLDBACKS',desc:'Identify issues, compare intrinsic value and reach trusted attribution sources.',icon:'i-coin',items:[['Coin Center','coins'],['Goldback Center','goldbacks'],['Numismatic Sources','coins'],['Goldback Reference','goldbacks']]},
 {title:'DEALER REFERENCE',desc:'Move from market price to a documented buy, sell or inventory decision.',icon:'i-tools',items:[['Dealer Tools','dealer'],['Inventory','inventory'],['Price Alerts','alerts'],['Calculator Center','calculators']]},
 {title:'MARKET REFERENCE',desc:'Follow ratios, futures context, market sessions and specialist reporting.',icon:'i-chart',items:[['Market Ratios','markets'],['Dealer / Trading Tools','dealer'],['Live Calculator','calculators'],['News Sources','news']]}
];

function renderNews(){
 page.innerHTML=`<section class="hero news-hero" style="--hero:url('/bdp-mountain-bullion-banner-v328.png')"><h1>MARKET NEWS</h1><p>A clean precious-metals news gateway without pretending unverified headlines are live BDP data.</p></section>
 <div class="news-filters"><button class="active" onclick="filterNews('ALL',this)">ALL</button><button onclick="filterNews('MARKETS',this)">MARKETS</button><button onclick="filterNews('BULLION',this)">BULLION</button><button onclick="filterNews('COINS',this)">COINS</button><button onclick="filterNews('GOLDBACKS',this)">GOLDBACKS</button></div>
 <div class="page">
  <section class="news-lead">
   <div><small>BDP NEWS CENTER</small><h2>Know what is moving the metals market.</h2><p>Use trusted specialist sources, then jump back into BDP to price the deal.</p></div>
   <button onclick="go('markets')">OPEN LIVE MARKETS ↗</button>
  </section>
  <div class="section-line"><span>LIVE FEED</span><small>FROM BDP /API/NEWS</small></div>
  <div id="liveNewsGrid" class="live-news-grid"></div>
  <div class="section-line"><span>TRUSTED SPECIALIST SOURCES</span><small>OPENS AT SOURCE</small></div>
  <div id="newsSourceGrid" class="news-source-grid"></div>
  <div class="grid three" style="margin-top:12px">
   <section class="card intel-card"><div class="card-head">MARKET TOPICS</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-market.png" alt="">
    <div class="trend-overlay"><div class="topic-pills"><button onclick="go('markets')">Gold Spot</button><button onclick="go('markets')">Silver Spot</button><button onclick="go('markets')">G/S Ratio</button><button onclick="go('markets')">Futures</button><button onclick="go('markets')">Macro</button></div></div>
   </div></section>
   <section class="card intel-card"><div class="card-head">FROM NEWS TO ACTION</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-trend.png" alt="">
    <div class="trend-overlay"><p class="module-copy">After reading the market, move directly into the tool you need.</p><div class="dash-actions"><button onclick="go('gold')">${icon('i-bars')}<span>Gold Center</span></button><button onclick="go('silver')">${icon('i-coins')}<span>Silver Center</span></button><button onclick="go('dealer')">${icon('i-tools')}<span>Dealer Tools</span></button><button onclick="go('alerts')">${icon('i-bell')}<span>Set Alert</span></button></div></div>
   </div></section>
   <section class="card intel-card"><div class="card-head">SOURCE STANDARD</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-intel.png" alt="">
    <div class="trend-overlay"><p class="module-copy">BDP only labels information as live when it comes from a connected data endpoint. External news sources are clearly identified and opened at the publisher.</p><button class="module-open" onclick="go('resources')">VIEW RESOURCE CENTER ↗</button></div>
   </div></section>
  </div>
 </div>`;
 drawLiveNews();drawNewsSources('ALL');
}
function drawNewsSources(filter='ALL'){
 const host=document.querySelector('#newsSourceGrid');
 if(!host)return;
 const items=NEWS_SOURCES.filter(x=>filter==='ALL'||x.tag===filter);
 host.innerHTML=items.map(x=>`<a class="news-source-card" href="${x.url}" target="_blank" rel="noopener" style="--news-art:url('/img/newlook/${x.art}')"><div><small>${x.tag}</small><h3>${x.name}</h3><p>${x.desc}</p><span>OPEN SOURCE ↗</span></div></a>`).join('');
}
function filterNews(filter,btn){
 document.querySelectorAll('.subnav button').forEach(x=>x.classList.remove('active'));
 btn.classList.add('active');drawNewsSources(filter);
}

function renderResources(){
 page.innerHTML=`<section class="hero resources-hero" style="--hero:url('/bdp-mountain-bullion-banner-v328.png')"><h1>RESOURCE CENTER</h1><p>BDP tools, educational pathways and trusted specialist references organized visually instead of buried in link lists.</p></section>
 <div class="page">
  <section class="resource-intro"><small>LEARN · CHECK · CALCULATE · ACT</small><h2>Everything should lead to a useful next step.</h2><p>Use BDP Centers for calculations and working values; use specialist external sources for deeper market, coin and Goldback reference.</p></section>
  <div class="resource-groups">${RESOURCE_GROUPS.map(g=>`<section class="resource-group"><div class="resource-group-head">${icon(g.icon)}<h3>${g.title}</h3></div><p>${g.desc}</p><div class="resource-links">${g.items.map(i=>`<button onclick="go('${i[1]}')">${i[0]}<span>→</span></button>`).join('')}</div></section>`).join('')}</div>
  <div class="section-line"><span>TRUSTED EXTERNAL REFERENCES</span><small>OPENS AT SOURCE</small></div>
  <div class="trusted-grid">
   ${NEWS_SOURCES.map(x=>`<a href="${x.url}" target="_blank" rel="noopener"><img src="/img/newlook/${x.art}" alt=""><div><small>${x.tag}</small><b>${x.name}</b><span>${x.desc}</span></div></a>`).join('')}
  </div>
  <div class="grid one" style="margin-top:12px">
   <section class="card intel-card"><div class="card-head">BUILD A RESEARCH WORKFLOW</div><div class="card-body">
    <img class="card-bg" src="/img/newlook/card-dealerboard.png" alt="">
    <div class="trend-overlay"><div class="resource-workflow"><button onclick="go('markets')"><b>1</b><span>CHECK LIVE MARKET</span></button><button onclick="go('calculators')"><b>2</b><span>CALCULATE METAL VALUE</span></button><button onclick="go('coins')"><b>3</b><span>RESEARCH THE COIN</span></button><button onclick="go('inventory')"><b>4</b><span>SAVE THE HOLDING</span></button></div></div>
   </div></section>
  </div>
 </div>`;
}
const pageMeta={
 dashboard:{title:"DASHBOARD",sub:"Your precious-metals command center",hero:"card-market.png",mods:[
 ["MARKET SNAPSHOT","Live Gold, Silver, Platinum and Palladium pricing with movement at a glance.","chart"],
 ["QUICK ACTIONS","Price a gold deal · Price a silver deal · Calculate melt · View Goldbacks","actions"],
 ["DEALER OPPORTUNITY","Instant 5% / 10% under and over spot working benchmarks.","bench"],
 ["MY MARKET","Gold/Silver ratio, session status, daily movers and 24-hour direction.","chart"],
 ["MARKET NEWS","A compact precious-metals news feed designed for fast scanning.","news"],
 ["PORTFOLIO PREVIEW","Inventory value, basis and unrealized profit for BDP Pro.","pro"]]},
 markets:{title:"LIVE MARKETS",sub:"Real-time precious-metals command center",hero:"fx-hero.png",mods:[
 ["INTERACTIVE PRICE CHART","Gold · Silver · Platinum · Palladium · Copper","chart"],
 ["MARKET STATUS","New York · London · Shanghai · Tokyo · COMEX","status"],
 ["KEY RATIOS","Gold/Silver · Gold/Platinum · Platinum/Palladium","bench"],
 ["SESSION INTELLIGENCE","Open · High · Low · Previous Close · Daily Range","stats"],
 ["FUTURES","Fast futures reference and market-session context.","chart"],
 ["MARKET NEWS","Latest macro and metals headlines.","news"]]},
 silver:{title:"SILVER CENTER",sub:"Spot, constitutional silver, bullion, rolls and dealer calculations",hero:"card-silver.png",mods:[
 ["SILVER SPOT","Live price, daily movement and 24-hour chart.","chart"],
 ["CONSTITUTIONAL SILVER","Dimes · Quarters · Halves with melt and dealer benchmarks.","table"],
 ["QUICK SILVER DEAL","Face value or ounces → melt, buy target, sell target and margin.","calc"],
 ["ROLL VALUES","Half-dollar · Quarter · Dime roll values.","table"],
 ["POPULAR SILVER BULLION","Silver Eagle · Maple · Britannia · rounds · bars.","coins"],
 ["SILVER TOOLS","Melt · Rolls · Premium · Dealer Spread · Historical Charts.","actions"]]},
 coins:{title:"COIN CENTER",sub:"Bullion and numismatic research in one visual workspace",hero:"coins-hero.png",mods:[
 ["COIN SEARCH","Search denomination, year, mint mark and type.","search"],
 ["POPULAR CATEGORIES","Morgan · Peace · Walking Liberty · Mercury · Lincoln · Gold Eagles.","coins"],
 ["MELT VS NUMISMATIC","See intrinsic metal value beside collector-value reference.","bench"],
 ["KEY DATES","Fast sortable key-date reference.","table"],
 ["GRADING REFERENCE","Circulated · AU · Mint State · Proof reference.","coins"],
 ["COIN TOOLS","Melt · Key Dates · Dealer Spread · Roll Values · Grading.","actions"]]},
 goldbacks:{title:"GOLDBACK CENTER",sub:"Rates, denominations, state series and transaction tools",hero:"card-goldbacks.png",mods:[
 ["WORKING RATE","Keep official exchange-rate data clearly separate from intrinsic melt.","stats"],
 ["DENOMINATIONS","1/4 · 1/2 · 1 · 2 · 5 · 10 · 25 · 50 · 100 where supported.","notes"],
 ["STATE / SERIES","Visual selector for supported Goldback issues.","actions"],
 ["TRANSACTION CONVERTER","USD ↔ Goldback working transaction calculator.","calc"],
 ["DEALER LINKS","Graphic retailer tiles instead of a long text-link list.","notes"],
 ["GOLDBACK EDUCATION","Gold content, exchange value and intrinsic value explained clearly.","news"]]},
 calculators:{title:"CALCULATOR CENTER",sub:"Every BDP calculator in one professional workspace",hero:"card-gold.png",mods:[
 ["PRECIOUS METALS","Gold Karat · Silver Melt · Platinum · Palladium · Copper.","calc"],
 ["DEALER PRICING","Buy Under Spot · Sell Over Spot · Spread · Margin · Premium %.","bench"],
 ["COINS","Constitutional Silver · Rolls · Gold Coin · Silver Coin Melt.","coins"],
 ["CONVERSIONS","Troy oz · gram · dwt · grain · kilogram.","calc"],
 ["ACTIVE CALCULATOR","Selected calculator opens here without leaving the workspace.","calc"],
 ["SAVED DEFAULTS","Store preferred payout and dealer percentages.","pro"]]},
 dealer:{title:"DEALER TOOLS",sub:"Quote, spread, scrap and profit tools built for the counter",hero:"card-dealer.png",mods:[
 ["DEAL SHEET","Item · quantity · purity · spot · purchase · target sale → profit.","calc"],
 ["QUICK BENCHMARKS","Gold and Silver at 10% under, 5% under, spot, 5% over and 10% over.","bench"],
 ["COMPARE DEALERS","Buy price · sell price · spread · last checked.","table"],
 ["SCRAP BUYER","Weight · karat · payout · refinery margin · customer offer.","calc"],
 ["TRADING / PURCHASE SHEET","Clean working sheet designed for printing or export.","table"],
 ["DEALER REFERENCE","Weights · fineness · coin silver content · market hours.","news"]]},
 inventory:{title:"INVENTORY",sub:"Track holdings, cost basis, current value and profit",hero:"card-coins.png",mods:[
 ["PORTFOLIO SUMMARY","Units · total cost · melt value · estimated retail · P/L.","stats"],
 ["HOLDINGS TABLE","Item · category · qty · weight · purity · basis · current value.","table"],
 ["ADD ITEM","Fast entry for Gold · Silver · Coins · Goldbacks · Other.","calc"],
 ["FILTERS","Metal · category · date · profitable · underwater.","actions"],
 ["PROFIT / LOSS","Visual unrealized performance summary.","chart"],
 ["EXPORT","CSV and printable inventory report.","pro"]]},
 alerts:{title:"PRICE ALERTS",sub:"Actionable metal and ratio alerts without notification clutter",hero:"card-market.png",mods:[
 ["ALERT BUILDER","Metal · above/below · dollar price · % move · ratio threshold.","calc"],
 ["ACTIVE ALERTS","Trigger · current value · distance · enabled / paused.","table"],
 ["DISTANCE TO TRIGGER","Visual progress toward your configured thresholds.","chart"],
 ["ALERT HISTORY","Recently triggered alerts.","table"],
 ["SUGGESTED ALERTS","Useful preset ideas for Gold, Silver and G/S ratio.","actions"],
 ["NOTIFICATIONS","Manage BDP Pro alert preferences.","pro"]]},
 news:{title:"MARKET NEWS",sub:"Curated precious-metals information inside BDP",hero:"fx-hero.png",mods:[
 ["LEAD STORY","Large featured market story with source and timestamp.","news"],
 ["LATEST NEWS","Fast-scanning two-column metals headlines.","news"],
 ["CATEGORY FILTERS","Gold · Silver · Markets · Futures · Macro · Coins.","actions"],
 ["SOURCE / TIME","Clear source attribution and freshness.","table"],
 ["MARKET IMPACT","Optional BDP interpretation clearly labeled as analysis.","chart"],
 ["SAVED STORIES","Keep important references in one place.","pro"]]},
 resources:{title:"RESOURCE CENTER",sub:"Education, dealer reference and trusted links",hero:"card-coins.png",mods:[
 ["BEGINNER GUIDES","Buying Gold · Buying Silver · Spot · Premiums · Bullion vs Numismatic.","news"],
 ["DEALER REFERENCE","Weights · purity · constitutional silver · coin specs.","table"],
 ["MARKET EDUCATION","G/S Ratio · COMEX · LBMA · market hours · futures basics.","chart"],
 ["TRUSTED LINKS","Mints · grading services · exchanges · market sources.","actions"],
 ["COIN REFERENCES","Specifications, grading and collector resources.","coins"],
 ["GOLDBACK GUIDES","Gold content, series and transaction education.","notes"]]},
 account:{title:"ACCOUNT",sub:"Profile, subscription, preferences and data",hero:"card-gold.png",mods:[
 ["PROFILE","Name · email · password.","calc"],
 ["SUBSCRIPTION","Free / Pro · current plans and pricing are shown on the pricing page.","pro"],
 ["PREFERENCES","Default metal · units · calculator percentages.","actions"],
 ["DATA","Inventory export · favorites · saved settings.","table"],
 ["SECURITY","Password and session controls where supported.","status"],
 ["SUPPORT","BDP account and subscription help.","news"]]}
};
function moduleVisual(type){
 if(type==="chart") return chartSVG();
 if(type==="table") return `<table><tbody><tr><td>PRIMARY VALUE</td><td>${fmt(prices.XAU)}</td></tr><tr><td>SECONDARY</td><td>${fmt(prices.XAG)}</td></tr><tr><td>WORKING SPREAD</td><td class="up">+5.00%</td></tr></tbody></table>`;
 if(type==="bench") return `<div class="calc-result"><div><small>5% UNDER</small><strong>${fmt(prices.XAU*.95)}</strong></div><div><small>SPOT</small><strong>${fmt(prices.XAU)}</strong></div><div><small>5% OVER</small><strong>${fmt(prices.XAU*1.05)}</strong></div></div>`;
 if(type==="calc") return `<div class="form-row"><div class="field"><label>VALUE / WEIGHT</label><input placeholder="Enter value"></div><div class="field"><label>TYPE / UNIT</label><select><option>Select</option></select></div></div><button class="gold-btn">OPEN CALCULATOR</button>`;
 if(type==="coins") return `<div class="tile-row">${["gold-coin-eagle.png","gold-coin-buffalo.png","gold-coin-krugerrand.png"].map((x,i)=>`<div class="image-tile"><img src="/img/newlook/${x}"><b>${["EAGLE","BUFFALO","KRUGERRAND"][i]}</b></div>`).join("")}</div>`;
 if(type==="notes") return `<div class="tile-row">${[1,5,10].map(n=>`<div class="image-tile"><img src="/img/newlook/card-goldbacks.png"><b>${n} GOLDBACK</b></div>`).join("")}</div>`;
 if(type==="stats") return `<div class="statbar"><div><small>GOLD</small><strong>${fmt(prices.XAU)}</strong></div><div><small>SILVER</small><strong>${fmt(prices.XAG)}</strong></div><div><small>G/S</small><strong>${(prices.XAU/prices.XAG).toFixed(2)}</strong></div><div><small>STATUS</small><strong class="up">LIVE</strong></div></div>`;
 if(type==="actions") return `<div class="tool-grid">${[["i-calc","Quick Tool"],["i-chart","View Data"],["i-star","Save / Watch"]].map(t=>`<div class="tool">${icon(t[0])}<span>${t[1]}</span></div>`).join("")}</div>`;
 if(type==="pro") return `<div style="padding:14px;border:1px solid rgba(219,164,42,.35);border-radius:7px;background:linear-gradient(135deg,rgba(219,164,42,.12),transparent)"><b style="color:var(--gold2);font:700 22px Rajdhani">◇ BDP PRO</b><p style="color:#aaa;font-size:12px">Premium workflow module.</p></div>`;
 return `<div class="fake"></div>`;
}
function renderGeneric(p){ location.hash='dashboard'; }
menuBtn.onclick=()=>{
 const open=sidebar.classList.toggle('open');
 menuBtn.setAttribute('aria-expanded',String(open));
 menuBtn.setAttribute('aria-label',open?'Close navigation':'Open navigation');
};
document.querySelector('.brand')?.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();go('dashboard')}});
document.addEventListener('keydown',e=>{if(e.key==='Home'&&!/INPUT|SELECT|TEXTAREA/.test(document.activeElement?.tagName||'')){go('dashboard')}});
buildNav();drawMarket();render();loadMarkets();hydrateUserSync();loadLiveNews();loadGoldbackApi();setInterval(loadMarkets,60000);setInterval(loadLiveNews,600000);setInterval(loadGoldbackApi,300000);
