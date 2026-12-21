/* Dodo · app */
{
const E = window.DodoEngine;
const $ = i => document.getElementById(i);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const pad = n => String(n).padStart(2, '0');
const ymd = d => d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
const today = () => ymd(new Date());
const pd = s => { const [a, b, c] = s.split('-').map(Number); return new Date(a, b - 1, c); };
const r2 = x => Math.round(x * 100) / 100;
const fmt = n => 'S/ ' + (+n || 0).toLocaleString('es-PE', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const fmt0 = n => 'S/ ' + Math.round(+n || 0).toLocaleString('es-PE');
const pct = x => x == null || !isFinite(x) ? '—' : Math.round(x * 100) + '%';
const num = v => { let s = String(v ?? '').replace(/S\/|\s/gi, ''); if (/,\d{1,2}$/.test(s) && !/\.\d/.test(s)) s = s.replace(/\./g, '').replace(',', '.'); else s = s.replace(/,/g, ''); const x = parseFloat(s); return isFinite(x) ? r2(x) : NaN; };
const MES = ['Ene', 'Feb', 'Mar', 'Abr', 'May', 'Jun', 'Jul', 'Ago', 'Set', 'Oct', 'Nov', 'Dic'];
const MESL = ['enero', 'febrero', 'marzo', 'abril', 'mayo', 'junio', 'julio', 'agosto', 'setiembre', 'octubre', 'noviembre', 'diciembre'];
const cap = s => s.charAt(0).toUpperCase() + s.slice(1);
const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
const opt = (v, t, sel) => `<option value="${esc(v)}"${sel ? ' selected' : ''}>${esc(t ?? v)}</option>`;
const sem = (p, meta) => p == null ? '' : p >= meta ? '🟢' : p >= 0 ? '🟡' : '🔴';

/* ---------- cifrado e IndexedDB ---------- */
const b64 = buf => { const u = new Uint8Array(buf); let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); };
const ub64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function deriveKey(pin, salt) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 250000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(obj, key, salt) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(obj)));
  return { dodo: 1, salt: b64(salt), iv: b64(iv), ct: b64(ct), at: new Date().toISOString() };
}
async function open(blob, pin) {
  const salt = ub64(blob.salt), key = await deriveKey(pin, salt);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ub64(blob.iv) }, key, ub64(blob.ct));
  return { data: JSON.parse(new TextDecoder().decode(pt)), key, salt };
}
let idb;
function db() { return idb ??= new Promise((ok, ko) => { const r = indexedDB.open('dodo', 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => ok(r.result); r.onerror = () => ko(r.error); }); }
async function kvGet(k) { const d = await db(); return new Promise((ok, ko) => { const r = d.transaction('kv').objectStore('kv').get(k); r.onsuccess = () => ok(r.result); r.onerror = () => ko(r.error); }); }
async function kvSet(k, v) { const d = await db(); return new Promise((ok, ko) => { const t = d.transaction('kv', 'readwrite'); t.objectStore('kv').put(v, k); t.oncomplete = () => ok(); t.onerror = () => ko(t.error); }); }
async function kvDel(k) { const d = await db(); return new Promise(ok => { const t = d.transaction('kv', 'readwrite'); t.objectStore('kv').delete(k); t.oncomplete = () => ok(); }); }

/* ---------- estado ---------- */
const S = { D: null, P: null, key: null, salt: null, movs: [], view: 'hoy', a: 'res', ay: null, am: 0, limit: 250, ft: 'g' };
const yearNow = () => new Date().getFullYear();
function strip(m) { const o = { ...m }; delete o._k; return o; }
function recompute(all = true) {
  S.P = E.prepare(S.D.cfg);
  for (const m of S.D.movs) if (all || !m._k) m._k = E.classify(S.P, m);
  S.D.movs.sort((a, b) => a.f < b.f ? 1 : a.f > b.f ? -1 : (b.ts || 0) - (a.ts || 0) || (a.id < b.id ? 1 : -1));
  S.bal = E.balances(S.P, S.D.movs);
}
let saveT;
function save() {
  clearTimeout(saveT);
  $('hstat').textContent = 'Guardando…';
  saveT = setTimeout(async () => {
    try {
      const data = { ...S.D, movs: S.D.movs.map(strip) };
      await kvSet('vault', await seal(data, S.key, S.salt));
      $('hstat').textContent = 'Guardado ✓';
    } catch (e) { $('hstat').textContent = 'No se pudo guardar'; toast('No se pudo guardar: ' + e.message); }
  }, 250);
}
function changed(all) { recompute(all); save(); render(); }

/* ---------- bloqueo ---------- */
const LB = $('lockbox');
const logo = LB.querySelector('.logo').outerHTML;
function lockScreen(html) { $('lock').style.display = 'flex'; LB.innerHTML = logo + html; ['hdr', 'nav', 'app'].forEach(i => $(i).hidden = true); }
function unlocked() { $('lock').style.display = 'none'; ['hdr', 'nav', 'app'].forEach(i => $(i).hidden = false); route(); }
async function boot() {
  let v = null;
  try { v = await kvGet('vault'); } catch (e) { lockScreen(`<h1>Dodo</h1><p>Este navegador no deja guardar datos (${esc(e.message)}). Abre Dodo desde Safari o desde su ícono.</p>`); return; }
  v ? pinScreen(v) : welcome();
}
function welcome() {
  lockScreen(`<h1>Dodo</h1><p>Tu plata, clara y solo tuya.</p><button class="pri" id="w-rest">Restaurar desde respaldo</button><button id="w-new">Empezar de cero</button><p class="sm">Restaurar = cargar un archivo <b>.dodo</b> (por ejemplo, el inicial con tu historia o tu último respaldo de OneDrive).</p>`);
  $('w-rest').onclick = () => pickFile(restoreFlow);
  $('w-new').onclick = () => newPin(fresh());
}
function fresh() { return { v: 1, movs: [], cfg: { cuentas: [{ n: 'BCP Presupuesto', t: 'Cuenta' }], subs: [], reglas: [], personas: [], deudas: [], plan: null, tope: 685, hormiga: 30, ahorroAnterior: 0, yape: ['YAPE', 'PLIN'], noTarj: [] }, meta: { created: today() } }; }
function pinScreen(vault) {
  lockScreen(`<h1>Dodo</h1><p>Pon tu PIN</p><input id="pin" type="password" inputmode="numeric" pattern="[0-9]*" maxlength="6" autocomplete="off" aria-label="PIN"><div class="msg" id="pmsg"></div><button class="pri" id="pok">Entrar</button><button id="pforgot" style="background:none;border:0;text-decoration:underline">¿Olvidaste tu PIN?</button>`);
  const inp = $('pin'); setTimeout(() => inp.focus(), 50);
  const go = async () => {
    if (inp.value.length < 4) return;
    $('pmsg').textContent = 'Abriendo…';
    try { const o = await open(vault, inp.value); S.D = o.data; S.key = o.key; S.salt = o.salt; recompute(); unlocked(); }
    catch { $('pmsg').textContent = 'PIN incorrecto'; inp.value = ''; inp.focus(); }
  };
  inp.addEventListener('input', () => { if (inp.value.length === 6) go(); });
  $('pok').onclick = go;
  $('pforgot').onclick = () => { $('pmsg').innerHTML = 'Sin el PIN no se pueden abrir los datos. Puedes <button id="preset" style="min-height:32px;padding:2px 8px">borrar y restaurar</button> desde tu último respaldo.'; $('preset').onclick = () => ask('¿Borrar los datos de este iPhone?', 'Luego podrás restaurar desde tu último respaldo de OneDrive. Lo que no esté respaldado se pierde.', 'Sí, borrar', async () => { await kvDel('vault'); welcome(); }); };
}
function newPin(data) {
  lockScreen(`<h1>Crea tu PIN</h1><p>6 números. Con él se cifran tus datos en este iPhone.</p><input id="pin1" type="password" inputmode="numeric" pattern="[0-9]*" maxlength="6" autocomplete="off" aria-label="PIN nuevo"><input id="pin2" type="password" inputmode="numeric" pattern="[0-9]*" maxlength="6" autocomplete="off" aria-label="Repite el PIN" placeholder="Repítelo"><div class="msg" id="pmsg"></div><button class="pri" id="pok">Guardar PIN</button>`);
  $('pin1').focus();
  $('pok').onclick = async () => {
    const a = $('pin1').value, b = $('pin2').value;
    if (!/^\d{6}$/.test(a)) return $('pmsg').textContent = 'Usa 6 números';
    if (a !== b) return $('pmsg').textContent = 'No coinciden';
    $('pmsg').textContent = 'Cifrando…';
    S.salt = crypto.getRandomValues(new Uint8Array(16)); S.key = await deriveKey(a, S.salt);
    S.D = data; S.D.meta ??= {}; recompute();
    await kvSet('vault', await seal({ ...S.D, movs: S.D.movs.map(strip) }, S.key, S.salt));
    unlocked(); toast('Listo. Tus datos están cifrados con tu PIN.');
  };
}
function pickFile(cb) { const f = $('fileIn'); f.value = ''; f.onchange = async () => { const file = f.files[0]; if (!file) return; try { cb(JSON.parse(await file.text())); } catch { toast('Ese archivo no es un respaldo de Dodo'); } }; f.click(); }
function restoreFlow(blob) {
  if (!blob?.dodo) return toast('Ese archivo no es un respaldo de Dodo');
  lockScreen(`<h1>Restaurar</h1><p>Respaldo del ${esc(new Date(blob.at).toLocaleString('es-PE'))}. Pon el PIN o código con que se guardó.</p><input id="pin" type="password" inputmode="numeric" pattern="[0-9]*" maxlength="6" autocomplete="off" aria-label="Código del respaldo"><div class="msg" id="pmsg"></div><button class="pri" id="pok">Abrir respaldo</button><button id="pback">Volver</button>`);
  $('pin').focus(); $('pback').onclick = boot;
  $('pok').onclick = async () => {
    $('pmsg').textContent = 'Abriendo…';
    try { const o = await open(blob, $('pin').value); $('pmsg').textContent = `✓ ${o.data.movs.length.toLocaleString('es-PE')} movimientos`; setTimeout(() => newPin(o.data), 700); }
    catch { $('pmsg').textContent = 'Código incorrecto'; }
  };
}
function lock() { S.D = null; S.key = null; S.movs = []; boot(); }
$('lockbtn').onclick = lock;
let hiddenAt = 0;
document.addEventListener('visibilitychange', () => { if (document.hidden) hiddenAt = Date.now(); else if (S.D && hiddenAt && Date.now() - hiddenAt > 5 * 60e3) lock(); });

/* ---------- utilidades UI ---------- */
let tt;
function toast(m, undo) { $('t-msg').textContent = m; const b = $('t-btn'); b.hidden = !undo; b.onclick = () => { b.hidden = true; $('toast').style.display = 'none'; undo(); }; $('toast').style.display = 'flex'; clearTimeout(tt); tt = setTimeout(() => $('toast').style.display = 'none', undo ? 6000 : 3500); }
function dialog(html, bind) { const d = $('dlg'); $('dlg-in').innerHTML = html; bind?.(d); d.showModal(); return d; }
function ask(t, body, yes, fn) { dialog(`<h3>${esc(t)}</h3><p class="sm">${esc(body)}</p><div class="row"><button class="pri" id="d-yes">${esc(yes)}</button><button id="d-no">Cancelar</button></div>`, d => { $('d-yes').onclick = () => { d.close(); fn(); }; $('d-no').onclick = () => d.close(); }); }
$('dlg').addEventListener('click', e => { if (e.target === $('dlg')) $('dlg').close(); });
const cuentas = () => S.D.cfg.cuentas.map(c => c.n);
const subsList = () => S.D.cfg.subs.map(s => s.s);
const years = () => [...new Set(S.D.movs.map(m => m._k.y))].sort((a, b) => b - a);
function monthAgg(y) {
  const A = Array.from({ length: 12 }, () => ({ ing: 0, gas: 0, int: 0, hor: 0 }));
  for (const m of S.D.movs) { const k = m._k; if (k.y !== y) continue; const a = A[+m.f.slice(5, 7) - 1]; a.ing += k.ic; a.gas += k.gc; a.hor += k.hormiga; if (k.sub === 'Intereses ganados') a.int += k.ic; }
  return A;
}

/* ---------- ruta ---------- */
const VIEWS = ['hoy', 'movs', 'analisis', 'plan', 'mas'];
function route() {
  if (!S.D) return;
  const h = location.hash.slice(1); S.view = VIEWS.includes(h) ? h : 'hoy';
  VIEWS.forEach(v => $('v-' + v).classList.toggle('on', v === S.view));
  document.querySelectorAll('nav.tabs a').forEach(a => a.getAttribute('href') === '#' + S.view ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'));
  render(true); window.scrollTo(0, 0);
}
addEventListener('hashchange', route);
function render(nav) {
  if (!S.D) return;
  const v = S.view;
  if (v === 'hoy') renderHoy(nav); else if (v === 'movs') renderMovs(nav); else if (v === 'analisis') renderA(nav); else if (v === 'plan') renderPlan(); else renderMas();
  const lb = S.D.meta?.lastBackup; const d = lb ? Math.floor((Date.now() - new Date(lb)) / 864e5) : null;
  if (!$('hstat').textContent.startsWith('Guard')) $('hstat').textContent = d == null ? 'Sin respaldo aún' : d === 0 ? 'Respaldo: hoy' : `Respaldo: hace ${d} d`;
}

/* ---------- HOY ---------- */
function dayInfo() {
  const t = new Date(), ym = today().slice(0, 7), dim = new Date(t.getFullYear(), t.getMonth() + 1, 0).getDate(), rest = dim - t.getDate() + 1;
  let gm = 0, gh = 0; for (const m of S.D.movs) { if (m._k.ym !== ym) continue; gm += m._k.gc; if (m.f === today()) gh += m._k.gc; }
  const tope = S.D.cfg.tope || 685, libre = tope - gm, porDia = (libre + gh) / rest, queda = porDia - gh;
  return { tope, gm, gh, rest, libre, porDia, queda };
}
function racha() {
  const ref = (S.D.cfg.tope || 685) / 30, by = {};
  for (const m of S.D.movs) if (m._k.gc) by[m.f] = (by[m.f] || 0) + m._k.gc;
  let n = 0; const d = new Date(); d.setDate(d.getDate() - 1); const first = S.D.movs.at(-1)?.f || today();
  while (ymd(d) >= first && (by[ymd(d)] || 0) <= ref && n < 400) { n++; d.setDate(d.getDate() - 1); }
  return n;
}
function renderHoy(nav) {
  const d = dayInfo();
  $('h-lbl').textContent = d.queda < 0 ? 'Hoy te pasaste por' : 'Hoy puedes gastar';
  $('h-big').textContent = fmt(Math.abs(d.queda));
  $('h-sub').textContent = d.libre < 0 ? `Te pasaste ${fmt(-d.libre)} del tope de ${fmt0(d.tope)} de ${MESL[new Date().getMonth()]}.` : `Te quedan ${fmt(d.libre)} de tus ${fmt0(d.tope)} para ${d.rest} ${d.rest === 1 ? 'día' : 'días'}`;
  $('h-bar').style.width = Math.max(0, Math.min(100, d.gm / d.tope * 100)) + '%';
  const cajas = sumBy(['Cuenta', 'Reserva pago tarjeta']), tar = -sumBy(['Tarjeta de crédito']);
  $('h-mini').innerHTML = `<div>Gastado en ${MES[new Date().getMonth()].toLowerCase()}<b class="num">${esc(fmt0(d.gm))}</b></div><div>Hoy<b class="num">${esc(fmt0(d.gh))}</b></div><div>Disponible<b class="num">${esc(fmt0(cajas - tar))}</b></div>`;
  const r = racha(); $('f-racha').textContent = r > 0 ? `Racha: ${r} ${r === 1 ? 'día' : 'días'} dentro de tu ritmo` : '';
  const al = [];
  const nAl = S.D.movs.filter(m => m._k.alerta && m._k.y === yearNow()).length;
  if (nAl) al.push(`<a class="alert" href="#movs" data-al="1">⚠ Movimientos por revisar <b>${nAl}</b></a>`);
  const lb = S.D.meta?.lastBackup, dd = lb ? Math.floor((Date.now() - new Date(lb)) / 864e5) : 99;
  if (dd >= 7) al.push(`<a class="alert" href="#mas" style="background:var(--y);color:#101418">☁ ${lb ? `Tu último respaldo fue hace ${dd} días` : 'Aún no respaldas en OneDrive'} <b>Respaldar</b></a>`);
  for (const [c, v] of S.bal.bal) if (S.P.ctaTipo.get(c) === 'Tarjeta de crédito' && v < -0.5) al.push(`<a class="alert" href="#analisis" data-a="cta">💳 ${esc(c)}: debes <b class="num">${esc(fmt(-v))}</b></a>`);
  const deb = meDeben().filter(p => p.pend > 0.5); if (deb.length) al.push(`<a class="alert" href="#analisis" data-a="deb">🤝 Te deben <b class="num">${esc(fmt(deb.reduce((s, p) => s + p.pend, 0)))}</b></a>`);
  const nx = nextCal(); if (nx) al.push(`<a class="alert" href="#plan">📅 ${esc(pd(nx.f).toLocaleDateString('es-PE', { day: 'numeric', month: 'short' }))}: ${esc(nx.q)} <b class="num">${esc(fmt0(nx.e))}</b></a>`);
  $('h-alerts').innerHTML = al.join('');
  const hs = S.D.movs.filter(m => m.f === today());
  $('h-list').innerHTML = hs.length ? hs.map(mvRow).join('') : '<p class="sl sm">Nada anotado hoy todavía.</p>';
  if (nav || !$('f').contains(document.activeElement)) formSetup();
}
document.addEventListener('click', e => { const a = e.target.closest('a[data-al],a[data-a]'); if (!a) return; if (a.dataset.al) { S.fAl = true; } if (a.dataset.a) S.a = a.dataset.a; });
function sumBy(types) { let s = 0; for (const [c, v] of S.bal.bal) if (types.includes(S.P.ctaTipo.get(c) || 'Cuenta')) s += v; return s; }

/* formulario */
function formSetup() {
  const cs = cuentas(), cur = $('f-cta').value || S.D.meta?.lastCta || 'BCP Presupuesto';
  $('f-cta').innerHTML = cs.map(c => opt(c, c, c === cur)).join('');
  const dcur = $('f-dest').value; $('f-dest').innerHTML = cs.map(c => opt(c, c, c === dcur)).join('');
  const scur = $('f-sub').value;
  const grp = {}; for (const s of S.D.cfg.subs) (grp[s.c] ??= []).push(s.s);
  $('f-sub').innerHTML = '<option value="">Automático</option>' + Object.entries(grp).map(([c, l]) => `<optgroup label="${esc(c)}">${l.map(s => opt(s, s, s === scur)).join('')}</optgroup>`).join('');
  if (!$('f-fecha').value) $('f-fecha').value = today();
  if (!S.dl) { const seen = new Set(); for (const m of S.D.movs.slice(0, 1500)) { const k = String(m.d).trim(); if (k && !seen.has(k)) seen.add(k); if (seen.size > 400) break; } $('dl-desc').innerHTML = [...seen].map(s => opt(s)).join(''); S.dl = 1; }
  formPreview();
}
function formMov() {
  const monto = num($('f-monto').value), t = S.ft;
  return { id: uid(), f: $('f-fecha').value || today(), c: $('f-cta').value, d: $('f-desc').value.trim(), cg: t === 'g' ? monto : 0, ab: t === 'i' ? monto : 0, sm: $('f-sub').value, det: $('f-det').value.trim(), ts: Date.now() };
}
function formPreview() {
  const t = S.ft; $('f-descw').hidden = t === 't'; $('f-subw').hidden = t === 't'; $('f-destw').hidden = t !== 't'; $('f-fechaw').hidden = t === 't'; $('f-fecha2w').hidden = t !== 't';
  $('f-ctal').textContent = t === 't' ? 'De la cuenta' : 'Cuenta';
  document.querySelectorAll('#f .seg button').forEach(b => b.setAttribute('aria-pressed', b.dataset.t === t));
  if (t === 't') { $('f-prev').textContent = 'Se anotan dos movimientos (sale de una, entra a la otra) como «Transferencia entre cuentas propias»: no cuentan como gasto.'; $('f-rulew').hidden = true; return; }
  const m = formMov(); if (!m.d) { $('f-prev').textContent = 'Escribe la descripción y Dodo la clasifica sola.'; $('f-rulew').hidden = true; return; }
  if (!(m.cg || m.ab)) m.cg = t === 'g' ? 1 : 0, m.ab = t === 'i' ? 1 : 0;
  const k = E.classify(S.P, m);
  $('f-prev').innerHTML = `→ <b>${esc(k.co)}</b> · ${esc(k.sub)} <span class="sl">(${esc(k.cat)} · ${esc(k.tipo)})</span>${k.alerta ? ` <span class="badge">${esc(k.alerta)}</span>` : ''}${k.per.length ? `<br>🤝 ${k.per.map(p => esc(p.n) + ' ' + esc(fmt(p.a))).join(' · ')}` : ''}`;
  const show = !!m.sm && !k.rule; $('f-rulew').hidden = !show; $('f-rulek').textContent = m.d;
}
document.querySelector('#f .seg').onclick = e => { const b = e.target.closest('button'); if (!b) return; S.ft = b.dataset.t; formPreview(); };
['f-monto', 'f-desc', 'f-sub', 'f-det', 'f-cta'].forEach(i => $(i).addEventListener('input', formPreview));
$('f').onsubmit = e => {
  e.preventDefault();
  const monto = num($('f-monto').value); if (!(monto > 0)) return toast('Escribe un monto mayor a 0');
  const t = S.ft; S.D.meta.lastCta = $('f-cta').value;
  if (t === 't') {
    const a = $('f-cta').value, b = $('f-dest').value; if (a === b) return toast('Elige dos cuentas distintas');
    const f = $('f-fecha2').value || today(), det = $('f-det').value.trim(), ts = Date.now();
    S.D.movs.push({ id: uid(), f, c: a, d: 'Traslado a ' + b, cg: monto, ab: 0, sm: 'Transferencia entre cuentas propias', det, ts }, { id: uid(), f, c: b, d: 'Traslado desde ' + a, cg: 0, ab: monto, sm: 'Transferencia entre cuentas propias', det, ts: ts + 1 });
    changed(false); resetForm(); return toast('Traslado anotado');
  }
  const m = formMov(); if (!m.d) return toast('Escribe la descripción');
  const before = dayInfo(); let msg = 'Anotado';
  if (!$('f-rulew').hidden && $('f-rule').checked && m.sm) { S.D.cfg.reglas.unshift({ k: m.d, co: m.d, s: m.sm, cf: false }); m.sm = ''; msg += ' · aprendí la regla «' + m.d + '»'; S.D.movs.push(m); changed(true); }
  else { S.D.movs.push(m); changed(false); }
  resetForm();
  const k = S.D.movs.find(x => x.id === m.id)?._k;
  if (k && k.alerta === '⚠ Sin regla') msg = 'Anotado como «Sin clasificar»: elige su subcategoría cuando puedas';
  else if (k && k.gc > 0 && m.f === today()) { const a = dayInfo(); if (a.libre < 0) msg += ' · ojo: pasaste el tope del mes'; else if (before.queda >= 0 && a.queda < 0) msg += ' · ya pasaste lo de hoy'; }
  toast(msg);
};
function resetForm() { ['f-monto', 'f-desc', 'f-det'].forEach(i => $(i).value = ''); $('f-sub').value = ''; $('f-fecha').value = today(); $('f-fecha2').value = today(); S.dl = 0; formSetup(); }
$('f-fecha2').value = today();

/* fila de movimiento */
function mvRow(m) {
  const k = m._k, sg = k.neto < 0 ? '−' : '+';
  const cls = k.tipo === 'Ingreso' ? 'pos' : k.tipo === 'Gasto' ? '' : 'sl';
  return `<button type="button" class="mv" data-id="${esc(m.id)}"><span><b>${esc(k.co)}${k.alerta ? `<span class="badge">${esc(k.alerta.replace('⚠ ', ''))}</span>` : ''}</b><span class="s">${esc(m.det || k.sub)} · ${esc(m.c)}</span></span><span class="a num ${cls}">${sg}${esc(fmt(Math.abs(k.neto)).slice(3))}</span></button>`;
}
document.addEventListener('click', e => { const b = e.target.closest('.mv'); if (b) editMov(b.dataset.id); });

function editMov(id) {
  const m = S.D.movs.find(x => x.id === id); if (!m) return; const k = m._k;
  const grp = {}; for (const s of S.D.cfg.subs) (grp[s.c] ??= []).push(s.s);
  const subOpts = '<option value="">Automático (por regla)</option>' + Object.entries(grp).map(([c, l]) => `<optgroup label="${esc(c)}">${l.map(s => opt(s, s, s === m.sm)).join('')}</optgroup>`).join('');
  dialog(`<div class="row sp"><h3>Movimiento</h3><button class="ghost" id="e-x" aria-label="Cerrar">✕</button></div>
  <div class="card sm" style="padding:10px">${esc(k.co)} · <b>${esc(k.sub)}</b> <span class="sl">(${esc(k.cat)} · ${esc(k.tipo)}${k.rule ? ' · regla #' + k.rule : m.ls ? ' · clasificado en tu Excel' : ''})</span>${k.alerta ? ` <span class="badge">${esc(k.alerta)}</span>` : ''}</div>
  <div class="f2"><div><label for="e-f">Fecha</label><input id="e-f" type="date" value="${esc(m.f)}"></div><div><label for="e-c">Cuenta</label><select id="e-c">${cuentas().concat(cuentas().includes(m.c) ? [] : [m.c]).map(c => opt(c, c, c === m.c)).join('')}</select></div></div>
  <div><label for="e-d">Descripción</label><input id="e-d" value="${esc(m.d)}"></div>
  <div class="f2"><div><label for="e-cg">Cargo / Gasto</label><input id="e-cg" inputmode="decimal" value="${m.cg || ''}"></div><div><label for="e-ab">Abono / Ingreso</label><input id="e-ab" inputmode="decimal" value="${m.ab || ''}"></div></div>
  <div><label for="e-s">Subcategoría</label><select id="e-s">${subOpts}</select>${m.ls && !m.sm ? `<div class="xs sl" style="margin-top:4px">Ahora: «${esc(m.ls)}» (de tu Excel). Si eliges otra, se cambia.</div>` : ''}</div>
  <div><label for="e-det">Detalle</label><input id="e-det" value="${esc(m.det)}"></div>
  <div class="row"><button class="pri" id="e-ok" style="flex:1">Guardar</button><button class="del" id="e-del">Borrar</button></div>`, d => {
    if (m.sm) $('e-s').value = m.sm;
    $('e-x').onclick = () => d.close();
    $('e-ok').onclick = () => {
      const n = { f: $('e-f').value, c: $('e-c').value, d: $('e-d').value, cg: Math.abs(num($('e-cg').value) || 0), ab: Math.abs(num($('e-ab').value) || 0), sm: $('e-s').value, det: $('e-det').value.trim() };
      const touched = n.d !== m.d || n.sm !== (m.sm || '') || n.det !== (m.det || '') || n.cg !== m.cg || n.ab !== m.ab;
      Object.assign(m, n); if (touched && m.ls && (n.sm || n.d !== m.d)) { delete m.ls; delete m.lc; delete m.lk; delete m.lt; delete m.ln; }
      m._k = null; d.close(); changed(false); toast('Cambios guardados');
    };
    $('e-del').onclick = () => { const i = S.D.movs.indexOf(m); S.D.movs.splice(i, 1); d.close(); changed(false); toast('Movimiento borrado', () => { S.D.movs.push(m); m._k = null; changed(false); }); };
  });
}

/* ---------- MOVIMIENTOS ---------- */
function fillSel(id, vals, cur, all = 'Todos') { const el = $(id); el.innerHTML = opt('', all) + vals.map(v => typeof v === 'object' ? opt(v[0], v[1], String(v[0]) === String(cur)) : opt(v, v, v === cur)).join(''); }
function renderMovs(nav) {
  if (nav) {
    const ys = years(); const y = $('m-y').value || String(ys[0] || yearNow());
    fillSel('m-y', ys.map(v => [v, v]), y, 'Todos los años');
    fillSel('m-m', MES.map((v, i) => [i + 1, cap(MESL[i])]), $('m-m').value, 'Todo el año');
    fillSel('m-c', cuentas(), $('m-c').value, 'Todas');
    fillSel('m-k', [...new Set(S.D.cfg.subs.map(s => s.c))], $('m-k').value, 'Todas');
    fillSel('m-s', subsList(), $('m-s').value, 'Todas');
    if (S.fAl) { $('m-al').checked = true; $('m-y').value = String(yearNow()); S.fAl = false; }
    S.limit = 250;
  }
  const L = movFilter();
  let g = 0, i = 0; for (const m of L) { g += m._k.gc; i += m._k.ic; }
  $('m-n').textContent = L.length.toLocaleString('es-PE') + ' movimientos';
  $('m-tot').innerHTML = `<span>Gastos <b class="num">${esc(fmt(g))}</b></span><span>Ingresos <b class="num pos">${esc(fmt(i))}</b></span>`;
  let h = '', last = '', dsum = {};
  for (const m of L.slice(0, S.limit)) if (m._k.gc) dsum[m.f] = (dsum[m.f] || 0) + m._k.gc;
  for (const m of L.slice(0, S.limit)) { if (m.f !== last) { last = m.f; h += `<div class="day"><span>${esc(cap(pd(m.f).toLocaleDateString('es-PE', { weekday: 'long', day: 'numeric', month: 'short', year: 'numeric' })))}</span><span class="num">${dsum[m.f] ? '−' + esc(fmt(dsum[m.f]).slice(3)) : ''}</span></div>`; } h += mvRow(m); }
  $('m-list').innerHTML = h || '<p class="sl">No hay movimientos con estos filtros.</p>';
  $('m-more').hidden = L.length <= S.limit;
}
function movFilter() {
  const q = $('m-q').value.trim().toLowerCase(), y = $('m-y').value, mo = $('m-m').value, c = $('m-c').value, k = $('m-k').value, s = $('m-s').value, t = $('m-t').value, al = $('m-al').checked;
  return S.D.movs.filter(m => { const x = m._k; return (!y || x.y === +y) && (!mo || +m.f.slice(5, 7) === +mo) && (!c || m.c === c) && (!k || x.cat === k) && (!s || x.sub === s) && (!t || x.tipo === t) && (!al || x.alerta) && (!q || (m.d + ' ' + x.co + ' ' + (m.det || '') + ' ' + x.sub).toLowerCase().includes(q)); });
}
['m-q', 'm-y', 'm-m', 'm-c', 'm-k', 'm-s', 'm-t', 'm-al'].forEach(i => $(i).addEventListener('input', () => { S.limit = 250; renderMovs(); }));
$('m-more').onclick = () => { S.limit += 500; renderMovs(); };

/* ---------- ANÁLISIS ---------- */
document.querySelector('#v-analisis .subtabs').onclick = e => { const b = e.target.closest('button'); if (!b) return; S.a = b.dataset.a; renderA(); };
['a-y', 'a-m'].forEach(i => $(i).addEventListener('input', () => { S.ay = +$('a-y').value; S.am = +$('a-m').value; renderA(); }));
function renderA(nav) {
  const ys = years(); if (!S.ay || !ys.includes(S.ay)) S.ay = ys[0] || yearNow();
  $('a-y').innerHTML = ys.map(y => opt(y, y, y === S.ay)).join('');
  $('a-m').innerHTML = opt(0, 'Todo el año', S.am === 0) + MES.map((m, i) => opt(i + 1, cap(MESL[i]), S.am === i + 1)).join('');
  document.querySelectorAll('#v-analisis .subtabs button').forEach(b => b.setAttribute('aria-pressed', b.dataset.a === S.a));
  $('a-m').disabled = S.a === 'cta' || S.a === 'deb';
  const f = { res: aRes, cat: aCat, com: aCom, cta: aCta, deb: aDeb }[S.a] || aRes;
  $('a-body').innerHTML = f();
}
const inPer = m => m._k.y === S.ay && (!S.am || +m.f.slice(5, 7) === S.am);
const perLabel = () => S.am ? cap(MESL[S.am - 1]) + ' ' + S.ay : String(S.ay);
function aRes() {
  const meta = S.D.cfg.plan?.meta || 0.75;
  let ing = 0, gas = 0, hor = 0, nec = 0, des = 0, porDet = 0; const ib = { s: 0, m: 0, a: 0, o: 0 };
  for (const m of S.D.movs) { if (!inPer(m)) continue; const k = m._k; ing += k.ic; gas += k.gc; hor += k.hormiga; if (k.gc) { if (k.nat === 'Necesidad') nec += k.gc; else if (k.nat === 'Deseo') des += k.gc; } if (k.cat === 'Por detallar') porDet++;
    if (k.ic) { if (k.sub === 'Sueldo / pagos PPA') ib.s += k.ic; else if (k.sub === 'Mesada / propina') ib.m += k.ic; else if (k.sub === 'Apoyo familiar (para gastos)' || k.sub === 'Transferencias recibidas') ib.a += k.ic; else ib.o += k.ic; } }
  const ah = ing - gas, p = ing ? ah / ing : null;
  $('a-tit').textContent = p == null ? 'Análisis ' + perLabel() : `${perLabel()}: te quedaste con el ${pct(p)} de lo que entró`;
  const isNow = S.ay === yearNow() && !S.am;
  const disp = sumBy(['Cuenta', 'Reserva pago tarjeta', 'Tarjeta de crédito']), deb = (S.D.cfg.deudas || []).reduce((s, d) => s + (+d.m || 0), 0), teDeben = meDeben().reduce((s, x) => s + Math.max(0, x.pend), 0);
  let h = `<div class="kpis"><div>Entró<b class="num">${esc(fmt(ing))}</b><small>Sueldo ${esc(fmt0(ib.s))} · Mesada ${esc(fmt0(ib.m))} · Apoyos ${esc(fmt0(ib.a))} · Otros ${esc(fmt0(ib.o))}</small></div><div>Gastaste<b class="num">${esc(fmt(gas))}</b><small>Necesidad ${esc(fmt0(nec))} · Deseo ${esc(fmt0(des))}</small></div><div class="hl">Ahorro ${esc(perLabel())}<b class="num">${esc(fmt(ah))}</b><small>${sem(p, meta)} ${pct(p)} de lo que entró · meta ${pct(meta)}</small></div><div>Gasto hormiga<b class="num">${esc(fmt(hor))}</b><small>compras ≤ ${esc(fmt0(S.D.cfg.hormiga || 30))} en cafés, snacks, delivery…</small></div></div>`;
  if (isNow) h += `<h3 style="margin:18px 0 8px">Hoy</h3><div class="kpis"><div>Ahorro anterior<b class="num">${esc(fmt(S.D.cfg.ahorroAnterior || 0))}</b><small>lo que tenías al empezar el año</small></div><div>Disponible<b class="num">${esc(fmt(disp))}</b><small>tus cuentas − lo que debes en tarjetas</small></div><div>Lo que debes<b class="num">${esc(fmt(deb))}</b><small>${esc((S.D.cfg.deudas || []).map(d => d.n).join(', ') || 'nada')}</small></div><div class="hl">Lo tuyo hoy<b class="num">${esc(fmt(disp - deb))}</b><small>disponible − lo que debes</small></div><div>Te deben<b class="num">${esc(fmt(teDeben))}</b><small>no suma en lo tuyo</small></div><div>Tendrías sin deudas<b class="num">${esc(fmt(disp - deb + teDeben))}</b><small>si te pagan todo</small></div></div>`;
  if (!S.am) {
    const A = monthAgg(S.ay), mx = Math.max(1, ...A.map(a => Math.max(a.ing, a.gas)));
    h += `<div class="card mm" style="margin-top:16px"><h3>Semáforo mes a mes</h3><p class="xs sl" style="margin:4px 0 10px">Verde: lo que entró · oscuro: lo que gastaste · 🟢 meta ${pct(meta)} · 🟡 ahorraste algo · 🔴 gastaste más de lo que entró</p>${A.map((a, i) => { const pp = a.ing ? (a.ing - a.gas) / a.ing : (a.gas ? -1 : null); return `<div class="r"><span>${MES[i]}</span><div class="b"><i class="e" style="width:${a.ing / mx * 100}%"></i><i style="width:${a.gas / mx * 100}%"></i></div><span class="num" style="text-align:right">${a.ing || a.gas ? esc(fmt0(a.ing - a.gas)).replace('S/ -', '−S/ ') : ''}</span><span style="text-align:right">${a.ing || a.gas ? sem(pp, meta) + (a.ing ? ' ' + pct(pp) : '') : ''}</span></div>`; }).join('')}</div>`;
    const act = A.map((a, i) => [i, a]).filter(([, a]) => a.gas > 0);
    if (act.length) {
      const hi = act.reduce((x, y) => y[1].gas > x[1].gas ? y : x), lo = act.reduce((x, y) => y[1].gas < x[1].gas ? y : x), red = act.filter(([, a]) => a.gas > a.ing).map(([i]) => cap(MESL[i]));
      const cats = catTotals(), top = cats[0], subs = {}; for (const m of S.D.movs) if (inPer(m) && m._k.gc) subs[m._k.sub] = (subs[m._k.sub] || 0) + m._k.gc; const ts = Object.entries(subs).sort((a, b) => b[1] - a[1])[0];
      h += `<div class="card" style="margin-top:16px"><h3>Lo que dice tu ${S.ay}</h3><ul class="ins sm" style="margin-top:8px"><li>Gastaste unos <b>${esc(fmt0(gas / act.length))}</b> al mes. Tu mes más caro fue <b>${cap(MESL[hi[0]])}</b> (${esc(fmt0(hi[1].gas))}) y el más tranquilo <b>${cap(MESL[lo[0]])}</b> (${esc(fmt0(lo[1].gas))}).</li>${red.length ? `<li>Gastaste más de lo que entró en: <b>${esc(red.join(', '))}</b>.</li>` : '<li>Ningún mes gastaste más de lo que entró.</li>'}${top ? `<li>Lo que más se llevó tu plata: <b>${esc(top[0])}</b> (${esc(fmt0(top[1]))}, ${pct(top[1] / gas)} del gasto).</li>` : ''}${ts ? `<li>La subcategoría más grande: <b>${esc(ts[0])}</b> (${esc(fmt0(ts[1]))}).</li>` : ''}<li>${porDet ? `Quedan <b>${porDet}</b> movimientos «por detallar».` : 'Todo está clasificado.'}</li></ul></div>`;
    }
  }
  return h;
}
function catTotals() { const c = {}; for (const m of S.D.movs) if (inPer(m) && m._k.gc) c[m._k.cat] = (c[m._k.cat] || 0) + m._k.gc; return Object.entries(c).sort((a, b) => b[1] - a[1]); }
function aCat() {
  $('a-tit').textContent = 'En qué se fue · ' + perLabel();
  const cats = catTotals(), tot = cats.reduce((s, x) => s + x[1], 0), mx = cats[0]?.[1] || 1;
  const months = S.am ? 1 : Math.max(1, new Set(S.D.movs.filter(m => m._k.y === S.ay && m._k.gc).map(m => m._k.ym)).size);
  const subs = {}; for (const m of S.D.movs) if (inPer(m) && m._k.gc) { const o = subs[m._k.sub] ??= { v: 0, n: 0, c: m._k.cat }; o.v += m._k.gc; o.n++; }
  const pres = new Map(S.D.cfg.subs.map(s => [s.s, s.p || 0]));
  return `<p class="sm sl" style="margin-top:0">Total gastado <b class="num" style="color:var(--ink)">${esc(fmt(tot))}</b>${S.am ? '' : ` · promedio ${esc(fmt0(tot / months))}/mes`}. Toca una categoría para ver sus subcategorías y tu presupuesto.</p>` + cats.map(([c, v]) => `<div class="cat"><button type="button" class="catb" aria-expanded="false"><span>${esc(c)}</span><span class="num">${esc(fmt0(v))} <span class="sl xs">${pct(v / tot)}</span></span><div class="bar"><i style="width:${v / mx * 100}%"></i></div></button><div class="subs" hidden>${Object.entries(subs).filter(([, o]) => o.c === c).sort((a, b) => b[1].v - a[1].v).map(([s, o]) => { const p = (pres.get(s) || 0) * months; return `<div class="r"><span>${esc(s)} <span class="xs sl">· ${o.n} mov.</span></span><span class="num">${esc(fmt0(o.v))}</span>${p ? `<span class="xs ${o.v > p ? 'neg' : 'pos'}" style="grid-column:1/-1">Presupuesto ${esc(fmt0(p))} · ${o.v > p ? 'te pasaste ' + esc(fmt0(o.v - p)) : 'dentro ✓'}</span>` : ''}</div>`; }).join('')}</div></div>`).join('');
}
function aCom() {
  $('a-tit').textContent = 'Dónde gastaste · ' + perLabel();
  const c = {}; for (const m of S.D.movs) if (inPer(m) && m._k.gc) { const o = c[m._k.co] ??= { v: 0, n: 0, s: m._k.sub }; o.v += m._k.gc; o.n++; }
  const L = Object.entries(c).sort((a, b) => b[1].v - a[1].v).slice(0, 60), mx = L[0]?.[1].v || 1;
  return `<div class="cats">${L.map(([k, o], i) => `<div style="padding:8px 0;border-bottom:1px solid var(--ln)"><div class="row sp"><span><b>${i + 1}. ${esc(k)}</b> <span class="xs sl">${esc(o.s)} · ${o.n} ${o.n === 1 ? 'vez' : 'veces'} · prom. ${esc(fmt0(o.v / o.n))}</span></span><b class="num">${esc(fmt0(o.v))}</b></div><div class="bar" style="margin-top:5px"><i style="width:${o.v / mx * 100}%"></i></div></div>`).join('') || '<p class="sl">Sin gastos en este periodo.</p>'}</div>`;
}
function aCta() {
  $('a-tit').textContent = 'Tus cuentas';
  const y = S.ay, cs = S.D.cfg.cuentas;
  const cl = Array.from({ length: 12 }, (_, i) => { const end = ymd(new Date(y, i + 1, 0)); return end <= today() || (y === yearNow() && i === new Date().getMonth()) ? E.balances(S.P, S.D.movs, end > today() ? today() : end).bal : null; });
  const groups = [['Cuenta', 'Cuentas'], ['Reserva pago tarjeta', 'Reservas para pagar tarjetas'], ['Tarjeta de crédito', 'Tarjetas (negativo = lo que debes)']];
  let tot = 0; for (const [, v] of S.bal.bal) tot += v;
  let h = `<div class="kpis"><div class="hl">Total hoy (cuentas − tarjetas)<b class="num">${esc(fmt(tot))}</b></div>${(S.D.cfg.usd || []).map(u => `<div>${esc(u.n)}<b class="num">US$ ${esc((+u.s).toFixed(2))}</b><small>al ${esc(u.f || '')} · se edita en Más</small></div>`).join('')}</div>`;
  for (const [t, lab] of groups) {
    const L = cs.filter(c => c.t === t); if (!L.length) continue;
    h += `<h3 style="margin:18px 0 6px">${esc(lab)}</h3><div class="lst">${L.map(c => { const v = S.bal.bal.get(c.n) || 0, l = S.bal.last.get(c.n); return `<div class="r"><span><b>${esc(c.n)}</b><br><span class="xs sl">${l ? 'último mov. ' + esc(pd(l).toLocaleDateString('es-PE', { day: 'numeric', month: 'short', year: 'numeric' })) : 'sin movimientos'}</span></span><b class="num ${v < -0.004 ? 'neg' : ''}">${esc(fmt(v))}</b></div>`; }).join('')}</div>`;
  }
  h += `<h3 style="margin:22px 0 6px">Saldo al cierre de cada mes · ${y}</h3><div class="scroll"><table><thead><tr><th>Cuenta</th>${MES.map(m => `<th>${m}</th>`).join('')}</tr></thead><tbody>${cs.filter(c => cl.some(b => b && Math.abs(b.get(c.n) || 0) > 0.004)).map(c => `<tr><td>${esc(c.n)}</td>${cl.map(b => `<td class="num">${b ? esc(Math.round(b.get(c.n) || 0).toLocaleString('es-PE')) : ''}</td>`).join('')}</tr>`).join('')}<tr><td><b>Total</b></td>${cl.map(b => { if (!b) return '<td></td>'; let s = 0; for (const [, v] of b) s += v; return `<td class="num"><b>${esc(Math.round(s).toLocaleString('es-PE'))}</b></td>`; }).join('')}</tr></tbody></table></div>`;
  return h;
}
function meDeben() {
  const P = new Map((S.D.cfg.personas || []).map(p => [p.n.toLowerCase(), { n: p.n, sd: +p.sd || 0, pag: 0, dev: 0, last: '', movs: [] }]));
  const sinN = { n: 'Sin nombre (préstamos sin @)', sd: 0, pag: 0, dev: 0, last: '', movs: [] };
  for (const m of S.D.movs) {
    const k = m._k;
    if (k.per.length) for (const p of k.per) { let o = P.get(p.n.toLowerCase()); if (!o) { o = { n: p.n, sd: 0, pag: 0, dev: 0, last: '', movs: [], nuevo: true }; P.set(p.n.toLowerCase(), o); } if (k.neto < 0) o.pag += p.a; else o.dev += p.a; if (m.f > o.last) o.last = m.f; o.movs.push([m, p.a]); }
    else if (k.tipo === 'Préstamo') { if (k.neto < 0) sinN.pag -= k.neto; else sinN.dev += k.neto; sinN.movs.push([m, Math.abs(k.neto)]); }
  }
  const L = [...P.values()]; if (sinN.movs.length) L.push(sinN);
  for (const o of L) o.pend = r2(o.sd + o.pag - o.dev);
  return L;
}
function aDeb() {
  $('a-tit').textContent = 'Me deben';
  const L = meDeben(), te = L.reduce((s, o) => s + Math.max(0, o.pend), 0), le = L.reduce((s, o) => s + Math.max(0, -o.pend), 0);
  return `<div class="kpis"><div class="hl">Te deben<b class="num">${esc(fmt(te))}</b></div><div>Le debes tú<b class="num">${esc(fmt(le))}</b></div></div>
  <p class="xs sl">Se arma solo con el detalle de cada movimiento: «cena @Ana 60» = S/ 60 de ese pago son de Ana · «@Ana» = todo el pago fue por Ana · «@Ana» en un ingreso = Ana te devolvió.</p>
  <div class="lst">${L.sort((a, b) => Math.abs(b.pend) - Math.abs(a.pend)).map((o, i) => `<div class="r" style="cursor:pointer" data-p="${i}"><span><b>${esc(o.n)}</b>${o.nuevo ? ' <span class="badge">nuevo</span>' : ''}<br><span class="xs sl">Sin detalle ${esc(fmt0(o.sd))} · le pagaste ${esc(fmt0(o.pag))} · te devolvió ${esc(fmt0(o.dev))}${o.last ? ' · último ' + esc(o.last) : ''}</span></span><b class="num ${o.pend > 0.004 ? 'pos' : o.pend < -0.004 ? 'neg' : 'sl'}">${Math.abs(o.pend) < 0.005 ? '✔ Al día' : (o.pend > 0 ? 'Te debe ' : 'Le debes ') + esc(fmt(Math.abs(o.pend)))}</b></div>`).join('')}</div>
  <div id="deb-mv"></div>`;
}
$('a-body').addEventListener('click', e => {
  const cb = e.target.closest('.catb'); if (cb) { const sx = cb.nextElementSibling; sx.hidden = !sx.hidden; cb.setAttribute('aria-expanded', !sx.hidden); return; }
  const r = e.target.closest('[data-p]'); if (!r) return;
  const L = meDeben().sort((a, b) => Math.abs(b.pend) - Math.abs(a.pend)), o = L[+r.dataset.p];
  $('deb-mv').innerHTML = `<h3 style="margin:16px 0 6px">Movimientos de ${esc(o.n)}</h3>` + (o.movs.sort((a, b) => a[0].f < b[0].f ? 1 : -1).slice(0, 40).map(([m]) => mvRow(m)).join('') || '<p class="sl sm">Sin movimientos con @.</p>');
});

/* ---------- PLAN ---------- */
function nextCal() { const c = S.D.cfg.plan?.cal || []; return c.find(x => !x.ok && x.f >= today()) || null; }
function renderPlan() {
  const p = S.D.cfg.plan;
  if (!p) { $('p-body').innerHTML = '<h2>Plan</h2><p class="sl">Aún no tienes un plan anual cargado.</p>'; return; }
  const y = p.anio, A = monthAgg(y), meta = p.meta, nowY = yearNow(), nowM = new Date().getMonth();
  const rows = p.ingresos.map((r, i) => { const entra = r.q + r.fm + r.g + r.cts + r.o, gasto = p.gastoMes, a = A[i]; const real = a.ing || a.gas; const ingSin = a.ing - a.int;
    const closed = y < nowY || (y === nowY && i < nowM), curr = y === nowY && i === nowM;
    const proj = closed ? (a.ing - a.gas) : curr ? Math.max(a.ing, entra) - Math.max(a.gas, gasto) : entra - gasto;
    const pr = ingSin ? (ingSin - a.gas) / ingSin : null;
    return { m: r.m, entra, gasto, pp: (entra - gasto) / entra, ing: a.ing, gas: a.gas, pr, proj, real, closed, curr, gana: (p.gana || [])[i] || 0 }; });
  const T = rows.reduce((s, r) => (s.e += r.entra, s.g += r.gasto, s.i += r.ing, s.r += r.gas, s.p += r.proj, s), { e: 0, g: 0, i: 0, r: 0, p: 0 });
  const pib = S.bal.bal.get(p.ctaFondo) || 0, fondoP = Math.min(1, pib / (p.metaFondo || 1));
  const cal = p.cal || [], nx = nextCal();
  const projPct = T.e ? T.p / T.e : 0;
  $('p-body').innerHTML = `<h2>Plan ${y}</h2><p class="sl" style="margin:6px 0 14px">${projPct >= meta ? `✔ Vas a tu meta: proyectas ahorrar ${pct(projPct)} de lo que entra (meta ${pct(meta)}).` : `Proyectas ahorrar ${pct(projPct)} de lo que entra; tu meta es ${pct(meta)}.`}</p>
  <div class="kpis"><div class="hl">Gasto fijo al mes<b class="num">${esc(fmt0(p.gastoMes))}</b><small>en ${esc(p.ctaGastos)}</small></div><div>Meta de ahorro<b>${pct(meta)}</b><small>de lo que entra, sin intereses</small></div><div>Entra en el año<b class="num">${esc(fmt0(T.e))}</b><small>presupuesto</small></div><div>Fondo de paz mental<b class="num">${esc(fmt0(pib))}</b><small>${pct(fondoP)} de ${esc(fmt0(p.metaFondo))} · ${esc(p.ctaFondo)}</small><div class="bar" style="margin-top:6px"><i style="width:${fondoP * 100}%;background:var(--g)"></i></div></div></div>
  <h3 style="margin:20px 0 4px">Presupuesto vs real, mes a mes</h3><p class="xs sl" style="margin:0 0 8px">Presupuesto = tu plan · Real = lo que pasó · Proyección = real en meses cerrados, lo que falta en el mes actual y el plan en los que vienen.</p>
  <div class="scroll"><table><thead><tr><th>Mes</th><th>Entra (plan)</th><th>Gasto (plan)</th><th>% plan</th><th>Entró</th><th>Gastaste</th><th>% real</th><th>Ahorro proyectado</th><th></th></tr></thead><tbody>${rows.map(r => `<tr${r.curr ? ' style="background:var(--cd)"' : ''}><td>${esc(r.m)}</td><td class="num">${esc(fmt0(r.entra))}</td><td class="num">${esc(fmt0(r.gasto))}</td><td>${pct(r.pp)}</td><td class="num">${r.real ? esc(fmt0(r.ing)) : ''}</td><td class="num ${r.gas > r.gasto ? 'neg' : ''}">${r.real ? esc(fmt0(r.gas)) : ''}</td><td>${r.pr == null ? '' : sem(r.pr, meta) + ' ' + pct(r.pr)}</td><td class="num">${esc(fmt0(r.proj))}</td><td>${r.closed ? (r.gas <= r.gasto && r.pr >= meta ? '✔' : '✖') : r.curr ? '⏳' : ''}</td></tr>`).join('')}<tr><td><b>Año</b></td><td class="num"><b>${esc(fmt0(T.e))}</b></td><td class="num"><b>${esc(fmt0(T.g))}</b></td><td><b>${pct((T.e - T.g) / T.e)}</b></td><td class="num"><b>${T.i ? esc(fmt0(T.i)) : ''}</b></td><td class="num"><b>${T.r ? esc(fmt0(T.r)) : ''}</b></td><td></td><td class="num"><b>${esc(fmt0(T.p))}</b></td><td></td></tr></tbody></table></div>
  <h3 style="margin:22px 0 4px">Qué haces cada día que entra plata</h3><p class="xs sl" style="margin:0 0 8px">Toca ✔ cuando hagas las transferencias.</p>
  <div class="lst">${cal.map((c, i) => `<div class="r"${nx === c ? ' style="background:var(--y);color:#101418;border-radius:10px;padding:8px"' : ''}><span><b>${esc(pd(c.f).toLocaleDateString('es-PE', { weekday: 'short', day: 'numeric', month: 'short', year: '2-digit' }))}</b> · ${esc(c.q)}<br><span class="xs" style="opacity:.8">${[['Gastos', c.g], ['Conciertos', c.co], ['Pibank', c.pi], ['Alfin / plazo fijo', c.al], ['ETF', c.in], ['CTS', c.cts]].filter(x => x[1]).map(x => esc(x[0]) + ' ' + esc(fmt0(x[1]))).join(' · ')}</span></span><span class="row" style="gap:6px"><b class="num">${esc(fmt0(c.e))}</b><button class="${c.ok ? 'pri' : 'ghost'}" data-cal="${i}" aria-pressed="${!!c.ok}" aria-label="Marcar hecho" style="min-height:38px;padding:4px 10px">✔</button></span></div>`).join('')}</div>
  <h3 style="margin:22px 0 8px">Ajustar el plan</h3><div class="card grid"><div class="f2"><div><label for="p-g">Gasto fijo al mes (S/)</label><input id="p-g" inputmode="decimal" value="${p.gastoMes}"></div><div><label for="p-m">Meta de ahorro (%)</label><input id="p-m" inputmode="decimal" value="${Math.round(meta * 100)}"></div></div>
  <details><summary class="sm" style="cursor:pointer;font-weight:700">Lo que entra cada mes</summary><div class="scroll" style="margin-top:8px"><table><thead><tr><th>Mes</th><th>Quincena</th><th>Fin de mes</th><th>Grati + bono</th><th>CTS</th><th>Otros</th></tr></thead><tbody>${p.ingresos.map((r, i) => `<tr><td>${esc(r.m)}</td>${['q', 'fm', 'g', 'cts', 'o'].map(k => `<td><input data-ing="${i}" data-k="${k}" inputmode="decimal" value="${r[k]}" style="min-width:84px;text-align:right" aria-label="${esc(r.m)} ${k}"></td>`).join('')}</tr>`).join('')}</tbody></table></div></details>
  <button class="pri" id="p-save">Guardar cambios del plan</button></div>`;
}
$('p-body').addEventListener('click', e => {
  const b = e.target.closest('[data-cal]'); if (b) { const c = S.D.cfg.plan.cal[+b.dataset.cal]; c.ok = !c.ok; save(); renderPlan(); return; }
  if (e.target.id === 'p-save') { const p = S.D.cfg.plan; const g = num($('p-g').value), m = num($('p-m').value); if (!(g > 0) || !(m > 0 && m <= 100)) return toast('Revisa los números');
    p.gastoMes = g; p.meta = m / 100; S.D.cfg.tope = g; document.querySelectorAll('[data-ing]').forEach(i => { const v = num(i.value); p.ingresos[+i.dataset.ing][i.dataset.k] = isFinite(v) ? v : 0; }); save(); renderPlan(); toast('Plan guardado'); }
});

/* ---------- MÁS ---------- */
function renderMas() {
  const c = S.D.cfg, lb = S.D.meta?.lastBackup;
  $('x-body').innerHTML = `<h2 style="margin-bottom:14px">Más</h2><div class="menu">
  <div class="card"><h3>☁ Respaldo</h3><p class="sm sl" style="margin:0">${lb ? 'Último: ' + esc(new Date(lb).toLocaleString('es-PE')) : 'Aún no respaldas.'} Se guarda un archivo .dodo cifrado con tu PIN. En el menú elige <b>Guardar en Archivos → OneDrive → E.C</b>.</p><button class="pri" id="x-bk">Respaldar ahora</button><button id="x-rs">Restaurar desde un respaldo</button></div>
  <div class="card"><h3>📊 Excel</h3><p class="sm sl" style="margin:0">«Para pegar» trae las columnas B–H de tu hoja Movimientos, listas para pegar en Finanzas_Personales. «Todo» trae cada movimiento ya clasificado.</p><div><label for="x-from">Movimientos desde</label><input id="x-from" type="date" value="${esc(S.D.meta?.lastExport || today().slice(0, 8) + '01')}"></div><button id="x-xl">Exportar a Excel</button><button id="x-paste">Pegar filas desde Excel o del banco</button></div>
  <div class="card"><h3>📋 Reglas de clasificación <span class="sl sm">(${c.reglas.length})</span></h3><p class="sm sl" style="margin:0">Si la descripción CONTIENE la palabra clave, se asigna ese comercio y subcategoría. Gana la primera de arriba hacia abajo.</p><input id="x-rq" type="search" placeholder="Buscar regla"><div id="x-rules" class="lst" style="max-height:360px;overflow:auto"></div><button id="x-radd">Nueva regla</button></div>
  <div class="card"><h3>🏦 Cuentas</h3><div class="lst">${c.cuentas.map((x, i) => `<div class="r"><span>${esc(x.n)}<br><span class="xs sl">${esc(x.t)}</span></span><button class="ghost" data-cdel="${i}" style="min-height:36px;padding:2px 10px">Quitar</button></div>`).join('')}</div><div class="f2"><input id="x-cn" placeholder="Nueva cuenta" aria-label="Nombre de la cuenta"><select id="x-ct" aria-label="Tipo de cuenta">${['Cuenta', 'Tarjeta de crédito', 'Reserva pago tarjeta'].map(t => opt(t)).join('')}</select></div><button id="x-cadd">Añadir cuenta</button>
  <h3 style="margin-top:8px">💵 Cuentas en dólares</h3>${(c.usd || []).map((u, i) => `<div class="f2"><span class="sm">${esc(u.n)}</span><input data-usd="${i}" inputmode="decimal" value="${u.s}" aria-label="Saldo ${esc(u.n)} en dólares"></div>`).join('')}</div>
  <div class="card"><h3>🏷️ Subcategorías y presupuesto</h3><p class="sm sl" style="margin:0">Presupuesto mensual por subcategoría (0 = sin tope). Sale en Análisis → Categorías.</p><div class="lst" style="max-height:360px;overflow:auto">${c.subs.map((s, i) => `<div class="r" style="grid-template-columns:minmax(0,1fr) 6.5em"><span>${esc(s.s)}<br><span class="xs sl">${esc(s.c)} · ${esc(s.t)} · ${esc(s.na)}${s.h ? ' · hormiga' : ''}</span></span><input data-sp="${i}" inputmode="decimal" value="${s.p || 0}" aria-label="Presupuesto ${esc(s.s)}"></div>`).join('')}</div>
  <details><summary class="sm" style="cursor:pointer;font-weight:700">Nueva subcategoría</summary><div class="grid" style="margin-top:8px"><input id="x-sn" placeholder="Nombre"><div class="f2"><select id="x-sc" aria-label="Categoría">${[...new Set(c.subs.map(s => s.c))].map(x => opt(x)).join('')}</select><select id="x-st" aria-label="Tipo">${['Gasto', 'Ingreso', 'Excluir', 'Préstamo'].map(x => opt(x)).join('')}</select></div><div class="f2"><select id="x-sna" aria-label="Naturaleza">${['Necesidad', 'Deseo', 'Sin definir'].map(x => opt(x)).join('')}</select><label class="row" style="color:var(--ink)"><input type="checkbox" id="x-sh" style="width:22px;min-height:22px"> Puede ser hormiga</label></div><button id="x-sadd">Añadir subcategoría</button></div></details><button class="pri" id="x-ssave">Guardar presupuestos</button></div>
  <div class="card"><h3>🤝 Personas y deudas</h3><p class="sm sl" style="margin:0">«Te debía sin detalle» = lo que te debe de compras que no marcaste con @.</p>${(c.personas || []).map((p, i) => `<div class="f2"><span class="sm">${esc(p.n)}</span><input data-per="${i}" inputmode="decimal" value="${p.sd || 0}" aria-label="Sin detalle ${esc(p.n)}"></div>`).join('')}<div class="f2"><input id="x-pn" placeholder="Nueva persona" aria-label="Nombre de la persona"><button id="x-padd">Añadir</button></div>
  <h3 style="margin-top:8px">Lo que debes tú</h3>${(c.deudas || []).map((d, i) => `<div class="f2"><input data-dn="${i}" value="${esc(d.n)}" aria-label="Deuda"><input data-dm="${i}" inputmode="decimal" value="${d.m}" aria-label="Monto"></div>`).join('')}<button class="ghost" id="x-dadd">Añadir deuda</button><button class="pri" id="x-psave">Guardar</button></div>
  <div class="card"><h3>⚙️ Parámetros</h3><div class="f2"><div><label for="x-hor">Umbral hormiga (S/)</label><input id="x-hor" inputmode="decimal" value="${c.hormiga || 30}"></div><div><label for="x-aa">Ahorro anterior (S/)</label><input id="x-aa" inputmode="decimal" value="${c.ahorroAnterior || 0}"></div></div><button class="pri" id="x-parsave">Guardar</button></div>
  <div class="card"><h3>🔒 Seguridad</h3><p class="sm sl" style="margin:0">Tus datos viven solo en este iPhone, cifrados con tu PIN. Dodo se bloquea sola tras 5 minutos fuera.</p><button id="x-pin">Cambiar PIN</button><button id="x-lock">Bloquear ahora</button><button class="del" id="x-wipe">Borrar todo de este iPhone</button></div>
  </div><p class="xs sl" style="margin-top:18px">${S.D.movs.length.toLocaleString('es-PE')} movimientos · ${c.reglas.length} reglas · ${c.cuentas.length} cuentas</p>`;
  drawRules();
}
function drawRules() {
  const q = ($('x-rq')?.value || '').toLowerCase(), R = S.D.cfg.reglas;
  $('x-rules').innerHTML = R.map((r, i) => [r, i]).filter(([r]) => !q || (r.k + ' ' + r.co + ' ' + r.s).toLowerCase().includes(q)).slice(0, 120).map(([r, i]) => `<div class="r" data-ri="${i}" style="cursor:pointer"><span><b>#${i + 1} «${esc(r.k)}»</b><br><span class="xs sl">→ ${esc(r.co)} · ${esc(r.s)}${r.cf ? ' · confirmar' : ''}</span></span><span class="xs sl">editar</span></div>`).join('');
}
function editRule(i) {
  const R = S.D.cfg.reglas, r = i == null ? { k: '', co: '', s: S.D.cfg.subs[0]?.s || '', cf: false } : R[i];
  dialog(`<h3>${i == null ? 'Nueva regla' : 'Regla #' + (i + 1)}</h3><div><label for="r-k">Si la descripción contiene…</label><input id="r-k" value="${esc(r.k)}"></div><div><label for="r-co">Comercio</label><input id="r-co" value="${esc(r.co)}"></div><div><label for="r-s">Subcategoría</label><select id="r-s">${subsList().map(s => opt(s, s, s === r.s)).join('')}</select></div><label class="row" style="color:var(--ink)"><input type="checkbox" id="r-cf" ${r.cf ? 'checked' : ''} style="width:22px;min-height:22px"> Pedirme confirmar</label>${i != null ? `<div class="f2"><button id="r-up">Subir ↑</button><button id="r-dn">Bajar ↓</button></div>` : ''}<div class="row"><button class="pri" id="r-ok" style="flex:1">Guardar</button>${i != null ? '<button class="del" id="r-del">Borrar</button>' : ''}<button id="r-no">Cancelar</button></div>`, d => {
    $('r-no').onclick = () => d.close();
    $('r-ok').onclick = () => { const n = { k: $('r-k').value, co: $('r-co').value.trim() || $('r-k').value.trim(), s: $('r-s').value, cf: $('r-cf').checked }; if (!n.k.trim()) return toast('Escribe la palabra clave'); if (i == null) R.unshift(n); else R[i] = n; d.close(); changed(true); toast('Regla guardada · reclasifiqué tus movimientos'); };
    if (i != null) { $('r-del').onclick = () => { R.splice(i, 1); d.close(); changed(true); toast('Regla borrada'); }; $('r-up').onclick = () => { if (i > 0) { [R[i - 1], R[i]] = [R[i], R[i - 1]]; d.close(); changed(true); } }; $('r-dn').onclick = () => { if (i < R.length - 1) { [R[i + 1], R[i]] = [R[i], R[i + 1]]; d.close(); changed(true); } }; }
  });
}
$('x-body').addEventListener('input', e => { if (e.target.id === 'x-rq') drawRules(); });
$('x-body').addEventListener('click', async e => {
  const t = e.target, id = t.id, c = S.D.cfg;
  const ri = t.closest('[data-ri]'); if (ri) return editRule(+ri.dataset.ri);
  if (id === 'x-radd') return editRule(null);
  if (id === 'x-bk') return backup();
  if (id === 'x-rs') return pickFile(blob => ask('¿Reemplazar tus datos con ese respaldo?', 'Lo que tienes ahora en este iPhone se cambia por lo del respaldo.', 'Sí, restaurar', () => restoreFlow(blob)));
  if (id === 'x-xl') return exportXlsx();
  if (id === 'x-paste') return pasteDialog();
  if (t.dataset.cdel != null) { const i = +t.dataset.cdel, x = c.cuentas[i]; if (S.D.movs.some(m => m.c === x.n)) return toast('Esa cuenta tiene movimientos: no se puede quitar'); c.cuentas.splice(i, 1); return changed(true); }
  if (id === 'x-cadd') { const n = $('x-cn').value.trim(); if (!n || c.cuentas.some(x => x.n === n)) return; c.cuentas.push({ n, t: $('x-ct').value }); return changed(true); }
  if (id === 'x-sadd') { const n = $('x-sn').value.trim(); if (!n || c.subs.some(s => s.s === n)) return; c.subs.push({ s: n, c: $('x-sc').value, t: $('x-st').value, na: $('x-sna').value, h: $('x-sh').checked, p: 0 }); return changed(true); }
  if (id === 'x-ssave') { document.querySelectorAll('[data-sp]').forEach(i => { const v = num(i.value); c.subs[+i.dataset.sp].p = isFinite(v) ? v : 0; }); document.querySelectorAll('[data-usd]').forEach(i => { const v = num(i.value); const u = c.usd[+i.dataset.usd]; if (isFinite(v) && v !== u.s) { u.s = v; u.f = today(); } }); save(); return toast('Guardado'); }
  if (id === 'x-padd') { const n = $('x-pn').value.trim().replace(/^@/, ''); if (!n) return; (c.personas ??= []).push({ n, sd: 0 }); save(); return renderMas(); }
  if (id === 'x-dadd') { (c.deudas ??= []).push({ n: 'Nueva deuda', m: 0 }); return renderMas(); }
  if (id === 'x-psave') { document.querySelectorAll('[data-per]').forEach(i => c.personas[+i.dataset.per].sd = num(i.value) || 0); document.querySelectorAll('[data-dn]').forEach(i => c.deudas[+i.dataset.dn].n = i.value.trim()); document.querySelectorAll('[data-dm]').forEach(i => c.deudas[+i.dataset.dm].m = num(i.value) || 0); c.deudas = c.deudas.filter(d => d.n && d.m); save(); renderMas(); return toast('Guardado'); }
  if (id === 'x-parsave') { c.hormiga = num($('x-hor').value) || 30; c.ahorroAnterior = num($('x-aa').value) || 0; return changed(true); }
  if (id === 'x-lock') return lock();
  if (id === 'x-pin') return changePin();
  if (id === 'x-wipe') return ask('¿Borrar todo de este iPhone?', 'Se borran tus movimientos, reglas y ajustes de este iPhone. Tus respaldos en OneDrive no se tocan.', 'Sí, borrar todo', async () => { await kvDel('vault'); lock(); });
});
function changePin() {
  dialog(`<h3>Cambiar PIN</h3><input id="cp1" type="password" inputmode="numeric" maxlength="6" placeholder="PIN nuevo (6 números)" autocomplete="off"><input id="cp2" type="password" inputmode="numeric" maxlength="6" placeholder="Repítelo" autocomplete="off"><div class="row"><button class="pri" id="cp-ok">Cambiar</button><button id="cp-no">Cancelar</button></div><p class="xs sl">Tus respaldos anteriores siguen abriendo con el PIN de cuando se hicieron.</p>`, d => {
    $('cp-no').onclick = () => d.close();
    $('cp-ok').onclick = async () => { const a = $('cp1').value; if (!/^\d{6}$/.test(a) || a !== $('cp2').value) return toast('Revisa el PIN'); S.salt = crypto.getRandomValues(new Uint8Array(16)); S.key = await deriveKey(a, S.salt); save(); d.close(); toast('PIN cambiado'); };
  });
}

/* respaldo */
async function backup() {
  const blob = await seal({ ...S.D, movs: S.D.movs.map(strip) }, S.key, S.salt);
  const name = 'Dodo_respaldo_' + today() + '.dodo';
  const file = new File([JSON.stringify(blob)], name, { type: 'application/octet-stream' });
  const done = () => { S.D.meta.lastBackup = new Date().toISOString(); save(); render(); toast('Respaldo listo ✓'); };
  try {
    if (navigator.canShare && navigator.canShare({ files: [file] })) { await navigator.share({ files: [file], title: name }); return done(); }
  } catch (e) { if (e.name === 'AbortError') return toast('Respaldo cancelado'); }
  try { const url = URL.createObjectURL(file); const a = document.createElement('a'); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 4000); done(); }
  catch { toast('Este navegador no deja guardar archivos. Abre Dodo desde su ícono en el iPhone.'); }
}
function loadXLSX() { return window.XLSX ? Promise.resolve() : new Promise((ok, ko) => { const s = document.createElement('script'); s.src = 'https://cdnjs.cloudflare.com/ajax/libs/xlsx/0.18.5/xlsx.full.min.js'; s.onload = ok; s.onerror = () => ko(new Error('Sin conexión para preparar el Excel')); document.head.appendChild(s); }); }
async function exportXlsx() {
  try { await loadXLSX(); } catch (e) { return toast(e.message); }
  const from = $('x-from').value || '2000-01-01';
  const L = S.D.movs.filter(m => m.f >= from).slice().reverse();
  const toD = s => pd(s);
  const paste = [['Fecha', 'Cuenta', 'Descripción (tal como la da el banco)', 'Cargo / Gasto', 'Abono / Ingreso', 'Subcategoría manual (opcional)', 'Detalle: ¿en qué fue? (opcional)'], ...L.map(m => [toD(m.f), m.c, m.d, m.cg || null, m.ab || null, m.sm || null, m.det || null])];
  const all = [['Fecha', 'Cuenta', 'Descripción', 'Cargo', 'Abono', 'Monto neto', 'Comercio', 'Subcategoría', 'Categoría', 'Tipo', 'Naturaleza', 'Gasto contado', 'Ingreso contado', 'Detalle', 'Alerta'], ...S.D.movs.slice().reverse().map(m => { const k = m._k; return [toD(m.f), m.c, m.d, m.cg || null, m.ab || null, k.neto, k.co, k.sub, k.cat, k.tipo, k.nat, k.gc, k.ic, m.det || null, k.alerta || null]; })];
  const wb = XLSX.utils.book_new();
  const ws1 = XLSX.utils.aoa_to_sheet(paste, { cellDates: true, dateNF: 'dd/mm/yyyy' }); ws1['!cols'] = [{ wch: 11 }, { wch: 20 }, { wch: 34 }, { wch: 10 }, { wch: 10 }, { wch: 26 }, { wch: 30 }];
  const ws2 = XLSX.utils.aoa_to_sheet(all, { cellDates: true, dateNF: 'dd/mm/yyyy' });
  XLSX.utils.book_append_sheet(wb, ws1, 'Para pegar'); XLSX.utils.book_append_sheet(wb, ws2, 'Todo');
  const out = XLSX.write(wb, { type: 'array', bookType: 'xlsx' });
  const name = 'Dodo_' + today() + '.xlsx', file = new File([out], name, { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' });
  try { if (navigator.canShare && navigator.canShare({ files: [file] })) { await navigator.share({ files: [file], title: name }); S.D.meta.lastExport = today(); save(); return toast(`Excel listo: ${L.length} filas para pegar`); } } catch (e) { if (e.name === 'AbortError') return; }
  try { const url = URL.createObjectURL(file), a = document.createElement('a'); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove(); S.D.meta.lastExport = today(); save(); toast(`Excel listo: ${L.length} filas para pegar`); } catch { toast('Este navegador no deja guardar archivos'); }
}
function pasteDialog() {
  dialog(`<h3>Pegar filas</h3><p class="sm sl" style="margin:0">Copia filas de Excel (columnas Fecha, Cuenta, Descripción, Cargo, Abono y, si quieres, Subcategoría manual y Detalle) y pégalas aquí. Las fechas pueden ser 15/12/2026 o 2026-12-15.</p><textarea id="pt" rows="7" placeholder="15/12/2026	BCP Presupuesto	PLAZA VEA	38.20"></textarea><div><label for="pt-c">Si una fila no trae cuenta, usar</label><select id="pt-c">${cuentas().map(c => opt(c)).join('')}</select></div><div id="pt-msg" class="sm"></div><div class="row"><button class="pri" id="pt-ok">Revisar</button><button id="pt-no">Cancelar</button></div>`, d => {
    let rows = null;
    $('pt-no').onclick = () => d.close();
    $('pt-ok').onclick = () => {
      if (rows) { const keys = new Set(S.D.movs.map(m => m.f + '|' + m.c + '|' + String(m.d).trim() + '|' + r2(m.ab - m.cg))); let n = 0, dup = 0; for (const r of rows) { const k = r.f + '|' + r.c + '|' + String(r.d).trim() + '|' + r2(r.ab - r.cg); if (keys.has(k)) { dup++; continue; } S.D.movs.push(r); n++; } d.close(); changed(false); return toast(`${n} movimientos agregados${dup ? ` · ${dup} repetidos no se agregaron` : ''}`); }
      const lines = $('pt').value.split(/\r?\n/).filter(l => l.trim()); const out = [], bad = [];
      for (const l of lines) { const c = l.split('\t'); let f = (c[0] || '').trim(), m;
        if ((m = f.match(/^(\d{1,2})[\/\-.](\d{1,2})[\/\-.](\d{2,4})$/))) f = (m[3].length === 2 ? '20' + m[3] : m[3]) + '-' + pad(m[2]) + '-' + pad(m[1]); else if (!/^\d{4}-\d{2}-\d{2}$/.test(f)) { bad.push(l); continue; }
        const cg = Math.abs(num(c[3]) || 0), ab = Math.abs(num(c[4]) || 0); if (!c[2] || !(cg || ab)) { bad.push(l); continue; }
        out.push({ id: uid(), f, c: (c[1] || '').trim() || $('pt-c').value, d: c[2], cg, ab, sm: (c[5] || '').trim(), det: (c[6] || '').trim(), ts: Date.now() }); }
      if (!out.length) return $('pt-msg').textContent = 'No encontré filas válidas.';
      rows = out; const unk = [...new Set(out.map(r => r.c).filter(c => !cuentas().includes(c)))];
      $('pt-msg').innerHTML = `✓ ${out.length} filas listas${bad.length ? ` · ${bad.length} no se entendieron` : ''}${unk.length ? `<br>⚠ Cuentas que no tienes registradas: ${esc(unk.join(', '))}` : ''}`; $('pt-ok').textContent = 'Agregar ' + out.length;
    };
  });
}

/* service worker (solo en la app instalada) */
if ('serviceWorker' in navigator && location.protocol === 'https:' && !/claude|anthropic|usercontent/.test(location.host)) navigator.serviceWorker.register('sw.js').catch(() => {});
boot();
}
