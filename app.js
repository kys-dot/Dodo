/* Dodo v2 · app */
{
const E = window.DodoEngine;
const $ = i => document.getElementById(i);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const pad = n => String(n).padStart(2, '0');
const ymd = d => d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
const today = () => ymd(new Date());
const pd = s => { const [a, b, c] = s.split('-').map(Number); return new Date(a, b - 1, c); };
const addDays = (s, n) => { const d = pd(s); d.setDate(d.getDate() + n); return ymd(d); };
const r2 = x => Math.round(x * 100) / 100;
const fmt = n => (n < 0 ? '−' : '') + 'S/ ' + Math.abs(+n || 0).toLocaleString('es-PE', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const fmt0 = n => (n < -0.5 ? '−' : '') + 'S/ ' + Math.abs(Math.round(+n || 0)).toLocaleString('es-PE');
const pct = x => x == null || !isFinite(x) ? '—' : Math.round(x * 100) + '%';
const num = v => { let s = String(v ?? '').replace(/S\/|\s/gi, ''); if (/,\d{1,2}$/.test(s) && !/\.\d/.test(s)) s = s.replace(/\./g, '').replace(',', '.'); else s = s.replace(/,/g, ''); const x = parseFloat(s); return isFinite(x) ? r2(x) : NaN; };
const MES = ['Ene', 'Feb', 'Mar', 'Abr', 'May', 'Jun', 'Jul', 'Ago', 'Set', 'Oct', 'Nov', 'Dic'];
const MESL = ['enero', 'febrero', 'marzo', 'abril', 'mayo', 'junio', 'julio', 'agosto', 'setiembre', 'octubre', 'noviembre', 'diciembre'];
const cap = s => s.charAt(0).toUpperCase() + s.slice(1);
const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
const opt = (v, t, sel) => `<option value="${esc(v)}"${sel ? ' selected' : ''}>${esc(t ?? v)}</option>`;
const sem = (p, meta) => p == null ? '' : p >= meta ? '🟢' : p >= 0 ? '🟡' : '🔴';
const dshort = s => pd(s).toLocaleDateString('es-PE', { day: 'numeric', month: 'short' });
const dlong = s => cap(pd(s).toLocaleDateString('es-PE', { weekday: 'long', day: 'numeric', month: 'short', year: 'numeric' }));
const monday = s => { const d = pd(s); d.setDate(d.getDate() - ((d.getDay() + 6) % 7)); return ymd(d); };
const ymKey = ym => ym.replace('-', '');
const COLS = Array.from({ length: 12 }, (_, i) => `var(--c${i})`);
const MOODS = ['🥳 Feliz', '😊 Tranquila', '😐 Normal', '😴 Cansada', '😟 Preocupada', '😤 Estresada', '😢 Triste'];
const TIPS = ['Págate primero: el día que cobras, mueve tu ahorro antes de gastar.', 'Si te pasas un mes, recórtalo el siguiente; no saques del ahorro.', 'Anota apenas yapees: lo que no se anota, se olvida.', 'Los gastos hormiga suman: un café al día son ~S/ 150 al mes.', 'Antes de comprar un gusto grande, espera 48 horas.', 'Tarjeta = medio de pago, no plata extra: págala completa.', 'Si te suben el sueldo, el gasto se queda igual y la diferencia va al ahorro.', 'Revisa tus suscripciones: ¿todas las usas este mes?'];

/* ---------- cifrado e IndexedDB ---------- */
const b64 = buf => { const u = new Uint8Array(buf); let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); };
const ub64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
async function pinKey(pin, salt) { const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveKey']); return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 250000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); }
async function hkdfKey(bytes, info) { const base = await crypto.subtle.importKey('raw', bytes, 'HKDF', false, ['deriveKey']); return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: new TextEncoder().encode(info) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); }
async function enc(key, bytes) { const iv = rnd(12); const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes); return { iv: b64(iv), ct: b64(ct) }; }
async function dec(key, o) { return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ub64(o.iv) }, key, ub64(o.ct))); }
const dekKey = raw => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
async function wrapPin(dekRaw, pin) { const salt = rnd(16); const k = await pinKey(pin, salt); return { salt: b64(salt), ...(await enc(k, dekRaw)) }; }
// formato 2: datos cifrados con una llave aleatoria (DEK); la DEK va envuelta con tu PIN y, si activas Face ID, con tu passkey
async function sealData(obj) { return { dodo: 2, pin: S.pinWrap, data: await enc(await dekKey(S.dek), new TextEncoder().encode(JSON.stringify(obj))), at: new Date().toISOString() }; }
async function openWithPin(blob, pin) {
  if (blob.dodo === 2) { const k = await pinKey(pin, ub64(blob.pin.salt)); const dek = await dec(k, blob.pin); const pt = await dec(await dekKey(dek), blob.data); return { data: JSON.parse(new TextDecoder().decode(pt)), dek, pinWrap: blob.pin }; }
  const k = await pinKey(pin, ub64(blob.salt)); const pt = await dec(k, blob); // formato 1
  const dek = rnd(32); return { data: JSON.parse(new TextDecoder().decode(pt)), dek, pinWrap: await wrapPin(dek, pin), migrated: true };
}
let idb;
function db() { return idb ??= new Promise((ok, ko) => { const r = indexedDB.open('dodo', 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => ok(r.result); r.onerror = () => ko(r.error); }); }
async function kvGet(k) { const d = await db(); return new Promise((ok, ko) => { const r = d.transaction('kv').objectStore('kv').get(k); r.onsuccess = () => ok(r.result); r.onerror = () => ko(r.error); }); }
async function kvSet(k, v) { const d = await db(); return new Promise((ok, ko) => { const t = d.transaction('kv', 'readwrite'); t.objectStore('kv').put(v, k); t.oncomplete = () => ok(); t.onerror = () => ko(t.error); t.onabort = () => ko(t.error || new Error('sin espacio')); }); }
async function kvKeys(pre) { const d = await db(); return new Promise(ok => { const r = d.transaction('kv').objectStore('kv').getAllKeys(IDBKeyRange.bound(pre, pre + '\uffff')); r.onsuccess = () => ok(r.result || []); r.onerror = () => ok([]); }); }
async function kvDelPre(pre) { const d = await db(); return new Promise(ok => { const t = d.transaction('kv', 'readwrite'); t.objectStore('kv').delete(IDBKeyRange.bound(pre, pre + '\uffff')); t.oncomplete = () => ok(); t.onerror = () => ok(); }); }
async function kvDel(k) { const d = await db(); return new Promise(ok => { const t = d.transaction('kv', 'readwrite'); t.objectStore('kv').delete(k); t.oncomplete = () => ok(); }); }

/* ---------- estado ---------- */
const S = { D: null, P: null, dek: null, pinWrap: null, bio: null, view: 'hoy', a: 'panel', ay: null, am: 0, limit: 250, ft: 'g', pm: null };
const yearNow = () => new Date().getFullYear();
const C = () => S.D.cfg;
function strip(m) { const o = { ...m }; delete o._k; return o; }
function recompute(all = true) {
  S.P = E.prepare(C());
  for (const m of S.D.movs) if (all || !m._k) m._k = E.classify(S.P, m);
  S.D.movs.sort((a, b) => a.f < b.f ? 1 : a.f > b.f ? -1 : (b.ts || 0) - (a.ts || 0) || (a.id < b.id ? 1 : -1));
  S.bal = E.balances(S.P, S.D.movs);
}
let saveT;
async function persist() { const v = await sealData({ ...S.D, movs: S.D.movs.map(strip) }); if (S.bio) v.bio = S.bio; await kvSet('vault', v); }
function save() { clearTimeout(saveT); $('hstat').textContent = 'Guardando…'; saveT = setTimeout(async () => { try { await persist(); $('hstat').textContent = 'Guardado ✓'; } catch (e) { $('hstat').textContent = 'No se pudo guardar'; toast('No se pudo guardar: ' + e.message); } }, 250); }
function changed(all) { recompute(all); try { syncPlan(); } catch (e) { console.error(e); } save(); render(); } // primero se clasifican los movimientos nuevos; luego se actualiza tu plan

/* ---------- bloqueo, PIN y Face ID ---------- */
const LB = $('lockbox'), logo = LB.querySelector('.logo').outerHTML;
const pinInput = (id, ph = '') => `<input id="${id}" type="password" inputmode="numeric" pattern="[0-9]*" maxlength="6" autocomplete="off" aria-label="PIN" placeholder="${ph}">`;
function lockScreen(html) { $('lock').style.display = 'flex'; LB.innerHTML = logo + html; ['hdr', 'nav', 'app'].forEach(i => $(i).hidden = true); }
function unlocked() { $('lock').style.display = 'none'; ['hdr', 'nav', 'app'].forEach(i => $(i).hidden = false); route(); }
async function boot() {
  let v = null;
  try { v = await kvGet('vault'); } catch (e) { lockScreen(`<h1>Dodo</h1><p>Dodo no pudo abrir tus datos. <b>No se borraron.</b></p><p class="sm">Casi siempre es porque <b>tu iPhone se quedó sin espacio</b>. Libera espacio (Ajustes → General → Almacenamiento del iPhone), cierra Dodo por completo y vuelve a abrirla.</p><p class="xs">Si abriste Dodo desde Safari, ábrela desde su ícono. (Detalle: ${esc(e.message)})</p>`); return; }
  v ? pinScreen(v) : welcome();
}
function welcome() {
  lockScreen(`<h1>Dodo</h1><p>Tu plata, clara y solo tuya.</p><button class="pri" id="w-rest">Restaurar desde respaldo</button><button id="w-new">Empezar de cero</button><p class="sm">Restaurar = cargar un archivo de respaldo (.json o .dodo): el inicial con tu historia o tu último respaldo.</p>`);
  $('w-rest').onclick = () => pickFile(restoreFlow); $('w-new').onclick = () => newPin(fresh());
}
function fresh() { return { v: 2, movs: [], cfg: { cuentas: [{ n: 'BCP Presupuesto', t: 'Cuenta' }], subs: [], reglas: [], personas: [], deudas: [], plan: null, tope: 685, hormiga: 30, ahorroAnterior: 0, yape: ['YAPE', 'PLIN'], noTarj: [], pres: {}, grupos: {}, metas: [], diario: [], agenda: [], tarjetas: [] }, meta: { created: today() } }; }
async function afterOpen(o, vault) {
  S.D = o.data; S.dek = o.dek; S.pinWrap = o.pinWrap; S.bio = vault?.bio || null; S.D.meta ??= {};
  if (S.D.cfg.cuotas?.length) ensureSubs();
  recompute(); if (S.D.cfg.cuotas?.length && genCuotas()) { recompute(false); save(); }
  setTimeout(() => limpiarHuerfanas().catch(() => { }), 4000); if (o.migrated) await persist(); unlocked();
}
function pinScreen(vault) {
  const bio = vault.bio && window.PublicKeyCredential;
  lockScreen(`<h1>Dodo</h1><p>Pon tu PIN</p>${pinInput('pin')}<div class="msg" id="pmsg"></div><button class="pri" id="pok">Entrar</button>${bio ? '<button id="pbio">🙂 Entrar con Face ID</button>' : ''}<button id="pforgot" style="background:none;border:0;text-decoration:underline">¿Olvidaste tu PIN?</button>`);
  const inp = $('pin');
  const go = async () => { if (inp.value.length < 4) return; $('pmsg').textContent = 'Abriendo…'; try { await afterOpen(await openWithPin(vault, inp.value), vault); } catch { $('pmsg').textContent = 'PIN incorrecto'; inp.value = ''; inp.focus(); } };
  inp.addEventListener('input', () => { if (inp.value.length === 6) go(); });
  $('pok').onclick = go;
  if (bio) { $('pbio').onclick = () => bioUnlock(vault); if (!S.bioTried) { S.bioTried = 1; setTimeout(() => bioUnlock(vault), 300); } } else setTimeout(() => inp.focus(), 50);
  $('pforgot').onclick = () => { $('pmsg').innerHTML = 'Sin el PIN no se pueden abrir los datos. Puedes <button id="preset" style="min-height:32px;padding:2px 8px">borrar y restaurar</button> desde tu último respaldo.'; $('preset').onclick = () => ask('¿Borrar los datos de este iPhone?', 'Luego podrás restaurar desde tu último respaldo. Lo que no esté respaldado se pierde.', 'Sí, borrar', async () => { await kvDel('vault'); welcome(); }); };
}
async function bioPrf(credId, salt) {
  const a = await navigator.credentials.get({ publicKey: { challenge: rnd(32), allowCredentials: [{ type: 'public-key', id: ub64(credId) }], userVerification: 'required', timeout: 60000, extensions: { prf: { eval: { first: ub64(salt) } } } } });
  const r = a.getClientExtensionResults()?.prf?.results?.first; if (!r) throw new Error('sin PRF'); return new Uint8Array(r);
}
async function bioUnlock(vault) {
  try { $('pmsg').textContent = 'Mirando…'; const prf = await bioPrf(vault.bio.id, vault.bio.salt); const k = await hkdfKey(prf, 'dodo-faceid'); const dek = await dec(k, vault.bio); const pt = await dec(await dekKey(dek), vault.data);
    await afterOpen({ data: JSON.parse(new TextDecoder().decode(pt)), dek, pinWrap: vault.pin }, vault); }
  catch (e) { $('pmsg').textContent = e.name === 'NotAllowedError' ? 'Usa tu PIN' : 'Face ID no funcionó: usa tu PIN'; $('pin')?.focus(); }
}
async function enableBio() {
  if (!window.PublicKeyCredential) return toast('Este navegador no permite Face ID');
  try {
    const salt = rnd(32);
    const cred = await navigator.credentials.create({ publicKey: { rp: { name: 'Dodo' }, user: { id: rnd(16), name: 'Dodo', displayName: 'Dodo' }, challenge: rnd(32), pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }], authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required' }, timeout: 60000, extensions: { prf: { eval: { first: salt } } } } });
    const ext = cred.getClientExtensionResults()?.prf; if (ext && ext.enabled === false) throw new Error('prf');
    const id = b64(cred.rawId); let out = ext?.results?.first ? new Uint8Array(ext.results.first) : await bioPrf(id, b64(salt));
    const k = await hkdfKey(out, 'dodo-faceid'); S.bio = { id, salt: b64(salt), ...(await enc(k, S.dek)) };
    await persist(); renderMas(); toast('Face ID activado 🙂');
  } catch (e) { toast(e.message === 'prf' || e.message === 'sin PRF' ? 'Tu iPhone no permite Face ID para esta app (necesita iOS 18 o más)' : 'No se activó Face ID'); }
}
function newPin(data, keepDek) {
  lockScreen(`<h1>Crea tu PIN</h1><p>6 números. Con él se cifran tus datos en este iPhone.</p>${pinInput('pin1')}${pinInput('pin2', 'Repítelo')}<div class="msg" id="pmsg"></div><button class="pri" id="pok">Guardar PIN</button>`);
  $('pin1').focus();
  $('pok').onclick = async () => {
    const a = $('pin1').value, b = $('pin2').value;
    if (!/^\d{6}$/.test(a)) return $('pmsg').textContent = 'Usa 6 números'; if (a !== b) return $('pmsg').textContent = 'No coinciden';
    $('pmsg').textContent = 'Cifrando…'; $('pok').disabled = true;
    const lento = setTimeout(() => { $('pmsg').innerHTML = 'Sigue cifrando… si en 1 minuto no avanza, refresca la página y vuelve a restaurar.<br><span class="xs">En una <b>pestaña privada</b> de Safari a veces no deja guardar: prueba en una normal.</span>'; }, 20000);
    try { S.dek = keepDek || rnd(32); S.pinWrap = await wrapPin(S.dek, a); S.bio = null;
      S.D = data; S.D.meta ??= {}; recompute(); await persist(); clearTimeout(lento); unlocked(); toast('Listo. Tus datos están cifrados con tu PIN.'); }
    catch (e) { clearTimeout(lento); $('pok').disabled = false; $('pmsg').innerHTML = `No se pudo guardar (${esc(e.message || e.name || 'error')}).<br><span class="xs">Si estás en una <b>pestaña privada</b>, prueba en una normal. Si no, libera espacio en tu iPhone y vuelve a intentar.</span>`; }
  };
}
function pickFile(cb) { const f = $('fileIn'); f.value = ''; f.onchange = async () => { const file = f.files[0]; if (!file) return; try { cb(JSON.parse(await file.text())); } catch { toast('Ese archivo no es un respaldo de Dodo'); } }; f.click(); }
function restoreFlow(blob, merge) {
  if (!blob?.dodo) return toast('Ese archivo no es un respaldo de Dodo');
  lockScreen(`<h1>${merge ? 'Complemento' : 'Restaurar'}</h1><p>Archivo del ${esc(new Date(blob.at).toLocaleString('es-PE'))}. Pon el PIN o código con que se guardó.</p>${pinInput('pin')}<div class="msg" id="pmsg"></div><button class="pri" id="pok">Abrir</button><button id="pback">Volver</button>`);
  $('pin').focus(); $('pback').onclick = () => S.D ? unlocked() : boot();
  $('pok').onclick = async () => {
    $('pmsg').textContent = 'Abriendo…';
    try {
      const o = await openWithPin(blob, $('pin').value);
      if (o.data.patch) { if (!S.D) return $('pmsg').textContent = 'Primero restaura tu respaldo y luego carga el complemento (en Más).'; applyPatch(o.data); return; }
      $('pmsg').textContent = `✓ ${o.data.movs.length.toLocaleString('es-PE')} movimientos`; setTimeout(() => newPin(o.data, o.dek), 700);
    } catch { $('pmsg').textContent = 'Código incorrecto'; }
  };
}
function applyPatch(p) {
  const c = C(); let n = 0;
  const blank = (v, k) => k === 'habitos' || v == null || v === '' || v === false || v === 0 || (Array.isArray(v) ? !v.length : typeof v === 'object' && Object.entries(v).every(([kk, vv]) => blank(vv, kk)));
  for (const [k, v] of Object.entries(p.cfg || {})) { if (blank(c[k], k)) { c[k] = v; n++; } }
  const ids = new Set(S.D.movs.map(m => m.id)); for (const m of p.movs || []) if (!ids.has(m.id)) { S.D.movs.push(m); n++; }
  S.D.meta = { ...S.D.meta, ...(p.meta || {}) }; changed(true); unlocked(); toast(n ? 'Complemento cargado ✓' : 'Ya tenías todo eso');
}
function lock() { phClear(); S.D = null; S.dek = null; S.bioTried = 1; boot(); }
$('lockbtn').onclick = lock;
let hiddenAt = 0;
document.addEventListener('visibilitychange', () => { if (document.hidden) hiddenAt = Date.now(); else if (S.D && hiddenAt && Date.now() - hiddenAt > 5 * 60e3) lock(); });

/* ---------- utilidades UI ---------- */
let tt;
function toast(m, undo) { const tw = $('toast'), dl = $('dlg'); if (dl?.open) { if (tw.parentNode !== dl) dl.appendChild(tw); } else if (tw.parentNode !== document.body) document.body.appendChild(tw); $('t-msg').textContent = m; const b = $('t-btn'); b.hidden = !undo; b.onclick = () => { b.hidden = true; $('toast').style.display = 'none'; undo(); }; $('toast').style.display = 'flex'; clearTimeout(tt); tt = setTimeout(() => $('toast').style.display = 'none', undo ? 6000 : 3500); }
function dialog(html, bind, sheet) { const d = $('dlg'); d.className = sheet ? 'sheet' : ''; $('dlg-in').innerHTML = html; bind?.(d); if (!d.open) d.showModal(); return d; }
function ask(t, body, yes, fn, no) { dialog(`<h3>${esc(t)}</h3><p class="sm">${esc(body)}</p><div class="row"><button class="pri" id="d-yes">${esc(yes)}</button><button id="d-no">Cancelar</button></div>`, d => { let si = false; $('d-yes').onclick = () => { si = true; d.close(); fn(); }; $('d-no').onclick = () => d.close(); if (no) d.addEventListener('close', () => { if (!si) no(); }, { once: true }); }); }
$('dlg').addEventListener('click', e => { if (e.target === $('dlg')) $('dlg').close(); if (e.target.closest('[data-close]')) $('dlg').close(); });
const cuentas = () => C().cuentas.map(c => c.n);
const cuentasAct = () => C().cuentas.filter(c => !c.off).map(c => c.n); // las cerradas no salen para anotar (su historia se queda)
const subsList = () => C().subs.map(s => s.s);
const years = () => [...new Set(S.D.movs.map(m => m._k.y))].sort((a, b) => b - a);
const sumBy = types => { let s = 0; for (const [c, v] of S.bal.bal) if (types.includes(S.P.ctaTipo.get(c) || 'Cuenta')) s += v; return s; };
function monthAgg(y) {
  const A = Array.from({ length: 12 }, () => ({ ing: 0, gas: 0, int: 0, hor: 0 }));
  for (const m of S.D.movs) { const k = m._k; if (k.y !== y) continue; const a = A[k.mo - 1]; a.ing += k.ic; a.gas += k.gc; a.hor += k.hormiga; if (k.sub === 'Intereses ganados') a.int += k.ic; }
  return A;
}
const grupo = sub => C().grupos?.[sub] || (S.P.subs.get(sub)?.t === 'Gasto' ? 'Variables' : '');
function presDir(sub, ym) { const p = C().pres?.[sub]; if (!p) return (S.P.subs.get(sub)?.p) || 0; const v = p.m?.[ymKey(ym)]; return v ?? p.b ?? 0; }
const presSub = (sub, ym, opt) => r2(presDir(sub, ym) + ptSub(sub, ym, opt)); // monto directo + tus partidas
function presMonth(ym, opt) { let t = 0; for (const s of C().subs) if (s.t === 'Gasto') t += presSub(s.s, ym, opt); return t || C().tope || 685; }
const topeOpt = ym => presMonth(ym, true);
const topeMonth = ym => presMonth(ym);
/* ---------- SOBRES: lo que no gastas de una subcategoría se guarda para después ---------- */
const SOB_DEF = new Set(['Limpieza del hogar', 'Farmacia y médico', 'Belleza y cuidado personal', 'Libros y útiles', 'Imprevistos', 'Ropa y accesorios', 'Regalos', 'Salidas y fiestas', 'Cine y shows', 'Tecnología y hogar', 'Viajes y hospedaje', 'Deporte', 'Cursos y diplomados', 'Trámites y certificados', 'Hobbies', 'Otras compras']);
const hasPres = sub => { const p = C().pres?.[sub]; return (!!p && (p.b > 0 || Object.values(p.m || {}).some(v => v > 0))) || (C().part || []).some(x => x.s === sub && !x.dev); };
const isSobre = sub => { if (!hasPres(sub)) return false; const v = C().sobres?.[sub]; return v == null ? SOB_DEF.has(sub) : !!v; };
const sobDesde = () => C().sobresDesde || '2027-01';
const isSobreAt = (sub, ym) => ym >= sobDesde() && isSobre(sub);
function monthsBetween(a, b) { const out = []; let [y, m] = a.split('-').map(Number); const [Y, M] = b.split('-').map(Number); while (y < Y || (y === Y && m <= M)) { out.push(`${y}-${pad(m)}`); if (++m > 12) { m = 1; y++; } } return out; }
function sobresAll(ym = today().slice(0, 7)) {
  // Cada sobre junta lo que no gastas. Se cierra cada 31-dic (lo que sobra pasa a tu ahorro) y vuelve a 0 en enero.
  // Puedes adelantar (gastar antes de juntar) hasta lo que falta poner en el año: se recupera con los meses que vienen.
  const desde = sobDesde(), res = new Map(); if (ym < desde) return res;
  const months = monthsBetween(desde, ym), g = new Map(), aj = C().sobresAj || [], y = ym.slice(0, 4);
  for (const m of S.D.movs) { const k = m._k; if (!k.gc || k.ym < desde || k.ym > ym) continue; const key = k.sub + '|' + k.ym; g.set(key, (g.get(key) || 0) + k.gc); }
  // La plata es una sola: si en un mes te pasas en categorías SIN sobre (y no lo compensas con otras sin sobre),
  // ese exceso se pagó con lo que ibas juntando en tus sobres → se les descuenta (en proporción) y queda anotado como «cubrió».
  const SB = C().subs.filter(sb => sb.t === 'Gasto' && isSobre(sb.s)), sbSet = new Set(SB.map(x => x.s)), st = new Map(SB.map(sb => [sb.s, { bal: 0, hist: [], cierres: {} }]));
  const noSob = C().subs.filter(sb => sb.t === 'Gasto' && !sbSet.has(sb.s)).map(x => x.s), gBy = new Map();
  for (const [key, v] of g) { const [sub, mo] = key.split('|'); if (!sbSet.has(sub)) gBy.set(mo, (gBy.get(mo) || 0) + v); }
  for (const mo of months) {
    for (const sb of SB) { const o = st.get(sb.s); if (mo.endsWith('-01') && mo !== desde) { o.cierres[+mo.slice(0, 4) - 1] = o.bal; o.bal = 0; }
      const p = presSub(sb.s, mo), gg = g.get(sb.s + '|' + mo) || 0, a = aj.filter(x => x.s === sb.s && x.f.slice(0, 7) === mo).reduce((t, x) => t + x.m, 0), carry = o.bal; o.bal = r2(o.bal + p + a - gg); o.hist.push({ ym: mo, p, g: gg, a, carry, s: o.bal, cub: 0 }); }
    const N = noSob.reduce((t, x) => t + presSub(x, mo), 0) - (gBy.get(mo) || 0);
    if (N < -0.5) { const pos = SB.map(sb => st.get(sb.s)).filter(o => o.bal > 0.004), tot = pos.reduce((t, o) => t + o.bal, 0), take = Math.min(-N, tot);
      for (const o of pos) { const c = r2(take * o.bal / tot), h = o.hist.at(-1); o.bal = r2(o.bal - c); h.cub = c; h.s = o.bal; } }
  }
  for (const sb of SB) { const { hist, cierres } = st.get(sb.s);
    if (!hist.some(h => h.p || h.g || h.a)) continue; const L = hist.at(-1), avail = Math.max(0, L.carry + L.p + L.a - L.cub);
    let fut = 0; for (let mm = +ym.slice(5) + 1; mm <= 12; mm++) fut += presSub(sb.s, `${y}-${pad(mm)}`);
    const cap = Math.max(0, L.carry + L.p + L.a - L.cub + fut);
    res.set(sb.s, { s: sb.s, c: sb.c, hist, cierres, carry: L.carry, p: L.p, g: L.g, a: L.a, cub: L.cub, avail, fut, saldo: L.s, adelanto: Math.max(0, -L.s), over: Math.max(0, L.g - cap), yover: Math.max(0, -(L.s + fut)) }); }
  return res;
}
function topeDia(ym) { let t = 0, any = false; for (const s of C().subs) if (s.t === 'Gasto') { const p = presSub(s.s, ym); if (!isSobreAt(s.s, ym)) t += p; else if (p) any = true; } return t || (any ? 0 : presMonth(ym)); }
const sobreAcct = () => C().cuentas.find(c => /sobrante/i.test(c.n))?.n;
function teDeben() { return meDeben().reduce((s, x) => s + Math.max(0, x.pend), 0); }
const deudas = () => (C().deudas || []).reduce((s, d) => s + (+d.m || 0), 0);
function yearSaving(y) { let i = 0, g = 0; for (const m of S.D.movs) if (m._k.y === y) { i += m._k.ic; g += m._k.gc; } return i - g; }
function anteriorAt(y, mo) { // «ahorro anterior» al empezar el periodo (como en tu Panel)
  const base = C().ahorroAnterior || 0, b = C().ahorroAnteriorYear || 2026;
  let v = base; if (y > b) for (let k = b; k < y; k++) v += yearSaving(k); else for (let k = y; k < b; k++) v -= yearSaving(k);
  if (mo) { for (const m of S.D.movs) if (m._k.y === y && m._k.mo < mo) v += m._k.ic - m._k.gc; }
  return v;
}

/* ---------- gráficos ---------- */
function donut(items, { center = '', sub = '', sel = '', id = 'dn', noLeg = false } = {}) {
  const tot = items.reduce((s, x) => s + x.v, 0) || 1, R = 70, Cc = 2 * Math.PI * R; let off = 0;
  const segs = items.map((x, i) => { const len = x.v / tot * Cc; const s = `<circle class="seg${sel && sel !== x.k ? ' dim' : ''}" data-dk="${esc(x.k)}" cx="90" cy="90" r="${R}" fill="none" stroke="${CATICO[x.k] ? catCol(x.k) : COLS[i % 12]}" stroke-width="26" stroke-dasharray="${len} ${Cc - len}" stroke-dashoffset="${-off}" transform="rotate(-90 90 90)"><title>${esc(x.k)}</title></circle>`; off += len; return s; }).join('');
  return `<div class="donut" data-donut="${id}"><svg viewBox="0 0 180 180" role="img" aria-label="Gráfico de aro">${segs}<text x="90" y="86" text-anchor="middle" font-size="17" font-weight="800" fill="currentColor">${esc(center)}</text><text x="90" y="106" text-anchor="middle" font-size="11" fill="currentColor" opacity=".65">${esc(sub)}</text></svg>
  ${noLeg ? '' : `<div class="leg">${items.map((x, i) => `<button type="button" data-dk="${esc(x.k)}" aria-pressed="${sel === x.k}"><i style="background:${CATICO[x.k] ? catCol(x.k) : COLS[i % 12]}"></i><span>${CATICO[x.k] ? CATICO[x.k][0] + ' ' : SUBICO[x.k] ? SUBICO[x.k] + ' ' : ''}${esc(x.k)}</span><span class="num">${esc(fmt0(x.v))} <span class="sl xs">${pct(x.v / tot)}</span></span></button>`).join('')}</div>`}</div>`;
}
function vbars(cols, { sel = -1, id = 'vb', colors = ['var(--g)', 'var(--ink)'] } = {}) {
  const mx = Math.max(1, ...cols.flatMap(c => c.v));
  return `<div class="vb" data-vb="${id}">${cols.map((c, i) => `<button type="button" data-vi="${i}" aria-pressed="${sel === i}" aria-label="${esc(c.l)}"><div class="b">${c.v.map((v, j) => `<i style="height:${Math.max(1, v / mx * 100)}%;background:${c.c?.[j] || colors[j % colors.length]}"></i>`).join('')}</div><span>${esc(c.l)}</span></button>`).join('')}</div>`;
}
const ring = (p, col = 'var(--g)', label = '') => { const R = 36, Cc = 2 * Math.PI * R, v = Math.max(0, Math.min(1, p || 0)); return `<svg class="ring" viewBox="0 0 84 84"><circle cx="42" cy="42" r="${R}" fill="none" stroke="var(--ln)" stroke-width="9"/>${v > 0 ? `<circle cx="42" cy="42" r="${R}" fill="none" stroke="${col}" stroke-width="9" stroke-linecap="round" stroke-dasharray="${v * Cc} ${Cc}" transform="rotate(-90 42 42)"/>` : ''}<text x="42" y="47" text-anchor="middle" font-size="16" font-weight="800" fill="currentColor">${esc(label || pct(p))}</text></svg>`; };

/* ---------- ruta ---------- */
const VIEWS = ['hoy', 'movs', 'analisis', 'metas', 'mas'];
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
  if (v === 'hoy') renderHoy(nav); else if (v === 'movs') renderMovs(nav); else if (v === 'analisis') renderA(); else if (v === 'metas') renderMetas(); else renderMas();
  hydratePh(document);
  const lb = S.D.meta?.lastBackup, d = lb ? Math.round((pd(today()) - pd(ymd(new Date(lb)))) / 864e5) : null;
  if (!$('hstat').textContent.startsWith('Guard')) $('hstat').textContent = d == null ? 'Sin respaldo aún' : d <= 0 ? 'Respaldo: hoy' : d === 1 ? 'Respaldo: ayer' : `Respaldo: hace ${d} días`;
}
document.addEventListener('click', e => { const a = e.target.closest('[data-go]'); if (!a) return; const [v, sub] = a.dataset.go.split(':'); if (sub) S.a = sub; if (a.dataset.ph) S.ph = a.dataset.ph; if (a.dataset.ph === 'mes' && a.dataset.ym) { S.mmym = a.dataset.ym; S.mm = 'g'; } if (a.dataset.cdgo) { S.cd = a.dataset.cdgo; S.cm = S.cd.slice(0, 7); } if (a.dataset.ym) { S.ay = +a.dataset.ym.slice(0, 4); S.am = +a.dataset.ym.slice(5, 7); } if (a.dataset.al) S.fAl = true; $('dlg').open && $('dlg').close(); if (location.hash === '#' + v) route(); else location.hash = v; });

/* ---------- HOY ---------- */
function dayInfo() {
  const t = new Date(), ym = today().slice(0, 7), dim = new Date(t.getFullYear(), t.getMonth() + 1, 0).getDate(), rest = dim - t.getDate() + 1;
  let gm = 0, gh = 0; const SB = sobresAll(ym), ghs = new Map();
  for (const m of S.D.movs) { const k = m._k; if (k.ym !== ym || !k.gc) continue; if (SB.has(k.sub) || isSobreAt(k.sub, ym)) { if (m.f === today()) ghs.set(k.sub, (ghs.get(k.sub) || 0) + k.gc); continue; } gm += k.gc; if (m.f === today()) gh += k.gc; }
  for (const [sub, x] of SB) if (x.over > 0) { gm += x.over; gh += Math.min(ghs.get(sub) || 0, x.over); }
  const tope = topeDia(ym), libre = tope - gm, porDia = (libre + gh) / rest, queda = porDia - gh;
  return { tope, gm, gh, rest, libre, porDia, queda, dim };
}
function weekBudget(ws) { let b = 0; for (let i = 0; i < 7; i++) { const d = addDays(ws, i), ym = d.slice(0, 7), [y, mo] = ym.split('-').map(Number); b += topeDia(ym) / new Date(y, mo, 0).getDate(); } return b; }
function weekInfo(ws) { const we = addDays(ws, 6); let g = 0, gd = 0, i = 0, n = 0, hor = 0, nh = 0; const cats = {}, days = Array(7).fill(0); let big = null;
  for (const m of S.D.movs) { if (m.f < ws || m.f > we) continue; const k = m._k; g += k.gc; if (!isSobreAt(k.sub, k.ym)) gd += k.gc; i += k.ic; if (k.gc) { n++; cats[k.cat] = (cats[k.cat] || 0) + k.gc; days[(pd(m.f).getDay() + 6) % 7] += k.gc; if (!big || k.gc > big._k.gc) big = m; } if (k.hormiga) { hor += k.hormiga; nh++; } }
  return { ws, we, g, gd, i, n, cats: Object.entries(cats).sort((a, b) => b[1] - a[1]), days, big, hor, nh, pres: weekBudget(ws) };
}
function racha() {
  const by = {}; for (const m of S.D.movs) if (m._k.gc && !isSobreAt(m._k.sub, m._k.ym)) by[m.f] = (by[m.f] || 0) + m._k.gc;
  let n = 0; const d = new Date(); d.setDate(d.getDate() - 1); const first = S.D.movs.at(-1)?.f || today();
  while (ymd(d) >= first && n < 400) { const ym = ymd(d).slice(0, 7), [y, mo] = ym.split('-').map(Number); if ((by[ymd(d)] || 0) > topeDia(ym) / new Date(y, mo, 0).getDate()) break; n++; d.setDate(d.getDate() - 1); }
  return n;
}
function diaryFor(ws) { return (C().diario || []).find(x => x.f === ws); }
// ───── v18 ─────
// 🗓️ TU SEMANA (lun–dom): cuánto puedes gastar en variables y gustos. Los fijos (aporte al hogar, suscripciones…) van aparte.
const esVG = sub => { const g = grupo(sub); return g === 'Variables' || g === 'Gustos' || (!g && S.P.subs.get(sub)?.t === 'Gasto'); };
function vgMes(ym) { let t = 0; const L = []; for (const s of C().subs) if (s.t === 'Gasto' && esVG(s.s)) { const v = presSub(s.s, ym); if (v > 0.004) { t += v; L.push([s.s, v]); } } return { t: r2(t), L }; }
function semanaLibre(ref = today()) { const ws = monday(ref), we = addDays(ws, 6), dias = [];
  let pres = 0; for (let i = 0; i < 7; i++) { const d = addDays(ws, i), ym = d.slice(0, 7), [y, mo] = ym.split('-').map(Number), dim = new Date(y, mo, 0).getDate(), vm = vgMes(ym).t; dias.push({ d, ym, dim, vm, pd: vm / dim }); pres += vm / dim; }
  const movs = S.D.movs.filter(m => m.f >= ws && m.f <= we && m._k.gc > 0 && esVG(m._k.sub)).sort((a, b) => a.f < b.f ? -1 : 1), gas = movs.reduce((t, m) => t + m._k.gc, 0);
  const gHoy = movs.filter(m => m.f === ref).reduce((t, m) => t + m._k.gc, 0), rest = Math.max(1, Math.round((pd(we) - pd(ref)) / 864e5) + 1), libre = pres - gas, hoy = (libre + gHoy) / rest - gHoy;
  const p = pres > 0 ? gas / pres : 0; return { ws, we, dias, pres: r2(pres), gas: r2(gas), libre: r2(libre), p, col: p >= 1 ? 'var(--r)' : p >= 0.75 ? 'var(--y)' : 'var(--g)', movs, rest, hoy: r2(hoy), gHoy: r2(gHoy) }; }
function semanaDet() { const w = semanaLibre(), ym = today().slice(0, 7), V = vgMes(ym);
  dialog(`<h3>🗓️ Tu semana, paso a paso</h3><p class="xs sl" style="margin:0 0 6px">Semana de lunes ${esc(dshort(w.ws))} a domingo ${esc(dshort(w.we).replace(/\.$/, ''))}. Solo cuentan tus gastos 🛒 variables y 🎈 gustos: los 📌 fijos ya están separados.</p>
  <div class="card" style="padding:10px 12px"><b>1) Tu presupuesto de la semana</b>
  <p class="sm" style="margin:6px 0 0">Variables + gustos de ${esc(MESL[+ym.slice(5) - 1])}: <b class="num">${esc(fmt(V.t))}</b> ÷ ${w.dias[0].dim} días = <b class="num">${esc(fmt(V.t / w.dias[0].dim))}</b> por día</p>
  <p class="sm" style="margin:4px 0 0">${w.dias.map(x => `${esc(dshort(x.d))} ${esc(fmt(x.pd))}`).join(' + ')} = <b class="num">${esc(fmt(w.pres))}</b></p>
  <details style="margin-top:6px"><summary class="xs">Ver de dónde salen los ${esc(fmt0(V.t))} del mes (${V.L.length} subcategorías)</summary><div class="xs" style="margin-top:4px">${V.L.sort((a, b) => b[1] - a[1]).map(([s, v]) => `<div class="row sp"><span>${esc(s)} <span class="sl">${grupo(s) === 'Gustos' ? '🎈' : '🛒'}</span></span><span class="num">${esc(fmt(v))}</span></div>`).join('')}</div></details></div>
  <div class="card" style="padding:10px 12px;margin-top:8px"><b>2) Lo que llevas gastado</b>${w.movs.length ? w.movs.map(m => `<div class="row sp sm" style="margin-top:4px"><span>${esc(dshort(m.f))} · ${esc(m._k.co || m.d || m._k.sub)} <span class="xs sl">${esc(m._k.sub)}</span></span><span class="num">− ${esc(fmt(m._k.gc))}</span></div>`).join('') : '<p class="sm sl" style="margin:4px 0 0">Aún nada esta semana.</p>'}<div class="row sp sm" style="margin-top:6px;border-top:1px solid var(--ln);padding-top:6px"><b>Total</b><b class="num">${esc(fmt(w.gas))}</b></div></div>
  <div class="card" style="padding:10px 12px;margin-top:8px"><b>3) Lo que te queda</b><p class="sm" style="margin:6px 0 0"><span class="num">${esc(fmt(w.pres))}</span> − <span class="num">${esc(fmt(w.gas))}</span> = <b class="num ${w.libre < 0 ? 'neg' : 'pos'}">${esc(fmt(w.libre))}</b> (usaste ${Math.round(w.p * 100)}%: 🟢 menos de 75% · 🟡 75–99% · 🔴 100% o más)</p>
  <p class="sm" style="margin:4px 0 0">Para hoy: (${esc(fmt(w.libre))} + lo de hoy ${esc(fmt(w.gHoy))}) ÷ ${w.rest} ${w.rest === 1 ? 'día' : 'días'} que quedan − lo de hoy = <b class="num">${esc(fmt(w.hoy))}</b></p></div>
  <div class="row" style="margin-top:12px"><button data-close class="pri">Entendido</button></div>`); }
// 🏦 TU PLATA HOY: operativo · reserva de tarjeta · intocable · deudas → patrimonio neto
function patrimonio() { const acc = new Set(BUCKETS.flatMap(b => b.c)), O = [], RV = [], I = [], TJ = [];
  for (const [c, v] of S.bal.bal) { if (Math.abs(v) < 0.005) continue; const t = S.P.ctaTipo.get(c) || 'Cuenta'; if (t === 'Tarjeta de crédito') TJ.push([c, -v]); else if (t === 'Reserva pago tarjeta') RV.push([c, v]); else if (acc.has(c)) I.push([c, v]); else O.push([c, v]); }
  const tc = +C().tcUsd || 3.35, U = (C().usd || []).filter(u => +u.s).map(u => [u.n, +u.s, +u.s * tc]);
  const sum = L => L.reduce((t, x) => t + x[1], 0), o = sum(O), rv = sum(RV), i = sum(I), tj = sum(TJ), us = U.reduce((t, x) => t + x[2], 0), dd = deudas(), td = teDeben();
  const libre = o + rv - tj, neto = o + rv + i + us - tj - dd; return { O, RV, I, TJ, U, tc, o, rv, i, tj, us, dd, td, libre, neto, falta: Math.max(0, tj - rv) }; }
function patrimonioCard() { const P = patrimonio(), L = (arr, s = '') => arr.sort((a, b) => b[1] - a[1]).map(([n, v]) => `<div class="row sp xs" style="margin-top:2px"><span>${s}${esc(n)}</span><span class="num">${esc(fmt(v))}</span></div>`).join('');
  return `<div class="card" id="pat-card" style="margin-top:12px"><div class="row sp"><h3 style="margin:0">🏦 Tu plata hoy</h3><button type="button" class="ghost" data-go="mas" style="min-height:32px;font-size:12px">Cuadrar</button></div>
  <div style="display:grid;gap:8px;margin-top:8px">
  <div style="border-left:4px solid var(--g);padding-left:10px"><div class="row sp"><b>💳 Operativo</b><b class="num">${esc(fmt(P.libre))}</b></div><p class="xs sl" style="margin:0">Lo que puedes usar para vivir sin tocar tu ahorro.</p>${L(P.O)}${P.RV.length ? L(P.RV, '+ ') : ''}${P.tj > 0.5 ? `<div class="row sp xs neg" style="margin-top:2px"><span>− Ya gastado con tarjeta (por pagar)</span><span class="num">${esc(fmt(P.tj))}</span></div>` : ''}<p class="xs" style="margin:4px 0 0">${esc(fmt(P.o))}${P.rv ? ` + reserva ${esc(fmt(P.rv))}` : ''}${P.tj > 0.5 ? ` − tarjeta ${esc(fmt(P.tj))}` : ''} = <b class="num">${esc(fmt(P.libre))}</b>${P.falta > 0.5 ? ` · <span class="neg">⚠️ separa ${esc(fmt(P.falta))} para tu tarjeta</span>` : ''}</p></div>
  <div style="border-left:4px solid var(--c0);padding-left:10px"><div class="row sp"><b>🔒 Intocable</b><b class="num">${esc(fmt(P.i + P.us))}</b></div><p class="xs sl" style="margin:0">Tu ahorro e inversión: no es para gastos del día a día.</p>${L(P.I)}${P.U.map(([n, s, v]) => `<div class="row sp xs" style="margin-top:2px"><span>${esc(n)} · US$ ${esc(s.toFixed(2))} × ${esc(P.tc.toFixed(2))}</span><span class="num">${esc(fmt(v))}</span></div>`).join('')}</div>
  ${P.dd > 0.5 ? `<div style="border-left:4px solid var(--r);padding-left:10px"><div class="row sp"><b>🧾 Otras deudas</b><b class="num neg">− ${esc(fmt(P.dd))}</b></div>${(C().deudas || []).map(d => `<div class="row sp xs"><span>${esc(d.n)}</span><span class="num">${esc(fmt(+d.m || 0))}</span></div>`).join('')}</div>` : ''}
  <div style="border-top:2px solid var(--ink);padding-top:8px"><div class="row sp"><b>= Patrimonio neto</b><b class="num" style="font-size:20px">${esc(fmt(P.neto))}</b></div><p class="xs sl" style="margin:2px 0 0">Operativo ${esc(fmt0(P.libre))} + intocable ${esc(fmt0(P.i + P.us))}${P.dd > 0.5 ? ` − deudas ${esc(fmt0(P.dd))}` : ''}${P.td > 0.5 ? ` · 🤝 te deben ${esc(fmt0(P.td))} (no se suma hasta que te paguen)` : ''}. Dólares al tipo de cambio <button type="button" class="ghost" data-tcusd="1" style="min-height:28px;padding:0 8px;font-size:12px">${esc(P.tc.toFixed(2))} ✎</button></p></div></div></div>`; }
function patrimonioEvo() { const pts = []; for (let k = 11; k >= 0; k--) { const d = new Date(); d.setDate(1); d.setMonth(d.getMonth() - k); const end = ymd(new Date(d.getFullYear(), d.getMonth() + 1, 0)), e2 = end > today() ? today() : end, b = E.balances(S.P, S.D.movs, e2).bal; let v = 0; for (const [, x] of b) v += x; pts.push({ l: MES[d.getMonth()].slice(0, 3) + (d.getMonth() === 0 ? ' ' + String(d.getFullYear()).slice(2) : ''), v }); }
  const first = pts.findIndex(p => Math.abs(p.v) > 0.5); const P2 = pts.slice(Math.max(0, first)); if (P2.length < 2) return ''; const dlt = P2.at(-1).v - P2[0].v;
  return `<div class="card" style="margin-top:14px"><div class="row sp"><h3>📈 Tu plata en el tiempo</h3><span class="xs ${dlt >= 0 ? 'pos' : 'neg'}" style="font-weight:700">${dlt >= 0 ? '▲' : '▼'} ${esc(fmt0(Math.abs(dlt)))} en ${P2.length - 1} ${P2.length - 1 === 1 ? 'mes' : 'meses'}</span></div><p class="xs sl" style="margin:2px 0 6px">Todas tus cuentas en soles (ahorros incluidos) − lo que debes en tarjetas, a fin de cada mes. Los dólares no entran en este gráfico.</p>${areaChart(P2)}<div class="row sp xs sl" style="margin-top:4px"><span>${esc(P2[0].l)}: ${esc(fmt0(P2[0].v))}</span><span>hoy: ${esc(fmt0(P2.at(-1).v))}</span></div></div>`; }
// 🎯 APORTES del año a cada cuenta de ahorro: lo que toca según tu plan vs lo que llevas de verdad
function aportesCard() { const p = C().plan; if (!p?.cal) return ''; const y = +p.anio, t0 = today(), F = planFlows(y), mN = y < +t0.slice(0, 4) ? 12 : y > +t0.slice(0, 4) ? 0 : +t0.slice(5, 7), ini = `${y - 1}-12-31`, fin = t0 < `${y}-12-31` ? t0 : `${y}-12-31`;
  const rows = BUCKETS.map(b => { const year = F[b.k].slice(1).reduce((a, c) => a + c, 0), toca = F[b.k].slice(1, mN + 1).reduce((a, c) => a + c, 0);
    const bal = e => { const B = E.balances(S.P, S.D.movs.filter(m => b.c.includes(m.c)), e).bal; let v = 0; for (const c of b.c) v += B.get(c) || 0; return v; }, it = S.D.movs.filter(m => b.c.includes(m.c) && m._k.sub === 'Intereses ganados' && m.f > ini && m.f <= fin).reduce((a, m) => a + m._k.ic, 0), llevas = t0 > ini ? bal(fin) - bal(ini) - it : 0;
    return { b, year, toca, llevas, it }; }).filter(r => Math.abs(r.year) > 0.5 || Math.abs(r.llevas) > 0.5);
  if (!rows.length) return ''; const T = k => rows.reduce((a, r) => a + r[k], 0);
  const tr = r => `<tr><th scope="row" style="text-align:left;white-space:normal">${esc(r.b.n.replace(/ \(.*\)/, ''))}</th><td class="num">${esc(fmt0(r.year))}</td><td class="num">${esc(fmt0(r.toca))}</td><td class="num"><b>${esc(fmt0(r.llevas))}</b></td><td class="num">${r.year > 0.5 ? Math.round(r.llevas / r.year * 100) + '%' : '—'}</td><td class="num ${r.llevas - r.toca < -0.5 ? 'neg' : 'pos'}">${Math.abs(r.llevas - r.toca) < 0.5 ? '✓' : (r.llevas - r.toca > 0 ? '+' : '−') + esc(fmt0(Math.abs(r.llevas - r.toca)))}</td><td class="num xs">${r.it > 0.004 ? esc(fmt(r.it)) : '·'}</td></tr>`;
  return `<div class="card" style="margin-top:12px"><h3 style="margin:0">🎯 Tus aportes de ${y}</h3><p class="xs sl" style="margin:4px 0 8px"><b>Meta del año</b> = lo que tu plan pasa a cada cuenta en ${y} · <b>Tocaba</b> = lo de tu plan hasta ${mN ? esc(MESL[mN - 1]) : 'hoy'} · <b>Llevas</b> = lo que de verdad entró a la cuenta (saldo de hoy − saldo del 31-dic − intereses) · <b>vs ritmo</b> = llevas − tocaba. Los intereses van aparte: son ganancia, no aporte.</p>
  <div class="scroll stk"><table style="font-size:12.5px"><thead><tr><th style="text-align:left;z-index:3">Cuenta</th><th>Meta del año</th><th>Tocaba</th><th>Llevas</th><th>% del año</th><th>vs ritmo</th><th>📈 Intereses</th></tr></thead><tbody>${rows.map(tr).join('')}<tr><th scope="row" style="text-align:left">Total</th><td class="num"><b>${esc(fmt0(T('year')))}</b></td><td class="num"><b>${esc(fmt0(T('toca')))}</b></td><td class="num"><b>${esc(fmt0(T('llevas')))}</b></td><td class="num"><b>${T('year') > 0.5 ? Math.round(T('llevas') / T('year') * 100) + '%' : '—'}</b></td><td class="num"><b>${esc(fmt0(T('llevas') - T('toca')))}</b></td><td class="num"><b>${esc(fmt(T('it')))}</b></td></tr></tbody></table></div>
  ${rows.filter(r => r.year > 0.5).map(r => `<div style="margin-top:8px"><div class="row sp xs"><span>${esc(r.b.n.replace(/ \(.*\)/, ''))}</span><span class="num">${esc(fmt0(r.llevas))} de ${esc(fmt0(r.year))}</span></div><div class="bar" style="height:10px;position:relative"><i style="width:${Math.max(0, Math.min(100, r.llevas / r.year * 100))}%;background:${r.b.col}"></i>${r.toca > 0.5 && r.toca < r.year ? `<span style="position:absolute;top:-2px;bottom:-2px;left:${r.toca / r.year * 100}%;width:2px;background:var(--ink)" title="tocaba"></span>` : ''}</div></div>`).join('')}<p class="xs sl" style="margin:6px 0 0">La rayita negra = lo que tocaba a hoy según tu plan.</p></div>`; }
// 📊 gráficos de Resultados: presupuestado vs ejecutado (gastos) y % de ahorro por mes
function resGraficos(y, closedN, cur, pf0, real) { const meta = +C().plan?.meta || 0.75, has = i => i < closedN || i === cur;
  const gB = MESL.map((_, i) => ({ l: MES[i].slice(0, 3), v: [pf0(i).g, has(i) ? real(i).g : 0], c: ['var(--ln)', has(i) && real(i).g > pf0(i).g + 0.5 ? 'var(--r)' : 'var(--ink)'] }));
  const aB = MESL.map((_, i) => { const r = real(i), t = has(i) && r.e > 0.5 ? (r.e - r.g) / r.e : 0; return { l: MES[i].slice(0, 3), v: [Math.max(0, t) * 100, Math.max(0, 1 - Math.max(0, t)) * (has(i) && r.e > 0.5 ? 100 : 0)], c: [t >= meta ? 'var(--g)' : 'var(--y)', 'var(--ln)'], t }; });
  return `<div class="card" style="margin-top:12px"><h3 style="margin:0">📊 Presupuestado vs ejecutado · gastos</h3><p class="xs sl" style="margin:4px 0 6px">Por mes: barra gris = tu PG0 · barra oscura = lo que gastaste (roja si te pasaste).</p>${vbars(gB, { id: 'rgb' })}
  <div class="scroll" style="margin-top:6px"><table style="font-size:12px"><tbody><tr><th style="text-align:left">PG0</th>${gB.map((_, i) => `<td class="num">${esc(fmt0(pf0(i).g))}</td>`).join('')}</tr><tr><th style="text-align:left">Real</th>${gB.map((_, i) => `<td class="num">${has(i) ? esc(fmt0(real(i).g)) : ''}</td>`).join('')}</tr><tr><th style="text-align:left">%</th>${gB.map((_, i) => `<td class="num ${has(i) && real(i).g > pf0(i).g + 0.5 ? 'neg' : ''}">${has(i) && pf0(i).g ? Math.round(real(i).g / pf0(i).g * 100) + '%' : ''}</td>`).join('')}</tr></tbody></table></div></div>
  <div class="card" style="margin-top:12px"><h3 style="margin:0">🌱 % de ahorro por mes</h3><p class="xs sl" style="margin:4px 0 6px">Cuánto de lo que te entró lograste quedarte (entra − gastas ÷ entra). Verde = llegaste a tu meta de ${pct(meta)} · ámbar = no. La parte gris es lo que gastaste.</p>${vbars(aB, { id: 'rab' })}
  <div class="scroll" style="margin-top:6px"><table style="font-size:12px"><tbody><tr><th style="text-align:left">% ahorro</th>${aB.map((x, i) => `<td class="num ${has(i) && x.t < meta ? 'neg' : ''}">${has(i) && real(i).e > 0.5 ? Math.round(x.t * 100) + '%' : ''}</td>`).join('')}</tr></tbody></table></div></div>`; }

// 🎯 TOPE ANUAL (Hoy): tope del mes × 12; lo que cuenta es cuánto llevas vs lo que tocaba a hoy
function topeAnual() { const pl = C().plan, y = +today().slice(0, 4); if (!pl || +pl.anio !== y) return null; const tp = +pl.gastoMes || +C().tope || 0; if (!tp) return null;
  const mN = +today().slice(5, 7), dd = +today().slice(8, 10), dim = new Date(y, mN, 0).getDate(), A = monthAgg(y), meses = A.slice(0, mN).map((a, i) => ({ i, g: a.gas, t: i < mN - 1 ? tp : tp * dd / dim }));
  const gas = meses.reduce((t, m) => t + m.g, 0), toca = meses.reduce((t, m) => t + m.t, 0), anual = tp * 12;
  return { y, tp, anual, gas: r2(gas), toca: r2(toca), dif: r2(gas - toca), queda: r2(anual - gas), p: gas / anual, meses, dd, dim, mN }; }
function topeDet() { const T = topeAnual(); if (!T) return;
  let ac = 0; const rows = T.meses.map(m => { const cur = m.i === T.mN - 1; ac += m.g - m.t; return `<tr><td>${MES[m.i]}${cur ? ` <span class="xs sl">(al ${T.dd})</span>` : ''}</td><td class="num">${esc(fmt0(m.g))}</td><td class="num">${esc(fmt0(m.t))}</td><td class="num ${m.g - m.t > 0.5 ? 'neg' : 'pos'}">${m.g - m.t > 0 ? '+' : '−'}${esc(fmt0(Math.abs(m.g - m.t)))}</td><td class="num ${ac > 0.5 ? 'neg' : 'pos'}"><b>${ac > 0 ? '+' : '−'}${esc(fmt0(Math.abs(ac)))}</b></td></tr>`; }).join('');
  dialog(`<div class="row sp"><h3>🎯 Tu tope ${T.y}, paso a paso</h3><button class="ghost" data-close>✕</button></div>
  <div class="card" style="margin-top:8px"><b>1) Tu tope del año</b><p class="sm" style="margin:4px 0 0">${esc(fmt(T.tp))} al mes × 12 = <b>${esc(fmt(T.anual))}</b>. Es anual: un mes puedes gastar más y otro menos; lo que cuenta es el ± acumulado.</p></div>
  <div class="card" style="margin-top:8px"><b>2) Mes a mes</b><p class="xs sl" style="margin:4px 0 6px">Tocaba = ${esc(fmt0(T.tp))} por mes cerrado; en ${MESL[T.mN - 1]} solo la parte de los días que pasaron: ${esc(fmt0(T.tp))} × ${T.dd} ÷ ${T.dim} = ${esc(fmt(T.tp * T.dd / T.dim))}.</p>
  <div style="overflow:auto"><table style="font-size:12px"><thead><tr><th>Mes</th><th>Gastaste</th><th>Tocaba</th><th>± mes</th><th>± acum.</th></tr></thead><tbody>${rows}</tbody></table></div></div>
  <div class="card" style="margin-top:8px"><b>3) Lo que te queda</b><p class="sm" style="margin:4px 0 0">${esc(fmt(T.anual))} − ${esc(fmt(T.gas))} gastado = <b>${esc(fmt(T.queda))}</b> para lo que queda de ${T.y}.<br>Gastado ${esc(fmt(T.gas))} − tocaba ${esc(fmt(T.toca))} = <b class="${T.dif > 0.5 ? 'neg' : 'pos'}">${T.dif > 0 ? '+' : '−'}${esc(fmt(Math.abs(T.dif)))}</b> ${T.dif > 0.5 ? '(vas arriba de tu ritmo)' : '(vas dentro de tu ritmo)'}.</p></div>`, null, true); }
function renderHoy(nav) { if (C().plan && S.D?.movs && (S._spDay !== today() || S._spObj !== C().plan)) { try { if (savingsPlan()) { S._spDay = today(); S._spObj = C().plan; } } catch (e) { console.error(e); } } // toma tus P del día 5 aunque abras Dodo directo en Análisis
  if (C().plan) { try { syncPlan(); } catch (e) { console.error(e); } }
  if (C().plan && !C().plan.snap && today() >= `${C().plan.anio}-01-01`) savingsPlan(); // congela el PF0 apenas abres Dodo en el año nuevo
  const d = dayInfo();
  const fh = new Date().toLocaleDateString('es-PE', { weekday: 'long', day: 'numeric', month: 'long' }).replace(',', ''), mesl = MESL[new Date().getMonth()], dias = `${d.rest} ${d.rest === 1 ? 'día' : 'días'}`;
  const [lbl, big, sub] = d.libre < 0 ? ['Ya pasaste tu presupuesto del día a día por', -d.libre, `Gastaste ${fmt0(d.gm)} de los ${fmt0(d.tope)} para el día a día de ${mesl}. Lo ideal: no gastar más hasta fin de mes (faltan ${dias}, contando hoy).`]
    : d.queda < 0 ? ['Hoy te pasaste de tu ritmo por', -d.queda, `Hoy gastaste ${fmt(d.gh)} y tu ritmo era ${fmt(d.porDia)} por día. Te quedan ${fmt(d.libre)} para ${dias}.`]
    : ['Hoy puedes gastar', d.queda, `Te quedan ${fmt(d.libre)} de tus ${fmt0(d.tope)} del día a día de ${mesl} para ${dias}`];
  const pl = C().plan, yN = +today().slice(0, 4), mN = +today().slice(5, 7), AG = monthAgg(yN), gAn = AG.slice(0, mN).reduce((t, a) => t + a.gas, 0), am = AG[mN - 1], tAh = am.ing - am.int > 0.5 ? (am.ing - am.int - am.gas) / (am.ing - am.int) : null, VGm = vgMes(today().slice(0, 7)).t;
  let gVG = 0; for (const m of S.D.movs) if (m._k.ym === today().slice(0, 7) && m._k.gc > 0 && esVG(m._k.sub)) gVG += m._k.gc;
  const T = topeAnual(), fhC = esc(fh.charAt(0).toUpperCase() + fh.slice(1)), det = `<button type="button" class="linkb" data-topedet="1" style="background:none;border:0;color:inherit;text-decoration:underline;padding:0;font:inherit;min-height:0">¿cómo se calcula?</button>`;
  if (T) { // 🎯 tu tope es anual: lo que cuenta es el ± acumulado
    $('h-lbl').innerHTML = `<span style="display:block;opacity:.7;font-size:13px;margin-bottom:2px">${fhC}</span>${T.queda >= 0 ? `Te queda de tu tope ${T.y}` : `Te pasaste de tu tope ${T.y} por`}`;
    $('h-big').textContent = fmt(Math.abs(T.queda)).replace('−', '');
    $('h-sub').innerHTML = `Llevas ${esc(fmt(T.gas))} de ${esc(fmt0(T.anual))} (${Math.round(T.p * 100)}%). A hoy tocaba ${esc(fmt0(T.toca))} → ${T.dif > 0.5 ? `<b>🔴 vas ${esc(fmt0(T.dif))} arriba</b>` : T.dif < -0.5 ? `<b>🟢 vas ${esc(fmt0(-T.dif))} abajo</b>` : '<b>✓ justo a tu ritmo</b>'} · ${det}`;
    $('h-bar').style.width = Math.max(0, Math.min(100, T.p * 100)) + '%'; $('h-bar').style.background = T.dif > 0.5 ? 'var(--r)' : 'var(--g)';
    { const ym0 = today().slice(0, 7), doy = Math.round((pd(today()) - new Date(yN, 0, 1)) / 864e5) + 1, diy = (yN % 4 === 0 && (yN % 100 !== 0 || yN % 400 === 0)) ? 366 : 365, tm = T.dd / T.dim, ta = doy / diy, p1 = v => (v < 0.1 && v > 0 ? (v * 100).toFixed(1) : Math.round(v * 100)) + '%';
      // 🧺 tus sobres (ropa, regalos…) van aparte: lo que no gastas se guarda y cubre la compra grande, sin ponerte en rojo el mes en que compras
      let sobP = 0, gSin = 0; for (const sb of C().subs) if (sb.t === 'Gasto' && isSobreAt(sb.s, ym0)) sobP += presSub(sb.s, ym0); for (const m of S.D.movs) if (m._k.ym === ym0 && m._k.gc && !isSobreAt(m._k.sub, ym0)) gSin += m._k.gc;
      const tpM = Math.max(0, T.tp - sobP), libreM = tpM - gSin, pm = tpM ? gSin / tpM : 0, SOB = [...sobresAll(ym0).values()].filter(o => o.avail > 0.5 || o.g > 0.5);
      const ln = (ic, lab, pg, pt) => `<div style="display:flex;justify-content:space-between;gap:6px"><span>${ic} ${lab}: gastaste <b>${p1(pg)}</b></span><span>pasó <b>${p1(pt)}</b> ${pg > pt + 0.005 ? '🔴' : '🟢'}</span></div>`;
      $('h-sub').innerHTML += `<div style="margin-top:8px;font-size:13px;line-height:1.6;border-top:1px solid color-mix(in srgb,currentColor 18%,transparent);padding-top:6px"><div style="font-size:15px">💸 ${libreM >= 0 ? `Este mes aún puedes gastar <b>${esc(fmt(libreM))}</b>` : `Este mes te pasaste por <b>${esc(fmt(-libreM))}</b>`} <span style="font-size:12px">de ${esc(fmt0(tpM))}${sobP > 0.5 ? ' (sin tus sobres)' : ''}</span></div>${ln('📅', `${MES[mN - 1].toLowerCase()}`, pm, tm)}${ln('📆', `${yN} (de ${esc(fmt0(T.anual))})`, T.p, ta)}${SOB.length ? (() => { const L = [...SOB].sort((a, b) => b.avail - a.avail), tot = L.reduce((t, o) => t + o.avail, 0); return `<div style="font-size:12px;margin-top:2px">🧺 Aparte, guardado en tus sobres: <b>${esc(fmt0(tot))}</b> · ${L.slice(0, 3).map(o => `${esc(o.s)} ${esc(fmt0(o.avail))}`).join(' · ')}${L.length > 3 ? ` · y ${L.length - 3} más` : ''}</div>`; })() : ''}</div>`; }
  } else { // sin tope anual para este año: lo gastado en el mes
    $('h-lbl').innerHTML = `<span style="display:block;opacity:.7;font-size:13px;margin-bottom:2px">${fhC}</span>Gastaste en ${esc(mesl)}`;
    $('h-big').textContent = fmt(am.gas);
    $('h-sub').innerHTML = pl && +pl.anio > yN ? `Tu tope de ${pl.anio} empieza a contar el 1 de enero.` : `Pon tu tope en 🧭 Mi plan para ver cuánto te queda del año.`;
    $('h-bar').style.width = '0%'; }
  const tpM = T ? T.tp : 0, gMes = am.gas;
  $('h-mini').innerHTML = `<div>📅 ${MES[mN - 1].toLowerCase()}<b class="num">${esc(fmt0(gMes))}${tpM ? ` <span style="font-size:12px;font-weight:600">de ${esc(fmt0(tpM))}</span>` : ''}</b></div><div>🛒🎈 ${MES[mN - 1].toLowerCase()}<b class="num">${esc(fmt0(gVG))} <span style="font-size:12px;font-weight:600">de ${esc(fmt0(VGm))}</span></b></div><div>🌱 ahorro ${MES[mN - 1].toLowerCase()}<b class="num">${tAh == null ? '—' : Math.round(tAh * 100) + '%'} <span style="font-size:12px;font-weight:600">meta ${Math.round((+pl?.meta || 0.75) * 100)}%</span></b></div>`;
  { const P = patrimonio(); $('h-pat') && ($('h-pat').innerHTML = `<a class="card" href="#analisis" data-go="analisis:panel" style="display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px;text-decoration:none;color:inherit;margin-top:10px;padding:10px"><div><span class="xs sl">💳 Operativo</span><br><b class="num">${esc(fmt0(P.libre))}</b></div><div><span class="xs sl">🔒 Intocable</span><br><b class="num">${esc(fmt0(P.i + P.us))}</b></div><div><span class="xs sl">= Patrimonio</span><br><b class="num">${esc(fmt0(P.neto))}</b></div>${P.falta > 0.5 ? `<div class="xs neg" style="grid-column:1/-1">⚠️ Separa ${esc(fmt0(P.falta))} para tu tarjeta (ya lo gastaste)</div>` : ''}</a>`); }
  const r = racha(); $('f-racha').textContent = r > 0 ? `🔥 Racha: ${r} ${r === 1 ? 'día' : 'días'} dentro de tu ritmo` : '';
  const al = [];
  const lastWs = addDays(monday(today()), -7), dom = new Date().getDate();
  al.push(`<button class="storycard" data-story="w:${lastWs}"><span style="font-size:28px">📆</span><span>Tu resumen de la semana<br><b>${esc(dshort(lastWs))} – ${esc(dshort(addDays(lastWs, 6)))}</b></span><span>▶</span></button>`);
  if (dom <= 7) { const pm = new Date(); pm.setDate(1); pm.setMonth(pm.getMonth() - 1); const pk = ymd(pm).slice(0, 7); if (Object.keys(FX()).some(d => d.startsWith(pk) && FX()[d].ph?.length)) al.push(`<button class="storycard" data-story="f:${pk}"><span style="font-size:28px">✨</span><span>Tu Wrapped de fotos de <b>${esc(MESL[pm.getMonth()])}</b></span><span>▶</span></button>`); }
  if (dom <= 7) { const pm = new Date(); pm.setMonth(pm.getMonth() - 1); al.push(`<button class="storycard" data-story="m:${ymd(pm).slice(0, 7)}"><span style="font-size:28px">🎬</span><span>Así te fue en <b>${esc(MESL[pm.getMonth()])}</b></span><span>▶</span></button>`); }
  if (!diaryFor(lastWs)) al.push(`<div class="card grid" style="gap:8px"><b>¿Cómo te sentiste la semana pasada?</b><div class="moodrow">${MOODS.map(m => `<button type="button" data-mood="${esc(m)}" data-ws="${lastWs}">${esc(m)}</button>`).join('')}</div></div>`);
  if (new Date().getMonth() === 11 && (C().plan?.anio || 0) <= yearNow()) al.unshift(`<button class="storycard" data-newyear><span style="font-size:28px">🎉</span><span>Arma tu <b>${yearNow() + 1}</b>: plan, presupuesto y Mi ${yearNow() + 1}</span><span>▶</span></button>`);
  { const fc = fijosCard(); if (fc) al.unshift(fc); }
  al.push(...prevHoy());
  for (const x of C().cuentas) if (x.t === 'Tarjeta de crédito' && !x.off && !(C().tarjetas || []).some(t => t.c === x.n && t.cierre)) al.push(`<a class="alert" href="#mas">⚙ A tu tarjeta <b>${esc(x.n)}</b> le falta su día de cierre y de pago: Más → Cuentas → ⚙ Ciclo. Sin eso Dodo no te puede avisar cuánto y cuándo pagar.</a>`);
  al.unshift(gastoHoyCard());
  const dy = C().mi2027?.dias?.[today()];
  if (dy) al.unshift(todayCard(today(), dy));
  const nAl = S.D.movs.filter(m => m._k.alerta && m._k.y === yearNow()).length;
  if (nAl) al.push(`<a class="alert" href="#movs" data-go="movs" data-al="1">⚠ Movimientos por revisar <b>${nAl}</b></a>`);
  const lb = S.D.meta?.lastBackup, dd = lb ? Math.round((pd(today()) - pd(ymd(new Date(lb)))) / 864e5) : 99;
  if (dd >= 7) al.push(`<a class="alert" href="#mas" style="background:var(--y);color:#101418">☁ ${lb ? `Tu último respaldo fue hace ${dd} días` : 'Aún no respaldas en OneDrive'} <b>Respaldar</b></a>`);
  { const ymN = today().slice(0, 7), ov = presCats(ymN).flatMap(c => c.subs).filter(x => x.g - x.lim > 0.5).sort((a, b) => (b.g - b.lim) - (a.g - a.lim)); if (ov.length) al.push(`<a class="alert" href="#analisis" data-go="analisis:plan" data-ph="mes" data-ym="${ymN}">🔴 Te pasaste en: <b>${esc(ov.slice(0, 3).map(x => x.s).join(', '))}${ov.length > 3 ? ` y ${ov.length - 3} más` : ''}</b> · ver</a>`); }
  { const SB = [...sobresAll().values()], tot = SB.reduce((t, x) => t + Math.max(0, x.saldo), 0); if (tot > 0.5) al.push(`<a class="alert" href="#analisis" data-go="analisis:plan" data-ph="mes" data-ym="${today().slice(0, 7)}">🧺 Tienes <b class="num">${esc(fmt(tot))}</b> guardados en tus sobres · ver</a>`); }
  { const p = C().plan, t0 = today(), dm = +t0.slice(8, 10), mo = +t0.slice(5, 7), yy = +t0.slice(0, 4);
    { const pm = p && +p.anio === yy + 1 && mo === 12 && dm >= 24 ? 1 : p && +p.anio === yy ? (dm >= 24 && mo <= 11 ? mo + 1 : dm <= 4 ? mo : 0) : 0;
      if (pm && !p.fotos?.[pm]) al.push(`<a class="alert" href="#analisis" data-go="analisis:plan" data-ph="pres" style="background:color-mix(in srgb,var(--y) 30%,var(--cd))">📝 <b>Haz tu P${pm}</b> (PF${pm} · PG${pm} · PA${pm}): tu proyección de <b>${esc(MESL[pm - 1])}</b>. Revisa y ajusta tu plan de ${esc(MESL[pm - 1])} en adelante (ingresos, partidas, ❔)${pm > 1 ? ` y termina de anotar ${esc(MESL[pm - 2])}` : ''}. Dodo la congela el <b>5 de ${esc(MESL[pm - 1])}</b>.</a>`); }
    if (mo >= 10 && !(C().planes?.[yy + 1]) && !(p && +p.anio === yy + 1)) al.push(`<a class="alert" href="#analisis" data-go="analisis:plan" data-ph="res">🗓️ <b>Arma tu presupuesto ${yy + 1} (P0)</b>: lo ideal es en octubre (3 meses antes). Apenas lo termines, congélalo (🧊): ese es tu P0. Tus saldos de partida se cambian solos por los reales del 31-dic. En Mi plan → 📊 Resultados → «Armar mi ${yy + 1}».</a>`);
    if (p && !p.snap && ((+p.anio === yy + 1 && mo >= 10) || (+p.anio === yy && mo === 1 && dm <= 15))) al.push(`<a class="alert" href="#analisis" data-go="analisis:plan" data-ph="res">🧊 <b>Congela tu P0 ${p.anio}</b> apenas termines tu presupuesto (lo ideal: octubre o noviembre). Así tu P1, que haces la última semana de diciembre, se compara contra él. Plazo: 15 de enero; si no, se congela solo el 16.</a>`); }
  { const dm = new Date().getDate(); if (C().plan && dm >= 5 && dm <= 12) { const SP = savingsPlan(), k = SP && SP.nowI >= 1 && SP.nowI <= 12 ? SP.nowI : 0, f = SP?.fotos?.[k]; if (f) { const d0 = f.end - SP.presEnd; al.push(`<a class="alert" href="#analisis" data-go="analisis:plan">📸 Tu P${k} quedó congelada${k > 1 ? ` (con ${esc(MESL[k - 2])} cerrado)` : ''}: terminarías ${SP.y} con <b class="num">${esc(fmt0(f.end))}</b> <span class="${d0 < -0.5 ? 'neg' : 'pos'}">(${d0 >= 0 ? '+' : '−'}${esc(fmt0(Math.abs(d0)).replace('−', ''))} vs tu plan)</span></a>`); } } }
  for (const x of separar()) if (x.sep > 0.5) al.push(`<button type="button" class="alert" data-sep="${esc(x.res)}|${x.sep}" style="width:100%;text-align:left;border:0;background:#fef3c7;color:#101418;font:inherit;font-weight:600">💳 Separa <b class="num">${esc(fmt(x.sep))}</b> en ${esc(x.res)}<br><span class="xs" style="font-weight:500">Debes ${esc(fmt(x.deuda))} en tu ${esc(x.t.n)} y ahí tienes ${esc(fmt(x.tiene))} · toca para anotar el traslado</span></button>`);
  for (const t of tarjetasInfo()) if (t.falta > 0.5) { const hoy = today(), dl = Math.round((pd(t.limite) - pd(hoy)) / 864e5), dm = Math.round((pd(t.miDia) - pd(hoy)) / 864e5);
    if (hoy > t.limite) al.unshift(`<a class="alert" href="#analisis" data-go="analisis:tar" style="background:color-mix(in srgb,var(--r) 22%,var(--cd))">🚨 ${esc(t.n)}: <b>se venció el ${esc(dshort(t.limite))}</b> y faltan <b class="num">${esc(fmt(t.falta))}</b>. Págala hoy: cada día suma intereses.</a>`);
    else if (dm <= 0) al.unshift(`<a class="alert" href="#analisis" data-go="analisis:tar" style="background:color-mix(in srgb,var(--r) 16%,var(--cd))">⏰ <b>Hoy toca pagar tu ${esc(t.n)}</b>: <b class="num">${esc(fmt(t.falta))}</b>. Tu día era el ${esc(dshort(t.miDia))} (${t.aviso} días antes) · el banco vence el ${esc(dshort(t.limite))}${dl === 0 ? ' — <b>¡es hoy!</b>' : ` (en ${dl} ${dl === 1 ? 'día' : 'días'}).`}</a>`);
    else al.push(`<a class="alert" href="#analisis" data-go="analisis:tar">💳 ${esc(t.n)}: paga <b class="num">${esc(fmt(t.falta))}</b> hasta tu día, el <b>${esc(dshort(t.miDia))}</b> (en ${dm} ${dm === 1 ? 'día' : 'días'}) · vence el ${esc(dshort(t.limite))}</a>`); }
  const td = teDeben(); if (td > 0.5) al.push(`<a class="alert" href="#analisis" data-go="analisis:deb">🤝 Te deben <b class="num">${esc(fmt(td))}</b></a>`);
  const nx = nextAgenda(); if (nx) al.push(`<a class="alert" href="#analisis" data-go="analisis:plan" data-ph="cal" data-cdgo="${nx.f}">📅 ${esc(dshort(nx.f))}: ${esc(nx.q.slice(0, 60))}${nx.m ? ` <b class="num">${esc(fmt0(nx.m))}</b>` : ''} · ver en tu calendario</a>`);
  { const y = +today().slice(0, 4), mo = +today().slice(5, 7), dm = +today().slice(8, 10); if (((mo === 5) || (mo === 6 && dm <= 15)) && !utilDe(y) && !C().utilNo?.[y]) al.push(`<div class="alert" style="background:#ecfdf5;color:#101418">💰 ¿Ya te llegaron tus utilidades ${y - 1} (OVOSUR, Manpower…)?<div class="row" style="gap:8px;margin-top:8px"><button type="button" class="pri" data-util="${y}" style="flex:1">Sí, anotarlas</button><button type="button" class="ghost" data-utilno="${y}" style="flex:1">No me tocó</button></div></div>`); }
  al.push(ingresosCard());
  { const nS = SIN().length; if (nS) al.push(`<button type="button" class="alert" data-fxsin2 style="width:100%;text-align:left">${sinTxt()} en Mi día · toca para ubicarlas</button>`); }
  al.push(fotoHoyCard());
  { const t0 = today(), pm = ymd(new Date(+t0.slice(0, 4), +t0.slice(5, 7) - 2, 1)).slice(0, 7), nP = Object.entries(FX()).filter(([d]) => d.startsWith(pm)).reduce((s2, [, x]) => s2 + (x.ph?.length || 0), 0); if (+t0.slice(8) <= 15 && nP > (C().fotosResp?.[pm] || 0)) al.push(`<button type="button" class="alert" data-fxbk="${pm}" style="width:100%;text-align:left">☁ Respalda tus fotos de ${MESL[+pm.slice(5) - 1]} (${nP - (C().fotosResp?.[pm] || 0)} sin respaldo) · tocar</button>`); }
  al.push(last7Card());
  $('h-alerts').innerHTML = al.join('');
  const hs = S.D.movs.filter(m => m.f === today());
  $('h-list').innerHTML = hs.length ? rowsHTML(hs) : '<p class="sl sm">Nada anotado hoy todavía.</p>';
  frecRender();
  if (nav || !$('f').contains(document.activeElement)) formSetup();
}
document.addEventListener('click', e => {
  const ut = e.target.closest('[data-util]'); if (ut) { S.ft = 'i'; formPreview(); $('f-det').value = `Utilidades ${+ut.dataset.util - 1}`; const so = [...$('f-sub').options].find(o => o.value === 'Sueldo / pagos PPA'); if (so) $('f-sub').value = so.value; formPreview(); $('f').scrollIntoView({ behavior: 'smooth', block: 'start' }); toast('Pon el monto, la cuenta y la empresa en Detalle (ej. «Utilidades 2026 OVOSUR») y toca Guardar'); return; }
  const un = e.target.closest('[data-utilno]'); if (un) { (C().utilNo ??= {})[un.dataset.utilno] = true; save(); render(); toast('Listo, ya no te pregunto este año'); return; }
  const sp = e.target.closest('[data-sep]'); if (sp) { const [res, v] = sp.dataset.sep.split('|'); S.ft = 't'; formPreview(); $('f-monto').value = (+v).toFixed(2); $('f-dest').value = res; if ((S.P.ctaTipo.get($('f-cta').value) || 'Cuenta') !== 'Cuenta') { const o = C().cuentas.find(c => c.n === 'BCP Presupuesto') || C().cuentas.find(c => c.t === 'Cuenta'); if (o) $('f-cta').value = o.n; } $('f').scrollIntoView({ behavior: 'smooth', block: 'start' }); toast('Revisa de qué cuenta sale y toca Guardar'); return; }
  const b = e.target.closest('[data-mood]'); if (!b) return;
  const ws = b.dataset.ws, D = (C().diario ??= []); let x = D.find(z => z.f === ws); if (!x) { x = { f: ws, mood: '', why: '', next: '', ok: '' }; D.push(x); }
  x.mood = b.dataset.mood; save(); if (!$('story').contains(b)) render(); else { b.parentElement.querySelectorAll('button').forEach(z => z.setAttribute('aria-pressed', z === b)); }
  toast('Guardado en tu diario');
});

/* formulario */
function subOptions(cur, auto = 'Automático') { const grp = {}; for (const s of C().subs) (grp[s.c] ??= []).push(s.s); return `<option value="">${esc(auto)}</option>` + Object.entries(grp).map(([c, l]) => `<optgroup label="${esc(c)}">${l.map(s => opt(s, s, s === cur)).join('')}</optgroup>`).join(''); }
function formSetup() {
  const cs = cuentasAct(), cur = $('f-cta').value || S.D.meta?.lastCta || 'BCP Presupuesto';
  $('f-cta').innerHTML = cs.map(c => opt(c, c, c === cur)).join('');
  const dcur = $('f-dest').value; $('f-dest').innerHTML = cs.map(c => opt(c, c, c === dcur)).join('');
  $('f-sub').innerHTML = subOptions($('f-sub').value);
  if (!$('f-fecha').value) $('f-fecha').value = today(); if (!$('f-fecha2').value) $('f-fecha2').value = today();
  if (!S.dl) { const seen = new Set(); for (const m of S.D.movs.slice(0, 1500)) { const k = String(m.d).trim(); if (k) seen.add(k); if (seen.size > 400) break; } $('dl-desc').innerHTML = [...seen].map(s => opt(s)).join(''); S.dl = 1; }
  formPreview();
}
S.fsp = null; // partes del formulario (➗ dividir)
function formSplitUI() { const w = $('f-splitw'); if (!w) return; const t = S.ft; w.hidden = t === 't'; const on = !!S.fsp && t !== 't';
  $('f-subw').hidden = on || t === 't'; $('f-detw').hidden = on; $('f-split').textContent = on ? '✕ Ya no dividir' : '➗ Dividir en partes'; $('f-parts').hidden = !on;
  if (on && !$('f-parts').ok) partsUI($('f-parts'), S.fsp, num($('f-monto').value), t, () => { if (S.fsp) $('f-prev').innerHTML = `➗ Se anota como <b>un solo movimiento</b> de ${esc(fmt(num($('f-monto').value) || 0))} repartido en <b>${S.fsp.length} partes</b>: cada parte cuenta en su subcategoría.`; }); if (!on) { $('f-parts').innerHTML = ''; delete $('f-parts').ok; } }
$('f-split').onclick = () => { S.fsp = S.fsp ? null : [{ m: '', sm: $('f-sub').value, det: $('f-det').value }, { m: '', sm: '', det: '' }]; delete $('f-parts').ok; formSplitUI(); };
$('f-monto').addEventListener('input', () => { if (S.fsp && $('f-parts').setTotal) $('f-parts').setTotal(num($('f-monto').value)); });
function formMov() { const monto = num($('f-monto').value), t = S.ft; return { id: uid(), f: $('f-fecha').value || today(), c: $('f-cta').value, d: $('f-desc').value.trim(), cg: t === 'g' ? monto : 0, ab: t === 'i' ? monto : 0, sm: $('f-sub').value, det: $('f-det').value.trim(), ts: Date.now() }; }
function formPreview() {
  const t = S.ft; formSplitUI(); ptFormChips(''); $('f-descw').hidden = t === 't'; $('f-subw').hidden = t === 't'; $('f-destw').hidden = t !== 't'; $('f-fechaw').hidden = t === 't'; $('f-fecha2w').hidden = t !== 't';
  $('f-ctal').textContent = t === 't' ? 'De la cuenta' : 'Cuenta';
  if ($('f-frec')) $('f-frec').hidden = t !== 'g' || !S.frec?.length;
  document.querySelectorAll('#f .seg button').forEach(b => b.setAttribute('aria-pressed', b.dataset.t === t));
  if (t === 't') { $('f-prev').textContent = 'Se anotan dos movimientos (sale de una, entra a la otra) como «Transferencia entre cuentas propias»: no cuentan como gasto.'; $('f-rulew').hidden = true; return; }
  if (S.fsp) { $('f-prev').innerHTML = `➗ Se anota como <b>un solo movimiento</b> de ${esc(fmt(num($('f-monto').value) || 0))} repartido en <b>${S.fsp.length} partes</b>: cada parte cuenta en su subcategoría.`; $('f-rulew').hidden = true; return; }
  const m = formMov(); if (!m.d) { $('f-prev').textContent = 'Escribe la descripción y Dodo la clasifica sola.'; $('f-rulew').hidden = true; return; }
  if (!(m.cg || m.ab)) m.cg = t === 'g' ? 1 : 0, m.ab = t === 'i' ? 1 : 0;
  const k = E.classify(S.P, m); if (t === 'g' && !S.fsp) ptFormChips(k.sub, m.f);
  let extra = ''; const fym = m.f.slice(0, 7), sbx = k.tipo === 'Gasto' && k.sub && isSobreAt(k.sub, fym) ? sobresAll(fym).get(k.sub) : null;
  if (sbx || (k.tipo === 'Gasto' && k.sub && isSobreAt(k.sub, fym))) { let fut = 0; for (let mm = +fym.slice(5) + 1; mm <= 12; mm++) fut += presSub(k.sub, `${fym.slice(0, 4)}-${pad(mm)}`);
    const av = sbx ? Math.max(0, sbx.saldo) : presSub(k.sub, fym), adel = sbx ? sbx.adelanto : 0, q = av - (num($('f-monto').value) || 0), libreAno = fut - adel;
    extra = `<br><span class="${q >= 0 ? 'pos' : -q <= libreAno ? 'sl' : 'neg'}">🧺 Sobre ${esc(k.sub)}: tienes ${esc(fmt0(av))} guardados → ${q >= 0 ? 'te quedarían ' + esc(fmt0(q)) : -q <= libreAno ? `adelantas ${esc(fmt0(-q))} de lo que falta juntar este año (se recupera hasta diciembre)` : `te pasas ${esc(fmt0(-q - Math.max(0, libreAno)))} de todo lo del año`}</span>`; }
  else if (k.tipo === 'Gasto' && k.sub) { const ym = m.f.slice(0, 7), p = presSub(k.sub, ym); if (p) { let g = 0; for (const x of S.D.movs) if (x._k.ym === ym && x._k.sub === k.sub) g += x._k.gc; extra = `<br><span class="${g + (num($('f-monto').value) || 0) > p ? 'neg' : 'sl'}">En ${esc(k.sub)} llevas ${esc(fmt0(g))} de ${esc(fmt0(p))} este mes</span>`; } }
  $('f-prev').innerHTML = `→ <b>${esc(k.co)}</b> · ${esc(k.sub)} <span class="sl">(${esc(k.cat)} · ${esc(k.tipo)})</span>${k.alerta ? ` <span class="badge">${esc(k.alerta)}</span>` : ''}${k.per.length ? `<br>🤝 ${k.per.map(p => esc(p.n) + ' ' + esc(fmt(p.a))).join(' · ')}` : ''}${extra}`;
  const show = !!m.sm && !k.rule; $('f-rulew').hidden = !show; $('f-rulek').textContent = m.d;
}
document.querySelector('#f .seg').onclick = e => { const b = e.target.closest('button'); if (!b) return; S.ft = b.dataset.t; formPreview(); };
['f-monto', 'f-desc', 'f-sub', 'f-det', 'f-cta', 'f-fecha'].forEach(i => $(i).addEventListener('input', formPreview));
$('f').onsubmit = e => {
  e.preventDefault();
  const monto = num($('f-monto').value); if (!(monto > 0)) return toast('Escribe un monto mayor a 0');
  const t = S.ft; S.D.meta.lastCta = $('f-cta').value;
  if (t === 't') { const a = $('f-cta').value, b = $('f-dest').value; if (a === b) return toast('Elige dos cuentas distintas');
    const f = $('f-fecha2').value || today(), det = $('f-det').value.trim(), ts = Date.now();
    S.D.movs.push({ id: uid(), f, c: a, d: 'Traslado a ' + b, cg: monto, ab: 0, sm: 'Transferencia entre cuentas propias', det, ts }, { id: uid(), f, c: b, d: 'Traslado desde ' + a, cg: 0, ab: monto, sm: 'Transferencia entre cuentas propias', det, ts: ts + 1 });
    changed(false); resetForm(); return toast('Traslado anotado'); }
  const m = formMov(); if (!m.d) return toast('Escribe la descripción');
  if (S.fsp) { const box = $('f-parts'); if (!box.ok?.()) return toast('Las partes deben sumar el total y cada una tener monto'); const ps = mkParts(m, S.fsp, t); S.D.movs.push(...ps); changed(false); S.fsp = null; resetForm(); setTimeout(() => sugPrev(ps.find(x => x.cg > 0)?.id), 50); return toast(`Anotado en ${ps.length} partes ✓`, () => { const ids = new Set(ps.map(x => x.id)); S.D.movs = S.D.movs.filter(x => !ids.has(x.id)); changed(false); toast('Deshecho'); }); }
  const before = dayInfo(); let msg = 'Anotado';
  if (!$('f-rulew').hidden && $('f-rule').checked && m.sm) { C().reglas.unshift({ k: m.d, co: m.d, s: m.sm, cf: false }); m.sm = ''; msg += ' · aprendí la regla «' + m.d + '»'; S.D.movs.push(m); changed(true); }
  else { S.D.movs.push(m); changed(false); }
  resetForm();
  const k = S.D.movs.find(x => x.id === m.id)?._k;
  if (k && k.alerta === '⚠ Sin regla') msg = 'Anotado como «Sin clasificar»: elige su subcategoría cuando puedas';
  else if (k && k.gc > 0 && m.f === today()) { const a = dayInfo(); if (a.libre < 0) msg += ' · ojo: pasaste el presupuesto del mes'; else if (before.queda >= 0 && a.queda < 0) msg += ' · ya pasaste lo de hoy'; }
  if (k && k.gc > 0 && S.P.ctaTipo.get(m.c) === 'Tarjeta de crédito') { const t = (C().tarjetas || []).find(x => x.c === m.c), res = t && resFor(t); if (res) msg += ` · 💳 no olvides pasar ${fmt(k.gc)} a ${res}`; }
  toast(msg);
  if (k && k.gc > 0) { const fp = S.fpt && PART().find(z => z.id === S.fpt); if (fp && ptActive(fp, k.ym)) { ptMatch(fp, k.ym, m.id); changed(true); toast(`${msg} · ✔️ «${fp.d}» pagado`); } else setTimeout(() => sugPrev(m.id), 50); }
  S.fpt = null;
};
function resetForm() { ['f-monto', 'f-desc', 'f-det'].forEach(i => $(i).value = ''); $('f-sub').value = ''; $('f-fecha').value = today(); $('f-fecha2').value = today(); S.dl = 0; formSetup(); }

/* fila de movimiento y edición */
/* íconos (emojis: no pesan nada) */
const SUBICO = { 'Aporte al hogar': '🏠', 'Luz, agua y gas': '💡', 'Internet y celular': '📶', 'Limpieza del hogar': '🧽', 'Streaming y música': '🎵', 'Apps, nube e IA': '☁️', 'Comisiones, ITF y seguros': '🏦', 'Membresía y mantenimiento': '💳', 'Intereses y mora': '📉', 'Retiro de efectivo': '🏧', 'Supermercado y mercado': '🛒', 'Bodega': '🏪', 'Restaurantes y menú': '🍽️', 'Cafés y postres': '☕', 'Delivery': '🛵', 'Snacks y golosinas': '🍫', 'Taxi y apps': '🚕', 'Bus y metro': '🚌', 'Auto: gasolina, peajes y parqueo': '⛽', 'Farmacia y médico': '💊', 'Deporte': '🏋️', 'Belleza y cuidado personal': '💅', 'Cursos y diplomados': '🎓', 'Libros y útiles': '📚', 'Trámites y certificados': '📄', 'Apoyo a familia': '👨‍👩‍👧', 'Imprevistos': '🆘', 'Transferencias y devoluciones que hago': '↩️', 'Ropa y accesorios': '👗', 'Tecnología y hogar': '💻', 'Regalos': '🎁', 'Otras compras': '🛍️', 'Salidas y fiestas': '🎉', 'Cine y shows': '🎬', 'Entradas de conciertos': '🎤', 'Viajes y hospedaje': '✈️', 'Hobbies': '🎨', 'Apuestas': '🎰', 'Sin clasificar': '❓', 'Yape por detallar': '📲', 'Sueldo / pagos PPA': '💼', 'CTS depositada': '🏛️', 'Mesada / propina': '💝', 'Apoyo familiar (para gastos)': '🤲', 'Intereses ganados': '🌱', 'Reembolsos y devoluciones a mí': '↪️', 'Transferencias recibidas': '📥', 'Otros ingresos': '💰', 'Transferencia entre cuentas propias': '🔁', 'Pago de tarjeta de crédito': '💳', 'Préstamo o favor (se devuelve)': '🤝', 'Saldo inicial de cuenta': '🏁', 'Traslado desde/hacia cuenta no registrada': '🔀', 'Warda (revisar)': '🐷' };
const CATICO = { 'Bancos y comisiones': ['🏦', '#64748b'], 'Casa y servicios': ['🏠', '#0ea5e9'], 'Comida': ['🍽️', '#f97316'], 'Diversión y salidas': ['🎉', '#ec4899'], 'Educación': ['🎓', '#8b5cf6'], 'Familia y otros': ['👨‍👩‍👧', '#14b8a6'], 'Ingresos': ['💰', '#16a34a'], 'Movimientos propios': ['🔁', '#94a3b8'], 'Por detallar': ['❓', '#eab308'], 'Ropa y cosas': ['🛍️', '#d946ef'], 'Salud y cuidado': ['💊', '#ef4444'], 'Suscripciones': ['🎵', '#6366f1'], 'Transporte': ['🚕', '#f59e0b'] };
const catCol = c => (CATICO[c] || ['', '#64748b'])[1];
const ico = (sub, cat, sz = 40) => `<span class="ico" aria-hidden="true" style="width:${sz}px;height:${sz}px;font-size:${Math.round(sz * .5)}px;background:color-mix(in srgb,${catCol(cat)} 18%,transparent)">${SUBICO[sub] || (CATICO[cat] || ['💸'])[0]}</span>`;
const miniRing = (ing, gas) => { const R = 15, Cc = 2 * Math.PI * R, t = Math.max(ing, gas) || 1, g = Math.min(1, gas / t), a = Math.max(0, (ing - gas) / t); return `<svg viewBox="0 0 40 40" width="36" height="36" aria-hidden="true"><circle cx="20" cy="20" r="${R}" fill="none" stroke="var(--ln)" stroke-width="7"/>${a ? `<circle cx="20" cy="20" r="${R}" fill="none" stroke="var(--g)" stroke-width="7" stroke-dasharray="${a * Cc} ${Cc}" transform="rotate(-90 20 20)"/>` : ''}${g ? `<circle cx="20" cy="20" r="${R}" fill="none" stroke="var(--r)" stroke-width="7" stroke-dasharray="${g * Cc} ${Cc}" stroke-dashoffset="${-a * Cc}" transform="rotate(-90 20 20)"/>` : ''}</svg>`; };
function areaChart(pts, { h = 150 } = {}) { // pts [{l, v}]
  if (pts.length < 2) return ''; const W = 340, P = 6, vs = pts.map(p => p.v), mn = Math.min(...vs), mx = Math.max(...vs), rg = mx - mn || 1, lo = mn - rg * .15, hi = mx + rg * .1, X = i => P + i * (W - 2 * P) / (pts.length - 1), Y = v => h - 22 - (v - lo) / (hi - lo) * (h - 34);
  const line = pts.map((p, i) => `${i ? 'L' : 'M'}${X(i).toFixed(1)},${Y(p.v).toFixed(1)}`).join(' ');
  return `<svg viewBox="0 0 ${W} ${h}" width="100%" role="img" aria-label="Evolución"><defs><linearGradient id="ag" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--g)" stop-opacity=".35"/><stop offset="1" stop-color="var(--g)" stop-opacity="0"/></linearGradient></defs><path d="${line} L${X(pts.length - 1)},${h - 22} L${X(0)},${h - 22} Z" fill="url(#ag)"/><path d="${line}" fill="none" stroke="var(--g)" stroke-width="2.5" stroke-linejoin="round"/>${pts.map((p, i) => `<circle cx="${X(i)}" cy="${Y(p.v)}" r="${i === pts.length - 1 ? 4 : 2.5}" fill="var(--g)"><title>${esc(p.l)}: ${esc(fmt0(p.v))}</title></circle>${i % 2 === (pts.length - 1) % 2 ? `<text x="${X(i)}" y="${h - 6}" font-size="10" text-anchor="middle" fill="currentColor" opacity=".6">${esc(p.l)}</text>` : ''}`).join('')}<text x="${X(pts.length - 1) - 2}" y="${Y(pts.at(-1).v) - 8}" font-size="11" font-weight="800" text-anchor="end" fill="currentColor">${esc(fmt0(pts.at(-1).v))}</text></svg>`;
}
/* PRÓXIMOS INGRESOS: quincena, fin de mes, grati, CTS y utilidades (con montos del Plan o del último pago igual) */
function sueldosAll() { return S.D.movs.filter(m => m._k.sub === 'Sueldo / pagos PPA' && m._k.ic > 0); }
function proxIngresos() {
  const t = today(), L = sueldosAll(), CT = S.D.movs.filter(m => m._k.ic > 0 && (m._k.sub === 'CTS depositada' || /\bCTS\b/i.test((m.det || '') + ' ' + m.d)) && !/INTER[EÉ]S/i.test((m.det || '') + ' ' + m.d));
  const last = c => { const x = (c === '🏦 CTS' ? CT : L.filter(m => supCon(m) === c)).sort((a, b) => a.f < b.f ? 1 : -1)[0]; return x ? x._k.ic : 0; };
  const got = (c, f) => (c === '🏦 CTS' ? CT : L.filter(m => supCon(m) === c)).find(m => m.f >= addDays(f, -7) && m.f <= addDays(f, 4));
  const p = C().plan, ev = [], d0 = new Date(); d0.setDate(1); d0.setMonth(d0.getMonth() - 1);
  for (let k = 0; k < 3; k++) { const y = d0.getFullYear(), m = d0.getMonth() + 1, r = p && p.anio === y ? p.ingresos?.[m - 1] : null;
    const amt = (c, v) => r ? (+v || 0) : last(c);
    ev.push({ c: '🌓 Quincena', f: bizDay(y, m, 15), v: amt('🌓 Quincena', r?.q) });
    if (m === 7 || m === 12) ev.push({ c: '🎁 Gratificación', f: bizDay(y, m, 15), v: amt('🎁 Gratificación', r?.g) });
    if (m === 5 || m === 11) ev.push({ c: '🏦 CTS', f: bizDay(y, m, 15), v: amt('🏦 CTS', r?.cts), n: 'va a tu cuenta CTS' });
    ev.push({ c: '🌕 Fin de mes', f: bizDay(y, m, 30), v: r ? (+r.fm || 0) + (+r.o || 0) : last('🌕 Fin de mes') });
    d0.setMonth(d0.getMonth() + 1); }
  const out = ev.filter(e => e.v > 0 && e.f >= addDays(t, -7) && e.f <= addDays(t, 40)).map(e => ({ ...e, ok: got(e.c, e.f) }));
  const y = +t.slice(0, 4), mo = +t.slice(5, 7);
  if (mo >= 4 && mo <= 5 && !utilDe(y) && !C().utilNo?.[y]) out.push({ c: '💰 Utilidades', f: `${y}-05-31`, v: 0, n: `de ${y - 1} · el monto sale en tu hoja de liquidación`, win: true });
  return out.sort((a, b) => a.f < b.f ? -1 : 1).slice(0, 5);
}
function utilDe(y) { return sueldosAll().find(m => m.f.startsWith(String(y)) && supCon(m) === '💰 Utilidades'); }
function ingresosCard() {
  const P = proxIngresos(); if (!P.length) return ''; const t = today();
  const st = e => { if (e.ok) return `<span class="pos">✔ llegó ${esc(dshort(e.ok.f))}</span>`; if (e.win) return 'hasta fin de mayo'; const d = Math.round((pd(e.f) - pd(t)) / 864e5); return d < -4 ? '<span class="neg">⚠ aún no llega</span>' : d < 0 ? 'debió llegar · revisa' : d === 0 ? '<b>hoy</b>' : d === 1 ? 'mañana' : `${esc(dshort(e.f))} · en ${d} días`; };
  return `<div class="card" style="margin-top:12px"><h3 style="margin-bottom:4px">💼 Tus próximos ingresos</h3>${P.map(e => `<div class="row sp" style="padding:8px 0;border-bottom:1px solid var(--ln);gap:8px"><span><b>${esc(e.c)}</b><br><span class="xs sl">${st(e)}${e.n ? ' · ' + esc(e.n) : ''}</span></span><b class="num">${e.ok ? esc(fmt(e.ok._k.ic)) : e.v ? '≈ ' + esc(fmt0(e.v)) : '—'}</b></div>`).join('')}<p class="xs sl" style="margin:6px 0 0">Montos según tu Plan ${p0()} o tu último pago igual. <a href="#analisis" data-go="analisis:sue" style="font-weight:700;color:var(--ink);text-decoration:none">Ver todos tus sueldos →</a></p></div>`;
}
const p0 = () => C().plan?.anio || '';
/* ---------- 📸 MI DÍA (Photo x Day): fotos cifradas en IndexedDB ('ph:id' grande, 'th:id' miniatura); datos del día en S.D.fotos ---------- */
const FOTO_MAX = 15;
const ESP = d => SIN().filter(p => p.fd === d), soloSin = () => SIN().filter(p => !p.fd);
function sinTxt() { const a = soloSin().length, b = SIN().length - a; return [a ? `📥 <b>${a} foto${a === 1 ? '' : 's'} sin fecha</b>` : '', b ? `⏳ <b>${b} esperan lugar</b> en un día lleno` : ''].filter(Boolean).join(' · '); }
const FX = () => (S.D.fotos ??= {});
const SIN = () => (S.D.fotosSin ??= []);
const fotoTam = () => ({ w: 11, h: 13, ...(C().fotoTam || {}) });
const phURL = new Map();
let dkCache = null, dkFor = null;
async function dk() { if (dkFor !== S.dek) { dkCache = await dekKey(S.dek); dkFor = S.dek; } return dkCache; }
async function encBin(buf) { const iv = rnd(12); const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await dk(), buf); return { iv, ct }; }
async function decBin(o) { return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: o.iv }, await dk(), o.ct)); }
async function phUrl(id, big) { const k = (big ? 'ph:' : 'th:') + id; if (phURL.has(k)) return phURL.get(k); const o = await kvGet(k); if (!o) return ''; const u = URL.createObjectURL(new Blob([await decBin(o)], { type: 'image/jpeg' })); phURL.set(k, u); return u; }
function phClear() { for (const u of phURL.values()) URL.revokeObjectURL(u); phURL.clear(); dkCache = dkFor = null; }
async function hydratePh(root) { for (const im of (root || document).querySelectorAll('img[data-ph]:not([src])')) { let u = ''; try { u = await phUrl(im.dataset.ph, im.hasAttribute('data-big')); } catch { } if (u) im.src = u; else { im.src = 'data:image/gif;base64,R0lGODlhAQABAAAAACw='; im.classList.add('miss'); im.title = 'Falta esta foto: carga tu respaldo de fotos'; } }
  // en el calendario: si faltan fotos (p. ej. en un iPhone nuevo antes de cargar sus respaldos), avisar qué hacer
  const R = root || document, nm = R.querySelectorAll('.fx-day img.miss').length, cal = R.querySelector('.fx-cal');
  if (cal && nm && !R.querySelector('#fx-missnote')) cal.insertAdjacentHTML('beforebegin', `<div id="fx-missnote" class="alert" style="background:#fff4d6;color:#101418">🔄 Los días con rayas tienen fotos que <b>aún no están en este iPhone</b>. Carga su respaldo: <button type="button" class="pri" data-fxrestgo style="margin-top:8px;width:100%">📂 Cargar respaldos de fotos</button></div>`); }
function tiffDate(v, t) {
  try {
    const le = v.getUint16(t) === 0x4949, g16 = p => v.getUint16(t + p, le), g32 = p => v.getUint32(t + p, le);
    const tag = (p, want) => { const n = g16(p); if (n > 500) return 0; for (let i = 0; i < n; i++) { const e = p + 2 + i * 12; if (g16(e) === want) return e; } return 0; };
    const i0 = g32(4); let s = 0; const e = tag(i0, 0x8769); if (e) { const ex = g32(e + 8); s = tag(ex, 0x9003) || tag(ex, 0x9004); } if (!s) s = tag(i0, 0x0132); if (!s) return null;
    const off = g32(s + 8); let str = ''; for (let i = 0; i < 10; i++) str += String.fromCharCode(v.getUint8(t + off + i));
    const r = /^(\d{4}):(\d{2}):(\d{2})/.exec(str); return r && r[1] > '2000' ? `${r[1]}-${r[2]}-${r[3]}` : null;
  } catch { return null; }
}
/* busca el bloque EXIF («Exif\0\0» + cabecera TIFF) en JPEG, HEIC, PNG o WebP */
function exifIn(buf) {
  const u = new Uint8Array(buf), v = new DataView(buf);
  for (let i = 0; i + 10 < u.length; i++) {
    if (u[i] === 0x45 && u[i + 1] === 0x78 && u[i + 2] === 0x69 && u[i + 3] === 0x66 && u[i + 4] === 0 && u[i + 5] === 0) {
      const t = i + 6; if ((u[t] === 0x49 && u[t + 1] === 0x49 && u[t + 2] === 0x2A) || (u[t] === 0x4D && u[t + 1] === 0x4D && u[t + 3] === 0x2A)) { const d = tiffDate(v, t); if (d) return d; }
    }
  }
  return null;
}
function nameDate(n) {
  const m = /(20\d{2})[-_.]?(0[1-9]|1[0-2])[-_.]?(0[1-9]|[12]\d|3[01])(?!\d)/.exec(n || '');
  if (m) return `${m[1]}-${m[2]}-${m[3]}`;
  // nombres con la hora en número (Facebook, Instagram, algunas apps): FB_IMG_1707912345678.jpg
  const e = /(?<!\d)(1[5-9]\d{8})(\d{3})?(?!\d)/.exec(n || ''); if (e) { const d = new Date(+e[1] * 1000); if (d.getFullYear() >= 2018 && d.getFullYear() <= 2035) return ymd(d); }
  return null;
}
async function fileDate(f) {
  try { let d = exifIn(await f.slice(0, 524288).arrayBuffer()); if (!d && f.size > 524288) d = exifIn(await f.slice(Math.max(524288, f.size - 262144)).arrayBuffer()); if (d) return d; } catch { }
  return nameDate(f.name);
}
async function toBitmap(blob) { try { return await createImageBitmap(blob); } catch { return await new Promise((ok, ko) => { const u = URL.createObjectURL(blob), im = new Image(); im.onload = () => { URL.revokeObjectURL(u); ok(im); }; im.onerror = () => { URL.revokeObjectURL(u); ko(new Error('imagen')); }; im.src = u; }); } }
async function shrinkBmp(bmp, max, q) { const W = bmp.naturalWidth || bmp.width, H = bmp.naturalHeight || bmp.height, r = Math.min(1, max / Math.max(W, H)), w = Math.round(W * r), h = Math.round(H * r), c = document.createElement('canvas'); c.width = w; c.height = h; const x = c.getContext('2d'); x.fillStyle = '#fff'; x.fillRect(0, 0, w, h); x.drawImage(bmp, 0, 0, w, h); const b = await new Promise(ok => c.toBlob(ok, 'image/jpeg', q)); return { b, w, h }; }
async function hashBuf(buf) { const h = new Uint8Array(await crypto.subtle.digest('SHA-256', buf)); return [...h.slice(0, 10)].map(x => x.toString(16).padStart(2, '0')).join(''); }
/* huellas de las fotos ya guardadas (de su miniatura): la misma foto da la misma miniatura, así se detectan repetidas */
async function huellas() {
  const hs = new Set(); let cambio = false;
  for (const p of [...Object.values(FX()).flatMap(x => x.ph || []), ...SIN()]) {
    if (!p.hh) { try { const o = await kvGet('th:' + p.id); if (o) { p.hh = await hashBuf(await decBin(o)); cambio = true; } } catch { } }
    if (p.hh) hs.add(p.hh);
  }
  if (cambio) save(); return hs;
}
async function addFotos(files, day) {
  navigator.storage?.persist?.().catch(() => { }); S.fxBusy = true; try { return await addFotos2(files, day); } finally { S.fxBusy = false; }
}
async function addFotos2(files, day) {
  let n = 0, sin = 0, rep = 0, esp = 0; const dias = new Set(), llenos = new Set(); const t0 = today();
  // ¿alcanza el espacio? (cada foto ocupa ~0.5 MB en Dodo)
  try { const e = await navigator.storage?.estimate?.(); if (e?.quota) { const libre = (e.quota - e.usage) / 1e6, nec = files.length * 0.6;
    if (libre < nec && !(await new Promise(r => ask('Puede que no alcance el espacio', `Estas ${files.length} fotos necesitan unos ${Math.ceil(nec)} MB y Dodo tiene libres unos ${Math.floor(libre)} MB. Si el iPhone se llena, Dodo para y guarda lo avanzado. Mejor libera espacio o agrégalas por partes (un mes a la vez).`, 'Probar igual', () => r(true), () => r(false))))) return { n: 0, sin: 0, rep: 0, esp: 0, dias: [], llenos: [], cancel: true }; } } catch { }
  toast('Revisando fotos repetidas…'); const hs = await huellas(); let lleno = false, k = 0;
  for (const [i, f] of [...files].entries()) {
    if (!/^image\//.test(f.type) && !/\.(jpe?g|png|heic|heif|webp|gif)$/i.test(f.name)) continue;
    toast(`Guardando fotos… ${i + 1} de ${files.length}`);
    try {
      const bmp = await toBitmap(f), th = await shrinkBmp(bmp, 360, 0.72), tb = await th.b.arrayBuffer(), h = await hashBuf(tb);
      if (hs.has(h)) { rep++; bmp.close?.(); continue; }
      let d = day; if (!d) { d = await fileDate(f); if (d && d > t0) d = null; }
      const x = d ? (FX()[d] ??= { ph: [] }) : null; if (x) x.ph ??= [];
      const big = await shrinkBmp(bmp, 1600, 0.86); // 1600 px: aunque una sola foto llene la hoja de 11×13 cm sigue en más de 300 dpi, y ocupa ~30% menos bmp.close?.();
      const id = uid(); try { await kvSet('ph:' + id, await encBin(await big.b.arrayBuffer())); await kvSet('th:' + id, await encBin(tb)); } catch (e) { await kvDel('ph:' + id).catch(() => { }); lleno = true; break; }
      const rec = { id, w: big.w, h: big.h, hh: h }; hs.add(h);
      if (x && x.ph.length < FOTO_MAX) { x.ph.push(rec); n++; dias.add(d); } else if (x) { SIN().push({ ...rec, nm: (f.name || '').slice(0, 40), fd: d }); esp++; llenos.add(d); } else { SIN().push({ ...rec, nm: (f.name || '').slice(0, 40) }); sin++; }
      if (++k % 10 === 0) await persist().catch(() => { lleno = true; }); // guarda lo avanzado cada 10 fotos: si algo falla, no se pierde
      if (lleno) break;
    } catch { toast('Una foto no se pudo leer'); }
  }
  try { await persist(); } catch { } save();
  if (lleno) setTimeout(() => dialog(`<h3>📱 Tu iPhone se quedó sin espacio</h3><p class="sm">Dodo paró y <b>guardó lo avanzado</b> (${n + sin + esp} fotos). Libera espacio (Ajustes → General → Almacenamiento del iPhone) y vuelve a elegir las <b>mismas fotos</b>: Dodo salta las que ya guardó.</p><button class="pri" data-close>Entendido</button>`), 400);
  return { n, sin, rep, esp, lleno, dias: [...dias].sort(), llenos: [...llenos] };
}
// fotos guardadas cuyo registro se perdió (p. ej. si el iPhone se llenó a mitad de una carga): ocupan espacio sin verse → se borran
async function limpiarHuerfanas() { if (S.fxBusy) return 0; const ok = new Set(); for (const x of Object.values(FX())) for (const p of x.ph || []) ok.add(p.id); for (const p of SIN()) ok.add(p.id);
  let n = 0; for (const pre of ['ph:', 'th:']) for (const k of await kvKeys(pre)) if (!ok.has(String(k).slice(3))) { await kvDel(k); n++; }
  if (n) console.log('Dodo: limpié', n, 'archivos de fotos sin registro'); return n; }
async function delFoto(id) { for (const k of ['ph:', 'th:']) { await kvDel(k + id); const u = phURL.get(k + id); if (u) { URL.revokeObjectURL(u); phURL.delete(k + id); } } }
/* collage: 1 foto = toda la página; si no, 2 columnas (la 1.ª con la mitad redondeada hacia arriba), como en tu agenda */
/* collage SIN recortar ni estirar, tipo álbum: prueba todas las formas de partir la hoja (bloques lado a lado o uno encima
   de otro, anidados, respetando el orden) y elige la que más llena el recuadro sin dejar fotos diminutas.
   Cada foto conserva su forma; los tamaños pueden variar. */
function collageLayout(ars, W, H, g) {
  const n = ars.length; if (!n) return []; const memo = {};
  const trees = (i, j) => { const k = i + ',' + j; if (memo[k]) return memo[k]; let out = [];
    if (i === j) out = [{ ar: ars[i], i }];
    else for (let m = i; m < j; m++) for (const A of trees(i, m)) for (const B of trees(m + 1, j)) { out.push({ ar: A.ar + B.ar, h: 1, A, B }); out.push({ ar: 1 / (1 / A.ar + 1 / B.ar), h: 0, A, B }); }
    const K = n <= 6 ? 1500 : 36; if (out.length > K) { out.sort((p, q) => p.ar - q.ar); const st = out.length / K; out = Array.from({ length: K }, (_, z) => out[Math.floor(z * st)]); }
    return memo[k] = out; };
  const place = (t, x, y, w, h, acc) => { if (t.i !== undefined) { acc.push({ i: t.i, x, y, w, h }); return; }
    if (t.h) { const wa = w * t.A.ar / (t.A.ar + t.B.ar); place(t.A, x, y, wa, h, acc); place(t.B, x + wa, y, w - wa, h, acc); }
    else { const ha = h * (1 / t.A.ar) / (1 / t.A.ar + 1 / t.B.ar); place(t.A, x, y, w, ha, acc); place(t.B, x, y + ha, w, h - ha, acc); } };
  // con muchas fotos, también prueba filas (o columnas) parejas, como un álbum: así ninguna queda diminuta
  const extra = []; if (n >= 7) { const leaf = i => ({ ar: ars[i], i }), join = (L, hz) => L.reduce((A, B) => ({ ar: hz ? A.ar + B.ar : 1 / (1 / A.ar + 1 / B.ar), h: hz ? 1 : 0, A, B }));
    for (let r = 2; r <= Math.min(6, n - 1); r++) { const grp = []; let k = 0; for (let q = 0; q < r; q++) { const c = Math.floor(n / r) + (q < n % r ? 1 : 0); grp.push(Array.from({ length: c }, () => leaf(k++))); }
      extra.push(join(grp.map(G => join(G, 1)), 0), join(grp.map(G => join(G, 0)), 1)); } }
  let best = null;
  for (const t of [...trees(0, n - 1), ...extra]) {
    const fw = t.ar > W / H ? W : H * t.ar, fh = fw / t.ar, acc = []; place(t, 0, 0, fw, fh, acc);
    const areas = acc.map(c => c.w * c.h), mean = areas.reduce((u, v) => u + v, 0) / n, cov = fw * fh / (W * H);
    const score = cov + (n >= 11 ? 0.5 : 0.25) * Math.min(1, Math.min(...areas) / mean / 0.5);
    if (!best || score > best.score + 1e-9) best = { score, acc, fw, fh };
  }
  const ox = (W - best.fw) / 2, oy = (H - best.fh) / 2, out = [];
  for (const c of best.acc) { const cw = Math.max(1e-3, c.w - g), ch = Math.max(1e-3, c.h - g), ar = ars[c.i], w = Math.min(cw, ch * ar), h = w / ar; out[c.i] = { x: ox + c.x + (c.w - w) / 2, y: oy + c.y + (c.h - h) / 2, w, h }; }
  return out;
}
const fxArs = ph => ph.map(p => p.w && p.h ? p.w / p.h : 0.75);
function collageHTML(ph) {
  const T = fotoTam(); if (!ph?.length) return `<div class="fx-col fx-empty" style="aspect-ratio:${T.w}/${T.h}"><span>Aún no hay fotos</span></div>`;
  const W = T.w * 10, H = T.h * 10, cells = collageLayout(fxArs(ph), W, H, 1.5);
  return `<div class="fx-col" style="aspect-ratio:${T.w}/${T.h}">${ph.map((p, i) => { const c = cells[i]; return `<img data-ph="${esc(p.id)}" data-big alt="" style="left:${c.x / W * 100}%;top:${c.y / H * 100}%;width:${c.w / W * 100}%;height:${c.h / H * 100}%">`; }).join('')}</div>`;
}
const fxLabel = d => { const x = pd(d); return pad(x.getDate()) + '-' + MES[x.getMonth()].toLowerCase() + '-' + String(x.getFullYear()).slice(2); };
function fotoDia(d, back) {
  const x = FX()[d] || { ph: [] }; x.ph ??= []; let sel = -1, ws = -1;
  const draw = () => { dialog(`<div class="row sp" style="flex-wrap:nowrap;gap:8px"><h3 style="margin:0;flex:1">📸 ${esc(cap(pd(d).toLocaleDateString('es-PE', { weekday: 'long', day: 'numeric', month: 'long' })))}${d.slice(0, 4) !== today().slice(0, 4) ? ' ' + d.slice(0, 4) : ''}</h3><button class="ghost" data-close aria-label="Cerrar">✕</button></div>
    <div class="row fx-nav" style="gap:6px;flex-wrap:nowrap"><button type="button" id="fx-prev" style="flex:1">◀ ${esc(dshort(addDays(d, -1)))}</button><button type="button" id="fx-sig" style="flex:1.3">⏭ Sin fotos</button><button type="button" id="fx-next" style="flex:1">${esc(dshort(addDays(d, 1)))} ▶</button></div>
    ${x.ph.length ? collageHTML(x.ph) : `<label class="fx-big" for="fx-in">＋ Elegir fotos de este día<span>Hasta ${FOTO_MAX}, de tu galería o Archivos</span></label>`}
    <div class="fx-th">${x.ph.map((p, i) => `<button type="button" class="fx-t" data-fxi="${i}" aria-pressed="${sel === i}" aria-label="Foto ${i + 1}"><img data-ph="${esc(p.id)}" alt=""></button>`).join('')}${x.ph.length && x.ph.length < FOTO_MAX ? `<label class="fx-add" for="fx-in">＋<span>Fotos</span></label>` : ''}${x.ph.length < FOTO_MAX ? `<input type="file" accept="image/*" multiple id="fx-in" hidden>` : ''}</div>
    ${(() => { const W = ESP(d); if (!W.length) return ''; if (ws >= W.length) ws = -1; return `<div style="padding:10px;border-radius:12px;background:color-mix(in srgb,var(--y) 18%,var(--cd))"><p class="sm" style="margin:0 0 6px"><b>⏳ Esperan lugar (${W.length})</b> <span class="xs sl">· son de este día, pero ya estaba lleno</span></p><div class="fx-th fx-wth">${W.map((p, i) => `<button type="button" class="fx-t" data-fw="${i}" aria-pressed="${ws === i}" aria-label="Foto en espera ${i + 1}"><img data-ph="${esc(p.id)}" alt=""></button>`).join('')}</div>${ws < 0 ? `<p class="xs sl" style="margin:6px 0 0">Toca una para ponerla en el día o cambiarla por otra.</p>` : x.ph.length < FOTO_MAX ? `<div class="row" style="gap:6px;margin-top:6px"><button type="button" class="pri" id="fx-wput">＋ Ponerla en el día</button><button type="button" class="ghost" id="fx-wdel" style="color:var(--r)">🗑 No la quiero</button></div>` : `<p class="sm" style="margin:6px 0 0">👆 Ahora toca <b>arriba</b> la foto del día que quieres sacar: se cambian de lugar (la que sacas queda aquí esperando).</p><button type="button" class="ghost" id="fx-wdel" style="color:var(--r);margin-top:6px">🗑 No la quiero</button>`}${ws >= 0 ? `<p class="xs sl" style="margin:10px 0 4px">¿No es de este día?</p><div class="row" style="gap:6px;flex-wrap:nowrap"><input type="date" id="fx-wd" value="${esc(S.fxLast && S.fxLast !== d ? S.fxLast : d)}" aria-label="Mover a otro día" style="flex:1"><button type="button" class="ghost" id="fx-wmv">📅 Mover</button></div><button type="button" class="ghost" id="fx-wsin" style="margin-top:6px">📥 Mandar a «sin fecha»</button>` : ''}</div>`; })()}
    ${sel >= 0 ? `<div class="row" style="gap:6px"><button type="button" id="fx-l1" ${sel === 0 ? 'disabled' : ''}>◀ Antes</button><button type="button" id="fx-r1" ${sel === x.ph.length - 1 ? 'disabled' : ''}>Después ▶</button><button type="button" class="ghost" id="fx-del" style="color:var(--r)">🗑 Quitar</button></div><div class="row" style="gap:6px;flex-wrap:nowrap"><input type="date" id="fx-mvd" value="${d}" aria-label="Mover a otro día" style="flex:1"><button type="button" id="fx-mv">📅 Mover a ese día</button></div><button type="button" class="ghost" id="fx-tosin">📥 No es de este día (a «sin fecha»)</button>` : !x.ph.length ? '' : `<p class="xs sl" style="margin:0">${x.ph.length} de ${FOTO_MAX} fotos · toca una para moverla o quitarla. Así se verá impreso (solo las fotos).</p>`}
    <div><label for="fx-f">✍️ Frase del día</label><input id="fx-f" maxlength="160" value="${esc(x.f || '')}" placeholder="¿Qué pasó hoy?"></div>
    <div><label>Ánimo</label><div class="moodrow" id="fx-m">${MOODS.map(m => `<button type="button" data-m="${esc(m)}" aria-pressed="${x.an === m}">${esc(m)}</button>`).join('')}</div></div>
    <div><label for="fx-lu">📍 Lugar</label><input id="fx-lu" maxlength="60" value="${esc(x.lu || '')}" placeholder="Ej. oficina, casa, Miraflores"></div>
    <button class="pri" id="fx-ok">Guardar</button>`, dl => {
    const keep = () => { x.f = $('fx-f').value.trim(); x.lu = $('fx-lu').value.trim(); };
    const commit = () => { keep(); if (!x.ph.length && !x.f && !x.an && !x.lu) delete FX()[d]; else FX()[d] = x; save(); };
    const ir = nd => { commit(); fotoDia(nd, back); };
    $('fx-prev').onclick = () => ir(addDays(d, -1)); $('fx-next').onclick = () => ir(addDays(d, 1));
    $('fx-sig').onclick = () => { let nd = addDays(d, 1); for (let i = 0; i < 400 && FX()[nd]?.ph?.length; i++) nd = addDays(nd, 1); ir(nd); };
    $('fx-m').onclick = e => { const b = e.target.closest('[data-m]'); if (!b) return; x.an = x.an === b.dataset.m ? '' : b.dataset.m; $('fx-m').querySelectorAll('button').forEach(z => z.setAttribute('aria-pressed', z.dataset.m === x.an)); };
    dl.querySelector('.fx-th').onclick = e => { const b = e.target.closest('[data-fxi]'); if (!b) return; keep(); const i = +b.dataset.fxi;
      if (ws >= 0) { const w = ESP(d)[ws]; if (w) { const { nm, fd, ...rec } = w; const [old] = x.ph.splice(i, 1, rec); S.D.fotosSin = SIN().filter(q => q.id !== w.id); SIN().push({ ...old, fd: d }); ws = -1; sel = -1; commit(); draw(); return toast('Cambiadas ✓ · la que sacaste quedó esperando aquí'); } }
      sel = sel === i ? -1 : i; draw(); };
    const wth = dl.querySelector('.fx-wth'); if (wth) wth.onclick = e => { const b = e.target.closest('[data-fw]'); if (!b) return; keep(); ws = ws === +b.dataset.fw ? -1 : +b.dataset.fw; sel = -1; draw(); };
    if ($('fx-wput')) $('fx-wput').onclick = () => { const w = ESP(d)[ws]; if (!w || x.ph.length >= FOTO_MAX) return; keep(); const { nm, fd, ...rec } = w; x.ph.push(rec); S.D.fotosSin = SIN().filter(q => q.id !== w.id); ws = -1; commit(); draw(); toast('Foto puesta en el día ✓'); };
    if ($('fx-wmv')) $('fx-wmv').onclick = () => { const w = ESP(d)[ws], nd = $('fx-wd').value; if (!w) return; if (!/^\d{4}-\d{2}-\d{2}$/.test(nd) || nd === d) return toast('Elige otro día'); keep(); const y2 = (FX()[nd] ??= { ph: [] }); y2.ph ??= []; S.D.fotosSin = SIN().filter(q => q.id !== w.id); const full = y2.ph.length >= FOTO_MAX; if (full) SIN().push({ ...w, fd: nd }); else { const { nm, fd, ...rec } = w; y2.ph.push(rec); } S.fxLast = nd; ws = -1; commit(); draw(); toast(full ? `El ${dshort(nd)} estaba lleno: la foto quedó ⏳ esperando allá` : `Foto movida al ${dshort(nd)} ✓`); };
    if ($('fx-wsin')) $('fx-wsin').onclick = () => { const w = ESP(d)[ws]; if (!w) return; keep(); delete w.fd; ws = -1; commit(); draw(); toast('Enviada a 📥 Fotos sin fecha'); };
    if ($('fx-wdel')) $('fx-wdel').onclick = async () => { const w = ESP(d)[ws]; if (!w) return; keep(); S.D.fotosSin = SIN().filter(q => q.id !== w.id); await delFoto(w.id); ws = -1; commit(); draw(); toast('Quitada de Dodo (sigue en tu galería)'); };
    const mv = k => { keep(); const [p] = x.ph.splice(sel, 1); x.ph.splice(sel + k, 0, p); sel += k; FX()[d] = x; save(); draw(); };
    if ($('fx-mv')) $('fx-mv').onclick = () => { const nd = $('fx-mvd').value; if (!/^\d{4}-\d{2}-\d{2}$/.test(nd) || nd === d) return toast('Primero toca la fecha y elige el día al que va la foto'); const y2 = (FX()[nd] ??= { ph: [] }); y2.ph ??= []; keep(); const [p] = x.ph.splice(sel, 1); const full = y2.ph.length >= FOTO_MAX; if (full) SIN().push({ ...p, fd: nd }); else y2.ph.push(p); sel = -1; commit(); draw(); toast(full ? `El ${dshort(nd)} estaba lleno: la foto quedó ⏳ esperando lugar en ese día` : `Foto movida al ${dshort(nd)} ✓`); };
    if ($('fx-tosin')) $('fx-tosin').onclick = () => { keep(); const [p] = x.ph.splice(sel, 1); SIN().push(p); sel = -1; commit(); draw(); toast('Foto pasada a «📥 Fotos sin fecha»'); };
    if ($('fx-l1')) { $('fx-l1').onclick = () => mv(-1); $('fx-r1').onclick = () => mv(1); $('fx-del').onclick = async () => { keep(); const [p] = x.ph.splice(sel, 1); sel = -1; await delFoto(p.id); commit(); draw(); toast('Foto quitada de Dodo (sigue en tu galería)'); }; }
    if ($('fx-in')) $('fx-in').onchange = async e => { keep(); FX()[d] = x; const files = [...e.target.files]; if (!files.length) return; const r = await addFotos(files, d); sel = -1; ws = -1; draw(); if (r.cancel) return; toast(`${r.n} foto${r.n === 1 ? '' : 's'} lista${r.n === 1 ? '' : 's'} ✓` + (r.esp ? ` · ${r.esp} no entraron (máx. ${FOTO_MAX}): quedaron ⏳ esperando aquí abajo` : '') + (r.rep ? ` · ${r.rep} repetida${r.rep === 1 ? '' : 's'}, no la${r.rep === 1 ? '' : 's'} agregué` : '')); };
    $('fx-ok').onclick = () => { commit(); dl.close(); toast('Día guardado ✓'); (back || render)(); };
  }, true); hydratePh($('dlg-in')); };
  draw();
}
function sinAlert() { const n = SIN().length; return n ? `<button type="button" class="alert" data-fxsin style="width:100%;text-align:left;margin-top:10px;background:#fff4d6;color:#101418">${sinTxt()} · toca para ubicarlas</button>` : ''; }
// ✨ ¿De qué día es? Dodo guarda las fotos en el orden en que las elegiste (casi siempre el orden de la galería).
// Una foto sin fecha que quedó entre fotos del mismo día, casi seguro es de ese día. También mira el nombre del archivo.
const idT = id => { const t = parseInt(String(id).slice(0, -5), 36); return isFinite(t) ? t : 0; };
function sugFechas(L) {
  const D = [], out = new Map(), t0 = today(), W = 10 * 60 * 1000;
  for (const [d, x] of Object.entries(FX())) for (const p of x.ph || []) D.push([idT(p.id), d]);
  for (const p of SIN()) if (p.fd) D.push([idT(p.id), p.fd]);
  D.sort((a, b) => a[0] - b[0]);
  for (const p of L) { const nd = nameDate(p.nm); if (nd && nd <= t0) { out.set(p.id, { d: nd, a: 1 }); continue; }
    const t = idT(p.id); if (!t || !D.length) continue; let lo = 0, hi = D.length; while (lo < hi) { const m = (lo + hi) >> 1; if (D[m][0] < t) lo = m + 1; else hi = m; }
    const pv = D[lo - 1] && t - D[lo - 1][0] < W ? D[lo - 1] : null, nx = D[lo] && D[lo][0] - t < W ? D[lo] : null;
    if (pv && nx && pv[1] === nx[1]) out.set(p.id, { d: pv[1], a: 1 }); else if (pv || nx) out.set(p.id, { d: (pv || nx)[1], a: 0 }); }
  return out;
}
function fotosSin(back) {
  let selS = new Set();
  const draw = () => { const L0 = soloSin(), SG = sugFechas(L0), L = L0.slice().sort((a, b) => ((SG.get(a.id)?.d || '9999') < (SG.get(b.id)?.d || '9999') ? -1 : (SG.get(a.id)?.d || '9999') > (SG.get(b.id)?.d || '9999') ? 1 : idT(a.id) - idT(b.id))), GR = new Map(); for (const p of L) { const g = SG.get(p.id); if (g) { const o = GR.get(g.d) || { d: g.d, ids: [], seg: 0 }; o.ids.push(p.id); o.seg += g.a; GR.set(g.d, o); } } const segN = [...SG.values()].filter(g => g.a).length, WD = [...new Set(SIN().filter(p => p.fd).map(p => p.fd))].sort(); if (!L.length && !WD.length) { $('dlg').close(); toast('¡Listo! Ya no quedan fotos por ubicar ✓'); (back || render)(); return; }
    dialog(`<div class="row sp" style="flex-wrap:nowrap;gap:8px"><h3 style="margin:0;flex:1">📥 Fotos por ubicar</h3><button class="ghost" data-close aria-label="Cerrar">✕</button></div>
    ${WD.length ? `<div style="padding:10px;border-radius:12px;background:color-mix(in srgb,var(--y) 18%,var(--cd))"><p class="sm" style="margin:0 0 6px"><b>⏳ Esperan lugar en su día</b> <span class="xs sl">· Dodo sabe la fecha, pero el día ya tenía ${FOTO_MAX}</span></p><div class="chips">${WD.map(d => `<button type="button" class="chip" data-fwd="${d}" style="border:0;cursor:pointer;font:inherit;font-weight:700;min-height:36px">📅 ${esc(dshort(d))}${d.slice(0, 4) !== today().slice(0, 4) ? ' ' + d.slice(0, 4) : ''} · ${ESP(d).length}</button>`).join('')}</div><p class="xs sl" style="margin:6px 0 0">Toca un día: ahí eliges cuál cambiar.</p></div>` : ''}
    ${L.length ? `<p class="sm" style="margin:6px 0 0"><b>📥 Sin fecha (${L.length})</b></p><p class="sm sl" style="margin:0">Estas fotos no traían su fecha (capturas, WhatsApp, descargas…). Toca las que son del mismo día, elige la fecha y muévelas.</p>
    ${GR.size ? `<div style="padding:10px;border-radius:12px;background:color-mix(in srgb,var(--g) 12%,var(--cd));margin-top:6px"><p class="sm" style="margin:0 0 6px"><b>✨ Dodo cree que son de estos días</b> <span class="xs sl">· por el orden en que las elegiste y su nombre</span></p><div class="chips">${[...GR.values()].sort((a, b) => a.d < b.d ? -1 : 1).map(g => `<button type="button" class="chip" data-sg="${g.d}" style="border:0;cursor:pointer;font:inherit;font-weight:700;min-height:36px">${g.seg === g.ids.length ? '📅' : '≈'} ${esc(dshort(g.d))}${g.d.slice(0, 4) !== today().slice(0, 4) ? ' ' + g.d.slice(0, 4) : ''} · ${g.ids.length}</button>`).join('')}</div><p class="xs sl" style="margin:6px 0 0">Toca un día: se eligen esas fotos y la fecha. Revisa que sean de ese día (quita las que no) y toca <b>📅 Mover</b>. ≈ = menos seguro.</p>${segN ? `<button type="button" class="pri" id="fs-seg" style="margin-top:8px;width:100%">✨ ${segN === 1 ? 'Ubicar la más segura' : `Ubicar las ${segN} más seguras`} de un toque</button>` : ''}</div>` : ''}
    <div class="fx-sin">${L.map((p, i) => `<button type="button" class="fx-t" data-si="${i}" aria-pressed="${selS.has(p.id)}" aria-label="Foto ${i + 1}${p.nm ? ' ' + esc(p.nm) : ''}"><img data-ph="${esc(p.id)}" alt=""></button>`).join('')}</div>
    <p class="xs sl" style="margin:0">${selS.size ? `${selS.size} elegida${selS.size === 1 ? '' : 's'}` : 'Ninguna elegida'}</p>
    <div class="row" style="gap:6px;flex-wrap:nowrap"><input type="date" id="fs-d" value="${esc(S.fxLast || '')}" aria-label="Día" style="flex:1"><button type="button" class="pri" id="fs-mv">📅 Mover</button></div>
    <button type="button" class="ghost" id="fs-del" style="color:var(--r)">🗑 Quitar las elegidas</button>
    <button type="button" class="ghost" data-fxbk="sin" style="margin-top:4px">☁ Respaldar estas ${L.length} fotos sin fecha${C().fotosRespSin === L.length ? ' ✓' : ''}</button><p class="xs sl" style="margin:0">El respaldo de cada mes ya no las incluye (así pesa menos). Cuando las ubiques en su día, entran en el respaldo de ese mes.</p>` : ''}`, dl => {
      dl.querySelectorAll('[data-fwd]').forEach(b => b.onclick = () => fotoDia(b.dataset.fwd, () => fotosSin(back)));
      if (!L.length) return;
      dl.querySelectorAll('[data-sg]').forEach(b => b.onclick = () => { const g = GR.get(b.dataset.sg); selS = new Set(g.ids); S.fxLast = g.d; draw(); setTimeout(() => dl.querySelector('.fx-t[aria-pressed="true"]')?.scrollIntoView({ block: 'center' }), 60); });
      if ($('fs-seg')) $('fs-seg').onclick = () => ask(`¿Ubicar ${segN} fotos?`, 'Van al día que Dodo cree con más seguridad (quedaron entre fotos de ese mismo día, o su nombre tiene la fecha). Después puedes revisarlas en cada día y moverlas si alguna no va.', 'Sí, ubicarlas', () => { let k = 0, w = 0; for (const p of SIN().filter(q => !q.fd && SG.get(q.id)?.a)) { const d = SG.get(p.id).d, y2 = (FX()[d] ??= { ph: [] }); y2.ph ??= []; if (y2.ph.length < FOTO_MAX) { const { nm, fd, ...rec } = p; y2.ph.push(rec); p._mv = 1; k++; } else { p.fd = d; w++; } } S.D.fotosSin = SIN().filter(q => !q._mv); save(); toast(`${k} fotos ubicadas ✓${w ? ` · ${w} esperan lugar (día lleno)` : ''}`); selS = new Set(); draw(); });
      dl.querySelector('.fx-sin').onclick = e => { const b = e.target.closest('[data-si]'); if (!b) return; const id = L[+b.dataset.si].id; selS.has(id) ? selS.delete(id) : selS.add(id); const dv = $('fs-d').value; draw(); $('fs-d').value = dv; };
      $('fs-mv').onclick = () => { const nd = $('fs-d').value; if (!selS.size) return toast('Primero toca las fotos que quieres mover'); if (!/^\d{4}-\d{2}-\d{2}$/.test(nd)) return toast('Elige el día en la fecha'); const y2 = (FX()[nd] ??= { ph: [] }); y2.ph ??= []; let k = 0, w = 0; for (const p of SIN().filter(q => selS.has(q.id))) { if (y2.ph.length < FOTO_MAX) { const { nm, fd, ...rec } = p; y2.ph.push(rec); k++; } else { p.fd = nd; w++; } selS.delete(p.id); } S.D.fotosSin = SIN().filter(q => !y2.ph.some(r => r.id === q.id)); S.fxLast = nd; save(); toast(`${k} foto${k === 1 ? '' : 's'} al ${dshort(nd)} ✓${w ? ` · ${w} esperan lugar (el día llegó a ${FOTO_MAX})` : ''}`); draw(); };
      $('fs-del').onclick = async () => { if (!selS.size) return toast('Primero toca las fotos que quieres quitar'); for (const id of selS) await delFoto(id); S.D.fotosSin = SIN().filter(q => !selS.has(q.id)); selS = new Set(); save(); toast('Quitadas de Dodo (siguen en tu galería)'); draw(); };
    }, true); hydratePh($('dlg-in')); };
  draw();
}
function fotosView() {
  const t0 = today(), ym = S.fxm || t0.slice(0, 7), [y, m] = ym.split('-').map(Number), dim = new Date(y, m, 0).getDate(), lead = (new Date(y, m - 1, 1).getDay() + 6) % 7;
  const prev = ymd(new Date(y, m - 2, 1)).slice(0, 7), next = ymd(new Date(y, m, 1)).slice(0, 7);
  const dias = Array.from({ length: dim }, (_, i) => `${ym}-${pad(i + 1)}`), conF = dias.filter(d => FX()[d]?.ph?.length), hasta = dias.filter(d => d <= t0).length, nF = conF.reduce((s, d) => s + FX()[d].ph.length, 0);
  const resp = C().fotosResp?.[ym] || 0, falta = nF - resp;
  const hy = `${y - 1}-${t0.slice(5)}`, hace = ym === t0.slice(0, 7) && FX()[hy]?.ph?.length ? hy : null;
  return `${sinAlert()}<div class="row sp" style="margin:8px 0"><button type="button" class="ghost" data-fxm="${prev}" aria-label="Mes anterior">◀</button><h2 style="margin:0">📸 ${cap(MESL[m - 1])} ${y}</h2><button type="button" class="ghost" data-fxm="${next}" aria-label="Mes siguiente">▶</button></div>
  <div class="kpis"><div class="hl">Días con fotos<b>${conF.length} de ${Math.max(hasta, conF.length) || dim}</b></div><div>Fotos del mes<b>${nF}</b><small>${falta > 0 ? `☁ ${falta} sin respaldar` : nF ? '☁ respaldadas ✓' : ''}</small></div></div>
  ${hace ? `<button type="button" class="card fx-hace" data-fxd="${hy}" style="margin-top:12px;width:100%;text-align:left"><b>✨ Hace un año, hoy</b>${collageHTML(FX()[hy].ph)}</button>` : ''}
  <div class="seg" style="margin-top:12px"><button type="button" data-fxv="cal" aria-pressed="${(S.fxv || 'cal') === 'cal'}">📅 Calendario</button><button type="button" data-fxv="dia" aria-pressed="${S.fxv === 'dia'}">📖 Diario</button></div>
  ${conF.length ? `<button class="storycard" data-story="f:${ym}" style="margin-top:10px"><span style="font-size:28px">✨</span><span>Wrapped de <b>${esc(MESL[m - 1])}</b></span><span>▶</span></button>` : ''}
  ${S.fxv === 'dia' ? fxDiario(ym) : `<div class="fx-cal" style="margin-top:12px">${['L', 'M', 'M', 'J', 'V', 'S', 'D'].map(w => `<span class="fx-w">${w}</span>`).join('')}${'<span></span>'.repeat(lead)}${dias.map(d => { const x = FX()[d], p = x?.ph?.[0]; return `<button type="button" class="fx-day${d === t0 ? ' hoy' : ''}${d > t0 ? ' fut' : ''}" data-fxd="${d}" aria-label="${esc(dlong(d))}${x?.ph?.length ? ', ' + x.ph.length + ' fotos' : ''}">${p ? `<img data-ph="${esc(p.id)}" alt="">` : ''}<span>${+d.slice(8)}${ESP(d).length ? '⏳' : ''}</span>${x?.an ? `<em>${esc(moodE(x.an))}</em>` : ''}${x?.ph?.length > 1 ? `<i>${x.ph.length}</i>` : ''}</button>`; }).join('')}</div>`}
  <div class="grid" style="gap:8px;margin-top:14px">
    <button class="pri" type="button" data-fxd="${t0}">＋ Fotos de hoy</button>
    <label class="btn" for="fx-bulk">📥 Agregar varias fotos (cada una a su día)</label><input type="file" accept="image/*" multiple id="fx-bulk" hidden>
    ${Object.keys(FX()).some(d => d.startsWith(String(y)) && FX()[d].ph?.length) ? `<button type="button" data-story="f:${y}">✨ Wrapped de todo ${y}</button>` : ''}
    <button type="button" data-fxpdf="${ym}">🖨️ PDF para imprimir · ${cap(MESL[m - 1])}</button>
    <button type="button" data-fxbk="${ym}">☁ Respaldar fotos de ${MESL[m - 1]}</button>
    <details class="card"><summary style="cursor:pointer;font-weight:700">⚙️ Tamaño, prueba y respaldos</summary><div class="grid" style="gap:8px;margin-top:8px">
      <p class="xs sl" style="margin:0">Tamaño del collage impreso (el espacio donde pegas en tu agenda). Se imprimen 2 por hoja A4, solo las fotos; la fecha va chiquita afuera, para que la cortes.</p>
      <div class="f2"><label>Ancho (cm)<input id="fx-tw" inputmode="decimal" value="${fotoTam().w}"></label><label>Alto (cm)<input id="fx-th" inputmode="decimal" value="${fotoTam().h}"></label></div>
      <label>Tu nombre para tus Recuerdos (✨ Wrapped)<input id="fx-nom" maxlength="30" value="${esc(C().miNombre || '')}" placeholder="Ej. Ana"></label>
      <button type="button" id="fx-tsave">Guardar</button><button type="button" id="fx-test">🧪 PDF de prueba (casi sin tinta)</button>
      <label class="btn" for="fx-rest">📂 Cargar respaldos de fotos</label><input type="file" accept=".json,application/json" id="fx-rest" multiple hidden>
      <p class="xs sl" style="margin:0" id="fx-uso"></p></div></details>
  </div>
  <p class="xs sl" style="margin-top:10px">🔒 Tus fotos se guardan cifradas con tu PIN solo en este iPhone. Respáldalas cada mes (☁): el respaldo de fotos va aparte del de tus finanzas.</p>`;
}
async function fotosAfter() { hydratePh($('g-body')); try { const e = await navigator.storage?.estimate?.(); if (e && $('fx-uso')) $('fx-uso').textContent = `Dodo ocupa ${Math.round(e.usage / 1048576)} MB en tu iPhone.`; } catch { } }
async function loadJsPDF() { if (window.jspdf) return; try { await loadScript('https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js'); } catch { await loadScript('https://cdn.jsdelivr.net/npm/jspdf@2.5.1/dist/jspdf.umd.min.js'); } }
async function collageCanvas(ph, T, test) {
  const dpi = 300, px = c => Math.round(c / 2.54 * dpi), W = px(T.w), H = px(T.h), g = px(0.15), cv = document.createElement('canvas'); cv.width = W; cv.height = H;
  const c = cv.getContext('2d'); c.fillStyle = '#fff'; c.fillRect(0, 0, W, H); c.imageSmoothingQuality = 'high'; const cells = collageLayout(test ? [0.75, 1.33, 0.75, 0.75, 1.33] : fxArs(ph), W, H, g);
  if (test) { c.strokeStyle = '#bbb'; c.lineWidth = 3; cells.forEach(z => c.strokeRect(z.x + 2, z.y + 2, z.w - 4, z.h - 4)); c.fillStyle = '#fff'; c.fillRect(px(0.6), H / 2 - px(0.8), W - px(1.2), px(1.9)); c.fillStyle = '#888'; c.font = `${px(0.42)}px sans-serif`; c.textAlign = 'center'; c.fillText(`Prueba: debe medir ${T.w} × ${T.h} cm`, W / 2, H / 2); c.fillText('Ponla sobre tu agenda', W / 2, H / 2 + px(0.7)); return cv; }
  for (let i = 0; i < ph.length; i++) { const z = cells[i], o = await kvGet('ph:' + ph[i].id); if (!o) continue; const b = await toBitmap(new Blob([await decBin(o)], { type: 'image/jpeg' })), bw = b.naturalWidth || b.width, bh = b.naturalHeight || b.height, s = Math.min(z.w / bw, z.h / bh), dw = bw * s, dh = bh * s; c.drawImage(b, 0, 0, bw, bh, z.x + (z.w - dw) / 2, z.y + (z.h - dh) / 2, dw, dh); b.close?.(); }
  return cv;
}
async function fotosPDF(dias, name, test) {
  try { await loadJsPDF(); } catch { return toast('Sin internet: el PDF necesita conexión la primera vez'); }
  const { jsPDF } = window.jspdf, T = fotoTam(), W = T.w * 10, H = T.h * 10, doc = new jsPDF({ unit: 'mm', format: 'a4' }), two = 2 * H + 24 <= 297, x0 = (210 - W) / 2;
  const ys = two ? [(148.5 - H) / 2 + 2, 148.5 + (148.5 - H) / 2] : [(297 - H) / 2];
  const L = test ? ['prueba'] : dias;
  for (let k = 0; k < L.length; k++) {
    if (k && k % ys.length === 0) doc.addPage(); const y = ys[k % ys.length];
    toast(test ? 'Armando prueba…' : `Armando PDF… ${k + 1} de ${L.length}`);
    const cv = await collageCanvas(test ? [] : FX()[L[k]].ph, T, test); doc.addImage(cv.toDataURL('image/jpeg', 0.93), 'JPEG', x0, y, W, H);
    doc.setDrawColor(190); doc.setLineWidth(0.2); for (const [a, b] of [[x0, y], [x0 + W, y], [x0, y + H], [x0 + W, y + H]]) { doc.line(a - 4, b, a - 1.5, b); doc.line(a + 1.5, b, a + 4, b); doc.line(a, b - 4, a, b - 1.5); doc.line(a, b + 1.5, a, b + 4); }
    doc.setFontSize(7); doc.setTextColor(160); doc.text(test ? 'prueba' : fxLabel(L[k]), x0 + W + 2, y + 3);
    await new Promise(r => setTimeout(r, 0));
  }
  await shareFile(new File([doc.output('blob')], name, { type: 'application/pdf' }), 'PDF listo ✓');
}
async function fotosPDFmes(ym) {
  const D = Object.keys(FX()).filter(d => d.startsWith(ym) && FX()[d].ph?.length).sort();
  if (!D.length) return toast('Ese mes no tiene fotos todavía');
  fotosPDF(D, `Mi_dia_${ym}.pdf`);
}
// Respaldo de fotos de un mes. Si son muchas, va en partes de 100 fotos (archivos de ~60 MB): así el iPhone no se queda sin memoria.
async function backupFotos(ym) {
  const dias = Object.fromEntries(Object.entries(FX()).filter(([d, x]) => d.startsWith(ym) && x.ph?.length)), ids = Object.values(dias).flatMap(x => x.ph.map(p => p.id));
  if (!ids.length && ym !== 'sin') return toast('Ese mes no tiene fotos todavía');
  const sinM = ym === 'sin' ? SIN().filter(p => !p.fd) : SIN().filter(p => p.fd?.startsWith(ym)); // cada mes lleva solo sus fotos (y las que esperan lugar en ese mes)
  const all = [...ids, ...sinM.map(p => p.id)], TOPE = 100, nP = Math.max(1, Math.ceil(all.length / TOPE)), files = []; let k2 = 0;
  for (let q = 0; q < nP; q++) {
    const ch = new Set(all.slice(q * TOPE, (q + 1) * TOPE));
    const dq = Object.fromEntries(Object.entries(dias).map(([d, x]) => [d, { ...x, ph: x.ph.filter(p => ch.has(p.id)) }]).filter(([, x]) => x.ph.length));
    const parts = [JSON.stringify({ dodoFotos: 1, ym, parte: q + 1, de: nP, dias: dq, sin: sinM.filter(p => ch.has(p.id)) }).slice(0, -1) + ',"items":[']; let first = true;
    for (const id of ch) { toast(`Preparando respaldo… ${++k2} de ${all.length}`); for (const k of ['ph:', 'th:']) { const o = await kvGet(k + id); if (o) { parts.push(new Blob([(first ? '' : ',') + JSON.stringify({ k: k + id, iv: b64(o.iv), ct: b64(o.ct) })])); first = false; } } }
    parts.push(']}');
    const base = `Dodo_fotos_${ym === 'sin' ? 'sin-fecha' : ym}`; files.push(new File(parts, nP > 1 ? `${base}_parte${q + 1}de${nP}.json` : base + '.json', { type: 'application/json' }));
  }
  await shareFile(files, nP > 1 ? `Respaldo listo ✓ (${nP} archivos: guárdalos todos)` : 'Respaldo de fotos listo ✓', () => { if (ym === 'sin') C().fotosRespSin = sinM.length; else (C().fotosResp ??= {})[ym] = ids.length; save(); render(); });
}
async function restoreFotos(files) { files = [...(files.length != null ? files : [files])]; S.fxBusy = true; let N = 0, Y = 0, ok = 0;
  try { for (const [i, f] of files.entries()) { if (files.length > 1) toast(`Cargando respaldo ${i + 1} de ${files.length}…`); const r = await restoreFotos2(f); if (r) { N += r.n; Y += r.ya; ok++; } } } finally { S.fxBusy = false; }
  if (ok) toast(N ? `Listo ✓ ${N} foto${N === 1 ? '' : 's'} de vuelta en Dodo${Y > 0 ? ` · ${Y} ya estaban` : ''}${files.length > 1 ? ` (${ok} archivo${ok === 1 ? '' : 's'})` : ''}` : `Esos respaldos ya estaban completos en Dodo ✓ (${Y} fotos)`); }
async function restoreFotos2(file) {
  let o; try { o = JSON.parse(await file.text()); } catch { toast(`«${file.name}» no es un respaldo de fotos`); return null; }
  if (!o?.dodoFotos || !Array.isArray(o.items)) { toast(`«${file.name}» no es un respaldo de fotos`); return null; }
  const it = o.items.map(z => ({ k: z.k, v: { iv: ub64(z.iv), ct: ub64(z.ct).buffer } }));
  try { if (it[0]) await decBin(it[0].v); } catch { toast('Ese respaldo es de otra Dodo (otra llave). Restaura primero tu respaldo de finanzas.'); return null; }
  const antes = new Set(await kvKeys('ph:')), nuevas = it.filter(z => z.k.startsWith('ph:') && !antes.has(z.k)).length, nPh = it.filter(z => z.k.startsWith('ph:')).length; // cuántas fotos de verdad faltaban en este iPhone
  for (const z of it) await kvSet(z.k, z.v);
  const have = new Set([...Object.values(FX()).flatMap(x => (x.ph || []).map(q => q.id)), ...SIN().map(q => q.id)]); // si la moviste de día después del respaldo, no se duplica
  let n = 0; for (const [d, x] of Object.entries(o.dias || {})) { const cur = FX()[d] ??= { ph: [] }; cur.ph ??= []; for (const p of x.ph || []) if (!have.has(p.id)) { have.add(p.id); if (cur.ph.length < FOTO_MAX) { cur.ph.push(p); n++; } else SIN().push({ ...p, fd: d }); } for (const k of ['f', 'an', 'lu']) if (!cur[k] && x[k]) cur[k] = x[k]; }
  for (const p of o.sin || []) if (!have.has(p.id)) { have.add(p.id); SIN().push(p); n++; }
  if (o.ym !== 'sin') (C().fotosResp ??= {})[o.ym] = Math.max(C().fotosResp[o.ym] || 0, Object.entries(FX()).filter(([d]) => d.startsWith(o.ym)).reduce((s, [, x]) => s + (x.ph?.length || 0), 0));
  const lab = o.ym === 'sin' ? 'sin fecha' : `de ${MESL[+o.ym.slice(5) - 1]} ${o.ym.slice(0, 4)}`;
  save(); renderMetas(); return { n: nuevas, ya: nPh - nuevas };
}
function fotosClick(e) {
  const t = e.target;
  const fm = t.closest('[data-fxm]'); if (fm) { S.fxm = fm.dataset.fxm; renderMetas(); return true; }
  if (t.closest('[data-fxsin]')) { fotosSin(renderMetas); return true; }
  const fv = t.closest('[data-fxv]'); if (fv) { S.fxv = fv.dataset.fxv; renderMetas(); return true; }
  const fo = t.closest('[data-fxmood]'); if (fo) { S.fxmood = fo.dataset.fxmood; const y0 = scrollY; renderMetas(); scrollTo(0, y0); return true; }
  const ws = t.closest('[data-story]'); if (ws) { openStory(ws.dataset.story); return true; }
  const fd = t.closest('[data-fxd]'); if (fd) { fotoDia(fd.dataset.fxd, renderMetas); return true; }
  const fp = t.closest('[data-fxpdf]'); if (fp) { fotosPDFmes(fp.dataset.fxpdf); return true; }
  if (t.id === 'fx-tsave') { const w = num($('fx-tw').value), h = num($('fx-th').value); if (!(w >= 4 && w <= 19 && h >= 4 && h <= 27)) { toast('Revisa las medidas (en cm)'); return true; } C().fotoTam = { w, h }; C().miNombre = $('fx-nom').value.trim(); save(); renderMetas(); toast('Guardado ✓'); return true; }
  if (t.id === 'fx-test') { fotosPDF([], 'Mi_dia_prueba.pdf', true); return true; }
  return false;
}
function fotosChange(e) {
  if (e.target.id === 'fx-bulk') { const f = [...e.target.files]; if (!f.length) return true; addFotos(f, null).then(r => { renderMetas(); if (r.cancel) return; toast(`${r.n} fotos en ${r.dias.length} día${r.dias.length === 1 ? '' : 's'}${r.rep ? ` · ${r.rep} repetidas (no las agregué)` : ''}${r.sin ? ` · ${r.sin} sin fecha: te las dejo en «📥 Fotos sin fecha»` : ''}${r.esp ? ` · ⏳ ${r.esp} esperan lugar en ${r.llenos.length} día${r.llenos.length === 1 ? '' : 's'} lleno${r.llenos.length === 1 ? '' : 's'} (ábrelo para cambiarlas)` : ''}`); }); return true; }
  if (e.target.id === 'fx-rest') { const f = [...e.target.files]; e.target.value = ''; if (f.length) restoreFotos(f); return true; }
  return false;
}
function fotoHoyCard() {
  const t0 = today(), x = FX()[t0], hy = `${+t0.slice(0, 4) - 1}-${t0.slice(5)}`, h = FX()[hy];
  const ph = x?.ph || [];
  return `<div class="card" style="margin-top:12px"><div class="row sp"><h3 style="margin:0">📸 Tu día</h3><button type="button" class="ghost" data-fxhoy="${t0}" style="min-height:36px;padding:2px 12px">${ph.length ? 'Editar' : '＋ Fotos'}</button></div>${ph.length ? `<div class="fx-strip" data-fxhoy="${t0}">${ph.map(p => `<img data-ph="${esc(p.id)}" alt="">`).join('')}</div>${x.f ? `<p class="sm" style="margin:6px 0 0">«${esc(x.f)}»</p>` : ''}` : `<p class="sm sl" style="margin:4px 0 0">Elige hasta ${FOTO_MAX} fotos de hoy para tu Photo x Day.</p>`}${h?.ph?.length ? `<button type="button" class="ghost" data-fxhoy="${hy}" style="margin-top:8px;width:100%">✨ Ver hace un año, hoy</button>` : ''}</div>`;
}
/* ---------- ✨ WRAPPED de Mi día (mes 'f:AAAA-MM' o año 'f:AAAA') y 📖 Diario ---------- */
const MOODCOL = { '🥳': '#ffd84a', '😊': '#4cc38a', '😐': '#9aa4b2', '😴': '#7f9cf5', '😟': '#f6ad55', '😤': '#f56565', '😢': '#5a67d8' };
const moodE = a => (a || '').split(' ')[0];
function fxDias(pre) { return Object.entries(FX()).filter(([d, x]) => d.startsWith(pre) && (x.ph?.length || x.f || x.an || x.lu)).sort((a, b) => a[0] < b[0] ? -1 : 1); }
function gastoDia() { const g = {}; for (const m of S.D.movs) if (m._k.gc) g[m.f] = (g[m.f] || 0) + m._k.gc; return g; }
function fxRacha(dias) { let best = 0, cur = 0, prev = null; for (const d of dias) { cur = prev && addDays(prev, 1) === d ? cur + 1 : 1; best = Math.max(best, cur); prev = d; } return best; }
function fotoSlides(key) {
  const año = key.length === 4, y = key.slice(0, 4), D = fxDias(key), conF = D.filter(([, x]) => x.ph?.length), nF = conF.reduce((s, [, x]) => s + x.ph.length, 0);
  const quien = (C().miNombre || '').trim(), periodo = año ? y : `${MESL[+key.slice(5) - 1]} ${y}`;
  if (!conF.length) return [`<div data-sbg="paper" class="sbk"><h2 class="hw">Recuerdos de ${esc(periodo)}</h2><p class="hw2">Todavía no hay fotos aquí. 📸</p></div>`];
  const happy = a => /🥳/.test(a || '') ? 4 : /😊/.test(a || '') ? 3 : a ? 1 : 0;
  const sc = ([, x]) => (x.f ? 3 : 0) + happy(x.an) + Math.min(x.ph.length, 4) * .5 + (x.lu ? .5 : 0);
  let mom;
  if (año) { const per = {}; for (const e of conF) { const m = e[0].slice(5, 7); if (!per[m] || sc(e) > sc(per[m])) per[m] = e; } mom = Object.values(per).sort((a, b) => a[0] < b[0] ? -1 : 1); }
  else mom = conF.slice().sort((a, b) => sc(b) - sc(a)).slice(0, 7).sort((a, b) => a[0] < b[0] ? -1 : 1);
  const FRASES = ['los pequeños momentos hacen todo el año', 'capté la vibra perfecta justo aquí', 'el tipo de instante que te da calma', 'otro rincón brillante en el archivo del año', 'viviendo la vida a muy buen ritmo', 'algunas tomas para guardar', 'un día que vale la pena recordar'];
  const BG = ['paper', 'lila', 'paper', 'amar', 'paper', 'azul'];
  const img = (p, cl = '', st = '') => `<span class="pol ${cl}" style="${st}"><img data-ph="${esc(p.id)}" data-big alt=""></span>`;
  const fecha = d => { const x = pd(d); return `<div class="dt"><span>${x.getDate()} ${esc(MES[x.getMonth()].toLowerCase())}</span><svg viewBox="0 0 200 60" preserveAspectRatio="none" aria-hidden="true"><path d="M30,12 C80,2 175,4 188,24 C198,42 140,56 80,54 C30,52 6,42 10,28 C13,18 30,10 60,8"/></svg></div>`; };
  const fotos = ph => { const P = ph.slice(0, 4), n = P.length;
    if (n === 1) return `<div class="pols n1">${img(P[0], '', '--r:-3deg')}</div>`;
    if (n === 2) return `<div class="pols n2">${img(P[0], '', '--r:-6deg;left:4%;top:4%')}${img(P[1], '', '--r:5deg;right:4%;top:18%')}</div>`;
    if (n === 3) return `<div class="pols n3">${img(P[0], '', '--r:-8deg;left:2%;top:10%')}${img(P[1], '', '--r:6deg;right:2%;top:2%')}${img(P[2], '', '--r:-2deg;left:24%;top:36%')}</div>`;
    return `<div class="pols n4">${P.map((p, i) => img(p, '', `--r:${[-4, 3, 2, -3][i]}deg`)).join('')}</div>`; };
  const S2 = [];
  const cov = conF.flatMap(([, x]) => x.ph.slice(0, 1)).slice(0, 6);
  S2.push(`<div data-sbg="paper" class="sbk cover"><h2 class="hw tit">Recuerdos<br>de ${esc(año ? y : MESL[+key.slice(5) - 1])}</h2><div class="pack"><i class="strip"></i><p class="hw2">Creados para<br><b>${esc(quien || 'ti')}</b></p><div class="grid6">${cov.map(p => `<img data-ph="${esc(p.id)}" alt="">`).join('')}</div><i class="cuerda h"></i><i class="cuerda v"></i></div><p class="hw2 rango">${año ? 'Ene → Dic' : esc(cap(MESL[+key.slice(5) - 1]))} · ${nF} fotos</p></div>`);
  S2.push(`<div data-sbg="paper" class="sbk"><h2 class="hw" style="text-align:center">Hola${quien ? ',<br>' + esc(quien) : ' 👋'}</h2><div class="pols stack">${conF.slice(-3).map(([, x], i) => img(x.ph[0], '', `--r:${[-7, 5, -2][i]}deg;left:${[14, 26, 20][i]}%;top:${[2, 8, 14][i]}%`)).join('')}</div><p class="hw2 cap" data-type="Aquí tienes un resumen de momentos que importan."></p></div>`);
  const pri = conF[0];
  S2.push(`<div data-sbg="paper" class="sbk blurbg"><img class="bgimg" data-ph="${esc(pri[1].ph[0].id)}" data-big alt=""><h2 class="hw" style="text-align:center;position:relative">${año ? 'Así empezó el año.' : `Así empezó ${esc(MESL[+key.slice(5) - 1])}.`}</h2></div>`);
  mom.forEach(([d, x], i) => S2.push(`<div data-sbg="${BG[i % BG.length]}" class="sbk mom">${fecha(d)}${fotos(x.ph)}<p class="hw2 cap" data-type="${esc(x.f || FRASES[i % FRASES.length])}"></p>${x.an || x.lu ? `<p class="hw2 meta">${esc(moodE(x.an))}${x.lu ? ' 📍 ' + esc(x.lu) : ''}</p>` : ''}</div>`));
  const mood = {}; for (const [, x] of D) if (x.an) mood[x.an] = (mood[x.an] || 0) + 1;
  const MO = Object.entries(mood).sort((a, b) => b[1] - a[1]), mx = MO[0]?.[1] || 1;
  if (MO.length) S2.push(`<div data-sbg="paper" class="sbk"><h2 class="hw">Así te sentiste</h2><div style="font-size:64px;line-height:1">${esc(moodE(MO[0][0]))}</div><p class="hw2">más días <b>${esc(MO[0][0].split(' ').slice(1).join(' ').toLowerCase())}</b> que ninguno</p>${MO.map(([k, n]) => `<div class="row" style="gap:8px;align-items:center"><span style="width:28px;font-size:20px">${esc(moodE(k))}</span><span class="bar"><i style="width:${n / mx * 100}%;background:${MOODCOL[moodE(k)] || '#ffd84a'}"></i></span><b class="hw2" style="width:26px;text-align:right">${n}</b></div>`).join('')}</div>`);
  if (MO.length && año) { const ms = Array.from({ length: 12 }, (_, i) => { const L = fxDias(`${y}-${pad(i + 1)}`).filter(([, x]) => x.an), f = L.filter(([, x]) => /🥳|😊/.test(x.an)).length; return { i, n: L.length, p: L.length ? f / L.length : 0 }; }).filter(z => z.n); const best = ms.slice().sort((a, b) => b.p - a.p)[0]; if (best && ms.length > 1) S2.push(`<div data-sbg="amar" class="sbk"><h2 class="hw">Tu mes más feliz</h2><div class="hw" style="font-size:56px">${esc(cap(MESL[best.i]))}</div><p class="hw2">${Math.round(best.p * 100)}% de los días te sentiste 🥳 o 😊</p></div>`); }
  const lug = {}; for (const [, x] of D) if (x.lu) { const k = x.lu.trim(); lug[k] = (lug[k] || 0) + 1; } const LU = Object.entries(lug).sort((a, b) => b[1] - a[1]).slice(0, 4);
  if (LU.length) S2.push(`<div data-sbg="azul" class="sbk"><h2 class="hw">Tus lugares</h2>${LU.map(([k, n], i) => `<div class="row sp hw2" style="font-size:${i ? 22 : 32}px"><b>📍 ${esc(k)}</b><span>${n} día${n === 1 ? '' : 's'}</span></div>`).join('')}</div>`);
  const g = gastoDia(), grp = {}; for (const [d, x] of D) if (x.an) { const e = moodE(x.an); (grp[e] ??= []).push(g[d] || 0); }
  const avg = Object.entries(grp).filter(([, a]) => a.length >= 2).map(([e, a]) => [e, a.reduce((s, v) => s + v, 0) / a.length]).sort((a, b) => b[1] - a[1]);
  if (avg.length >= 2) S2.push(`<div data-sbg="paper" class="sbk"><h2 class="hw">Tu ánimo y tu plata</h2><p class="hw2">lo que gastaste en promedio, según cómo te sentías:</p>${avg.map(([e, v]) => `<div class="row sp hw2" style="font-size:26px"><span>${esc(e)}</span><b>${esc(fmt0(v))}</b></div>`).join('')}<p class="hw2">${avg[0][0] === '🥳' || avg[0][0] === '😊' ? 'los días buenos se te va más la mano 😅' : `los días ${esc(avg[0][0])} gastas más: ojo con el gasto emocional 👀`}</p></div>`);
  const r = fxRacha(conF.map(([d]) => d)); if (r >= 3) S2.push(`<div data-sbg="lila" class="sbk"><h2 class="hw">Tu mejor racha</h2><div class="hw" style="font-size:96px;line-height:1">${r}</div><p class="hw2">días seguidos guardando tus fotos 🔥</p></div>`);
  const ult = conF[conF.length - 1];
  S2.push(`<div data-sbg="paper" class="sbk mom">${fecha(ult[0])}${fotos(ult[1].ph.slice(0, 1))}<p class="hw2 cap" data-type="un último vistazo a los momentos ${año ? 'del año' : 'del mes'}"></p></div>`);
  S2.push(`<div data-sbg="dark" class="sbk fin"><div class="sobre"><div class="carta"><i class="strip"></i><p>Y con esto cerramos ${año ? 'el ' + esc(y) : esc(MESL[+key.slice(5) - 1])}.<br>¡Vamos por más recuerdos!</p></div><div class="frente"></div></div><button class="pri" data-fxdiario="${key}" style="background:var(--y);color:#101418;border:0;margin-top:26px">📖 Ver tu diario</button></div>`);
  return S2;
}
function fxDiario(ym) {
  const D = fxDias(ym), f = S.fxmood || '', L = D.filter(([, x]) => !f || moodE(x.an) === f);
  const moods = [...new Set(D.map(([, x]) => moodE(x.an)).filter(Boolean))];
  return `${moods.length > 1 ? `<div class="chips" style="margin:8px 0">${['', ...moods].map(e => `<button type="button" class="chip${f === e ? ' ok' : ''}" data-fxmood="${e}" aria-pressed="${f === e}" style="border:0;font:inherit;font-weight:700">${e || 'Todos'}</button>`).join('')}</div>` : ''}
  ${L.length ? L.map(([d, x]) => `<button type="button" class="card fx-dia" data-fxd="${d}"><div class="row sp"><b>${esc(cap(pd(d).toLocaleDateString('es-PE', { weekday: 'short', day: 'numeric', month: 'short' })))}</b><span>${esc(moodE(x.an))}${x.lu ? ` <span class="xs sl">📍 ${esc(x.lu)}</span>` : ''}</span></div>${x.ph?.length ? `<div class="fx-strip">${x.ph.map(p => `<img data-ph="${esc(p.id)}" alt="">`).join('')}</div>` : ''}${x.f ? `<p style="margin:6px 0 0">«${esc(x.f)}»</p>` : ''}</button>`).join('') : '<p class="sl">No hay días con ese ánimo.</p>'}`;
}
function last7Card() {
  const days = Array.from({ length: 7 }, (_, i) => addDays(today(), i - 6)), v = days.map(() => 0);
  for (const m of S.D.movs) { if (m.f < days[0] || m.f > days[6] || !m._k.gc) continue; v[days.indexOf(m.f)] += m._k.gc; }
  const ym = today().slice(0, 7), [y, mo] = ym.split('-').map(Number), dia = topeDia(ym) / new Date(y, mo, 0).getDate(), mx = Math.max(dia * 1.2, ...v, 1), tot = v.reduce((a, b) => a + b, 0), DS = ['Do', 'Lu', 'Ma', 'Mi', 'Ju', 'Vi', 'Sá'];
  return `<div class="card"><div class="row sp"><b>📊 Tus últimos 7 días</b><span class="xs sl">${esc(fmt0(tot))} en total</span></div>
  <div style="position:relative;display:grid;grid-template-columns:repeat(7,1fr);gap:6px;align-items:end;height:130px;margin-top:10px">${dia > 0 ? `<div title="tu ritmo diario" style="position:absolute;left:0;right:0;bottom:calc(18px + ${dia / mx * 100}px * .9);border-top:2px dashed var(--sl);opacity:.5"></div>` : ''}${v.map((x, i) => `<div style="display:flex;flex-direction:column;align-items:center;justify-content:flex-end;height:100%"><span class="xs num" style="font-weight:700;margin-bottom:2px">${x ? esc(fmt0(x).replace('S/ ', '')) : ''}</span><i style="display:block;width:100%;max-width:34px;border-radius:8px 8px 3px 3px;height:${Math.max(x ? 4 : 2, x / mx * 90)}px;background:${x > dia && dia > 0 ? 'var(--r)' : 'var(--g)'};animation:grow .8s ease both"></i><span class="xs ${days[i] === today() ? '' : 'sl'}" style="margin-top:4px;font-weight:${days[i] === today() ? 800 : 500}">${DS[pd(days[i]).getDay()]} ${+days[i].slice(8)}</span></div>`).join('')}</div>
  <p class="xs sl" style="margin:6px 0 0">- - - tu ritmo diario del día a día (${esc(fmt0(dia))}) · 🔴 días que te pasaste</p></div>`;
}
// 🔎 todos los pagos de una suscripción: lista + barras mes a mes (los meses sin pago salen vacíos)
function susDet(x, xi) { const L = S.D.movs.filter(m => m._k.co === x.n && m._k.gc > 0).sort((a, b) => a.f < b.f ? 1 : -1); if (!L.length) return '';
  const first = L.at(-1).f.slice(0, 7), t0 = today().slice(0, 7), ms = []; { const d = pd(first + '-01'); while (ymd(d).slice(0, 7) <= t0 && ms.length < 36) { ms.push(ymd(d).slice(0, 7)); d.setMonth(d.getMonth() + 1); } }
  const by = new Map(); for (const m of L) by.set(m._k.ym, (by.get(m._k.ym) || 0) + m._k.gc);
  const sinPago = x.per === 'mes' ? ms.filter(ym => !by.has(ym) && ym < t0) : [], tot = L.reduce((t, m) => t + m._k.gc, 0);
  const show = ms.slice(-18);
  return `<div style="padding:0 0 12px 50px"><p class="xs" style="margin:0 0 6px">Desde ${esc(cap(MESL[+first.slice(5) - 1]))} ${first.slice(0, 4)}: <b>${L.length} pagos</b> · total <b class="num">${esc(fmt(tot))}</b>${sinPago.length ? ` · <span class="neg">sin pago en ${sinPago.length} ${sinPago.length === 1 ? 'mes' : 'meses'}: ${sinPago.slice(-6).map(ym => MES[+ym.slice(5) - 1] + ' ' + ym.slice(2, 4)).join(', ')}${sinPago.length > 6 ? '…' : ''}</span>` : x.per === 'mes' ? ' · ✅ pagaste todos los meses' : ''}</p>
  ${vbars(show.map(ym => ({ l: MES[+ym.slice(5) - 1].slice(0, 3) + (ym.slice(5) === '01' ? ' ' + ym.slice(2, 4) : ''), v: [by.get(ym) || 0], c: [by.has(ym) ? 'var(--c5)' : 'var(--ln)'] })), { id: 'susd' + xi })}
  <div class="scroll stk" style="max-height:260px;margin-top:8px"><table style="font-size:12.5px"><thead><tr><th style="text-align:left;z-index:3">Fecha</th><th>Monto</th><th style="text-align:left">Cuenta</th></tr></thead><tbody>${L.map(m => `<tr><th scope="row" style="text-align:left;font-weight:600">${esc(dshort(m.f))} ${m.f.slice(2, 4)}</th><td class="num">${esc(fmt(m._k.gc))}</td><td style="text-align:left" class="xs">${esc(m.c)}</td></tr>`).join('')}</tbody></table></div></div>`; }

function suscripciones() {
  const SUBS = new Set(['Streaming y música', 'Apps, nube e IA', 'Internet y celular', 'Membresía y mantenimiento']), desde = addDays(today(), -400), by = new Map();
  for (const m of S.D.movs) { const k = m._k; if (!k.gc || m.f < desde || !(SUBS.has(k.sub) || k.cat === 'Suscripciones')) continue; const o = by.get(k.co) || { n: k.co, sub: k.sub, cat: k.cat, l: [] }; o.l.push({ f: m.f, v: k.gc }); by.set(k.co, o); }
  const out = []; for (const o of by.values()) { o.l.sort((a, b) => a.f < b.f ? -1 : 1); const L = o.l.at(-1), ms = new Set(o.l.map(x => x.f.slice(0, 7))).size, gaps = o.l.slice(1).map((x, i) => (pd(x.f) - pd(o.l[i].f)) / 864e5), gap = gaps.length ? gaps.sort((a, b) => a - b)[Math.floor(gaps.length / 2)] : null;
    const anual = gap && gap > 200 || (!gap && false), per = anual ? 'año' : 'mes'; if (o.l.length < 2 && !anual) { if (!(SUBS.has(o.sub))) continue; }
    const next = anual ? addDays(L.f, 365) : (() => { const d = pd(L.f); d.setMonth(d.getMonth() + 1); return ymd(d); })(), act = (pd(today()) - pd(L.f)) / 864e5 < (anual ? 400 : 45);
    if (!act) continue; const span = (pd(next) - pd(L.f)) / 864e5, pas = Math.min(1, Math.max(0, (pd(today()) - pd(L.f)) / 864e5 / span));
    out.push({ ...o, last: L, per, next, pas, mes: anual ? L.v / 12 : L.v, ms }); }
  return out.sort((a, b) => a.next < b.next ? -1 : 1);
}
function aSus() {
  $('a-tit').textContent = 'Tus suscripciones';
  const L = suscripciones(), mes = L.reduce((t, x) => t + x.mes, 0), in30 = L.filter(x => x.next <= addDays(today(), 30)).reduce((t, x) => t + x.last.v, 0);
  const A = Array.from({ length: 12 }, (_, i) => { const d = pd(today()); d.setDate(1); d.setMonth(d.getMonth() - 11 + i); return ymd(d).slice(0, 7); }), byM = A.map(ym => S.D.movs.filter(m => m._k.ym === ym && m._k.gc && L.some(x => x.n === m._k.co)).reduce((t, m) => t + m._k.gc, 0));
  if (!L.length) return '<p class="sl">No encontré pagos que se repitan en Streaming, Apps, Internet o Membresías.</p>';
  return `<div class="kpis"><div class="hl">Al mes<b class="num">${esc(fmt(mes))}</b><small>${L.length} suscripciones</small></div><div>Al año<b class="num">${esc(fmt0(mes * 12))}</b><small>si sigues igual</small></div><div>Próximos 30 días<b class="num">${esc(fmt0(in30))}</b><small>lo que se viene</small></div></div>
  <div class="card" style="margin-top:12px"><h3>Cada mes</h3>${vbars(A.map((ym, i) => ({ l: MES[+ym.slice(5) - 1], v: [byM[i]], c: ['var(--c5)'] })), { id: 'sus' })}</div>
  <div class="card" style="margin-top:12px"><h3 style="margin-bottom:6px">Cuándo se cobra cada una</h3><p class="xs sl" style="margin:0 0 6px">Toca una para ver todos sus pagos, mes a mes.</p>${L.map((x, xi) => `<details class="susd" style="border-bottom:1px solid var(--ln)"><summary style="list-style:none;cursor:pointer"><div style="display:grid;grid-template-columns:40px minmax(0,1fr);gap:10px;align-items:center;padding:10px 0">${ico(x.sub, x.cat)}<div><div class="row sp"><b>${esc(x.n)}</b><b class="num">${esc(fmt(x.last.v))} <span class="xs sl">/${x.per}</span></b></div><div class="row sp xs sl" style="margin-top:4px"><span>${esc(dshort(x.last.f))}</span><span>${Math.round(x.pas * 100)}%</span><span>próximo ${esc(dshort(x.next))}</span></div><div style="height:8px;border-radius:4px;background:var(--ln);overflow:hidden;margin-top:3px"><i style="display:block;height:100%;width:${x.pas * 100}%;background:${x.pas > .85 ? 'var(--r)' : x.pas > .6 ? '#f59e0b' : 'var(--g)'}"></i></div><p class="xs sl" style="margin:4px 0 0">≈ ${esc(fmt0(x.mes * 12))} al año · ${esc(x.sub)} · ▸ ver pagos</p></div></div></summary>${susDet(x, xi)}</details>`).join('')}
  <p class="xs sl" style="margin:8px 0 0">💡 Revisa una vez al año: ¿las usas todas? Cada S/ 10 al mes son S/ 120 al año.</p></div>`;
}
function mvRow(m) {
  const k = m._k, sg = k.neto < 0 ? '−' : '+', cls = k.tipo === 'Ingreso' ? 'pos' : k.tipo === 'Gasto' ? '' : 'sl';
  return `<button type="button" class="mv" data-id="${esc(m.id)}"${m.g ? ` data-g="${esc(m.g)}"` : ''}>${m.g ? '' : ''}${ico(k.sub, k.cat)}<span><b>${esc(k.co)}${m.g ? ` <span class="xs sl">➗ parte ${(m.gi || 0) + 1}/${m.gn || '?'}</span>` : ''}${k.alerta ? `<span class="badge">${esc(k.alerta.replace('⚠ ', ''))}</span>` : ''}</b><span class="s"><span class="tag" style="--tc:${catCol(k.cat)}">${esc(k.sub || '—')}</span> ${esc(dshort(m.f))}${k.mc ? ` <span class="xs">📅 es de ${esc(MES[k.mo - 1].toLowerCase())}</span>` : ''} · ${esc(m.det ? m.det + ' · ' : '')}${esc(m.c)}</span></span><span class="a num ${cls}">${sg}${esc(fmt(Math.abs(k.neto)).replace(/^−?S\/ /, ''))}</span></button>`;
}
document.addEventListener('click', e => { const b = e.target.closest('.mv'); if (b) return b.dataset.g ? splitEdit(b.dataset.g) : editMov(b.dataset.id); });
/* ➗ MOVIMIENTO DIVIDIDO: un solo movimiento del banco repartido en partes (cada una con su monto, subcategoría y detalle).
   Se guarda como partes enlazadas (g = grupo): el saldo y el cuadre ven la suma; presupuesto, ingresos y Me deben ven cada parte. */
const gParts = g => S.D.movs.filter(x => x.g === g).sort((a, b) => (a.gi || 0) - (b.gi || 0));
function mvRowG(P) { const m = P[0], net = r2(P.reduce((t, x) => t + x._k.neto, 0)), cls = P.every(x => x._k.tipo === 'Ingreso') ? 'pos' : '';
  return `<button type="button" class="mv" data-id="${esc(m.id)}" data-g="${esc(m.g)}">${ico(m._k.sub, m._k.cat)}<span><b>${esc(m._k.co)} <span class="xs sl">➗ ${P.length} partes</span></b><span class="s">${P.map(x => `<span class="tag" style="--tc:${catCol(x._k.cat)}">${esc(x._k.sub || '—')} ${esc(fmt0(Math.abs(x._k.neto)))}</span>`).join(' ')} ${esc(dshort(m.f))} · ${esc(m.c)}</span></span><span class="a num ${cls}">${net < 0 ? '−' : '+'}${esc(fmt(Math.abs(net)).replace(/^−?S\/ /, ''))}</span></button>`; }
// en listas: si están todas las partes, se ven como un solo movimiento
function rowsHTML(L) { const cnt = {}; for (const m of L) if (m.g) cnt[m.g] = (cnt[m.g] || 0) + 1; const seen = new Set(); let h = '';
  for (const m of L) { if (m.g && cnt[m.g] === gParts(m.g).length) { if (seen.has(m.g)) continue; seen.add(m.g); h += mvRowG(gParts(m.g)); } else h += mvRow(m); } return h; }
function partsUI(box, P, total, tipo, onChange) {
  const px = box.id === 'f-parts' ? 'f' : 'g'; // ids únicos (el formulario y la ventana de edición pueden existir a la vez)
  const draw = () => { const sum = r2(P.reduce((t, x) => t + (num(x.m) || 0), 0)), falta = r2(total - sum);
    box.innerHTML = `<p class="xs sl" style="margin:8px 0 4px">¿En cuántas partes? ${[2, 3, 4, 5].map(n => `<button type="button" class="chip" data-pn="${n}" style="border:0;cursor:pointer;font:inherit;font-weight:700;min-height:32px;${P.length === n ? 'background:var(--ink);color:var(--bg)' : ''}">${n}</button>`).join(' ')}</p>
    ${P.map((x, i) => `<div style="padding:8px;border:1.5px solid var(--ln);border-radius:12px;margin-bottom:6px"><div class="row sp"><b class="sm">Parte ${i + 1}</b>${P.length > 2 ? `<button type="button" class="ghost xs" data-px="${i}" style="min-height:28px;padding:0 8px" aria-label="Quitar parte ${i + 1}">✕</button>` : ''}</div>
      <div class="f2"><div><label for="${px}pm${i}">Monto</label><input id="${px}pm${i}" data-pm="${i}" inputmode="decimal" value="${x.m || ''}" placeholder="0.00"></div><div><label for="${px}ps${i}">Subcategoría</label><select id="${px}ps${i}" data-ps="${i}">${subOptions(x.sm, 'Automático')}</select></div></div>
      <div><label for="${px}pd${i}">Detalle</label><input id="${px}pd${i}" data-pd="${i}" value="${esc(x.det || '')}" placeholder="${tipo === 'i' ? 'Ej. @Mamá si es devolución' : 'Ej. regalo · @Mamá si te lo devuelve'}"></div></div>`).join('')}
    <button type="button" class="ghost xs" data-padd style="min-height:34px">＋ Otra parte</button>
    <p class="sm pst" style="margin:6px 0 0;font-weight:700"></p>`;
    st(); };
  const st = () => { const sum = r2(P.reduce((t, x) => t + (num(x.m) || 0), 0)), falta = r2(total - sum), el = box.querySelector('.pst'); if (!el) return;
    const cl = 'sm pst ' + (Math.abs(falta) < 0.005 && total > 0 ? 'pos' : 'neg'), tx = !(total > 0) ? 'Primero escribe el monto total arriba' : Math.abs(falta) < 0.005 ? `✓ Las partes suman el total (${fmt(total)})` : falta > 0 ? `Te faltan ${fmt(falta)} por repartir` : `Te pasaste ${fmt(-falta)} del total`;
    if (el.className !== cl) el.className = cl; if (el.textContent !== tx) el.textContent = tx; onChange?.(); }; // solo si cambia: así la pantalla no salta al tocar Guardar
  box.oninput = e => { const t = e.target; if (t.dataset.pm != null) P[+t.dataset.pm].m = t.value; if (t.dataset.pd != null) P[+t.dataset.pd].det = t.value; if (t.dataset.ps != null) P[+t.dataset.ps].sm = t.value; st(); };
  box.addEventListener('focusout', e => { if (e.target.dataset.pm == null || !(total > 0)) return; const vac = P.filter(x => !(num(x.m) > 0)); if (vac.length !== 1) return; const resto = r2(total - P.reduce((t, x) => t + (num(x.m) || 0), 0)); if (resto > 0) { vac[0].m = resto.toFixed(2); const i = P.indexOf(vac[0]), inp = box.querySelector(`[data-pm="${i}"]`); if (inp) inp.value = vac[0].m; st(); } }); // la última parte vacía se llena sola con lo que falta
  box.onchange = e => { const t = e.target; if (t.dataset.ps != null) { P[+t.dataset.ps].sm = t.value; st(); } };
  box.onclick = e => { const n = e.target.closest('[data-pn]'); if (n) { const k = +n.dataset.pn; while (P.length < k) P.push({ m: '', sm: '', det: '' }); P.length = k; return draw(); }
    const x = e.target.closest('[data-px]'); if (x) { P.splice(+x.dataset.px, 1); return draw(); } if (e.target.closest('[data-padd]')) { P.push({ m: '', sm: '', det: '' }); draw(); } };
  box.setTotal = t => { total = t; const libre = P.filter(x => !(num(x.m) > 0)); if (libre.length === 1) { const resto = r2(total - P.reduce((s, x) => s + (num(x.m) || 0), 0)); if (resto > 0) { libre[0].m = resto.toFixed(2); return draw(); } } st(); };
  box.ok = () => total > 0 && Math.abs(r2(total - P.reduce((t, x) => t + (num(x.m) || 0), 0))) < 0.005 && P.every(x => num(x.m) > 0);
  draw(); return box;
}
function mkParts(base, P, tipo, g = uid()) { const n = P.length; return P.map((x, i) => ({ id: uid(), f: base.f, c: base.c, d: base.d, cg: tipo === 'g' ? r2(num(x.m)) : 0, ab: tipo === 'i' ? r2(num(x.m)) : 0, sm: x.sm || '', det: (x.det || '').trim(), g, gi: i, gn: n, ts: (base.ts || Date.now()) + i })); }
function splitEdit(g, draft) {
  const old = draft ? draft.movs : gParts(g); if (!old.length) return; const m = old[0], tipo = old.some(x => x.cg) ? 'g' : 'i';
  const P = draft ? draft.P : old.map(x => ({ m: String(x.cg || x.ab), sm: x.sm || x._k?.sub || '', det: x.det || '' }));
  const total0 = r2(P.reduce((t, x) => t + (num(x.m) || 0), 0));
  dialog(`<div class="row sp"><h3>➗ Movimiento dividido</h3><button class="ghost" data-close aria-label="Cerrar">✕</button></div><p class="xs sl" style="margin:0">Un solo movimiento del banco, repartido en partes. Tu saldo y el cuadre ven el total; tu presupuesto e ingresos, cada parte.</p>
  <div class="f2" style="margin-top:8px"><div><label for="g-f">Fecha</label><input id="g-f" type="date" value="${esc(m.f)}"></div><div><label for="g-c">Cuenta</label><select id="g-c">${cuentas().map(c => opt(c, c, c === m.c)).join('')}</select></div></div>
  <div><label for="g-d">Descripción</label><input id="g-d" value="${esc(m.d)}"></div>
  <div><label for="g-t">${tipo === 'g' ? 'Monto total del gasto' : 'Monto total del ingreso'}</label><input id="g-t" inputmode="decimal" value="${draft ? draft.total.toFixed(2) : total0.toFixed(2)}"></div>
  <div id="g-parts"></div>
  <div class="row" style="margin-top:8px"><button class="pri" id="g-ok" style="flex:1">Guardar</button><button class="del" id="g-del">Borrar</button></div>
  <button class="ghost" id="g-un" style="margin-top:6px;width:100%">Unir en un solo movimiento</button>`, d => {
    const box = partsUI($('g-parts'), P, num($('g-t').value), tipo);
    $('g-t').oninput = () => box.setTotal(num($('g-t').value));
    $('g-ok').onclick = () => { if (!box.ok()) return toast('Las partes deben sumar el total y cada una tener monto'); const base = { f: $('g-f').value || m.f, c: $('g-c').value, d: $('g-d').value.trim() || m.d, ts: m.ts };
      S.D.movs = S.D.movs.filter(x => !old.includes(x)); S.D.movs.push(...mkParts(base, P, tipo, g)); d.close(); changed(false); toast('Cambios guardados ✓'); };
    $('g-del').onclick = () => { const bk = old.slice(); S.D.movs = S.D.movs.filter(x => !old.includes(x)); d.close(); changed(false); toast('Movimiento borrado', () => { S.D.movs.push(...bk); bk.forEach(x => x._k = null); changed(false); }); };
    $('g-un').onclick = () => { if (draft) return d.close(); const tot = r2(old.reduce((t, x) => t + (x.cg || x.ab), 0)), big = old.slice().sort((a, b) => (b.cg || b.ab) - (a.cg || a.ab))[0];
      const one = { id: uid(), f: m.f, c: m.c, d: m.d, cg: tipo === 'g' ? tot : 0, ab: tipo === 'i' ? tot : 0, sm: big.sm || big._k?.sub || '', det: old.map(x => x.det).filter(Boolean).join(' · '), ts: m.ts };
      S.D.movs = S.D.movs.filter(x => !old.includes(x)); S.D.movs.push(one); d.close(); changed(false); toast('Unido en un solo movimiento'); };
  });
}
document.addEventListener('click', e => { const c = e.target.closest('[data-supe],[data-supc]'); if (!c) return; const F = (S.supF ??= { e: '', c: '' }); if (c.hasAttribute('data-supe')) F.e = c.dataset.supe; else F.c = c.dataset.supc; const y0 = scrollY; renderA(); scrollTo(0, y0); });
// 📅 ¿de qué mes es este interés? (el banco puede abonarlo días después)
function mcField(f, mc, show) { if (!show || !f) return ''; const ym = f.slice(0, 7), [y, mo] = ym.split('-').map(Number), prev = ymd(new Date(y, mo - 2, 1)).slice(0, 7), cur = mc || ym;
  return `<div class="card" style="padding:10px 12px;margin:6px 0"><label for="e-mc">📅 ¿De qué mes es este interés?</label><select id="e-mc">${[[ym, `${MESL[mo - 1]} ${y} (el mes de la fecha)`], [prev, `${MESL[+prev.slice(5) - 1]} ${prev.slice(0, 4)} (me lo abonaron después)`]].map(([v, l]) => opt(v, l, v === cur)).join('')}</select><p class="xs sl" style="margin:6px 0 0">La fecha queda igual que en tu banco (y tu saldo también). Solo cambia a qué mes cuenta como interés ganado en Real, Resultados y tus P.</p></div>`; }
function editMov(id) {
  const m = S.D.movs.find(x => x.id === id); if (!m) return; const k = m._k;
  dialog(`<div class="row sp"><h3>Movimiento</h3><button class="ghost" data-close aria-label="Cerrar">✕</button></div>
  <div class="card sm" style="padding:10px">${esc(k.co)} · <b>${esc(k.sub)}</b> <span class="sl">(${esc(k.cat)} · ${esc(k.tipo)}${k.rule ? ' · regla #' + k.rule : m.ls ? ' · clasificado en tu Excel' : ''})</span>${k.alerta ? ` <span class="badge">${esc(k.alerta)}</span>` : ''}</div>
  <div class="f2"><div><label for="e-f">Fecha</label><input id="e-f" type="date" value="${esc(m.f)}"></div><div><label for="e-c">Cuenta</label><select id="e-c">${cuentas().concat(cuentas().includes(m.c) ? [] : [m.c]).map(c => opt(c, c, c === m.c)).join('')}</select></div></div>
  <div><label for="e-d">Descripción</label><input id="e-d" value="${esc(m.d)}"></div>
  <div class="f2"><div><label for="e-cg">Cargo / Gasto</label><input id="e-cg" inputmode="decimal" value="${m.cg || ''}"></div><div><label for="e-ab">Abono / Ingreso</label><input id="e-ab" inputmode="decimal" value="${m.ab || ''}"></div></div>
  <div><label for="e-s">Subcategoría</label><select id="e-s">${subOptions(m.sm, 'Automático (por regla)')}</select>${m.ls && !m.sm ? `<div class="xs sl" style="margin-top:4px">Ahora: «${esc(m.ls)}» (de tu Excel). Si eliges otra, se cambia.</div>` : ''}</div>
  <div><label for="e-det">Detalle</label><input id="e-det" value="${esc(m.det)}"></div>
  <div id="e-mcw">${mcField(m.f, m.mc, (m.sm || k.sub) === 'Intereses ganados')}</div>
  <div class="row"><button class="pri" id="e-ok" style="flex:1">Guardar</button><button class="del" id="e-del">Borrar</button></div>
  ${(m.cg > 0) !== (m.ab > 0) && !m.nb && !m.cq ? '<button class="ghost" id="e-split" style="margin-top:6px;width:100%">➗ Dividir en partes</button>' : ''}`, d => {
    if ($('e-split')) $('e-split').onclick = () => { const tipo = m.cg ? 'g' : 'i', tot = m.cg || m.ab; splitEdit(uid(), { movs: [m], total: tot, P: [{ m: String(tot), sm: m.sm || k.sub || '', det: m.det || '' }, { m: '', sm: '', det: '' }] }); };
    const mcUpd = () => { const sb = $('e-s').value || k.sub, v = $('e-mc')?.value; $('e-mcw').innerHTML = mcField($('e-f').value || m.f, v ?? m.mc, sb === 'Intereses ganados'); };
    $('e-s').addEventListener('change', mcUpd); $('e-f').addEventListener('change', mcUpd);
    $('e-ok').onclick = () => {
      const n = { f: $('e-f').value, c: $('e-c').value, d: $('e-d').value, cg: Math.abs(num($('e-cg').value) || 0), ab: Math.abs(num($('e-ab').value) || 0), sm: $('e-s').value, det: $('e-det').value.trim() };
      { const v = $('e-mc')?.value; if (v && v !== (n.f || m.f).slice(0, 7)) m.mc = v; else delete m.mc; }
      const reclass = m.ls && (n.sm || n.d !== m.d); Object.assign(m, n); if (reclass) { delete m.ls; delete m.lc; delete m.lk; delete m.lt; delete m.ln; }
      m._k = null; d.close(); changed(false); toast('Cambios guardados');
    };
    $('e-del').onclick = () => { S.D.movs.splice(S.D.movs.indexOf(m), 1); d.close(); changed(false); toast('Movimiento borrado', () => { S.D.movs.push(m); m._k = null; changed(false); }); };
  });
}

/* detalle tocable: agrupa movimientos, aro + lista desplegable */
function detail(title, movs, { by = 'sub', val = m => Math.abs(m._k.neto), sub = '', note = '', row = mvRow } = {}) {
  const key = typeof by === 'function' ? by : { sub: m => m._k.sub, cat: m => m._k.cat, co: m => m._k.co, cta: m => m.c }[by];
  const G = new Map(); for (const m of movs) { const k = key(m); const o = G.get(k) || { v: 0, L: [] }; o.v += val(m); o.L.push(m); G.set(k, o); }
  const items = [...G.entries()].sort((a, b) => b[1].v - a[1].v).map(([k, o]) => ({ k, v: o.v, L: o.L })), tot = items.reduce((s, x) => s + x.v, 0);
  const sec = items.map((x, i) => `<div class="grp"><button type="button" aria-expanded="false" data-tg><span><i style="display:inline-block;width:10px;height:10px;border-radius:3px;background:${COLS[i % 12]};margin-right:6px"></i>${esc(x.k)} <span class="xs sl">· ${x.L.length} mov.</span></span><span class="num">${esc(fmt(x.v))}</span><div class="bar"><i style="width:${x.v / (items[0]?.v || 1) * 100}%;background:${COLS[i % 12]}"></i></div></button><div class="in" hidden>${x.L.slice(0, 80).map(row).join('')}${x.L.length > 80 ? `<p class="xs sl">y ${x.L.length - 80} más…</p>` : ''}</div></div>`).join('');
  dialog(`<div class="row sp"><h3>${esc(title)}</h3><button class="ghost" data-close aria-label="Cerrar">✕</button></div>${note ? `<p class="sm sl" style="margin:0">${note}</p>` : ''}${items.length ? donut(items.slice(0, 10), { center: fmt0(tot), sub: sub || `${movs.length} movimientos`, id: 'det' }) + sec : '<p class="sl">No hay movimientos en este periodo.</p>'}`, null, true);
}
document.addEventListener('click', e => { const b = e.target.closest('[data-tg]'); if (!b) return; const n = b.nextElementSibling; n.hidden = !n.hidden; b.setAttribute('aria-expanded', !n.hidden); });

/* ---------- MOVIMIENTOS ---------- */
function fillSel(id, vals, cur, all = 'Todos') { const el = $(id); el.innerHTML = opt('', all) + vals.map(v => typeof v === 'object' ? opt(v[0], v[1], String(v[0]) === String(cur)) : opt(v, v, v === cur)).join(''); }
function renderMovs(nav) {
  if (nav) {
    const ys = years(); const y = $('m-y').value || String(ys[0] || yearNow());
    fillSel('m-y', ys.map(v => [v, v]), y, 'Todos los años'); fillSel('m-m', MES.map((v, i) => [i + 1, cap(MESL[i])]), $('m-m').value, 'Todo el año');
    fillSel('m-c', cuentas(), $('m-c').value, 'Todas'); fillSel('m-k', [...new Set(C().subs.map(s => s.c))], $('m-k').value, 'Todas'); fillSel('m-s', subsList(), $('m-s').value, 'Todas');
    if (S.fAl) { $('m-al').checked = true; $('m-y').value = String(yearNow()); S.fAl = false; }
    S.limit = 250;
  }
  const L = movFilter(); let g = 0, i = 0; for (const m of L) { g += m._k.gc; i += m._k.ic; }
  $('m-n').textContent = L.length.toLocaleString('es-PE') + ' movimientos';
  $('m-tot').innerHTML = `<span>Gastos <b class="num">${esc(fmt(g))}</b></span><span>Ingresos <b class="num pos">${esc(fmt(i))}</b></span>`;
  let h = '', last = ''; const dsum = {}; for (const m of L.slice(0, S.limit)) if (m._k.gc) dsum[m.f] = (dsum[m.f] || 0) + m._k.gc;
  const Ls = L.slice(0, S.limit), byDay = []; for (const m of Ls) { if (m.f !== last) { last = m.f; byDay.push([m.f, []]); } byDay.at(-1)[1].push(m); }
  for (const [f, D] of byDay) h += `<div class="day"><span>${esc(dlong(f))}</span><span class="num">${dsum[f] ? esc(fmt(-dsum[f])) : ''}</span></div>` + rowsHTML(D);
  $('m-list').innerHTML = h || '<p class="sl">No hay movimientos con estos filtros.</p>'; $('m-more').hidden = L.length <= S.limit;
}
function movFilter() {
  const q = $('m-q').value.trim().toLowerCase(), y = $('m-y').value, mo = $('m-m').value, c = $('m-c').value, k = $('m-k').value, s = $('m-s').value, t = $('m-t').value, al = $('m-al').checked;
  return S.D.movs.filter(m => { const x = m._k; return (!y || +m.f.slice(0, 4) === +y) && (!mo || +m.f.slice(5, 7) === +mo) && (!c || m.c === c) && (!k || x.cat === k) && (!s || x.sub === s) && (!t || x.tipo === t) && (!al || x.alerta) && (!q || (m.d + ' ' + x.co + ' ' + (m.det || '') + ' ' + x.sub).toLowerCase().includes(q)); });
}
['m-q', 'm-y', 'm-m', 'm-c', 'm-k', 'm-s', 'm-t', 'm-al'].forEach(i => $(i).addEventListener('input', () => { S.limit = 250; renderMovs(); }));
$('m-more').onclick = () => { S.limit += 500; renderMovs(); };

/* ---------- ANÁLISIS ---------- */
// orden: lo que miras cada día primero (tu resumen y tu plan), luego tu plata, luego el análisis de tus gastos, y al final lo ocasional
const TABS = [['panel', 'Panel'], ['plan', 'Mi plan'], ['dia', 'Día a día'], ['cta', 'Cuentas'], ['tar', 'Tarjetas'], ['sue', 'Sueldos'], ['anos', 'Años'], ['sem', 'Semanas'], ['com', 'Comercios'], ['sus', 'Suscripciones'], ['deb', 'Me deben'], ['age', 'Agenda']];
const NOSEL = ['cta', 'deb', 'tar', 'plan', 'age', 'anos', 'sus'];
$('a-tabs').innerHTML = TABS.map(([k, l]) => `<button data-a="${k}">${l}</button>`).join('');
$('a-tabs').onclick = e => { const b = e.target.closest('button'); if (!b) return; S.a = b.dataset.a; renderA(); b.scrollIntoView({ inline: 'center', block: 'nearest', behavior: 'smooth' }); };
['a-y', 'a-m'].forEach(i => $(i).addEventListener('input', () => { S.ay = +$('a-y').value; S.am = +$('a-m').value; renderA(); }));
function renderA() { if (C().plan && S.D?.movs && (S._spDay !== today() || S._spObj !== C().plan)) { try { if (savingsPlan()) { S._spDay = today(); S._spObj = C().plan; } } catch (e) { console.error(e); } } // toma tus P del día 5 aunque abras Dodo directo en Análisis
  if (S.a === 'res' || S.a === 'cat') S.a = 'panel'; // «Resumen» y «Categorías» ahora viven dentro del Panel
  if (S.a === 'pres') { S.a = 'plan'; S.ph = 'mes'; if (S.am && S.ay) S.mmym = `${S.ay}-${pad(S.am)}`; } // «Mi mes» ahora es una hoja de Mi plan
  { const mw = $('a-m')?.closest('div'); if (mw) mw.style.visibility = ''; }
  { const tb = document.querySelector('#a-tabs [data-a="plan"]'); if (tb) tb.textContent = `Mi plan ${C().plan?.anio || ''}`.trim(); }
  const ys = years(); if ((S.a === 'dia' || S.a === 'pres') && !ys.includes(yearNow())) ys.unshift(yearNow());
  if (S.a === 'pres' && C().plan?.anio && !ys.includes(C().plan.anio)) { ys.unshift(C().plan.anio); ys.sort((a, b) => b - a); } // para presupuestar el año que viene
  if (!S.ay || !ys.includes(S.ay)) S.ay = ys[0] || yearNow();
  if ((S.a === 'pres' || S.a === 'dia') && !S.am) S.am = S.ay === yearNow() ? new Date().getMonth() + 1 : 12;
  $('a-y').innerHTML = ys.map(y => opt(y, y, y === S.ay)).join('');
  $('a-m').innerHTML = (S.a === 'pres' || S.a === 'dia' ? '' : opt(0, 'Todo el año', S.am === 0)) + MES.map((m, i) => opt(i + 1, cap(MESL[i]), S.am === i + 1)).join('');
  document.querySelectorAll('#a-tabs button').forEach(b => b.setAttribute('aria-pressed', b.dataset.a === S.a));
  $('a-sel').hidden = NOSEL.includes(S.a);
  const f = { panel: aPanel, res: aPanel, cat: aPanel, dia: aDia, pres: aPres, com: aCom, sem: aSem, anos: aAnos, cta: aCta, sus: aSus, tar: aTar, sue: aSue, deb: aDeb, plan: aPlan, age: aAge }[S.a] || aPanel;
  const key = `${S.a}|${S.ph}|${S.hsg}|${S.mm}|${S.rc}`, keep = key === S._rk, sy = window.scrollY, tbs = keep ? [...document.querySelectorAll('#a-body .stk')].map(t => [t.dataset.stk || '', t.scrollTop, t.scrollLeft]) : [];
  let html; try { html = f(); } catch (e) { console.error(e); html = `${S.a === 'plan' ? `<div class="row" style="gap:6px;flex-wrap:wrap;margin:8px 0">${HOJAS.map(([k, n]) => `<button type="button" class="chip" data-ph="${k}" aria-pressed="${S.ph === k}">${n}</button>`).join('')}</div>` : ''}<div class="card"><p class="neg">⚠️ Algo falló al mostrar esta hoja: ${esc(e.message)}</p><p class="xs sl">Mándale una captura a Claude. Puedes ir a otra hoja con los botones.</p></div>`; }
  $('a-body').innerHTML = html; S._rk = key;
  if (keep) { const L = [...document.querySelectorAll('#a-body .stk')]; tbs.forEach(([k, st, sl], i) => { const t = L.find(x => (x.dataset.stk || '') === k && k) || L[i]; if (t) { t.scrollTop = st; t.scrollLeft = sl; } }); window.scrollTo(0, sy); }
}
const inPer = m => m._k.y === S.ay && (!S.am || m._k.mo === S.am);
const perLabel = () => S.am ? cap(MESL[S.am - 1]) + ' ' + S.ay : String(S.ay);
function perStats() {
  let ing = 0, gas = 0, hor = 0, nec = 0, des = 0, porDet = 0; const ib = { s: 0, m: 0, a: 0, o: 0 };
  for (const m of S.D.movs) { if (!inPer(m)) continue; const k = m._k; ing += k.ic; gas += k.gc; hor += k.hormiga; if (k.gc) { if (k.nat === 'Necesidad') nec += k.gc; else if (k.nat === 'Deseo') des += k.gc; } if (k.cat === 'Por detallar') porDet++;
    if (k.ic) { if (k.sub === 'Sueldo / pagos PPA') ib.s += k.ic; else if (k.sub === 'Mesada / propina') ib.m += k.ic; else if (k.sub === 'Apoyo familiar (para gastos)' || k.sub === 'Transferencias recibidas') ib.a += k.ic; else ib.o += k.ic; } }
  return { ing, gas, hor, nec, des, porDet, ib, ah: ing - gas, p: ing ? (ing - gas) / ing : null };
}
const kbtn = (k, lab, val, small, hl) => `<button type="button" data-k="${k}"${hl ? ' class="hl"' : ''}>${esc(lab)}<b class="num">${esc(val)}</b><small>${small}</small></button>`;
function aPanel() {
  const st = perStats(), meta = C().plan?.meta || 0.75, isNow = S.ay === yearNow() && (!S.am || S.am === new Date().getMonth() + 1);
  const disp = sumBy(['Cuenta', 'Reserva pago tarjeta', 'Tarjeta de crédito']), deb = deudas(), td = teDeben(), cajas = sumBy(['Cuenta', 'Reserva pago tarjeta']), ant = anteriorAt(S.ay, S.am);
  $('a-tit').textContent = `Mis finanzas · ${perLabel()}`;
  let h = `<div class="kpis">${kbtn('ing', 'Ingresos', fmt0(st.ing), `Sueldo ${esc(fmt0(st.ib.s))} · Mesada ${esc(fmt0(st.ib.m))} · Otros ${esc(fmt0(st.ib.o))} · Apoyo ${esc(fmt0(st.ib.a))}`)}${kbtn('gas', 'Gastos', fmt0(st.gas), `Necesidad ${esc(fmt0(st.nec))} · Deseo ${esc(fmt0(st.des))}`)}${kbtn('aho', 'Ahorro ' + perLabel(), fmt0(st.ah), `${sem(st.p, meta)} ${pct(st.p)} de lo que entró`, true)}${kbtn('ant', 'Ahorro anterior', fmt0(ant), 'lo que tenías al empezar')}`;
  { const P = patrimonio(); // «hoy» siempre: no depende del año o mes que elijas
    h += `${kbtn('tuyo', 'Lo tuyo hoy', fmt0(disp - deb), 'disponible − lo que debes', true)}${kbtn('debes', 'Lo que debes hoy', fmt0(deb), esc((C().deudas || []).map(d => d.n).join(', ') || 'nada'))}${kbtn('disp', 'Disponible', fmt0(disp), `cuentas ${esc(fmt0(cajas))} − tarjetas ${esc(fmt0(cajas - disp))}`)}${kbtn('deb', 'Te deben', fmt0(td), 'no suma en lo tuyo')}${kbtn('sin', 'Tendrías sin deudas', fmt0(disp - deb + td), 'lo tuyo + lo que te deben')}`;
    h += `${kbtn('ope', '💳 Operativo', fmt0(P.libre), `cuentas + reserva − tarjeta`)}${kbtn('int', '🔒 Intocable', fmt0(P.i + P.us), `ahorro e inversión${P.us ? ' · dólares × ' + esc(String(P.tc)) : ''}`)}${kbtn('pat', '= Patrimonio neto', fmt0(P.neto), P.us ? `lo tuyo hoy ${esc(fmt0(disp - deb))} + dólares ${esc(fmt0(P.us))}` : 'igual a lo tuyo hoy (no tienes dólares)', true)}${P.falta > 0.5 ? kbtn('sep', '⚠️ Separa para tu tarjeta', fmt0(P.falta), 'ya lo gastaste con tarjeta') : ''}`; }
  h += `${kbtn('hor', 'Gasto hormiga', fmt0(st.hor), `compras ≤ ${esc(fmt0(C().hormiga || 30))} en cafés, snacks, delivery…`)}</div>`;
  h += patrimonioCard();
  const al = []; for (const t of tarjetasInfo()) if (t.falta > 0.5) al.push(`⏳ ${esc(t.n)}: paga ${esc(fmt(t.falta))} antes del ${esc(dshort(t.limite))}.`);
  if (td > 0.5) al.push(`🤝 Te deben ${esc(fmt0(td))}: ${meDeben().filter(p => p.pend > 0.5).map(p => esc(p.n) + ' ' + esc(fmt0(p.pend))).join(', ')}.`);
  if (S.am) { const ov = presCats(`${S.ay}-${pad(S.am)}`).filter(c => c.over > 0.5); if (ov.length) al.push(`🔴 ${ov.length} categoría(s) pasaron su presupuesto: ${ov.map(c => esc(c.c)).join(', ')}.`); }
  if (al.length) h += `<div class="card" style="margin-top:14px;border:2px solid var(--r)"><b>Alertas (${al.length})</b><ul class="ins sm" style="margin-top:6px">${al.map(x => `<li>${x}</li>`).join('')}</ul></div>`;
  const A = monthAgg(S.ay);
  h += `<div class="card" style="margin-top:14px"><div class="row sp"><h3>¿Cómo se mueve mi plata mes a mes? · ${S.ay}</h3><span class="xs sl">🟩 entró · ⬛ gastaste · toca un mes</span></div>${vbars(A.map((a, i) => ({ l: MES[i], v: [a.ing, a.gas] })), { sel: S.am - 1, id: 'pm' })}</div>`;
  h += patrimonioEvo();
  // 🎬 historia del mes · lo que dice tu año (antes en «Resumen») · 🔍 en qué se fue (antes «Categorías»): todo en el Panel
  if (S.am) h += `<button class="storycard" style="margin-top:14px" data-story="m:${S.ay}-${pad(S.am)}"><span style="font-size:28px">🎬</span><span>Ver la historia de <b>${esc(MESL[S.am - 1])}</b></span><span>▶</span></button>`;
  else { const A2 = monthAgg(S.ay), cm = S.ay === yearNow() ? new Date().getMonth() : -1, act0 = A2.map((a, i) => [i, a]).filter(([, a]) => a.gas > 0), act = act0.filter(([i]) => i !== cm).length ? act0.filter(([i]) => i !== cm) : act0; // el mes en curso aún no termina: no cuenta para «más tranquilo» ni para el promedio
    if (act.length) { const hi = act.reduce((x, y) => y[1].gas > x[1].gas ? y : x), lo = act.reduce((x, y) => y[1].gas < x[1].gas ? y : x), red = act.filter(([, a]) => a.gas > a.ing).map(([i]) => cap(MESL[i]));
      const cats2 = catTotals(), top = cats2[0], subs = {}; for (const m of S.D.movs) if (inPer(m) && m._k.gc) subs[m._k.sub] = (subs[m._k.sub] || 0) + m._k.gc; const ts = Object.entries(subs).sort((a, b) => b[1] - a[1])[0];
      h += `<div class="card" style="margin-top:14px"><h3>💡 Lo que dice tu ${S.ay}</h3><ul class="ins sm" style="margin-top:8px"><li>${(() => { const v = act.map(([, a]) => a.gas).sort((a, b) => a - b), md = v.length % 2 ? v[(v.length - 1) / 2] : (v[v.length / 2 - 1] + v[v.length / 2]) / 2, av = v.reduce((a, b) => a + b, 0) / v.length;
        return `Un mes normal gastas unos <b>${esc(fmt0(md))}</b>${act.length < act0.length ? ` (sin contar ${esc(MESL[cm])}, que aún no termina)` : ''}${av > md * 1.05 ? `; tu promedio es ${esc(fmt0(av))} porque los meses caros lo suben` : ''}.</li>${act.length >= 5 ? (() => { const l3 = act.slice(-3), a3 = l3.reduce((t, [, a]) => t + a.gas, 0) / 3; return `<li>Últimos 3 meses (${l3.map(([i]) => MES[i]).join(', ')}): <b>${esc(fmt0(a3))}</b> al mes · ${a3 > md * 1.1 ? '🔺 más de lo normal' : a3 < md * 0.9 ? '🔻 menos de lo normal 👏' : 'parecido a lo normal'}.</li>`; })() : ''}<li>`; })()}Tu mes más caro fue <b>${cap(MESL[hi[0]])}</b> (${esc(fmt0(hi[1].gas))}) y el más tranquilo <b>${cap(MESL[lo[0]])}</b> (${esc(fmt0(lo[1].gas))}).</li>${top ? `<li>Donde más se va: <b>${esc(top[0])}</b> (${esc(fmt0(top[1]))}, ${pct(top[1] / (st.gas || 1))} de tus gastos)${ts ? `; la subcategoría que más pesa es <b>${esc(ts[0])}</b> (${esc(fmt0(ts[1]))})` : ''}.</li>` : ''}${red.length ? `<li>🔴 Gastaste más de lo que entró en: <b>${esc(red.join(', '))}</b>.</li>` : '<li>✅ Ningún mes gastaste más de lo que entró.</li>'}${st.p != null ? `<li>Te quedaste con el <b>${pct(st.p)}</b> de lo que entró (tu meta: ${pct(meta)}).</li>` : ''}</ul></div>`; } }
  { const tit = $('a-tit').textContent; h += `<h3 style="margin:22px 0 8px">🔍 ¿En qué se fue? · ${esc(perLabel())}</h3>` + aCat(); $('a-tit').textContent = tit; }
  return h;
}
$('a-body').addEventListener('change', e => { const mz = e.target.closest('[data-mmes]'); if (mz) { S.mmym = mz.value; return renderA(); } if (e.target.id === 'mp-b') { S.mpb = e.target.value; return renderA(); } const g = e.target.closest('[data-grp]'); if (!g) return; (C().grupos ??= {})[g.dataset.grp] = g.value; changed(true); toast(`${g.dataset.grp}: ${g.value.slice(0, -1).toLowerCase()} ✓`); });
$('a-body').addEventListener('click', e => {
  const kb = e.target.closest('.kpis>button[data-k]'); if (kb) return kpiDetail(kb.dataset.k);
  const vb = e.target.closest('[data-vb] [data-vi]'); if (vb) { const id = vb.closest('[data-vb]').dataset.vb, i = +vb.dataset.vi; if (id === 'pm' || id === 'rm') { S.am = S.am === i + 1 ? 0 : i + 1; renderA(); } else if (id === 'su') { const L = S.D.movs.filter(m => m._k.y === S.ay && +m.f.slice(5, 7) === i + 1 && m._k.sub === 'Sueldo / pagos PPA' && m._k.ic); if (L.length) detail(`Sueldos · ${cap(MESL[i])} ${S.ay}`, L, { by: m => `${supEmp(m)} · ${supCon(m)}`, val: m => m._k.ic, sub: 'cobrado', row: supRow }); } else if (id === 'sw') { const ws = S.weeks?.[i]; if (ws) openStory('w:' + ws); } return; }
  const dk = e.target.closest('[data-donut] [data-dk]'); if (dk) { const id = dk.closest('[data-donut]').dataset.donut, k = dk.dataset.dk; if (id === 'emp' || id === 'con') { const L = S.D.movs.filter(m => m._k.y === S.ay && m._k.sub === 'Sueldo / pagos PPA' && m._k.ic && (id === 'emp' ? supEmp(m) : supCon(m)) === k); return detail(`${k} · ${S.ay}`, L, { by: id === 'emp' ? supCon : supEmp, val: m => m._k.ic, sub: 'cobrado', row: supRow }); }
  if (id === 'pcat' || id === 'ccat') return detail(`${k} · ${perLabel()}`, S.D.movs.filter(m => inPer(m) && m._k.gc && m._k.cat === k), { by: 'sub', val: m => m._k.gc, sub: 'gastado' }); }
  const cb = e.target.closest('.catb'); if (cb) { const sx = cb.nextElementSibling; sx.hidden = !sx.hidden; cb.setAttribute('aria-expanded', !sx.hidden); return; }
  const pe = e.target.closest('[data-pedit]'); if (pe) return editPres(pe.dataset.pedit, pe.dataset.ym);
  const pv = e.target.closest('[data-pv]'); if (pv) { S.pv = pv.dataset.pv; return renderA(); }
  const mmb = e.target.closest('[data-mm]'); if (mmb) { S.mm = mmb.dataset.mm; return renderA(); }
  const pvm = e.target.closest('[data-pvm]'); if (pvm) { S.pvm = pvm.dataset.pvm; return renderA(); }
  const pvx = e.target.closest('[data-pvx]'); if (pvx) { const o = (S.pvx ??= new Set()), c = pvx.dataset.pvx; o.has(c) ? o.delete(c) : o.add(c); const sc = document.querySelector('#a-body .scroll'), x0 = sc?.scrollLeft || 0; renderA(); const sc2 = document.querySelector('#a-body .scroll'); if (sc2) sc2.scrollLeft = x0; return; }
  if (e.target.closest('[data-pvall]')) { const cats = [...new Set(C().subs.filter(x => x.t === 'Gasto').map(x => x.c))], o = (S.pvx ??= new Set()); if (o.size >= cats.length) o.clear(); else cats.forEach(c => o.add(c)); return renderA(); }
  const pc = e.target.closest('[data-pc]'); if (pc) { const [sub, i] = pc.dataset.pc.split('|'); return presCell(sub, S.a === 'plan' ? C().plan.anio : S.ay, +i); }
  const pcp = e.target.closest('[data-pvcopy]'); if (pcp) { const y = +pcp.dataset.pvcopy; return ask(`¿Copiar el presupuesto de ${y - 1} a ${y}?`, `Cada subcategoría y cada mes de ${y} toma el monto del mismo mes de ${y - 1}. Lo que ya cambiaste en ${y} se reemplaza. Los comentarios no se copian. Tus partidas no se tocan (las que se repiten ya siguen solas).`, 'Sí, copiar', () => { for (const x of C().subs.filter(z => z.t === 'Gasto')) { const pp = (C().pres ??= {})[x.s] ??= { b: S.P.subs.get(x.s)?.p || 0, m: {} }; pp.m ??= {}; for (let i = 1; i <= 12; i++) pp.m[`${y}${pad(i)}`] = presDir(x.s, `${y - 1}-${pad(i)}`); } changed(true); toast('Copiado ✓'); }); }
  const sbb = e.target.closest('[data-sob]'); if (sbb) return sobreSheet(sbb.dataset.sob, sbb.dataset.ym);
  const dd = e.target.closest('[data-dday]'); if (dd) { const f = dd.dataset.dday; return detail(`Gastos del ${dshort(f)}`, S.D.movs.filter(m => m.f === f && m._k.gc), { by: 'sub', val: m => m._k.gc, sub: 'gastado' }); }
  const cq = e.target.closest('[data-cuad]'); if (cq) return cuadreTodo(cq.dataset.cuad);
  const pm = e.target.closest('[data-pmov]'); if (pm) { const [sub, ym] = pm.dataset.pmov.split('|'); return detail(`${sub} · ${cap(MESL[+ym.slice(5) - 1])}`, S.D.movs.filter(m => m._k.ym === ym && m._k.sub === sub && m._k.gc), { by: 'co', val: m => m._k.gc }); }
  const sd = e.target.closest('[data-sdiary]'); if (sd) return editDiary(sd.dataset.sdiary);
  const st = e.target.closest('[data-story]'); if (st) return openStory(st.dataset.story);
  const r = e.target.closest('[data-p]'); if (r) { const L = meDeben().sort((a, b) => Math.abs(b.pend) - Math.abs(a.pend)), o = L[+r.dataset.p]; $('deb-mv').innerHTML = `<h3 style="margin:16px 0 6px">Movimientos de ${esc(o.n)}</h3>` + (o.movs.sort((a, b) => a[0].f < b[0].f ? 1 : -1).slice(0, 40).map(([m]) => mvRow(m)).join('') || '<p class="sl sm">Sin movimientos con @.</p>'); return; }
  const ag = e.target.closest('[data-ag]'); if (ag) { const x = C().agenda[+ag.dataset.ag]; x.ok = !x.ok; save(); renderA(); return; }
  if (e.target.id === 'ag-add') return addAgenda();
  const cal = e.target.closest('[data-cal]'); if (cal) { const p = C().plan, c = p.cal[+cal.dataset.cal]; c.ok = !c.ok; if (c.key) (p.calOk ??= {})[c.key] = c.ok; else { const z = (p.cal0 || []).find(q => q.f === c.f && q.q === c.q); if (z) z.ok = c.ok; } save(); renderA(); return; }
  const phb = e.target.closest('[data-ph]'); if (phb) { S.ph = phb.dataset.ph; return renderA(); }
  const pfvb = e.target.closest('[data-pfv]'); if (pfvb) { S.pfv = pfvb.dataset.pfv; return renderA(); }
  { const b = e.target.closest('[data-mpk]'); if (b) { S.mpk = b.dataset.mpk; return renderA(); } }
  { const b = e.target.closest('[data-mpm]'); if (b) { S.mpm = b.dataset.mpm; S.mpo = new Set(); return renderA(); } }
  { const b = e.target.closest('[data-mpv]'); if (b) { S.mpv = b.dataset.mpv; return renderA(); } }
  { const b = e.target.closest('[data-mpo]'); if (b) { const o = (S.mpo ??= new Set()), k = b.dataset.mpo; o.has(k) ? o.delete(k) : o.add(k); return renderA(); } }
  if (e.target.closest('[data-mpall]')) { S.mpAll = 1; return renderA(); }
  { const b = e.target.closest('[data-epk]'); if (b) { S.epk = b.dataset.epk; return renderA(); } }
  { const b = e.target.closest('[data-epo]'); if (b) { const o = (S.mpo ??= new Set()), k = 'ep' + b.dataset.epo; o.has(k) ? o.delete(k) : o.add(k); return renderA(); } }
  { const b = e.target.closest('[data-intym]'); if (b) { S.intYm = b.dataset.intym; return renderA(); } }
  { const b = e.target.closest('[data-intdet]'); if (b) { const [c, r, ym] = b.dataset.intdet.split('|'); return intDetDlg(c, r, ym); } }
  { const b = e.target.closest('[data-fotonow]'); if (b) { const k = +b.dataset.fotonow; return ask(`¿Congelar tu P${k} ahora?`, `Queda fijo tal como está tu plan hoy (y ${k === 1 ? 'parte de tus saldos reales del 31-dic' : 'con lo real de los meses ya cerrados'}). Después de esto, lo que cambies ya va a tu P${k + 1}. No se puede descongelar.`, `📸 Sí, congelar P${k}`, () => { S._forceFoto = k; try { savingsPlan(); } finally { S._forceFoto = null; } S.mpk = String(k); save(); toast(`📸 Tu P${k} quedó congelado`); renderA(); }); } }
  if (e.target.closest('[data-p0open]')) { const p = C().plan; if (!p?.snap || Object.keys(p.fotos || {}).length) return toast('Ya se congeló tu P1: tu P0 ya no se puede descongelar'); return ask('¿Descongelar tu P0?', 'Vuelve a ser tu presupuesto en borrador: lo editas en ✏️ Editar plan y lo congelas de nuevo con 🧊 en Resultados (antes del 5 de enero, cuando se congela tu P1). Nada de tus movimientos cambia.', '🔓 Sí, descongelar', () => { delete p.snap; S._spDay = null; S.mpk = 'live'; save(); toast('P0 descongelado: ya puedes editarlo'); renderA(); }); }
  if (e.target.closest('[data-escdif] > summary')) { e.preventDefault(); S.escDifOpen = !S.escDifOpen; return renderA(); }
  if (e.target.closest('[data-mpfull] > summary')) { e.preventDefault(); S.mpFull = !S.mpFull; return renderA(); }
  const cdb = e.target.closest('[data-cd]'); if (cdb) { S.cd = cdb.dataset.cd; S.cm = S.cd.slice(0, 7); return renderA(); }
  const cmb = e.target.closest('[data-cm]'); if (cmb) { const [yy, mm] = (S.cm || today().slice(0, 7)).split('-').map(Number), d = new Date(yy, mm - 1 + +cmb.dataset.cm, 1); S.cm = ymd(d).slice(0, 7); S.cd = null; return renderA(); }
  const phb2 = e.target.closest('[data-phb]'); if (phb2) { const k = phb2.dataset.phb, o = (S.phb ??= new Set()); o.has(k) ? o.delete(k) : o.add(k); return renderA(); }
  const phs = e.target.closest('[data-phs]'); if (phs) { const k = phs.dataset.phs, o = (S.phs ??= new Set()); o.has(k) ? o.delete(k) : o.add(k); return renderA(); }
  const ptc = e.target.closest('[data-ptc]'); if (ptc) { const [id, ym, sub] = ptc.dataset.ptc.split('|'); return ptEdit(id || null, ym, sub, () => { $('dlg').open && $('dlg').close(); renderA(); }); }
  const pha = e.target.closest('[data-phall]'); if (pha) { const p = C().plan, cats = [...new Set(C().subs.filter(s => s.t === 'Gasto').map(s => s.c))], o = (S.phx ??= new Set()); if (o.size >= cats.length) { o.clear(); S.phs?.clear(); } else { cats.forEach(c => o.add(c)); (S.phs ??= new Set()); C().subs.filter(s => s.t === 'Gasto' && (C().part || []).some(q => q.s === s.s)).forEach(s => S.phs.add(s.s)); } return renderA(); }
  const phc = e.target.closest('[data-phc]'); if (phc) { const k = phc.dataset.phc, o = (S.phx ??= new Set()); o.has(k) ? o.delete(k) : o.add(k); return renderA(); }
  const es = e.target.closest('[data-esc]'); if (es) { S.esc = es.dataset.esc; return renderA(); }
  const agg = e.target.closest('[data-addg]'); if (agg) return addGastoDlg(+agg.dataset.addg);
  if (e.target.closest('[data-kpicfg]')) return kpiCfgDlg();
  const hsg = e.target.closest('[data-hsg]'); if (hsg) { S.hsg = hsg.dataset.hsg; return renderA(); }
  const anv = e.target.closest('[data-anv]'); if (anv) { S.anv = anv.dataset.anv; return renderA(); }
  const rc = e.target.closest('[data-rc]'); if (rc) { S.rc = rc.dataset.rc; return renderA(); }
  const i14 = e.target.closest('[data-ing14]'); if (i14) return ingEdit(i14.dataset.ing14 || null);
  const gp = e.target.closest('[data-gopres]'); if (gp) { S.a = 'plan'; S.ph = 'pres'; return renderA(); }
  const ph = e.target.closest('[data-planh]'); if (ph) return planHistDlg(+ph.dataset.planh);
  if (e.target.closest('[data-pfreeze]')) return ask(`¿Congelar tu plan ${C().plan.anio}?`, 'Esto es tu P0, tu presupuesto del año. Quedan fijos: tus ingresos, gastos, partidas, el reparto a cada cuenta y las tasas. Tus saldos de partida NO: Dodo los cambia por tus saldos reales del 31-dic (y con ellos tus intereses y tu total). Del 1 al 4 de enero se recalculan con lo que anotes de diciembre y el 5 de enero quedan fijos. Después sigues ajustando Mi plan: eso ya es tu P1 (y luego P2, P3…), que Dodo congela el día 5 de cada mes. No se puede descongelar.', 'Sí, congelar', () => { S._forceFreeze = true; try { savingsPlan(); } finally { S._forceFreeze = false; } save(); renderA(); toast('🧊 Plan congelado · este es tu PF0'); });
  if (e.target.id === 'p-save') return savePlan();
});
function kpiDetail(k) {
  const L = S.D.movs.filter(inPer), lab = perLabel();
  if (k === 'ing') return detail(`Ingresos · ${lab}`, L.filter(m => m._k.ic), { by: 'sub', val: m => m._k.ic, sub: 'entró', note: 'Toca cada tipo para ver de dónde vino cada sol (por ejemplo, qué fue «Otros ingresos» o «Reembolsos»).' });
  if (k === 'gas') return detail(`Gastos · ${lab}`, L.filter(m => m._k.gc), { by: 'cat', val: m => m._k.gc, sub: 'gastado', note: 'Por categoría. Toca una para ver cada movimiento con su detalle.' });
  if (k === 'hor') return detail(`Gasto hormiga · ${lab}`, L.filter(m => m._k.hormiga), { by: 'sub', val: m => m._k.hormiga, sub: 'en compras chicas', note: `Compras de hasta ${esc(fmt0(C().hormiga || 30))} en subcategorías que pueden ser hormiga.` });
  if (k === 'disp' || k === 'tuyo' || k === 'sin') { S.a = 'cta'; return renderA(); }
  if (k === 'deb') { S.a = 'deb'; return renderA(); }
  if (['ope', 'int', 'pat', 'sep'].includes(k)) return $('pat-card')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  const st = perStats(), A = monthAgg(S.ay);
  const txt = { aho: `<p>Ahorro = lo que entró (${esc(fmt(st.ing))}) − lo que gastaste (${esc(fmt(st.gas))}) = <b>${esc(fmt(st.ah))}</b>, el ${pct(st.p)} de lo que entró. Tu meta es ${pct(C().plan?.meta || .75)}.</p>${vbars(A.map((a, i) => ({ l: MES[i], v: [Math.max(0, a.ing - a.gas)], c: [a.ing - a.gas >= 0 ? 'var(--g)' : 'var(--r)'] })), { id: 'x' })}`,
    ant: `<p>Lo que tenías al empezar ${esc(lab)}: lo de años anteriores (${esc(fmt(C().ahorroAnterior || 0))} al cerrar ${(C().ahorroAnteriorYear || 2026) - 1}) más lo que ahorraste antes de este periodo.</p>`,
    debes: `<div class="lst">${(C().deudas || []).map(d => `<div class="r"><span>${esc(d.n)}</span><b class="num">${esc(fmt(d.m))}</b></div>`).join('') || '<p>No debes nada.</p>'}</div><p class="xs sl">Se edita en Más → Personas y deudas.</p>` }[k] || '';
  dialog(`<div class="row sp"><h3>${esc({ aho: 'Ahorro', ant: 'Ahorro anterior', debes: 'Lo que debes' }[k] || '')}</h3><button class="ghost" data-close>✕</button></div>${txt}`, null, true);
}
function catTotals() { const c = {}; for (const m of S.D.movs) if (inPer(m) && m._k.gc) c[m._k.cat] = (c[m._k.cat] || 0) + m._k.gc; return Object.entries(c).sort((a, b) => b[1] - a[1]); }

/* presupuesto del mes (hoja Gastos del mes) */
function presCats(ym) {
  const cats = new Map();
  for (const s of C().subs) if (s.t === 'Gasto') { const o = cats.get(s.c) || { c: s.c, g: 0, p: 0, prev: 0, subs: [] }; o.p += presSub(s.s, ym); o.subs.push({ s: s.s, g: 0, p: presSub(s.s, ym), grp: grupo(s.s) }); cats.set(s.c, o); }
  const [y, mo] = ym.split('-').map(Number), prevYm = ymd(new Date(y, mo - 2, 1)).slice(0, 7);
  for (const m of S.D.movs) { const k = m._k; if (!k.gc) continue; const o = cats.get(k.cat); if (!o) continue; if (k.ym === ym) { o.g += k.gc; const s = o.subs.find(x => x.s === k.sub); if (s) s.g += k.gc; } else if (k.ym === prevYm) o.prev += k.gc; }
  const SB = sobresAll(ym);
  for (const o of cats.values()) { o.lim = 0; o.over = 0; for (const x of o.subs) { const sb = SB.get(x.s); x.sob = sb || null; x.lim = sb ? sb.avail : x.p; o.lim += x.lim; o.over += Math.max(0, x.g - x.lim); } }
  return [...cats.values()].filter(o => o.g || o.p || o.prev || o.lim).sort((a, b) => b.g - a.g || b.p - a.p);
}
function sobresCard(ym) {
  const SB = [...sobresAll(ym).values()].sort((a, b) => b.saldo - a.saldo), [y, mo] = ym.split('-').map(Number);
  const cl = { pos: 0, neg: 0 }; for (const x of SB) { const v = x.cierres[y - 1]; if (v > 0) cl.pos += v; else if (v < 0) cl.neg -= v; }
  const cierre = (cl.pos || cl.neg) && mo <= 3 ? `<div style="margin:0 0 10px;padding:10px 12px;border-radius:12px;background:color-mix(in srgb,var(--y) 35%,transparent)"><b>🎉 Cerraste ${y - 1}</b><br><span class="sm">${cl.pos ? `Te sobraron <b class="num">${esc(fmt(cl.pos))}</b> en tus sobres: ya es <b>ahorro</b>. Si sigue en tu cuenta de sobrante, pásalo a tu ahorro (Entre mis cuentas).` : ''}${cl.neg ? ` ${cl.pos ? '<br>' : ''}🔴 Gastaste <b class="num">${esc(fmt(cl.neg))}</b> más de lo que juntaste en algunos sobres: tómalo en cuenta al armar tu presupuesto.` : ''}</span></div>` : '';
  if (!SB.length) return cierre ? `<div class="card" style="margin-top:12px"><h3>🧺 Tus sobres</h3>${cierre}</div>` : '';
  const pos = SB.reduce((t, x) => t + Math.max(0, x.saldo), 0), adel = SB.reduce((t, x) => t + x.adelanto, 0), net = pos - adel, mx = Math.max(1, ...SB.map(x => Math.abs(x.saldo)));
  const ac = sobreAcct(), ab = ac ? (S.bal.bal.get(ac) || 0) : null, dif = ab == null ? 0 : ab - net;
  const from = sobDesde() > `${y}-01` ? sobDesde() : `${y}-01`; let P = 0, G = 0, PY = 0;
  for (const m2 of monthsBetween(from, ym)) for (const sb of C().subs) if (sb.t === 'Gasto') P += presSub(sb.s, m2);
  for (const m2 of monthsBetween(from, `${y}-12`)) for (const sb of C().subs) if (sb.t === 'Gasto') PY += presSub(sb.s, m2);
  for (const m of S.D.movs) { const k = m._k; if (k.gc && k.ym >= from && k.ym <= ym) G += k.gc; }
  const row = x => { const st = x.yover > 0.5 ? 'neg' : x.saldo < 0 ? 'warn' : ''; const sub = x.yover > 0.5 ? `🔴 te pasaste ${esc(fmt0(x.yover))} de todo lo del año` : x.saldo < 0 ? `adelantaste ${esc(fmt0(x.adelanto))} · se recupera con ${esc(fmt0(x.fut / Math.max(1, 12 - mo)))}/mes` : `+${esc(fmt0(x.p))} este mes${x.g ? ` · usaste ${esc(fmt0(x.g))}` : ''}${x.cub ? ` · cubrió ${esc(fmt0(x.cub))} de lo que te pasaste` : ''}`;
    return `<button type="button" class="r" data-sob="${esc(x.s)}" data-ym="${ym}" style="width:100%;text-align:left;background:none;border:0;border-bottom:1px solid var(--ln);color:inherit;font:inherit;padding:8px 0;min-height:44px"><span>${SUBICO[x.s] || '🧺'} ${esc(x.s)}<br><span class="xs ${st === 'neg' ? 'neg' : 'sl'}">${sub}</span></span><span class="num ${st === 'neg' ? 'neg' : ''}" style="text-align:right;${st === 'warn' ? 'color:#b45309' : ''}"><b>${esc(fmt(x.saldo))}</b><br><span style="display:inline-block;width:70px;height:6px;border-radius:3px;background:var(--ln);overflow:hidden;vertical-align:middle"><i style="display:block;height:100%;width:${Math.abs(x.saldo) / mx * 100}%;background:${st === 'neg' ? 'var(--r)' : st === 'warn' ? '#f59e0b' : 'var(--g)'}"></i></span></span></button>`; };
  return `<div class="card" style="margin-top:12px"><div class="row sp"><h3>🧺 Tus sobres ${y}</h3><b class="num">${esc(fmt(pos))}</b></div>
  <p class="xs sl" style="margin:4px 0 10px">Lo que no gastas de estas subcategorías <b>se guarda en su sobre</b> para cuando lo necesites. Si gastas antes de juntar, es un <b>adelanto</b>: se recupera con lo que pones los meses que vienen. El <b>31 de diciembre se cierran</b>: lo que sobre pasa a ser ahorro y en enero empiezan de 0.</p>${cierre}
  <div class="lst">${SB.map(row).join('')}</div>
  ${adel ? `<p class="xs sl" style="margin:8px 0 0">🟠 Adelantos: <b class="num">${esc(fmt(adel))}</b> · guardado neto: <b class="num">${esc(fmt(net))}</b></p>` : ''}
  ${ab != null ? `<div style="margin-top:10px;padding:10px 12px;border-radius:12px;background:var(--cd)"><b>📦 ¿Está la plata?</b><br><span class="sm">En <b>${esc(ac)}</b> tienes <b class="num">${esc(fmt(ab))}</b>. Tus sobres (neto) suman <b class="num">${esc(fmt(net))}</b>. ${Math.abs(dif) < 1 ? '✅ Cuadra.' : dif > 0 ? `✅ Hay ${esc(fmt(dif))} más que no son de ningún sobre.` : `⚠️ Faltan ${esc(fmt(-dif))}: pásalos a ${esc(ac)} (Entre mis cuentas) para tener todo resguardado.`}</span></div>` : ''}
  ${mo === 12 ? `<p class="sm" style="margin:10px 0 0">🗓️ <b>El 31 de diciembre se cierran tus sobres.</b> Lo que sobre (${esc(fmt(net))} hoy) pasa a ser ahorro.</p>` : ''}
  <div style="margin-top:10px"><b class="sm">📅 ¿Cuadras en ${y}?</b><div class="row sp sm" style="margin-top:4px"><span>Presupuesto hasta ${esc(MESL[mo - 1])}</span><b class="num">${esc(fmt0(P))}</b></div><div class="row sp sm"><span>Gastado hasta ${esc(MESL[mo - 1])}</span><b class="num">${esc(fmt0(G))}</b></div><p class="xs ${G <= P ? 'pos' : 'neg'}" style="margin:4px 0 0;font-weight:700">${G <= P ? `✅ Vas ${esc(fmt0(P - G))} por debajo de tu presupuesto` : `🔴 Vas ${esc(fmt0(G - P))} por encima de tu presupuesto`}${PY > P ? ` · todo ${y}: ${esc(fmt0(PY))}` : ''}</p></div></div>`;
}
function sobreSheet(sub, ym) {
  const x = sobresAll(ym).get(sub); if (!x) return toast('Ese sobre aún no tiene movimientos');
  dialog(`<h3>🧺 ${esc(sub)}</h3><p class="sm" style="margin:0">${x.saldo >= 0 ? `Guardado hoy: <b class="num">${esc(fmt(x.saldo))}</b>` : `Adelantaste <b class="num">${esc(fmt(-x.saldo))}</b> · se recupera con lo que pones hasta diciembre${x.yover > 0.5 ? ` · <span class="neg">te pasaste ${esc(fmt(x.yover))} de todo el año</span>` : ''}`}</p><p class="xs sl" style="margin:4px 0 0">Se cierra cada 31 de diciembre: lo que sobra pasa a ahorro.</p>
  <div class="scroll" style="margin-top:8px;max-height:46vh;overflow:auto"><table><thead><tr><th>Mes</th><th>Pusiste</th><th>Usaste</th><th>Saldo</th></tr></thead><tbody>${x.hist.slice().reverse().map(h => `<tr><td>${esc(cap(MESL[+h.ym.slice(5) - 1]).slice(0, 3))} ${h.ym.slice(2, 4)}</td><td class="num">${esc(fmt0(h.p + h.a))}${h.a ? '*' : ''}</td><td class="num">${esc(fmt0(h.g + (h.cub || 0)))}${h.cub ? '†' : ''}</td><td class="num ${h.s < 0 ? 'neg' : ''}"><b>${esc(fmt0(h.s))}</b></td></tr>`).join('')}</tbody></table></div>
  ${x.hist.some(h => h.a) ? '<p class="xs sl">* incluye ajustes que hiciste</p>' : ''}
  ${x.hist.some(h => h.cub) ? `<p class="xs sl">† incluye lo que se usó para cubrir lo que te pasaste en otras categorías ese mes (${x.hist.filter(h => h.cub).map(h => cap(MESL[+h.ym.slice(5) - 1]).slice(0, 3) + ' ' + fmt0(h.cub)).join(' · ')}). Esa plata ya no está guardada.</p>` : ''}
  <details style="margin-top:10px"><summary style="cursor:pointer;font-weight:700">Ajustar el sobre</summary><p class="xs sl">Ej.: ya no lo vas a comprar y quieres liberar la plata (−), o le agregas un extra (+).</p><div class="f2"><div><label for="sj-m">Monto (+ agrega · − quita)</label><input id="sj-m" inputmode="decimal" placeholder="-50"></div><div><label for="sj-n">Nota</label><input id="sj-n" placeholder="Ej. ya no compro la casaca"></div></div><button class="pri" id="sj-ok" style="margin-top:8px">Guardar ajuste</button></details>
  <div class="row" style="margin-top:12px"><button class="ghost" id="sj-mv">Ver compras</button><button class="ghost" id="sj-mode">Dejar de usar sobre</button><button data-close>Cerrar</button></div>`, d => {
    $('sj-mv').onclick = () => detail(`🧺 ${sub} · desde ${cap(MESL[+sobDesde().slice(5) - 1])} ${sobDesde().slice(0, 4)}`, S.D.movs.filter(m => m._k.sub === sub && m._k.gc && m._k.ym >= sobDesde() && m._k.ym <= ym), { by: 'co', val: m => m._k.gc });
    $('sj-ok').onclick = () => { const v = num($('sj-m').value); if (!isFinite(v) || !v) return toast('Pon un monto, ej. -50 o 30'); (C().sobresAj ??= []).push({ s: sub, f: today(), m: v, n: $('sj-n').value.trim() }); save(); d.close(); render(); toast('Ajuste guardado'); };
    $('sj-mode').onclick = () => ask(`¿${sub} sin sobre?`, 'Lo que no gastes ya no se guardará: volverá a ser un presupuesto del mes que se reinicia cada mes. Puedes volver a activarlo en Más → Subcategorías.', 'Sí, cambiar', () => { (C().sobres ??= {})[sub] = false; save(); d.close(); render(); toast(`${sub}: presupuesto del mes`); });
  });
}
/* 📈 DÍA A DÍA: cuánto llevas gastado al cerrar cada día del mes (acumulado) y cuánto subió ese día */
function diaSerie(ym) {
  const [y, mo] = ym.split('-').map(Number), dim = new Date(y, mo, 0).getDate(), g = Array(dim + 1).fill(0), n = Array(dim + 1).fill(0), t0 = today(), ymN = t0.slice(0, 7);
  for (const m of S.D.movs) if (m._k.gc && m._k.ym === ym && m.f <= t0) { const d = +m.f.slice(8, 10); g[d] += m._k.gc; n[d]++; }
  const last = ym === ymN ? +t0.slice(8, 10) : ym < ymN ? dim : 0; let a = 0; const rows = [];
  for (let d = 1; d <= last; d++) { a += g[d]; rows.push({ d, f: `${ym}-${pad(d)}`, g: r2(g[d]), n: n[d], a: r2(a) }); }
  return { rows, dim, last, y, mo };
}
function diaChart(rows, dim, P) {
  const W = 340, H = 150, pl = 6, pr = 6, pt = 18, pb = 18, mx = Math.max(P || 0, rows.at(-1)?.a || 0, 1), X = d => pl + (d - 1) / Math.max(1, dim - 1) * (W - pl - pr), Yv = v => pt + (1 - v / mx) * (H - pt - pb);
  const line = rows.map(r => `${X(r.d).toFixed(1)},${Yv(r.a).toFixed(1)}`).join(' '), lr = rows.at(-1);
  const bars = rows.map(r => r.g > 0 ? `<rect x="${(X(r.d) - 3).toFixed(1)}" y="${(H - pb - Math.max(1.5, r.g / mx * (H - pt - pb))).toFixed(1)}" width="6" height="${Math.max(1.5, r.g / mx * (H - pt - pb)).toFixed(1)}" rx="1.5" fill="var(--sl)" opacity=".35"/>` : '').join('');
  return `<svg viewBox="0 0 ${W} ${H}" style="width:100%;height:auto" role="img" aria-label="Gasto acumulado del mes día a día">${P ? `<line x1="${X(1)}" y1="${Yv(P / dim)}" x2="${X(dim)}" y2="${Yv(P)}" stroke="var(--sl)" stroke-dasharray="4 4" stroke-width="1.5"/><text x="${W - pr}" y="${Yv(P) - 4}" text-anchor="end" font-size="10" fill="var(--sl)">presupuesto ${esc(fmt0(P))}</text>` : ''}${bars}${rows.length > 1 ? `<polyline points="${line}" fill="none" stroke="var(--ink)" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"/>` : ''}${lr ? `<circle cx="${X(lr.d)}" cy="${Yv(lr.a)}" r="4" fill="${P && lr.a > P * lr.d / dim ? 'var(--r)' : 'var(--g)'}"/>` : ''}<text x="${X(1)}" y="${H - 4}" font-size="10" fill="var(--sl)">1</text><text x="${X(dim)}" y="${H - 4}" font-size="10" text-anchor="end" fill="var(--sl)">${dim}</text></svg>`;
}
function aDia() {
  const ym = `${S.ay}-${pad(S.am)}`, { rows, dim, mo } = diaSerie(ym), P = presCats(ym).reduce((s, c) => s + c.p, 0), isNow = ym === today().slice(0, 7);
  $('a-tit').textContent = `${cap(MESL[mo - 1])} día a día`;
  if (!rows.length) return '<p class="sl">Este mes aún no empieza.</p>';
  const hoy = rows.at(-1), ay = rows.at(-2), ritmo = P ? r2(P * hoy.d / dim) : 0;
  let h = `<div class="kpis">${isNow ? `<div>Hasta ayer<b class="num">${esc(fmt(ay ? ay.a : 0))}</b><small>${ay ? 'al cerrar el ' + esc(dshort(ay.f)) : 'es el día 1'}</small></div><div class="hl">Hoy llevas<b class="num">${esc(fmt(hoy.a))}</b><small>${hoy.g > 0 ? '▲ +' + esc(fmt(hoy.g)) + ' hoy' : hoy.g < 0 ? '▼ bajó ' + esc(fmt(-hoy.g)) + ' (devolución)' : 'hoy no gastaste nada'}</small></div>` : `<div class="hl">Gastaste en el mes<b class="num">${esc(fmt(hoy.a))}</b><small>en ${rows.filter(r => r.g).length} días con gastos</small></div>`}${P ? `<div>${isNow ? 'Deberías llevar' : 'Presupuesto'}<b class="num">${esc(fmt0(isNow ? ritmo : P))}</b><small>${isNow ? `<span class="${hoy.a > ritmo ? 'neg' : 'pos'}">${hoy.a > ritmo ? 'vas ' + esc(fmt0(hoy.a - ritmo)) + ' adelantada' : 'vas ' + esc(fmt0(ritmo - hoy.a)) + ' por debajo'}</span>` : `<span class="${hoy.a > P ? 'neg' : 'pos'}">${hoy.a > P ? 'te pasaste ' + esc(fmt0(hoy.a - P)) : 'sobró ' + esc(fmt0(P - hoy.a))}</span>`}</small></div>` : ''}</div>
  <div class="card" style="margin-top:12px">${diaChart(rows, dim, P)}<p class="xs sl" style="margin:4px 0 0">Línea negra = lo que llevas gastado en el mes (acumulado). Barras = lo que gastaste cada día. ${P ? 'Línea punteada = el ritmo de tu presupuesto: si la negra va por encima, vas gastando más rápido de lo planeado.' : ''}</p></div>
  <h3 style="margin:18px 0 6px">Cada día</h3><p class="xs sl" style="margin:0 0 6px">Toca un día para ver en qué gastaste. Incluye todos tus gastos (fijos, variables y gustos).</p>
  <div class="lst">${rows.slice().reverse().map(r => `<button type="button" class="r" data-dday="${r.f}" style="width:100%;border:0;background:none;font:inherit;color:inherit;text-align:left;cursor:pointer;display:grid;grid-template-columns:1fr auto auto;gap:10px;align-items:center"><span><b>${esc(cap(new Date(S.ay, mo - 1, r.d).toLocaleDateString('es-PE', { weekday: 'short' })))} ${r.d}</b>${r.f === today() ? ' <span class="xs sl">hoy</span>' : ''}</span><span class="num xs ${r.g < 0 ? 'pos' : r.g ? '' : 'sl'}">${r.g > 0 ? '+' + esc(fmt(r.g)) : r.g < 0 ? '▼ ' + esc(fmt(-r.g)) : '—'}</span><b class="num">${esc(fmt(r.a))}</b></button>`).join('')}</div>
  <p class="xs sl" style="margin:6px 0 0">Columna del medio: lo que subió ese día (▼ = bajó por una devolución) · derecha: total del mes al cerrar el día.</p>`;
  return h;
}
function gastoHoyCard() {
  const ym = today().slice(0, 7), { rows } = diaSerie(ym); if (!rows.length) return '';
  const hoy = rows.at(-1), ay = rows.at(-2);
  if (hoy.d === 1) return `<a class="alert" href="#analisis" data-go="analisis:dia" data-ym="${ym}" style="background:var(--cd);color:var(--ink)">📈 Empieza ${esc(MESL[+ym.slice(5) - 1])}: hoy llevas <b class="num">${esc(fmt(hoy.a))}</b> · ver día a día</a>`;
  return `<a class="alert" href="#analisis" data-go="analisis:dia" data-ym="${ym}" style="background:var(--cd);color:var(--ink)">📈 Gasto de ${esc(MESL[+ym.slice(5) - 1])}: hasta ayer <b class="num">${esc(fmt(ay ? ay.a : 0))}</b> → hoy <b class="num">${esc(fmt(hoy.a))}</b> <span class="${hoy.g > 0 ? 'neg' : 'pos'}">(${hoy.g > 0 ? '+' + esc(fmt(hoy.g)) + ' hoy' : hoy.g < 0 ? '−' + esc(fmt(-hoy.g)) + ' hoy' : 'nada hoy'})</span> · ver día a día</a>`;
}
function aPres() {
  const segV = `<div class="seg" role="group" aria-label="Vista del presupuesto" style="margin-bottom:12px"><button type="button" data-pv="mes" aria-pressed="${(S.pv || 'mes') === 'mes'}">📅 Este mes</button><button type="button" data-pv="tabla" aria-pressed="${S.pv === 'tabla'}">📋 Tabla del año</button></div>`;
  const mw = $('a-m')?.closest('div'); if (mw) mw.style.visibility = S.pv === 'tabla' ? 'hidden' : '';
  const mm = S.mm || 'g', segM = `<div class="seg" role="group" aria-label="Qué ver de tu mes" style="margin-bottom:10px">${[['g', '🛒 Gastos'], ['i', '💰 Ingresos'], ['a', '🌱 Ahorro']].map(([k, l]) => `<button type="button" data-mm="${k}" aria-pressed="${mm === k}">${l}</button>`).join('')}</div>`;
  if (mm === 'i') return segM + mesIng();
  if (mm === 'a') return segM + mesAho();
  if (S.pv === 'tabla') { $('a-tit').textContent = `🛒 Gastos ${S.ay} · tabla`; return segM + segV + presTabla(); }
  return segM + segV + aPresMes();
}
/* 📆 MI MES (v15.5): 💰 Ingresos y 🌱 Ahorro del mes, con el mismo comparativo que los gastos (plan · llevas · diferencia · % avance) */
function hojaMes(p) { const y = p.anio, opts = [`${y - 1}-12`, ...MESL.map((_, i) => `${y}-${pad(i + 1)}`)], t = today().slice(0, 7);
  if (!S.mmym || !opts.includes(S.mmym)) S.mmym = opts.includes(t) ? t : t < opts[0] ? opts[0] : `${y}-12`;
  S.ay = +S.mmym.slice(0, 4); S.am = +S.mmym.slice(5, 7); const mm = S.mm || 'g';
  const sel = `<div class="row" style="gap:8px;align-items:center;margin:0 0 10px"><label for="mm-ym" style="margin:0">Mes</label><select id="mm-ym" data-mmes style="width:auto;min-height:40px">${opts.map(o => `<option value="${o}"${o === S.mmym ? ' selected' : ''}>${cap(MESL[+o.slice(5) - 1])} ${o.slice(0, 4)}</option>`).join('')}</select></div>`;
  const seg = `<div class="seg" role="group" aria-label="Qué ver de tu mes" style="margin-bottom:10px">${[['g', '🛒 Gastos'], ['i', '💰 Ingresos'], ['a', '🌱 Ahorro']].map(([k, l]) => `<button type="button" data-mm="${k}" aria-pressed="${mm === k}">${l}</button>`).join('')}</div>`;
  const ei = S.esc === 'i', escS = mm === 'g' ? '' : `<div class="seg" role="group" aria-label="Escenario" style="margin:0 0 10px"><button type="button" data-esc="c" aria-pressed="${!ei}">🛡️ Base</button><button type="button" data-esc="i" aria-pressed="${ei}">🚀 Con iniciativas</button></div>`;
  const anioG = (() => { if (mm !== 'g' || !p?.gastoMes) return ''; const yy = +String(S.mmym || today().slice(0, 7)).slice(0, 4), mN = +String(S.mmym || today().slice(0, 7)).slice(5, 7), A = monthAgg(yy); let g = 0; for (let i = 0; i < mN; i++) g += A[i].gas; const tp = +p.gastoMes, top = tp * 12, rit = tp * mN, d = g - rit;
    return `<div class="card" style="margin:0 0 10px;padding:10px 12px"><p class="sm" style="margin:0">🎯 <b>En ${yy} llevas ${esc(fmt0(g))}</b> de tu tope anual ${esc(fmt0(top))} (${pct(g / top)}).</p><p class="xs sl" style="margin:4px 0 0">Hasta ${esc(MESL[mN - 1])} tu ritmo era ${esc(fmt0(rit))}: ${d > 0.5 ? `<span class="neg">vas ${esc(fmt0(d))} arriba</span> (compénsalo en los meses que vienen)` : `<span class="pos">vas ${esc(fmt0(-d))} abajo</span> ✓`}.</p></div>`; })();
  return `<p class="xs sl" style="margin:0 0 8px">📆 Cómo vas en el mes: lo planeado vs lo que llevas. Para cambiar montos o partidas ve a 🎯 Presupuesto.</p>` + sel + seg + escS + anioG + (mm === 'i' ? mesIng() : mm === 'a' ? mesAho() : aPresMes()); }
function mesCtx() { if (C().plan && !C().plan.ingP) { try { syncPlan(); } catch (e) {} } const ym = `${S.ay}-${pad(S.am)}`, [y, m] = [S.ay, S.am], i = m - 1, t0 = today(), dim = new Date(y, m, 0).getDate(), fin = `${ym}-${pad(dim)}`;
  const isNow = ym === t0.slice(0, 7), fut = ym > t0.slice(0, 7), passed = isNow ? new Date().getDate() / dim : fut ? 0 : 1, p = C().plan, hayPlan = !!(p?.ingP && +p.anio === +y);
  return { ym, y, m, i, t0, dim, fin, isNow, fut, passed, p, hayPlan, hasta: isNow ? t0 : fin }; }
function cmpCard(o) { // o: {tit, plan, real, gas, ritmo, ritmoTxt, pf0, sub}
  const { plan, real } = o, av = plan > 0 ? real / plan : 0, dif = r2(real - plan), bueno = o.gas ? dif <= 0.5 : dif >= -0.5;
  const difTxt = o.gas ? (dif > 0.5 ? `🔴 te pasaste ${fmt0(dif)}` : `💚 te queda ${fmt0(-dif)}`) : (dif >= -0.5 ? (dif > 0.5 ? `🎉 ${fmt0(dif)} de más` : '✅ completo') : `⏳ falta ${fmt0(-dif)}`);
  const col = o.ritmo == null ? (bueno ? 'var(--g)' : 'var(--y)') : (o.gas ? (av > o.ritmo + 0.05 ? 'var(--r)' : 'var(--g)') : (real + 0.5 >= o.ritmo * plan ? 'var(--g)' : 'var(--y)'));
  return `<div class="card"><div class="row sp"><b>${o.tit}</b><span class="${bueno ? 'pos' : o.gas ? 'neg' : ''}">${esc(difTxt)}</span></div>
  <div class="kpis" style="margin-top:8px;grid-template-columns:repeat(3,minmax(0,1fr))"><div><small>🎯 Plan del mes</small><b class="num" style="font-size:16px;white-space:nowrap">${esc(fmt0(plan))}</b></div><div class="hl"><small>${o.gas ? 'Llevas gastado' : o.lbl || 'Llevas'}</small><b class="num" style="font-size:16px;white-space:nowrap">${esc(fmt0(real))}</b></div><div><small>📊 Avance</small><b class="num" style="font-size:16px;white-space:nowrap">${plan > 0 ? pct(av) : '—'}</b></div></div>
  <div class="bar" style="height:14px;margin-top:10px;position:relative"><i style="width:${Math.max(0, Math.min(100, av * 100))}%;background:${col}"></i>${o.ritmo != null && o.ritmo > 0 && o.ritmo < 1 ? `<span style="position:absolute;top:-3px;bottom:-3px;left:${o.ritmo * 100}%;width:2px;background:var(--ink)"></span>` : ''}</div>
  <p class="xs sl" style="margin:6px 0 0">${o.ritmoTxt || ''}${o.pf0 != null && Math.abs(o.pf0 - plan) > 0.5 ? `${o.ritmoTxt ? ' · ' : ''}🧊 En tu PF0 era ${esc(fmt0(o.pf0))} (${o.pf0 < plan ? '+' : '−'}${esc(fmt0(Math.abs(plan - o.pf0)))} hoy)` : ''}</p>${o.sub || ''}</div>`; }
const ING_LBL = { q: '🌓 Quincena', fm: '🌕 Fin de mes', g: '🎁 Gratificación', cts: '🏦 CTS', o: '✨ Otros' };
function mesIng() { const X = mesCtx(), { i, y, m, p, hayPlan, t0 } = X;
  const R = ingRealMes(y)[i], real = r2(R.q + R.fm + R.g + R.cts + R.o);
  $('a-tit').textContent = `💰 Ingresos de ${MESL[i]} ${y}`;
  if (!hayPlan) return `<div class="card"><b>Te entró ${esc(fmt0(real))}</b><p class="sm sl" style="margin:6px 0 0">${p?.anio ? `Tu plan es de ${p.anio}: elige ese año arriba para comparar con lo que esperabas.` : 'Arma tu plan en Mi plan para comparar con lo que esperas.'}</p></div>`;
  const L = (p.ingP || []).map(x => ({ x, v: r2(+x.v?.[i] || 0), f: ingDate(x, y, m) })).filter(z => z.v > 0), ei = S.esc === 'i', Lc = L.filter(z => z.x.e0 !== 'v' || ei), Lv = ei ? [] : L.filter(z => z.x.e0 === 'v');
  const plan = r2(Lc.reduce((t, z) => t + z.v, 0)), espHoy = r2(Lc.filter(z => z.f <= X.hasta).reduce((t, z) => t + z.v, 0));
  const pT = {}; for (const z of Lc) pT[z.x.t] = r2((pT[z.x.t] || 0) + z.v);
  let pf0 = null; try { const SP = savingsPlan(); pf0 = SP?.pres?.m?.[i]?.e ?? null; } catch (e) {}
  const dest = x => { const c = (p.cal || []).find(q => q.key === `${x.id}|${X.ym}`); if (c) { const L = [...(+c.g > 0 ? [`gastos ${fmt0(+c.g)}`] : []), ...BUCKETS.filter(b => +c[b.k] > 0).map(b => `${b.n.replace(/ \(.*\)/, '')} ${fmt0(+c[b.k])}`), ...Object.entries(c.cta || {}).map(([n, v]) => `${n} ${fmt0(v)}`)]; if (L.length) return L.join(' + '); } const r = (x.rep || [])[0]; if (!r) return 'Alfin'; if (r.b === 'g') return 'tus gastos'; if (r.b === 'cta') return r.c || 'Efectivo'; const b = BUCKETS.find(q => q.k === r.b); return b ? b.n.replace(/ \(.*\)/, '') : ''; };
  const st = z => { if (z.x.e0 === 'v') return (R[z.x.t] || 0) > (pT[z.x.t] || 0) + 0.5 ? '✅ parece que llegó' : '❔ por confirmar'; const pr = pT[z.x.t] || 0, rr = R[z.x.t] || 0; return rr + 0.5 >= pr ? '✅ llegó' : rr > 0.5 ? `⏳ llegó ${fmt0(rr)} de ${fmt0(pr)}` : z.f <= t0 ? '⚠️ aún no lo anotas' : `📅 llega el ${dshort(z.f)}`; };
  const fila = z => `<div class="r" style="display:grid;grid-template-columns:minmax(0,1fr) auto;gap:2px 8px;padding:8px 0;border-top:1px solid var(--ln)"><span>${ING_T[z.x.t]?.[0] || '✨'} <b>${esc(z.x.d)}</b><br><span class="xs sl">${esc(dshort(z.f))} · va a: ${esc(dest(z.x))}</span></span><span class="num" style="text-align:right"><b>${esc(fmt0(z.v))}</b><br><span class="xs">${esc(st(z))}</span></span></div>`;
  const tipos = ['q', 'fm', 'g', 'cts', 'o'].filter(k => (pT[k] || 0) > 0.5 || (R[k] || 0) > 0.5);
  const tabla = `<div class="scroll" style="margin-top:8px"><table><thead><tr><th style="text-align:left">Concepto</th><th>Plan</th><th>Real</th><th>Diferencia</th><th>%</th></tr></thead><tbody>${tipos.map(k => { const a = pT[k] || 0, b = R[k] || 0, d = r2(b - a); return `<tr><td>${ING_LBL[k]}</td><td class="num">${esc(fmt0(a))}</td><td class="num">${esc(fmt0(b))}</td><td class="num ${d > 0.5 ? 'pos' : d < -0.5 ? 'neg' : ''}">${d > 0.5 ? '+' : ''}${esc(fmt0(d))}</td><td class="num">${a ? pct(b / a) : '—'}</td></tr>`; }).join('')}<tr><td><b>Total</b></td><td class="num"><b>${esc(fmt0(plan))}</b></td><td class="num"><b>${esc(fmt0(real))}</b></td><td class="num ${real - plan > 0.5 ? 'pos' : real - plan < -0.5 ? 'neg' : ''}"><b>${real - plan > 0.5 ? '+' : ''}${esc(fmt0(r2(real - plan)))}</b></td><td class="num"><b>${plan ? pct(real / plan) : '—'}</b></td></tr></tbody></table></div>`;
  const ritmoTxt = X.isNow ? `Hasta hoy debía llegarte ${fmt0(espHoy)} (la rayita) · te llegó ${fmt0(real)}` : X.fut ? 'Mes que viene: aún no llega nada' : 'Mes cerrado';
  return cmpCard({ tit: `Te entró ${esc(fmt0(real))} de ${esc(fmt0(plan))}`, plan, real, lbl: 'Te llegó', ritmo: X.isNow && plan ? espHoy / plan : null, ritmoTxt: esc(ritmoTxt), pf0 })
  + `<div class="card" style="margin-top:12px"><h3 style="margin:0 0 2px">📋 Lo que esperas este mes</h3><p class="xs sl" style="margin:0">Cada ingreso de tu plan, cuándo llega y a qué cuenta va. Se cambian en Mi plan → 🎯 Presupuesto.</p><div class="lst" style="margin-top:6px">${Lc.map(fila).join('') || '<p class="sm sl">Este mes no esperas ingresos.</p>'}</div>
  ${Lv.length ? `<p class="xs sl" style="margin:10px 0 0"><b>❔ Por confirmar (no cuentan en el plan):</b></p><div class="lst">${Lv.map(fila).join('')}</div>` : ''}</div>
  <div class="card" style="margin-top:12px"><h3 style="margin:0">📊 Plan vs real por concepto</h3>${tabla}${R.o - (pT.o || 0) > 0.5 ? `<p class="xs sl" style="margin:6px 0 0">✨ «Otros» incluye lo que te entró sin estar en tu plan (regalos, devoluciones…). Los intereses van aparte, en 🌱 Ahorro.</p>` : ''}</div>`; }
function mesAho() { const X = mesCtx(), { i, y, m, p, hayPlan, ym } = X;
  $('a-tit').textContent = `🌱 Ahorro de ${MESL[i]} ${y}`;
  const A = monthAgg(y)[i], realAh = r2(A.ing - A.int - A.gas), prevFin = ymd(new Date(y, m - 1, 0));
  const ctas = BUCKETS.map(b => { const s1 = bucketReal(b, X.hasta), s0 = bucketReal(b, prevFin); return { b, s0: r2(s0), s1: r2(s1) }; }).filter(z => z.s0 > 0.5 || z.s1 > 0.5 || hayPlan);
  if (!hayPlan) { const ev0 = (p?.cal || []).map((c, idx) => ({ c, idx })).filter(z => z.c.f.slice(0, 7) === ym && !z.c.pos);
    return `<div class="card"><b>Ahorraste ${esc(fmt0(realAh))}</b><p class="sm sl" style="margin:6px 0 0">${p?.anio ? `Tu plan es de ${p.anio}: elige ese año arriba para comparar.` : 'Arma tu plan en Mi plan para comparar.'}</p></div>${ev0.length ? `<div class="card" style="margin-top:12px"><div class="row sp"><h3 style="margin:0">✔ Tus pases del mes</h3><span class="sm"><b>${ev0.filter(z => z.c.ok).length}</b> de ${ev0.length}</span></div><div class="lst">${ev0.map(({ c, idx }) => `<button type="button" data-cal="${idx}" class="r" style="display:grid;grid-template-columns:auto minmax(0,1fr);gap:8px;width:100%;text-align:left;border:0;border-top:1px solid var(--ln);background:none;padding:8px 0;font:inherit;color:inherit;min-height:44px"><span style="font-size:20px">${c.ok ? '✔️' : '⬜'}</span><span><b>${esc(dshort(c.f))}</b> · ${esc(c.q)}</span></button>`).join('')}</div></div>` : ''}`; }
  let SP = null; try { SP = savingsPlan(); } catch (e) {}
  const ei = S.esc === 'i', ingPlan = r2((p.ingP || []).filter(x => x.e0 !== 'v' || ei).reduce((t, x) => t + (+x.v?.[i] || 0), 0)), gasPlan = r2(ei ? topeOpt(ym) : topeMonth(ym)), plan = r2(ingPlan - gasPlan), pf0 = SP?.pres?.m?.[i] ? r2(SP.pres.m[i].e - SP.pres.m[i].g) : null;
  const ev = (p.cal || []).map((c, idx) => ({ c, idx })).filter(z => z.c.f.slice(0, 7) === ym && !z.c.pos), K = [...BUCKETS.map(b => b.k)];
  const toca = {}, hecho = {}; for (const { c } of ev) for (const k of K) { const v = +c[k] || 0; if (!v) continue; toca[k] = r2((toca[k] || 0) + v); if (c.ok) hecho[k] = r2((hecho[k] || 0) + v); }
  const nOk = ev.filter(z => z.c.ok).length, intM = b => +SP?.now?.[b.k]?.[i]?.g || 0;
  const filas = ctas.map(({ b, s0, s1 }) => { const t = toca[b.k] || 0, h = hecho[b.k] || 0, g = r2(intM(b)); return `<tr><td style="text-align:left;white-space:normal">${esc(b.n.replace(/ \(.*\)/, ''))}</td><td class="num">${t ? esc(fmt0(t)) : '·'}</td><td class="num">${h ? esc(fmt0(h)) : t ? '<span class="neg">0</span>' : '·'}</td><td class="num">${t ? pct(h / t) : '—'}</td><td class="num">${g >= 0.5 ? '≈ ' + esc(fmt0(g)) : '·'}</td><td class="num">${esc(fmt0(s0))}</td><td class="num"><b>${esc(fmt0(s1))}</b></td></tr>`; }).join('');
  const tT = r2(K.reduce((t, k) => t + (toca[k] || 0), 0)), hT = r2(K.reduce((t, k) => t + (hecho[k] || 0), 0)), gT = r2(BUCKETS.reduce((t, b) => t + intM(b), 0)), s0T = r2(ctas.reduce((t, z) => t + z.s0, 0)), s1T = r2(ctas.reduce((t, z) => t + z.s1, 0));
  const lista = ev.length ? ev.map(({ c, idx }) => { const parts = BUCKETS.filter(b => +c[b.k]).map(b => `${+c[b.k] < 0 ? 'saca de' : '→'} ${b.n.replace(/ \(.*\)/, '')} ${fmt0(Math.abs(+c[b.k]))}`).concat(+c.g ? [`→ gastos ${fmt0(+c.g)}`] : []); return `<button type="button" data-cal="${idx}" class="r" style="display:grid;grid-template-columns:auto minmax(0,1fr);gap:8px;width:100%;text-align:left;border:0;border-top:1px solid var(--ln);background:none;padding:8px 0;font:inherit;color:inherit;min-height:44px"><span style="font-size:20px">${c.ok ? '✔️' : '⬜'}</span><span><b>${esc(dshort(c.f))}</b> · ${esc(c.q)}<br><span class="xs sl">${esc(parts.join(' · '))}</span></span></button>`; }).join('') : '<p class="sm sl">Este mes no hay pases programados.</p>';
  const ritmoTxt = X.isNow ? 'Va subiendo cuando te pagan y bajando cuando gastas' : X.fut ? 'Mes que viene' : 'Mes cerrado';
  return cmpCard({ tit: `Ahorras ${esc(fmt0(realAh))} de ${esc(fmt0(plan))}`, plan, real: realAh, lbl: 'Llevas ahorrado', ritmo: null, ritmoTxt: esc(ritmoTxt), pf0, sub: `<p class="xs sl" style="margin:4px 0 0">Ahorro = lo que entra (${esc(fmt0(r2(A.ing - A.int)))} de ${esc(fmt0(ingPlan))}) − lo que gastas (${esc(fmt0(A.gas))} de ${esc(fmt0(gasPlan))}). Sin intereses.</p>` })
  + `<div class="card" style="margin-top:12px"><div class="row sp"><h3 style="margin:0">✔ Tus pases del mes</h3><span class="sm"><b>${nOk}</b> de ${ev.length}</span></div><p class="xs sl" style="margin:2px 0 0">Toca uno cuando ya lo hiciste (es lo mismo que en el 📅 Calendario).</p><div class="bar" style="height:10px;margin:8px 0 2px"><i style="width:${ev.length ? nOk / ev.length * 100 : 0}%;background:var(--g)"></i></div><div class="lst">${lista}</div></div>
  <div class="card" style="margin-top:12px"><h3 style="margin:0">🏦 Cuenta por cuenta</h3><p class="xs sl" style="margin:2px 0 0">Toca pasar (plan) vs lo que marcaste ✔, el interés aproximado del mes y el saldo real${X.isNow ? ' a hoy' : ' al cierre'}.</p>
  <div class="scroll" style="margin-top:8px"><table><thead><tr><th style="text-align:left">Cuenta</th><th>Toca pasar</th><th>Pasaste ✔</th><th>%</th><th>📈 Interés</th><th>Saldo inicio</th><th>Saldo ${X.isNow ? 'hoy' : 'cierre'}</th></tr></thead><tbody>${filas}<tr><td style="text-align:left"><b>Total</b></td><td class="num"><b>${esc(fmt0(tT))}</b></td><td class="num"><b>${esc(fmt0(hT))}</b></td><td class="num"><b>${tT ? pct(hT / tT) : '—'}</b></td><td class="num"><b>≈ ${esc(fmt0(gT))}</b></td><td class="num"><b>${esc(fmt0(s0T))}</b></td><td class="num"><b>${esc(fmt0(s1T))}</b></td></tr></tbody></table></div>
  <p class="xs sl" style="margin:6px 0 0">El interés lo calcula Dodo; cuando tu banco lo abone, anótalo como ingreso «Intereses» y se verá en el saldo.</p></div>`; }
/* 📋 TABLA DEL PRESUPUESTO: categorías × meses, como en el Excel. Plan / Real / Diferencia, comentarios por mes y Fijo·Variable·Gusto */
function presTabla() {
  const y = S.ay, mode = S.pvm || 'plan', open = (S.pvx ??= new Set()), nota = (C().presNota ??= {}), nowYm = today().slice(0, 7);
  const SB = C().subs.filter(x => x.t === 'Gasto'), cats = [...new Set(SB.map(x => x.c))], real = {};
  for (const m of S.D.movs) if (m._k.y === y && m._k.gc) { const k = m._k.sub + '|' + +m._k.ym.slice(5); real[k] = (real[k] || 0) + m._k.gc; }
  const val = (sub, i) => { const p = presSub(sub, `${y}-${pad(i)}`), r = real[sub + '|' + i] || 0; if (mode !== 'plan' && `${y}-${pad(i)}` > nowYm) return 0; return mode === 'plan' ? p : mode === 'real' ? r : r2(p - r); }; // meses que aún no llegan: nada que comparar
  const M = [...Array(12)].map((_, i) => i + 1), f0 = v => Math.abs(v) < 0.5 ? '·' : (mode === 'dif' && v > 0 ? '+' : '') + fmt0(v).replace('S/ ', '');
  const cls = v => mode !== 'dif' || Math.abs(v) < 0.5 ? '' : v < 0 ? 'neg' : 'pos', past = i => `${y}-${pad(i)}` < nowYm;
  const td = 'style="padding:6px 8px;white-space:nowrap;text-align:right"', stk = 'position:sticky;left:0;z-index:1;background:var(--bg);';
  const tot = M.map(() => 0); let h = '';
  for (const c of cats) { const subs = SB.filter(x => x.c === c), cv = M.map(i => subs.reduce((t, x) => t + val(x.s, i), 0)), ct = cv.reduce((a, b) => a + b, 0), op = open.has(c); cv.forEach((v, k) => tot[k] += v);
    h += `<tr style="background:var(--cd)"><th scope="row" style="${stk}background:var(--cd);text-align:left;padding:6px 8px"><button type="button" data-pvx="${esc(c)}" aria-expanded="${op}" style="border:0;background:none;font:inherit;font-weight:800;color:inherit;cursor:pointer;padding:0;text-align:left;min-height:32px;max-width:112px;white-space:normal;line-height:1.2">${op ? '▾' : '▸'} ${esc(c)}</button></th>${cv.map(v => `<td ${td} class="num ${cls(v)}"><b>${f0(v)}</b></td>`).join('')}<td ${td} class="num ${cls(ct)}"><b>${f0(ct)}</b></td><td></td></tr>`;
    if (op) for (const x of subs) { const vs = M.map(i => val(x.s, i)), t = vs.reduce((a, b) => a + b, 0), g = grupo(x.s) || 'Variables';
      h += `<tr><th scope="row" style="${stk}text-align:left;font-weight:500;padding:6px 6px 6px 14px;max-width:112px;min-width:96px;white-space:normal;font-size:12.5px;line-height:1.25">${esc(x.s)}</th>${vs.map((v, k) => { const i = k + 1, nt = nota[x.s]?.[`${y}${pad(i)}`], pvm = mode === 'plan' && ptMes(`${y}-${pad(i)}`, x.s).some(z => ptCuenta(z, `${y}-${pad(i)}`)), dis = mode === 'plan' ? `data-pc="${esc(x.s)}|${i}"` : mode === 'real' && v ? `data-pmov="${esc(x.s)}|${y}-${pad(i)}"` : '';
        return `<td ${td} class="num ${cls(v)}">${dis ? `<button type="button" ${dis} style="border:0;background:none;font:inherit;color:inherit;cursor:pointer;padding:2px 4px;min-height:32px;${mode === 'plan' && past(i) ? 'opacity:.7' : ''}"${nt ? ` title="${esc(nt)}"` : ''}>${f0(v)}${nt ? ' 💬' : ''}${pvm ? ' 🧮' : ''}</button>` : `${f0(v)}${nt ? ' 💬' : ''}`}</td>`; }).join('')}<td ${td} class="num ${cls(t)}"><b>${f0(t)}</b></td><td style="padding:4px"><select data-grp="${esc(x.s)}" aria-label="Grupo de ${esc(x.s)}" style="min-height:32px;padding:2px;font-size:12px;width:auto">${[['Fijos', '📌 Fijo'], ['Variables', '🛒 Variable'], ['Gustos', '🎈 Gusto']].map(([k, l]) => `<option value="${k}"${g === k ? ' selected' : ''}>${l}</option>`).join('')}</select></td></tr>`; } }
  const T = tot.reduce((a, b) => a + b, 0);
  h += `<tr style="border-top:2px solid var(--ink)"><th scope="row" style="${stk}text-align:left;padding:6px 8px">Total</th>${tot.map(v => `<td ${td} class="num ${cls(v)}"><b>${f0(v)}</b></td>`).join('')}<td ${td} class="num ${cls(T)}"><b>${f0(T)}</b></td><td></td></tr>`;
  return `<div class="seg" role="group" aria-label="Qué ver" style="margin-bottom:8px">${[['plan', '🎯 Plan'], ['real', '🧾 Real'], ['dif', '± Diferencia']].map(([k, l]) => `<button type="button" data-pvm="${k}" aria-pressed="${mode === k}">${l}</button>`).join('')}</div>
  <p class="xs sl" style="margin:0 0 8px">${mode === 'plan' ? 'Lo que presupuestaste por subcategoría. <b>Toca un monto</b> para cambiarlo o dejar un comentario (💬).' : mode === 'real' ? 'Lo que de verdad gastaste. Toca un monto para ver los movimientos.' : 'Plan − real: <span class="pos">+ te sobró</span> · <span class="neg">− te pasaste</span>. El mes en amarillo aún no termina; los que vienen quedan en «·».'} Toca una categoría para abrirla. El grupo (📌 Fijo · 🛒 Variable · 🎈 Gusto) se cambia en cada subcategoría.</p>
  <div class="row" style="gap:6px;margin-bottom:8px"><button type="button" class="ghost xs" data-pvall="1" style="min-height:34px">${open.size >= cats.length ? 'Cerrar todas' : 'Abrir todas'}</button>${mode === 'plan' ? `<button type="button" class="ghost xs" data-pvcopy="${y}" style="min-height:34px">📋 Copiar ${y - 1} → ${y}</button>` : ''}</div>
  <div class="scroll" style="overflow-x:auto;-webkit-overflow-scrolling:touch;border:1px solid var(--ln);border-radius:12px"><table style="border-collapse:collapse;font-size:13px;min-width:100%"><thead><tr><th style="${stk}text-align:left;padding:8px;max-width:112px">Categoría</th>${M.map(i => `<th style="padding:8px;${`${y}-${pad(i)}` === nowYm ? 'background:var(--y);color:#101418;' : ''}">${MES[i - 1]}</th>`).join('')}<th style="padding:8px">${y}</th><th style="padding:8px">Grupo</th></tr></thead><tbody>${h}</tbody></table></div>`;
}
/* ---------- 🧮 partidas del presupuesto (v13): tu presupuesto = monto directo + tus partidas ---------- */
const PREV_E = { v: ['❔', 'Iniciativa'], c: ['✅', 'Confirmado'], x: ['❌', 'Este mes no'], p: ['✔️', 'Pagado'] };
const PT_W = { m: ['🔁', 'Cada mes'], r: ['📅', 'De… a…'], sel: ['✋', 'Elijo los meses'], n: ['🔄', 'Cada 2, 3 o 6 meses'], u: ['🗓️', 'Un solo mes'], rep: ['🐷', 'Repartirlo'] };
function PART() { const L = (C().part ??= []);
  if (C().prev?.length) { for (const x of C().prev) L.push({ id: x.id, s: x.s, d: x.d, m: x.m, q: 1, w: { t: 'u', ym: x.ym }, e0: x.e === 'v' ? 'v' : 'c', est: x.e && x.e !== 'v' && x.e !== 'c' ? { [x.ym]: x.e } : {}, mv: x.mv ? { [x.ym]: x.mv } : {} }); delete C().prev; } // los previstos de la v12 pasan a ser partidas de un solo mes
  return L; }
const mc = ym => `${MES[+ym.slice(5) - 1]} ${ym.slice(2, 4)}`;
function ptActive(p, ym) { const w = p.w || {};
  switch (w.t) { case 'm': case 'r': return ym >= w.from && (!w.to || ym <= w.to);
    case 'n': { if (ym < w.from || (w.to && ym > w.to)) return false; const d = (+ym.slice(0, 4) - +w.from.slice(0, 4)) * 12 + (+ym.slice(5) - +w.from.slice(5)); return d % (w.n || 1) === 0; }
    case 'sel': return (w.ms || []).includes(ym);
    case 'u': return w.anual ? ym >= w.ym && ym.slice(5) === w.ym.slice(5) : ym === w.ym;
    case 'rep': return ym >= w.from && ym <= w.to; }
  return false; }
function diasHab(ym, sab) { const [y, m] = ym.split('-').map(Number), n = new Date(y, m, 0).getDate(), F = feriadosPE(y); let c = 0; for (let d = 1; d <= n; d++) { const w = new Date(y, m - 1, d).getDay(); if (w !== 0 && (sab || w !== 6) && !F.has(`${ym}-${pad(d)}`)) c++; } return c; } // sin domingos, (sábados) ni feriados
function ptPrecio(p, ym) { let m = +p.m || 0; for (const c of (p.chg || []).slice().sort((a, b) => a.from < b.from ? -1 : 1)) if (c.from <= ym) m = +c.m; return m; }
const ptQ = (p, ym) => (p.qd ? diasHab(ym, p.qd === 'ls') : 1) * (+p.q || 1);
function ptMonto(p, ym) { if (!ptActive(p, ym)) return 0; if (p.w.t === 'rep') return r2((+p.tot || 0) / Math.max(1, monthsBetween(p.w.from, p.w.to).length)); return r2(ptPrecio(p, ym) * ptQ(p, ym)); }
// si borraste el gasto con el que la marcaste, vuelve a su estado de antes
function ptEst(p, ym) { const e = p.est?.[ym] || p.e0 || 'c', mv = p.mv?.[ym]; return e === 'p' && mv && !S.D.movs.some(m => m.id === mv) ? (p.e0 || 'c') : e; }
const ptCuenta = (p, ym) => !p.dev && ptEst(p, ym) !== 'x';
const ptUnico = p => p.w?.t !== 'rep' && !p.qd && (+p.q || 1) === 1; // se paga de una sola vez: se puede marcar ✔️ pagado
function ptSub(sub, ym, opt) { let t = 0; for (const p of C().part || []) if (p.s === sub && ptCuenta(p, ym) && !(!opt && ptEst(p, ym) === 'v')) t += ptMonto(p, ym); return r2(t); } // 🛡️ base: solo lo comprometido · opt = 🚀 con iniciativas: base + tus gastos ❔ de iniciativa
function ptMes(ym, sub) { return PART().filter(p => (!sub || p.s === sub) && ptActive(p, ym)); }
const ptPend = (p, ym) => ptUnico(p) && !p.dev && ['v', 'c'].includes(ptEst(p, ym));
function ptCuando(p) { const w = p.w || {};
  const base = w.t === 'm' ? (w.to ? `De ${mc(w.from)} a ${mc(w.to)}` : `Cada mes desde ${mc(w.from)}`) : w.t === 'r' ? `De ${mc(w.from)} a ${mc(w.to)}` : w.t === 'n' ? `Cada ${w.n} meses desde ${mc(w.from)}` : w.t === 'sel' ? `En ${(w.ms || []).map(x => MES[+x.slice(5) - 1]).join(', ')}` : w.t === 'u' ? (w.anual ? `Cada ${MESL[+w.ym.slice(5) - 1]} (todos los años)` : `Solo ${mc(w.ym)}`) : `🐷 ${fmt0(p.tot)} repartido de ${mc(w.from)} a ${mc(w.to)}`;
  const q = w.t !== 'rep' && (p.qd || (+p.q || 1) !== 1) ? ` · ${fmt(ptPrecio(p, today().slice(0, 7)))} × ${p.qd ? (p.q > 1 ? p.q + ' × ' : '') + (p.qd === 'ls' ? 'días lun–sáb' : 'días lun–vie') : p.q}` : '';
  return base + q + (p.chg?.length ? ` · 📈 cambia desde ${p.chg.map(c => mc(c.from) + ' a ' + fmt(c.m)).join(', ')}` : '') + (p.dev ? ' · ↩️ te lo devuelven (no cuenta)' : ''); }
// lo que gastaste en esa subcategoría un mes normal del año anterior (mediana de los meses con gasto) → solo de referencia
function ptRef(sub, y) { const v = Array(12).fill(0); for (const m of S.D.movs) { const k = m._k; if (k.gc && k.sub === sub && k.y === y - 1) v[+k.ym.slice(5) - 1] += k.gc; } const a = v.filter(x => x > 0).sort((p, q) => p - q); if (!a.length) return null; return { md: a.length % 2 ? a[(a.length - 1) / 2] : (a[a.length / 2 - 1] + a[a.length / 2]) / 2, n: a.length }; }
function ptRow(p, ym, withSub, back) { const e = ptEst(p, ym), mv = e === 'p' && p.mv?.[ym] && S.D.movs.find(m => m.id === p.mv[ym]), mo = ptMonto(p, ym), keys = ptUnico(p) ? ['v', 'c', 'x', 'p'] : ['v', 'c', 'x'];
  const df = mv ? r2((mv._k?.gc || 0) - mo) : 0;
  return `<div style="padding:8px 0;border-bottom:1px solid var(--ln)"><div class="row sp" style="align-items:flex-start;gap:8px"><span style="min-width:0"><b>${PT_W[p.w?.t]?.[0] || ''} ${esc(p.d)}</b><br><span class="xs sl">${withSub ? esc(p.s) + ' · ' : ''}${esc(ptCuando(p))}${mv ? ` · pagaste ${esc(fmt(mv._k?.gc))} el ${esc(dshort(mv.f))}${Math.abs(df) >= 1 ? ` (${df > 0 ? '+' : '−'}${esc(fmt0(Math.abs(df)))})` : ''}` : ''}</span></span><b class="num"${!ptCuenta(p, ym) ? ' style="text-decoration:line-through;opacity:.6"' : ''}>${esc(fmt(mo))}</b></div>
  <div class="row" style="gap:4px;margin-top:6px;flex-wrap:wrap">${keys.map(k => `<button type="button" class="chip" data-pte="${p.id}|${ym}|${k}" aria-pressed="${e === k}">${PREV_E[k][0]} ${PREV_E[k][1]}</button>`).join('')}<button type="button" class="chip" data-pted="${p.id}" aria-label="Editar ${esc(p.d)}">✏️</button></div></div>`; }
function ptWire(d, ym, sub, back) {
  d.querySelectorAll('[data-pte]').forEach(b => b.onclick = () => { const [id, y2, k] = b.dataset.pte.split('|'), p = PART().find(z => z.id === id); if (!p) return; conImpacto(() => { (p.est ??= {})[y2] = k; if (k !== 'p' && p.mv) delete p.mv[y2]; if (k === (p.e0 || 'c')) delete p.est[y2]; }, 'Listo'); back(); });
  d.querySelectorAll('[data-pted]').forEach(b => b.onclick = () => ptEdit(b.dataset.pted, ym, sub, back)); }
// todas las partidas de un mes (desde «Este mes» y desde Hoy)
function ptDlg(ym) { const L = ptMes(ym), mo = +ym.slice(5), back = () => ptDlg(ym), tot = r2(L.reduce((a, p) => a + (ptCuenta(p, ym) ? ptMonto(p, ym) : 0), 0)), pend = r2(L.filter(p => ptPend(p, ym)).reduce((a, p) => a + ptMonto(p, ym), 0));
  dialog(`<h3>🧮 Tus partidas · ${esc(cap(MESL[mo - 1]))} ${ym.slice(0, 4)}</h3>
  <p class="xs sl" style="margin:0 0 6px">Lo que sabes que vas a gastar. ✅ confirmado cuenta en tu presupuesto (🛡️ base) · ❔ iniciativa solo cuenta en 🚀 Con iniciativas · ❌ este mes no se libera · ✔️ pagado se marca solo al anotar el gasto. ¿Un gasto que seguro pasa pero no sabes cuánto? Ponlo ✅ con un monto de colchón.</p>
  ${L.length ? L.map(p => ptRow(p, ym, true, back)).join('') + `<p class="xs" style="margin:8px 0 0">Suman <b>${esc(fmt0(tot))}</b> en tu presupuesto${pend ? ` · por pagar <b>${esc(fmt0(pend))}</b>` : ''}</p>` : '<p class="sm sl">Aún no tienes partidas este mes.</p>'}
  <div class="row" style="margin-top:10px"><button class="pri" id="pt-add">➕ Añadir partida</button><button data-close>Cerrar</button></div>`, d => { $('pt-add').onclick = () => ptEdit(null, ym, '', back); ptWire(d, ym, '', back); }); }
const prevDlg = ym => ptDlg(ym);
function ptEdit(id, ym, sub, back) {
  const p = id ? PART().find(z => z.id === id) : null, SB = C().subs.filter(z => z.t === 'Gasto'), cats = [...new Set(SB.map(z => z.c))], s0 = p?.s || sub || '', w = p?.w || { t: 'm', from: ym }, y = +ym.slice(0, 4);
  const ms0 = new Set(w.t === 'sel' ? w.ms : []);
  dialog(`<h3>${p ? '✏️ Editar partida' : '➕ Nueva partida'}</h3>
  <div><label for="pt-d">¿Qué es?</label><input id="pt-d" value="${esc(p?.d || '')}" placeholder="Ej. Philips Chi Joy · menú del trabajo · SOAT"></div>
  <div style="margin-top:8px"><label for="pt-s">Subcategoría</label><select id="pt-s"><option value="">Elige…</option>${cats.map(c => `<optgroup label="${esc(c)}">${SB.filter(z => z.c === c).map(z => `<option${z.s === s0 ? ' selected' : ''}>${esc(z.s)}</option>`).join('')}</optgroup>`).join('')}</select></div>
  <p class="sm" style="margin:12px 0 4px"><b>¿Cuándo pasa?</b></p>
  <div class="row" style="gap:4px;flex-wrap:wrap" id="pt-w">${Object.entries(PT_W).map(([k, [i, l]]) => `<button type="button" class="chip" data-ptw="${k}" aria-pressed="${w.t === k}">${i} ${l}</button>`).join('')}</div>
  <div id="pt-wx" style="margin-top:8px"></div>
  <div id="pt-mq" class="f2" style="margin-top:8px"><div><label for="pt-m">Monto (S/)</label><input id="pt-m" inputmode="decimal" value="${p && p.w.t !== 'rep' ? p.m : ''}"></div><div><label for="pt-q">Cantidad (veces en el mes)</label><input id="pt-q" inputmode="decimal" value="${p?.q || 1}"></div></div>
  <div id="pt-qdw" style="margin-top:6px"><label for="pt-qd">¿Por días de trabajo?</label><select id="pt-qd"><option value="">No · cantidad fija</option><option value="lv"${p?.qd === 'lv' ? ' selected' : ''}>Sí · × días lunes a viernes (Dodo los cuenta)</option><option value="ls"${p?.qd === 'ls' ? ' selected' : ''}>Sí · × días lunes a sábado</option></select></div>
  ${p && p.w.t !== 'rep' ? `<details style="margin-top:8px"><summary class="sm">📈 ¿Cambia de precio desde algún mes?</summary><div class="f2" style="margin-top:6px"><div><label for="pt-cf">Desde</label><input id="pt-cf" type="month" value=""></div><div><label for="pt-cm">Nuevo monto (S/)</label><input id="pt-cm" inputmode="decimal"></div></div>${p.chg?.length ? `<p class="xs sl">Ya tiene: ${p.chg.map(c => esc(mc(c.from) + ' → ' + fmt(c.m))).join(' · ')} <button type="button" class="ghost xs" id="pt-cx">Quitar cambios</button></p>` : ''}</details>` : ''}
  <div style="margin-top:8px"><label for="pt-e0">¿Qué tan seguro?</label><select id="pt-e0"><option value="c"${(p?.e0 || 'c') === 'c' ? ' selected' : ''}>✅ Seguro · confirmado</option><option value="v"${p?.e0 === 'v' ? ' selected' : ''}>❔ Iniciativa · puede ser (solo en 🚀 Con iniciativas)</option></select></div>
  <label class="sm" style="display:flex;gap:8px;align-items:center;margin-top:8px"><input type="checkbox" id="pt-dev" style="width:20px;min-height:20px"${p?.dev ? ' checked' : ''}> Lo pago yo, pero me lo devuelven (no cuenta en mi presupuesto)</label>
  <label class="sm" id="pt-fijw" style="display:flex;gap:8px;align-items:center;margin-top:6px"><input type="checkbox" id="pt-fij" style="width:20px;min-height:20px"${p?.fij ? ' checked' : ''}> Recordármelo en 📌 Fijos del mes</label>
  <p id="pt-prev" class="sm" aria-live="polite" style="margin:10px 0 0;padding:8px 10px;border-radius:10px;background:var(--cd)"></p>
  <div class="row" style="margin-top:12px"><button class="pri" id="pt-ok">Guardar</button>${p ? '<button id="pt-del">Borrar</button>' : ''}<button id="pt-no">Volver</button></div>`, () => {
    let t = w.t; const ms = ms0;
    const wx = () => { const fr = `<div><label for="pt-from">Desde</label><input id="pt-from" type="month" value="${esc(w.from || ym)}"></div>`, to = (req) => `<div><label for="pt-to">${req ? 'Hasta' : 'Hasta (opcional)'}</label><input id="pt-to" type="month" value="${esc(w.to || '')}"></div>`;
      $('pt-wx').innerHTML = t === 'm' ? `<div class="f2">${fr}${to(false)}</div>` : t === 'r' ? `<div class="f2">${fr}${to(true)}</div>`
        : t === 'n' ? `<div class="f2"><div><label for="pt-n">Cada</label><select id="pt-n">${[2, 3, 4, 6].map(n => `<option value="${n}"${(w.n || 3) === n ? ' selected' : ''}>${n} meses</option>`).join('')}</select></div>${fr}</div>`
        : t === 'sel' ? `<p class="xs sl" style="margin:0 0 4px">Toca los meses de ${y} en que pasa:</p><div class="row" style="gap:4px;flex-wrap:wrap">${MES.map((m, i) => { const k = `${y}-${pad(i + 1)}`; return `<button type="button" class="chip" data-ptm="${k}" aria-pressed="${ms.has(k)}" style="min-width:44px">${m}</button>`; }).join('')}</div>`
        : t === 'u' ? `<div class="f2"><div><label for="pt-ym">Mes</label><input id="pt-ym" type="month" value="${esc(w.ym || ym)}"></div><label class="sm" style="display:flex;gap:6px;align-items:center;margin-top:22px"><input type="checkbox" id="pt-an" style="width:20px;min-height:20px"${w.anual ? ' checked' : ''}> Todos los años</label></div>`
        : `<div><label for="pt-tot">Total que pagarás (S/)</label><input id="pt-tot" inputmode="decimal" value="${p?.tot || ''}"></div><div class="f2" style="margin-top:6px">${fr}<div><label for="pt-to">Mes en que lo pagas</label><input id="pt-to" type="month" value="${esc(w.to || '')}"></div></div><p class="xs sl" style="margin:6px 0 0">Cada mes se aparta una parte. Funciona mejor si esta subcategoría es 🧺 Sobre: lo que juntas cubre el pago grande.</p>`;
      $('pt-mq').hidden = t === 'rep'; $('pt-qdw').hidden = t === 'rep'; $('pt-fijw').hidden = !(t === 'm' || t === 'r');
      $('pt-wx').querySelectorAll('[data-ptm]').forEach(b => b.onclick = () => { const k = b.dataset.ptm; ms.has(k) ? ms.delete(k) : ms.add(k); b.setAttribute('aria-pressed', ms.has(k)); pv(); });
      $('pt-wx').querySelectorAll('input,select').forEach(i => i.addEventListener('input', pv)); pv(); };
    const read = () => { const W = { t }; if (['m', 'r', 'n', 'rep'].includes(t)) { W.from = $('pt-from').value; const to = $('pt-to')?.value; if (to) W.to = to; } if (t === 'n') W.n = +$('pt-n').value; if (t === 'sel') W.ms = [...ms].sort(); if (t === 'u') { W.ym = $('pt-ym').value; if ($('pt-an').checked) W.anual = true; }
      const o = { s: $('pt-s').value, d: $('pt-d').value.trim(), w: W, m: r2(num($('pt-m').value) || 0), q: num($('pt-q').value) || 1, qd: $('pt-qd').value, e0: $('pt-e0').value, dev: $('pt-dev').checked, fij: $('pt-fij').checked && (t === 'm' || t === 'r') };
      if (t === 'rep') { o.tot = r2(num($('pt-tot').value) || 0); o.q = 1; o.qd = ''; } if (p?.chg) o.chg = p.chg; return o; };
    const pv = () => { const o = read(), yy = (o.w.from || o.w.ym || ym).slice(0, 4), fake = { ...o, est: {} }; let tA = 0, n = 0; for (let i = 1; i <= 12; i++) { const v = ptMonto(fake, `${yy}-${pad(i)}`); if (v) { tA += v; n++; } }
      $('pt-prev').innerHTML = n ? `En ${yy}: <b>${esc(fmt(tA))}</b> en ${n} ${n === 1 ? 'mes' : 'meses'}${ptActive(fake, ym) ? ` · en ${esc(MESL[+ym.slice(5) - 1])}: <b>${esc(fmt(ptMonto(fake, ym)))}</b>` : ''}${o.dev ? ' · ↩️ no cuenta en tu presupuesto' : ''}` : 'Completa el monto y los meses para ver cuánto suma.'; };
    $('pt-w').querySelectorAll('[data-ptw]').forEach(b => b.onclick = () => { t = b.dataset.ptw; $('pt-w').querySelectorAll('[data-ptw]').forEach(x => x.setAttribute('aria-pressed', x === b)); wx(); });
    ['pt-m', 'pt-q', 'pt-qd', 'pt-dev'].forEach(i => $(i).addEventListener('input', pv)); $('pt-dev').addEventListener('change', pv);
    if ($('pt-cx')) $('pt-cx').onclick = () => { delete p.chg; changed(true); toast('Cambios de precio quitados'); ptEdit(id, ym, sub, back); };
    $('pt-no').onclick = back; wx();
    $('pt-ok').onclick = () => { const o = read();
      if (!o.d) return toast('Escribe qué es'); if (!o.s) return toast('Elige la subcategoría');
      if (t === 'rep' ? !(o.tot > 0) : !(o.m > 0)) return toast(t === 'rep' ? 'Escribe el total' : 'Escribe el monto');
      if (['m', 'r', 'n', 'rep'].includes(t) && !/^\d{4}-\d{2}$/.test(o.w.from || '')) return toast('Elige desde qué mes');
      if ((t === 'r' || t === 'rep') && !(o.w.to >= o.w.from)) return toast('Elige hasta qué mes (después de «desde»)');
      if (t === 'm' && o.w.to && o.w.to < o.w.from) return toast('«Hasta» va después de «desde»');
      if (t === 'sel' && !o.w.ms.length) return toast('Toca al menos un mes'); if (t === 'u' && !/^\d{4}-\d{2}$/.test(o.w.ym || '')) return toast('Elige el mes');
      const cf = $('pt-cf')?.value, cm = num($('pt-cm')?.value); if (cf && cm > 0) { o.chg = [...(p?.chg || []).filter(c => c.from !== cf), { from: cf, m: r2(cm) }]; }
      const fin = () => { conImpacto(() => { const isNew = !p, x = p || { id: uid(), est: {}, mv: {} }; Object.assign(x, o); if (!x.qd) delete x.qd; if (!x.dev) delete x.dev; if (!x.fij) delete x.fij; if (isNew) PART().push(x);
        if (x.fij && !FIJ().some(f => f.pt === x.id)) FIJ().push({ id: uid(), d: x.d, m: x.m, c: S.D.meta?.lastCta || cuentasAct()[0], sm: x.s, pt: x.id }); }); back(); };
      // ¿ya estaba dentro de tu monto directo? (ej. los 8.50 de Philips ya eran parte de tus 21)
      const yy = +(o.w.from || o.w.ym || [...(o.w.ms || [])][0] || ym).slice(0, 4), dir = []; if (!p && !o.dev) for (let i = 1; i <= 12; i++) { const k = `${yy}-${pad(i)}`, v = ptMonto({ ...o, est: {} }, k), dd = presDir(o.s, k); if (v && dd > 0) dir.push([k, v, dd]); }
      if (!dir.length || o.e0 === 'v') return fin(); // una iniciativa ❔ siempre es extra: no sale de tu base
      dialog(`<h3>¿Ya estaba en tu presupuesto?</h3><p class="sm">En <b>${esc(o.s)}</b> ya tenías un monto directo (por ej. ${esc(fmt(dir[0][2]))} en ${esc(MESL[+dir[0][0].slice(5) - 1])}). ¿«${esc(o.d)}» es <b>parte</b> de ese monto, o es <b>algo extra</b>?</p>
      <div class="grid" style="gap:6px"><button class="pri" id="pt-dentro" style="min-height:48px">Es parte · bajo el monto directo<br><span class="xs" style="opacity:.8">tu presupuesto queda igual, pero detallado</span></button><button id="pt-extra" style="min-height:48px">Es extra · se suma<br><span class="xs sl">tu presupuesto sube</span></button></div>`, () => {
        $('pt-extra').onclick = fin;
        $('pt-dentro').onclick = () => { const pp = (C().pres ??= {})[o.s] ??= { b: S.P.subs.get(o.s)?.p || 0, m: {} }; pp.m ??= {}; for (const [k, v, dd] of dir) pp.m[ymKey(k)] = r2(Math.max(0, dd - v)); fin(); }; }); };
    if (p) $('pt-del').onclick = () => { const i = PART().indexOf(p); PART().splice(i, 1); const fi = FIJ().findIndex(f => f.pt === p.id), fx = fi >= 0 ? FIJ().splice(fi, 1)[0] : null; changed(true); back(); toast('Partida borrada', () => { PART().splice(i, 0, p); if (fx) FIJ().push(fx); changed(true); }); };
  });
}
// Al anotar un gasto: ¿es una de tus partidas? (las que se pagan de una vez; mismo mes o el anterior)
function ptMatch(p, ym, mvId) { (p.est ??= {})[ym] = 'p'; (p.mv ??= {})[ym] = mvId; }
function sugPrev(id) {
  const m = S.D.movs.find(x => x.id === id), k = m?._k; if (!k || !(k.gc > 0)) return;
  const L = []; for (const ym of [k.ym, ymPrev(k.ym)]) for (const p of ptMes(ym)) if (ptPend(p, ym) && (p.s === k.sub || prevSim(p.d, `${m.d} ${m.det || ''}`)) && !L.some(z => z.p === p)) L.push({ p, ym });
  if (!L.length) return;
  L.sort((a, b) => (b.p.s === k.sub) - (a.p.s === k.sub) || (b.ym === k.ym) - (a.ym === k.ym) || Math.abs(ptMonto(a.p, a.ym) - k.gc) - Math.abs(ptMonto(b.p, b.ym) - k.gc));
  dialog(`<h3>🧮 ¿Es una de tus partidas?</h3><p class="sm">Anotaste <b>${esc(m.d)}</b> · ${esc(fmt(k.gc))}.</p>
  <div class="grid" style="gap:6px">${L.slice(0, 4).map(({ p, ym }, i) => `<button type="button" data-pvmatch="${i}" style="text-align:left;min-height:48px">✔️ Sí: <b>${esc(p.d)}</b> · ${esc(fmt(ptMonto(p, ym)))}<br><span class="xs sl">${PREV_E[ptEst(p, ym)][0]} ${esc(p.s)} · ${esc(cap(MESL[+ym.slice(5) - 1]))}</span></button>`).join('')}</div>
  <div class="row" style="margin-top:10px"><button data-close>No, es otro gasto</button></div>`, d => d.querySelectorAll('[data-pvmatch]').forEach(b => b.onclick = () => {
    const { p, ym } = L[+b.dataset.pvmatch]; ptMatch(p, ym, m.id); d.close(); changed(true);
    const df = r2(k.gc - ptMonto(p, ym)); toast(`✔️ «${p.d}» pagado${Math.abs(df) >= 1 ? ` · ${df > 0 ? 'costó ' + fmt0(df) + ' más' : 'gastaste ' + fmt0(-df) + ' menos'} de lo previsto` : ''}`); }));
}
// botoncitos en el formulario: ¿de qué partida es este gasto?
function ptFormChips(sub, f) { const w = $('f-ptw'); if (!w) return; const ym = (f || today()).slice(0, 7), L = sub ? ptMes(ym, sub).filter(p => ptPend(p, ym)) : [];
  if (sub && S.fpt && !L.some(p => p.id === S.fpt)) S.fpt = null;
  w.hidden = !L.length; w.innerHTML = L.length ? `<span class="xs sl" style="width:100%">🧮 ¿Es una de tus partidas? (opcional)</span>${L.map(p => `<button type="button" class="chip" data-fpt="${p.id}" aria-pressed="${S.fpt === p.id}">${esc(p.d)} · ${esc(fmt(ptMonto(p, ym)))}</button>`).join('')}` : '';
  w.querySelectorAll('[data-fpt]').forEach(b => b.onclick = () => { const id = b.dataset.fpt, p = PART().find(z => z.id === id); S.fpt = S.fpt === id ? null : id;
    if (S.fpt && p) { if (!$('f-monto').value) $('f-monto').value = ptMonto(p, ym); if (!$('f-desc').value) $('f-desc').value = p.d; }
    w.querySelectorAll('[data-fpt]').forEach(x => x.setAttribute('aria-pressed', x.dataset.fpt === S.fpt)); if (S.fpt) formPreview(); }); }
function prevHoy() {
  const ym = today().slice(0, 7), t = new Date(), dim = new Date(t.getFullYear(), t.getMonth() + 1, 0).getDate(), out = [];
  const card = (ym2, tit) => { const L = ptMes(ym2).filter(p => ptPend(p, ym2) && !p.fij); if (!L.length) return; const s = r2(L.reduce((a, p) => a + ptMonto(p, ym2), 0));
    out.push(`<button class="storycard" data-prevgo="${ym2}"><span style="font-size:28px">🧮</span><span>${tit}: <b>${esc(fmt0(s))}</b><br><span style="font-size:12px;opacity:.8">${L.slice(0, 3).map(p => PREV_E[ptEst(p, ym2)][0] + ' ' + esc(p.d)).join(' · ')}${L.length > 3 ? ` y ${L.length - 3} más` : ''}</span></span><span>▶</span></button>`); };
  card(ym, `Por pagar de tus partidas de ${MESL[t.getMonth()]}`);
  if (t.getDate() >= dim - 6) card(ymNext(ym), `Lo que viene en ${MESL[(t.getMonth() + 1) % 12]}`);
  return out;
}
function prevCardMes(ym) {
  const L = ptMes(ym), mo = +ym.slice(5);
  return `<div class="card" style="margin-top:12px"><div class="row sp"><h3 style="margin:0">🧮 Tus partidas de ${esc(MESL[mo - 1])}</h3><button type="button" class="ghost xs" data-prevgo="${ym}" style="min-height:34px">${L.length ? 'Ver / editar' : '➕ Añadir'}</button></div>
  ${L.length ? `<div style="margin-top:6px">${L.map(p => { const e = ptEst(p, ym), mo2 = ptMonto(p, ym), mv = e === 'p' && p.mv?.[ym] && S.D.movs.find(m => m.id === p.mv[ym]); return `<div class="row sp sm" style="padding:4px 0;${!ptCuenta(p, ym) ? 'opacity:.55;' : ''}"><span>${ptUnico(p) ? PREV_E[e][0] : e === 'x' ? '❌' : '≈'} ${esc(p.d)} <span class="xs sl">${esc(p.s)}</span></span><span class="num">${esc(fmt(mo2))}${mv ? ` → <b>${esc(fmt(mv._k?.gc))}</b>` : ''}</span></div>`; }).join('')}</div><p class="xs sl" style="margin:6px 0 0">≈ = estimado que se va gastando de a pocos (menú, mercado…): se compara con el total de su subcategoría.</p>`
  : `<p class="xs sl" style="margin:6px 0 0">Arma tu presupuesto con detalle: toca un monto en <b>📋 Tabla del año</b> y añade tus partidas (Philips 8.50 cada mes, regalo de papá en marzo…).</p>`}</div>`;
}
const pvNorm = s => String(s || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
function prevSim(a, b) { const A = new Set(pvNorm(a).split(/[^a-z0-9ñ]+/).filter(w => w.length > 3)); return pvNorm(b).split(/[^a-z0-9ñ]+/).some(w => w.length > 3 && A.has(w)); }
function ymPrev(ym) { const [y, mo] = ym.split('-').map(Number); return mo === 1 ? `${y - 1}-12` : `${y}-${pad(mo - 1)}`; }
function ymNext(ym) { const [y, mo] = ym.split('-').map(Number); return mo === 12 ? `${y + 1}-01` : `${y}-${pad(mo + 1)}`; }

function presCell(sub, y, i) {
  const ym = `${y}-${pad(i)}`, k = `${y}${pad(i)}`, nota = (C().presNota ??= {}), L = ptMes(ym, sub), dir = presDir(sub, ym), ps = ptSub(sub, ym), ref = ptRef(sub, y), back = () => presCell(sub, y, i);
  dialog(`<h3>${esc(sub)} · ${esc(cap(MESL[i - 1]))} ${y}</h3>
  <p class="xs sl" style="margin:0 0 8px">Tu presupuesto = 📝 monto directo (lo que aún no detallas) + 🧮 tus partidas.</p>
  <div><label for="pc-m">📝 Monto directo (S/)</label><input id="pc-m" inputmode="decimal" value="${dir}"></div>
  <div style="margin-top:8px"><label for="pc-l">📝 ¿Qué es ese monto? (nombre)</label><input id="pc-l" maxlength="40" value="${esc(C().presLbl?.[sub] || '')}" placeholder="Ej. colchón, por definir, otras apps"></div>
  ${i < 12 ? `<label style="display:flex;gap:8px;align-items:center;margin:8px 0" class="sm"><input type="checkbox" id="pc-next" style="width:20px;min-height:20px"> Aplicar este monto directo también de ${esc(MESL[i])} a diciembre</label>` : ''}
  <div style="margin-top:10px"><b class="sm">🧮 Partidas de ${esc(MESL[i - 1])}</b>${L.length ? L.map(p => ptRow(p, ym, false, back)).join('') : '<p class="xs sl" style="margin:4px 0">Ninguna todavía.</p>'}<button type="button" class="ghost" id="pc-padd" style="margin-top:6px;min-height:40px">➕ Añadir partida</button></div>
  <div style="margin-top:10px;padding:8px 10px;border-radius:10px;background:var(--cd)" class="sm" id="pc-tot"></div>
  <div style="margin-top:10px"><label for="pc-g">Tipo de gasto (todo el año)</label><select id="pc-g">${[['Fijos', '📌 Fijo'], ['Variables', '🛒 Variable'], ['Gustos', '🎈 Gusto']].map(([g, l]) => `<option value="${g}"${(grupo(sub) || 'Variables') === g ? ' selected' : ''}>${l}</option>`).join('')}</select></div>
  <div style="margin-top:10px"><label for="pc-n">💬 Comentario (opcional)</label><textarea id="pc-n" rows="2" placeholder="Ej. sube por el cumple de mi mamá">${esc(nota[sub]?.[k] || '')}</textarea></div>
  <div class="row" style="margin-top:10px"><button class="pri" id="pc-ok">Guardar</button><button data-close>Cancelar</button></div>`, d => {
    const tot = () => { const v = num($('pc-m').value) || 0; $('pc-tot').innerHTML = `Presupuesto de ${esc(MESL[i - 1])}: <b>${esc(fmt(v + ps))}</b>${ps ? ` <span class="xs sl">(📝 ${esc(fmt(v))} + 🧮 ${esc(fmt(ps))})</span>` : ''}${ref ? `<br><span class="xs sl">🫧 De referencia: en ${y - 1}, un mes normal aquí gastaste ${esc(fmt0(ref.md))}${ref.n < 12 ? ` (en ${ref.n} ${ref.n === 1 ? 'mes' : 'meses'} con gasto)` : ''}.</span>` : ''}`; };
    $('pc-m').addEventListener('input', tot); tot();
    const keep = fn => () => { const v = num($('pc-m').value); if (v >= 0 && r2(v) !== r2(dir)) saveDir(v); fn(); }; // no pierdas lo que escribiste al ir a una partida
    const saveDir = (v, nx = $('pc-next')?.checked) => { const p = (C().pres ??= {})[sub] ??= { b: S.P.subs.get(sub)?.p || 0, m: {} }; p.m ??= {}; p.m[k] = r2(v); if (nx) for (let j = i + 1; j <= 12; j++) p.m[`${y}${pad(j)}`] = r2(v); };
    $('pc-padd').onclick = keep(() => ptEdit(null, ym, sub, back));
    ptWire(d, ym, sub, back);
    $('pc-ok').onclick = () => { const v = num($('pc-m').value); if (!(v >= 0)) return toast('Escribe un monto (0 si todo está en partidas)'); { const g = $('pc-g')?.value; if (g && g !== (grupo(sub) || 'Variables')) (C().grupos ??= {})[sub] = g; const l = $('pc-l')?.value.trim(); if (l) (C().presLbl ??= {})[sub] = l; else if (C().presLbl) delete C().presLbl[sub]; } const nx = $('pc-next')?.checked, n = $('pc-n').value.trim();
      d.close(); conImpacto(() => { saveDir(v, nx); if (n) (nota[sub] ??= {})[k] = n; else if (nota[sub]) delete nota[sub][k]; }); };
  });
}


function aPresMes() {
  const ym = `${S.ay}-${pad(S.am)}`, cats = presCats(ym), G = cats.reduce((s, c) => s + c.g, 0), P = cats.reduce((s, c) => s + c.p, 0);
  const isNow = ym === today().slice(0, 7), [y, mo] = ym.split('-').map(Number), dim = new Date(y, mo, 0).getDate(), passed = isNow ? new Date().getDate() / dim : 1;
  const grp = { Fijos: 0, Variables: 0, Gustos: 0, 'Sin clasificar': 0 }, pgr = { Fijos: 0, Variables: 0, Gustos: 0, 'Sin clasificar': 0 }; for (const c of cats) for (const s of c.subs) { const k = s.grp || 'Variables'; grp[k] = (grp[k] || 0) + s.g; pgr[k] = (pgr[k] || 0) + s.p; }
  const SS = cats.flatMap(c => c.subs.map(x => ({ ...x, c: c.c }))), ok = SS.filter(x => x.lim - x.g > 0.5).sort((a, b) => (b.lim - b.g) - (a.lim - a.g)), over = SS.filter(x => x.g - x.lim > 0.5).sort((a, b) => (b.g - b.lim) - (a.g - a.lim));
  const chip = (x, v, cl) => `<span class="chip ${cl}">${SUBICO[x.s] ? SUBICO[x.s] + ' ' : ''}${esc(x.s)} · ${esc(fmt0(v))}</span>`, more = (L, n) => L.length > n ? `<span class="chip">y ${L.length - n} más</span>` : '';
  // Los sobres van aparte (tienen su propia plata guardada): el «¿cuánto más puedo gastar?» mira lo que NO es sobre.
  // Usar lo juntado en un sobre no es pasarse; pasarse en lo demás sí (y eso lo cubren tus sobres).
  const noS = SS.filter(x => !x.sob), Pn = r2(noS.reduce((t, x) => t + x.p, 0)), Gn = r2(noS.reduce((t, x) => t + x.g, 0)), sobOver = r2(SS.filter(x => x.sob).reduce((t, x) => t + (x.sob.over || 0), 0)), hayS = SS.some(x => x.sob);
  const prevRes = ym >= today().slice(0, 7) ? r2(noS.filter(x => x.grp !== 'Fijos').reduce((t, x) => t + Math.min(ptMes(ym, x.s).filter(p => ptPend(p, ym) && !p.fij).reduce((a, p) => a + ptMonto(p, ym), 0), Math.max(0, x.p - x.g)), 0)) : 0; // tus partidas por pagar (de una sola vez) quedan apartadas
  const cur = ym >= today().slice(0, 7), fij = noS.filter(x => x.grp === 'Fijos' && x.p - x.g > 0.5).sort((a, b) => (b.p - b.g) - (a.p - a.g)), fijPend = r2(fij.reduce((t, x) => t + x.p - x.g, 0)), pasado = r2(Gn - Pn + sobOver), libre = r2(Pn - Gn - (cur ? fijPend + prevRes : 0)), okV = ok.filter(x => x.grp !== 'Fijos' && !x.sob);
  const fijTxt = fij.length ? `<p class="xs" style="margin:8px 0 0">📌 <b>Aún por pagar de tus fijos (${esc(fmt0(fijPend))}):</b> ${fij.slice(0, 6).map(x => esc(x.s) + ' ' + esc(fmt0(x.p - x.g))).join(' · ')}${fij.length > 6 ? ` y ${fij.length - 6} más` : ''}</p>` : '';
  const libreCard = !cur ? '' : pasado > 0.5 ? `<div class="card" style="margin-top:12px;background:color-mix(in srgb,var(--r) 14%,var(--cd))"><b>🔴 Ya usaste todo tu presupuesto de ${esc(MESL[mo - 1])}</b><p class="sm" style="margin:6px 0 0">Te pasaste <b class="num">${esc(fmt0(pasado))}</b> en total, y eso ya descuenta lo que no gastaste en otras categorías.${(() => { const cb = r2(SS.reduce((t, x) => t + (x.sob?.cub || 0), 0)); return cb > 0.5 ? ` Tus 🧺 sobres cubrieron ${esc(fmt0(cb))} de eso (bajaron en esa cantidad).` : ''; })()} Desde aquí, <b>solo lo indispensable</b>.</p>${fij.length ? fijTxt + `<p class="xs sl" style="margin:4px 0 0">Ojo: al pagarlos, el exceso subirá a unos ${esc(fmt0(pasado + fijPend))}.</p>` : ''}</div>`
    : libre <= 0.5 ? `<div class="card" style="margin-top:12px;background:color-mix(in srgb,var(--y) 22%,var(--cd))"><b>🟡 Ya no te queda para gastar este mes</b><p class="sm" style="margin:6px 0 0">Lo que falta de tu presupuesto (${esc(fmt0(Pn - Gn))}) es para ${prevRes ? 'tus fijos y tus partidas por pagar' : 'tus fijos que aún no pagas'}.</p>${fijTxt}</div>`
    : `<div class="card" style="margin-top:12px;background:color-mix(in srgb,var(--g) 14%,var(--cd))"><span class="sm">Este mes aún puedes gastar</span><br><b class="num" style="font-size:28px">${esc(fmt0(libre))}</b><p class="xs sl" style="margin:4px 0 0">Presupuesto ${esc(fmt0(Pn))} − gastado ${esc(fmt0(Gn))}${fijPend ? ` − fijos por pagar ${esc(fmt0(fijPend))}` : ''}${prevRes ? ` − partidas por pagar ${esc(fmt0(prevRes))}` : ''}${hayS ? ' · sin contar tus 🧺 sobres, que tienen su plata aparte' : ''}</p>${fijTxt}</div>`;
  $('a-tit').textContent = pasado <= 0.5 ? `${cap(MESL[mo - 1])}: vas dentro de tu presupuesto` : `${cap(MESL[mo - 1])}: te pasaste del presupuesto`;
  const ic = { Fijos: '📌', Variables: '🛒', Gustos: '🎈', 'Sin clasificar': '❓' };
  return `<div class="card"><div class="row sp"><b>Gastaste ${esc(fmt0(Gn))} de ${esc(fmt0(Pn))}</b><span class="${pasado > 0.5 ? 'neg' : 'pos'}">${pasado > 0.5 ? 'te pasaste ' + esc(fmt0(pasado)) : (cur ? 'sin usar ' : 'te sobró ') + esc(fmt0(-pasado))}</span></div><div class="bar" style="height:14px;margin-top:8px;position:relative"><i style="width:${Math.min(100, Gn / (Pn || 1) * 100)}%;background:${Gn / (Pn || 1) > passed + 0.05 ? 'var(--r)' : 'var(--g)'}"></i></div><p class="xs sl" style="margin:6px 0 0">Usaste ${pct(Gn / (Pn || 1))} · ${isNow ? 'pasó el ' + pct(passed) + ' del mes' : 'mes completo'}${hayS ? ' · tus 🧺 sobres van aparte, más abajo' : ''}</p></div>
  ${libreCard}${prevCardMes(ym)}
  <div class="card" style="margin-top:12px"><h3 style="margin:0 0 4px">📌 Fijos · 🛒 Variables · 🎈 Gustos</h3><p class="xs sl" style="margin:0 0 8px">Lo que planeaste vs. lo que va. La barra gris es tu presupuesto; la de color, lo gastado.</p>
  <div style="display:grid;grid-template-columns:auto 1fr 1fr;gap:4px 10px;align-items:center" class="sm"><span></span><b class="xs sl" style="text-align:right">Planeaste</b><b class="xs sl" style="text-align:right">Llevas</b>
  ${Object.keys(grp).filter((k, i) => grp[k] || pgr[k] || i < 3).map(k => { const v = grp[k], pp = pgr[k], sp = pp / (P || 1), sg = v / (G || 1), over = pp ? v > pp + 0.5 : v > 0.5;
    return `<span>${ic[k]} <b>${esc(k)}</b></span><span class="num" style="text-align:right">${esc(fmt0(pp))} <span class="xs sl">${pct(sp)}</span></span><span class="num ${over ? 'neg' : ''}" style="text-align:right">${esc(fmt0(v))} <span class="xs sl">${pct(sg)}</span></span>
    <div style="grid-column:1/-1;position:relative;height:8px;border-radius:6px;background:var(--ln);margin-bottom:6px"><i style="position:absolute;left:0;top:0;bottom:0;width:${Math.min(100, (pp ? v / pp : (v ? 1 : 0)) * 100)}%;border-radius:6px;background:${over ? 'var(--r)' : 'var(--g)'}"></i></div>`; }).join('')}</div>
  <p class="xs sl" style="margin:4px 0 0">El % de «Planeaste» es cómo repartiste tu presupuesto (${esc(fmt0(P))}); el de «Llevas» es cómo se reparte lo que ya gastaste (${esc(fmt0(G))}). Si una barra se pone roja, en ese grupo ya pasaste lo planeado.</p></div>
  ${over.length ? `<p class="sm" style="margin:14px 0 6px"><b>Te pasaste en:</b></p><div class="chips">${over.slice(0, 10).map(x => chip(x, x.g - x.lim, 'no')).join('')}${more(over, 10)}</div>` : ''}
  ${okV.length ? (pasado > 0.5 ? `<p class="sm" style="margin:14px 0 6px"><b>Sin gastar</b> <span class="xs sl">· ya no cuenta: cubrió lo que te pasaste</span></p><div class="chips">${okV.slice(0, 10).map(x => chip(x, x.lim - x.g, 'mut')).join('')}${more(okV, 10)}</div>`
    : !cur ? `<p class="sm" style="margin:14px 0 6px"><b>Te sobró en:</b></p><div class="chips">${okV.slice(0, 10).map(x => chip(x, x.lim - x.g, 'ok')).join('')}${more(okV, 10)}</div>`
    : libre <= 0.5 ? `<p class="sm" style="margin:14px 0 6px"><b>Aún sin llegar al tope</b> <span class="xs sl">· pero ya no te queda: lo que falta es para tus fijos</span></p><div class="chips">${okV.slice(0, 10).map(x => chip(x, x.lim - x.g, 'mut')).join('')}${more(okV, 10)}</div>`
    : `<p class="sm" style="margin:14px 0 6px"><b>Aún no llegas a tu tope en:</b> <span class="xs sl">· pero en total solo te quedan ${esc(fmt0(libre))}</span></p><div class="chips">${okV.slice(0, 10).map(x => chip(x, x.lim - x.g, 'ok')).join('')}${more(okV, 10)}</div>`) : ''}
  ${okV.length || over.length ? `<p class="xs sl" style="margin:8px 0 0">Va por subcategoría. La plata es una sola: si te pasas en una, lo cubre lo que no gastaste en otras. Por eso lo que manda es el total de arriba.</p>` : ''}
  ${sobresCard(ym)}
  <h3 style="margin:18px 0 6px">Por categoría</h3><p class="xs sl" style="margin:0 0 6px">Toca una categoría para ver sus subcategorías. Con ✎ cambias el presupuesto.</p>
  ${cats.map(c => { const r = c.lim - c.g, s = c.lim ? (r >= 0 ? (pasado > 0.5 ? '⚪' : c.g / c.lim > passed + 0.1 ? '🟡' : '🟢') : '🔴') : (c.g ? '⚪ sin tope' : '⚪'); const d = c.prev ? c.g - c.prev : null;
    return `<div class="cat"><button type="button" class="catb" aria-expanded="false"><span>${s} ${(CATICO[c.c] || [''])[0]} ${esc(c.c)}</span><span class="num">${esc(fmt0(c.g))} <span class="sl xs">de ${esc(fmt0(c.lim))}${Math.abs(c.lim - c.p) > 0.5 ? ' 🧺' : ''}</span></span><div class="bar"><i style="width:${Math.min(100, c.g / (c.lim || c.g || 1) * 100)}%;background:${r < 0 ? 'var(--r)' : 'var(--ink)'}"></i></div><span class="xs ${r < 0 ? 'neg' : pasado > 0.5 ? 'sl' : 'pos'}" style="grid-column:1/-1;font-weight:600">${c.lim ? (r >= 0 ? (pasado > 0.5 ? 'Sin usar ' : 'Te sobra ') + esc(fmt0(r)) : 'Te pasaste ' + esc(fmt0(-r))) : ''}${d != null ? ` <span class="sl">· ${d > 0 ? '▲' : '▼'} ${esc(fmt0(Math.abs(d)))} vs mes anterior</span>` : ''}</span></button>
    <div class="subs" hidden>${c.subs.filter(s => s.g || s.p).map(s => `<div class="r"><span>${SUBICO[s.s] || ''} ${esc(s.s)} <span class="xs sl">· ${esc(s.grp)}</span></span><span class="row" style="gap:4px"><button class="ghost xs" data-pmov="${esc(s.s)}|${ym}" style="min-height:32px;padding:2px 8px">${esc(fmt0(s.g))}</button><button class="ghost xs" data-pedit="${esc(s.s)}" data-ym="${ym}" aria-label="Editar presupuesto" style="min-height:32px;padding:2px 8px">✎ ${esc(fmt0(s.p))}</button></span>${s.sob ? `<span class="xs ${s.g > s.lim ? 'neg' : 'pos'}" style="grid-column:1/-1">🧺 sobre: tenías ${esc(fmt0(s.lim))} (${esc(fmt0(s.sob.carry))} guardado + ${esc(fmt0(s.p))} del mes) · ${s.g > s.lim ? 'usaste ' + esc(fmt0(s.g - s.lim)) + ' de más' : 'quedan ' + esc(fmt0(s.lim - s.g))}</span>` : s.p ? `<span class="xs ${s.g > s.p ? 'neg' : pasado > 0.5 ? 'sl' : 'pos'}" style="grid-column:1/-1">${s.g > s.p ? 'te pasaste ' + esc(fmt0(s.g - s.p)) : (pasado > 0.5 ? 'sin usar ' : 'te quedan ') + esc(fmt0(s.p - s.g))}</span>` : ''}</div>`).join('')}</div></div>`; }).join('')}`;
}
function editPres(sub, ym) {
  const p = (C().pres ??= {})[sub] ??= { b: 0, m: {} };
  dialog(`<h3>Presupuesto · ${esc(sub)}</h3><div class="f2"><div><label for="pe-m">Solo ${esc(MESL[+ym.slice(5) - 1])} ${ym.slice(0, 4)}</label><input id="pe-m" inputmode="decimal" value="${presSub(sub, ym)}"></div><div><label for="pe-b">Base (meses sin monto propio)</label><input id="pe-b" inputmode="decimal" value="${p.b || 0}"></div></div>${p.nota ? `<p class="xs sl">Nota: ${esc(p.nota)}</p>` : ''}<label class="row" style="color:var(--ink)"><input type="checkbox" id="pe-next" style="width:22px;min-height:22px"> Aplicar también a los meses siguientes de este año</label><div class="row"><button class="pri" id="pe-ok">Guardar</button><button data-close>Cancelar</button></div>`, d => {
    $('pe-ok').onclick = () => { const v = num($('pe-m').value), b = num($('pe-b').value); if (isFinite(b)) p.b = b; if (isFinite(v)) { p.m[ymKey(ym)] = v; if ($('pe-next').checked) { const [y, mo] = ym.split('-').map(Number); for (let k = mo + 1; k <= 12; k++) p.m[`${y}${pad(k)}`] = v; } } d.close(); save(); renderA(); toast('Presupuesto guardado'); };
  });
}
function aRes() {
  const st = perStats(), meta = C().plan?.meta || 0.75;
  $('a-tit').textContent = st.p == null ? 'Resumen ' + perLabel() : `${perLabel()}: te quedaste con el ${pct(st.p)} de lo que entró`;
  let h = `<div class="kpis">${kbtn('ing', 'Entró', fmt(st.ing), `Sueldo ${esc(fmt0(st.ib.s))} · Mesada ${esc(fmt0(st.ib.m))} · Apoyos ${esc(fmt0(st.ib.a))} · Otros ${esc(fmt0(st.ib.o))}`)}${kbtn('gas', 'Gastaste', fmt(st.gas), `Necesidad ${esc(fmt0(st.nec))} · Deseo ${esc(fmt0(st.des))}`)}${kbtn('aho', 'Ahorro ' + perLabel(), fmt(st.ah), `${sem(st.p, meta)} ${pct(st.p)} · meta ${pct(meta)}`, true)}${kbtn('hor', 'Gasto hormiga', fmt(st.hor), 'compras chicas que suman')}</div>`;
  if (S.am) h += `<button class="storycard" style="margin-top:14px" data-story="m:${S.ay}-${pad(S.am)}"><span style="font-size:28px">🎬</span><span>Ver la historia de <b>${esc(MESL[S.am - 1])}</b></span><span>▶</span></button>`;
  if (!S.am) {
    const A = monthAgg(S.ay);
    h += `<div class="card" style="margin-top:14px"><h3>Semáforo mes a mes</h3><p class="xs sl" style="margin:4px 0 6px">🟢 meta ${pct(meta)} · 🟡 ahorraste algo · 🔴 gastaste más de lo que entró · toca un mes</p>${vbars(A.map((a, i) => ({ l: MES[i], v: [a.ing, a.gas] })), { id: 'rm' })}<div class="mm" style="margin-top:8px">${A.map((a, i) => { const pp = a.ing ? (a.ing - a.gas) / a.ing : (a.gas ? -1 : null); return a.ing || a.gas ? `<div class="r"><span style="display:flex;align-items:center;gap:6px">${miniRing(a.ing, a.gas)}${MES[i]}</span><span class="xs sl">entró ${esc(fmt0(a.ing))} · gastaste ${esc(fmt0(a.gas))}</span><span class="num" style="text-align:right">${esc(fmt0(a.ing - a.gas))}</span><span style="text-align:right">${sem(pp, meta)} ${a.ing ? pct(pp) : ''}</span></div>` : ''; }).join('')}</div></div>`;
    const act = A.map((a, i) => [i, a]).filter(([, a]) => a.gas > 0);
    if (act.length) { const hi = act.reduce((x, y) => y[1].gas > x[1].gas ? y : x), lo = act.reduce((x, y) => y[1].gas < x[1].gas ? y : x), red = act.filter(([, a]) => a.gas > a.ing).map(([i]) => cap(MESL[i]));
      const cats = catTotals(), top = cats[0], subs = {}; for (const m of S.D.movs) if (inPer(m) && m._k.gc) subs[m._k.sub] = (subs[m._k.sub] || 0) + m._k.gc; const ts = Object.entries(subs).sort((a, b) => b[1] - a[1])[0];
      h += `<div class="card" style="margin-top:14px"><h3>Lo que dice tu ${S.ay}</h3><ul class="ins sm" style="margin-top:8px"><li>Gastaste unos <b>${esc(fmt0(st.gas / act.length))}</b> al mes. Tu mes más caro fue <b>${cap(MESL[hi[0]])}</b> (${esc(fmt0(hi[1].gas))}) y el más tranquilo <b>${cap(MESL[lo[0]])}</b> (${esc(fmt0(lo[1].gas))}).</li>${red.length ? `<li>Gastaste más de lo que entró en: <b>${esc(red.join(', '))}</b>.</li>` : '<li>Ningún mes gastaste más de lo que entró.</li>'}${top ? `<li>Lo que más se llevó tu plata: <b>${esc(top[0])}</b> (${esc(fmt0(top[1]))}, ${pct(top[1] / st.gas)} del gasto).</li>` : ''}${ts ? `<li>La subcategoría más grande: <b>${esc(ts[0])}</b> (${esc(fmt0(ts[1]))}).</li>` : ''}<li>Gasto hormiga: <b>${esc(fmt0(st.hor))}</b> en el año.</li><li>${st.porDet ? `Quedan <b>${st.porDet}</b> movimientos «por detallar».` : 'Todo está clasificado.'}</li></ul></div>`; }
  }
  return h;
}
function aCat() {
  $('a-tit').textContent = 'En qué se fue · ' + perLabel();
  const cats = catTotals(), tot = cats.reduce((s, x) => s + x[1], 0), mx = cats[0]?.[1] || 1;
  const months = S.am ? 1 : Math.max(1, new Set(S.D.movs.filter(m => m._k.y === S.ay && m._k.gc).map(m => m._k.ym)).size);
  const subs = {}; for (const m of S.D.movs) if (inPer(m) && m._k.gc) { const o = subs[m._k.sub] ??= { v: 0, n: 0, c: m._k.cat }; o.v += m._k.gc; o.n++; }
  const presP = s => { if (S.am) return presSub(s, `${S.ay}-${pad(S.am)}`); let t = 0; for (let i = 1; i <= 12; i++) { const ym = `${S.ay}-${pad(i)}`; if (S.D.movs.some(m => m._k.ym === ym)) t += presSub(s, ym); } return t; };
  return (cats.length ? `<div class="card">${donut(cats.map(([k, v]) => ({ k, v })), { center: fmt0(tot), sub: S.am ? 'gastado' : `≈ ${fmt0(tot / months)}/mes`, id: 'ccat', noLeg: true })}</div>` : '') + `<p class="sm sl">Toca una categoría para ver sus subcategorías y tu presupuesto.</p>` + cats.map(([c, v]) => `<div class="cat"><button type="button" class="catb" aria-expanded="false"><span>${(CATICO[c] || ['💸'])[0]} ${esc(c)}</span><span class="num">${esc(fmt0(v))} <span class="sl xs">${pct(v / tot)}</span></span><div class="bar"><i style="width:${v / mx * 100}%;background:${catCol(c)}"></i></div></button><div class="subs" hidden>${Object.entries(subs).filter(([, o]) => o.c === c).sort((a, b) => b[1].v - a[1].v).map(([s, o]) => { const p = presP(s); return `<div class="r"><span>${SUBICO[s] || ''} ${esc(s)} <span class="xs sl">· ${o.n} mov.</span></span><span class="num">${esc(fmt0(o.v))}</span>${p ? `<span class="xs ${o.v > p ? 'neg' : 'pos'}" style="grid-column:1/-1">Presupuesto ${esc(fmt0(p))} · ${o.v > p ? 'te pasaste ' + esc(fmt0(o.v - p)) : 'dentro ✓'}</span>` : ''}</div>`; }).join('')}</div></div>`).join('');
}
function aCom() {
  $('a-tit').textContent = 'Dónde gastaste · ' + perLabel();
  const c = {}; for (const m of S.D.movs) if (inPer(m) && m._k.gc) { const o = c[m._k.co] ??= { v: 0, n: 0, s: m._k.sub }; o.v += m._k.gc; o.n++; }
  const L = Object.entries(c).sort((a, b) => b[1].v - a[1].v).slice(0, 60), mx = L[0]?.[1].v || 1;
  return `<div>${L.map(([k, o], i) => `<div style="padding:8px 0;border-bottom:1px solid var(--ln)"><div class="row sp"><span><b>${i + 1}. ${esc(k)}</b> <span class="xs sl">${esc(o.s)} · ${o.n} ${o.n === 1 ? 'vez' : 'veces'} · prom. ${esc(fmt0(o.v / o.n))}</span></span><b class="num">${esc(fmt0(o.v))}</b></div><div class="bar" style="margin-top:5px"><i style="width:${o.v / mx * 100}%;background:${COLS[i % 12]}"></i></div></div>`).join('') || '<p class="sl">Sin gastos en este periodo.</p>'}</div>`;
}
function aSem() {
  const y = S.ay; const ws = []; let w = monday(`${y}-01-01`); const end = y === yearNow() ? today() : `${y}-12-31`;
  while (w <= end) { if (addDays(w, 6) >= `${y}-01-01`) ws.push(w); w = addDays(w, 7); }
  const W = ws.map(weekInfo).filter(x => x.g || x.i || diaryFor(x.ws)).reverse(); const avg = W.length ? W.reduce((s, x) => s + x.g, 0) / W.length : 0;
  const last = W.slice(0, 12).reverse(); S.weeks = last.map(x => x.ws);
  $('a-tit').textContent = `Tus semanas · ${y}`;
  return `<div class="card"><div class="row sp"><h3>Semana a semana</h3><span class="xs sl">promedio ${esc(fmt0(avg))} · toca una barra para su historia</span></div>${vbars(last.map(x => ({ l: dshort(x.ws).replace('.', ''), v: [x.g], c: [x.g > x.pres ? 'var(--r)' : 'var(--ink)'] })), { id: 'sw' })}</div>` +
  W.map((x, i) => { const d = diaryFor(x.ws), prev = W[i + 1]; const vs = x.g > avg * 1.5 ? '🔴 muy alto' : x.g > avg * 1.15 ? '🟡 alto' : '🟢 normal';
    return `<div class="card" style="margin-top:10px"><div class="row sp"><b>S${weekNum(x.ws)} · ${esc(dshort(x.ws))} – ${esc(dshort(x.we))}</b><button class="ghost" data-story="w:${x.ws}" style="min-height:34px;padding:2px 10px">▶ Historia</button></div>
    <div class="row sp" style="margin-top:6px"><span>Gastaste <b class="num">${esc(fmt0(x.g))}</b> de ${esc(fmt0(x.pres))} ${x.g > x.pres ? '🔴' : '🟢'}</span><span class="xs sl">${vs}${prev ? ` · ${x.g > prev.g ? '▲' : '▼'} ${esc(fmt0(Math.abs(x.g - prev.g)))} vs anterior` : ''}</span></div>
    <p class="xs sl" style="margin:4px 0 0">Entró ${esc(fmt0(x.i))}${x.big ? ` · gasto más grande: ${esc(fmt0(x.big._k.gc))} en ${esc(x.big.det || x.big._k.co)}` : ''}${x.cats[0] ? ` · donde más: ${esc(x.cats[0][0])}` : ''}</p>
    <div class="row sp" style="margin-top:8px"><span class="sm">${d?.mood ? esc(d.mood) : '<span class="sl">¿Cómo te sentiste?</span>'}${d?.why ? ` <span class="sl">· ${esc(d.why.slice(0, 90))}${d.why.length > 90 ? '…' : ''}</span>` : ''}</span><button class="ghost" data-sdiary="${x.ws}" style="min-height:34px;padding:2px 10px">✎ Diario</button></div></div>`; }).join('');
}
const weekNum = ws => { const d = pd(ws), j = new Date(d.getFullYear(), 0, 1); return Math.ceil(((d - j) / 864e5 + ((j.getDay() + 6) % 7) + 1) / 7); };
function editDiary(ws) {
  const D = (C().diario ??= []); const x = D.find(z => z.f === ws) || { f: ws, mood: '', why: '', next: '', ok: '' };
  dialog(`<div class="row sp"><h3>Diario · ${esc(dshort(ws))} – ${esc(dshort(addDays(ws, 6)))}</h3><button class="ghost" data-close>✕</button></div><div><label>¿Cómo te sentiste?</label><div class="moodrow" id="dm">${MOODS.map(m => `<button type="button" data-m="${esc(m)}" aria-pressed="${x.mood === m}">${esc(m)}</button>`).join('')}</div></div><div><label for="dw">¿Por qué gastaste así? (qué pasó)</label><textarea id="dw" rows="3">${esc(x.why)}</textarea></div><div><label for="dn">🎯 ¿Qué harás la próxima semana?</label><textarea id="dn" rows="2">${esc(x.next)}</textarea></div><div><label for="dk">¿Lo cumpliste?</label><select id="dk">${['', '✅ Sí', '🟡 A medias', '❌ No'].map(o => opt(o, o || '—', o === x.ok)).join('')}</select></div><button class="pri" id="d-ok">Guardar</button>`, d => {
    let mood = x.mood; $('dm').onclick = e => { const b = e.target.closest('button'); if (!b) return; mood = b.dataset.m; $('dm').querySelectorAll('button').forEach(z => z.setAttribute('aria-pressed', z === b)); };
    $('d-ok').onclick = () => { Object.assign(x, { mood, why: $('dw').value.trim(), next: $('dn').value.trim(), ok: $('dk').value }); if (!D.includes(x)) D.push(x); d.close(); save(); render(); toast('Diario guardado'); };
  }, true);
}
function aAnos() {
  const ys = years().slice().reverse(); $('a-tit').textContent = 'Año contra año';
  const R = ys.map(y => { let i = 0, g = 0; for (const m of S.D.movs) if (m._k.y === y) { i += m._k.ic; g += m._k.gc; } return { y, i, g, a: i - g, p: i ? (i - g) / i : null, A: monthAgg(y) }; });
  const meta = C().plan?.meta || .75, yc = ['var(--c8)', 'var(--c0)', 'var(--c1)', 'var(--c2)'];
  return `<div class="kpis">${R.map(r => `<div><b>${r.y}</b><small>Entró ${esc(fmt0(r.i))} · gastaste ${esc(fmt0(r.g))}</small><b class="num" style="font-size:18px;margin-top:6px">${sem(r.p, meta)} ${esc(fmt0(r.a))} · ${pct(r.p)}</b></div>`).join('')}</div>
  <div class="card" style="margin-top:14px"><h3>Gasto mes a mes</h3><p class="xs sl" style="margin:4px 0">${R.map((r, j) => `<span style="color:${yc[j % 4]}">■</span> ${r.y}`).join(' · ')}</p>${vbars(MES.map((l, i) => ({ l, v: R.map(r => r.A[i].gas), c: R.map((_, j) => yc[j % 4]) })), { id: 'yy' })}</div>
  <div class="card" style="margin-top:14px"><h3>Entró mes a mes</h3>${vbars(MES.map((l, i) => ({ l, v: R.map(r => r.A[i].ing), c: R.map((_, j) => yc[j % 4]) })), { id: 'yi' })}</div>
  ${anosTabla(R)}`;
}
// tabla mes a mes de 🛒 gastos · 💰 ingresos · 🌱 ahorro con su cambio vs el año anterior, y el año (meses cerrados)
function anosTabla(R) { const K = S.anv || 'g', t0 = today(), yN = +t0.slice(0, 4), mN = +t0.slice(5, 7) - 1, last = R.at(-1), prev = R.at(-2);
  const val = (A, i) => K === 'g' ? A[i].gas : K === 'i' ? A[i].ing - A[i].int : A[i].ing - A[i].int - A[i].gas, upGood = K !== 'g', lab = { g: 'Gasto', i: 'Ingreso', a: 'Ahorro' }[K];
  const nCl = last.y < yN ? 12 : last.y > yN ? 0 : mN, dN = +t0.slice(8, 10);
  const valP = (y, i, d) => { let e = 0, g = 0, it = 0; for (const m of S.D.movs) { const k = m._k; if (k.y !== y || k.mo !== i + 1 || (!k.mc && +m.f.slice(8, 10) > d)) continue; e += k.ic; g += k.gc; if (k.sub === 'Intereses ganados') it += k.ic; } return K === 'g' ? g : K === 'i' ? e - it : e - it - g; };
  const chg = (a, b) => { if (b == null || a == null || Math.abs(b) < 0.5) return ''; const d = a - b, pc = d / Math.abs(b), good = upGood ? d >= 0 : d <= 0; return `<span class="${good ? 'pos' : 'neg'}">${d >= 0 ? '▲' : '▼'} ${esc(fmt0(Math.abs(d)))}<br><span class="xs">${d >= 0 ? '+' : '−'}${pct(Math.abs(pc))}</span></span>`; };
  const cell = v => v == null ? '' : `<span class="${K === 'a' && v < -0.5 ? 'neg' : ''}">${Math.abs(v) < 0.5 ? '·' : esc(fmt0(v))}</span>`;
  const rows = MES.map((l, i) => { const v = R.map(r => (r.y < yN || (r.y === yN && i <= mN)) ? val(r.A, i) : null), cur = last.y === yN && i === mN;
    return `<tr><th scope="row" style="text-align:left">${l}${cur ? ' ⏳' : ''}</th>${v.map(x => `<td class="num">${cell(x)}</td>`).join('')}${prev ? `<td class="num">${cur ? `${chg(v.at(-1), valP(prev.y, i, dN))}<br><span class="xs sl">vs 1–${dN} ${MES[i].toLowerCase()} ${prev.y}</span>` : v.at(-1) == null ? '' : chg(v.at(-1), v.at(-2))}</td>` : ''}</tr>`; }).join('');
  const sumN = (r, n) => { let t = 0; for (let i = 0; i < n; i++) t += val(r.A, i); return t; };
  const curI = last.y === yN ? mN : -1, ytd = curI >= 0 && prev ? `<tr><th scope="row" style="text-align:left"><b>Año a la fecha</b><br><span class="xs sl">hasta el ${dN} ${MES[curI].toLowerCase()}</span></th>${R.map(r => `<td class="num"><b>${esc(fmt0(sumN(r, curI) + (r === last ? val(r.A, curI) : valP(r.y, curI, dN))))}</b></td>`).join('')}<td class="num">${chg(sumN(last, curI) + val(last.A, curI), sumN(prev, curI) + valP(prev.y, curI, dN))}</td></tr>` : '';
  const yRow = nCl > 0 && nCl < 12 ? `<tr><th scope="row" style="text-align:left"><b>${MES[0]}–${MES[nCl - 1]}</b><br><span class="xs sl">meses cerrados</span></th>${R.map(r => `<td class="num"><b>${esc(fmt0(sumN(r, nCl)))}</b></td>`).join('')}${prev ? `<td class="num">${chg(sumN(last, nCl), sumN(prev, nCl))}</td>` : ''}</tr>` : '';
  const full = `<tr><th scope="row" style="text-align:left"><b>Año completo</b></th>${R.map(r => `<td class="num"><b>${esc(fmt0(sumN(r, 12)))}</b></td>`).join('')}${prev ? `<td class="num">${nCl === 12 ? chg(sumN(last, 12), sumN(prev, 12)) : '<span class="xs sl">al cerrar el año</span>'}</td>` : ''}</tr>`;
  return `<div class="card" style="margin-top:14px"><h3 style="margin:0 0 8px">Mes a mes y cambio vs el año anterior</h3><div class="seg" role="group" aria-label="Qué comparar" style="margin-bottom:8px">${[['g', '🛒 Gastos'], ['i', '💰 Ingresos'], ['a', '🌱 Ahorro']].map(([k, l]) => `<button type="button" data-anv="${k}" aria-pressed="${K === k}">${l}</button>`).join('')}</div>
  <p class="xs sl" style="margin:0 0 6px">${K === 'i' ? 'Lo que te entró, sin intereses.' : K === 'a' ? 'Ahorro = lo que entró (sin intereses) − lo que gastaste.' : 'Todo lo que gastaste.'} <b>Cambio</b> = ${last.y} vs ${prev?.y ?? '—'} en S/ y %: verde si mejoraste (${upGood ? 'más' : 'menos'}), rojo si empeoraste. El mes en curso ⏳ se compara con los mismos días del año anterior. <b>Meses cerrados</b> compara los mismos meses de cada año; <b>Año a la fecha</b> suma también lo que llevas del mes en curso.</p>
  <div class="scroll stk"><table><thead><tr><th style="text-align:left;z-index:3">Mes</th>${R.map(r => `<th>${lab} ${r.y}</th>`).join('')}${prev ? '<th>Cambio</th>' : ''}</tr></thead><tbody>${rows}${yRow}${ytd}${full}</tbody></table></div></div>`; }

/* 💵 CUENTAS EN DÓLARES: con sus movimientos en US$ (compras de dólares, retiros, intereses). No se mezclan con tus soles:
   solo entran a tu Intocable y Patrimonio × tipo de cambio. Meta opcional (ej. devolver US$ 400 a papá): lo que pasa de la meta es tuyo. */
document.addEventListener('click', e => { const b = e.target.closest('[data-usdi]'); if (b) usdDlg(+b.dataset.usdi); });
function usdFix(u) { if (!u.ini) u.ini = { f: u.f || today(), s: +u.s || 0 }; u.mov ??= []; if (u.tea == null && /pibank/i.test(u.n)) u.tea = 0.036; if (u.obj == null && /papá|papa|pibank/i.test(u.n)) { u.obj = 400; u.objN = 'Devolver a papá'; } return u; }
function usdBal(u, f = today()) { usdFix(u); if (f < u.ini.f) return 0; return r2(u.ini.s + u.mov.filter(m => m.f <= f && m.f > u.ini.f).reduce((t, m) => t + (m.t === 'ret' ? -m.m : m.m), 0) + u.mov.filter(m => m.f === u.ini.f && m.post).reduce((t, m) => t + (m.t === 'ret' ? -m.m : m.m), 0)); }
function usdSync() { for (const u of C().usd || []) { usdFix(u); u.s = usdBal(u); } }
function intMesUsd(u, ym) { usdFix(u); const [y, mo] = ym.split('-').map(Number), dim = new Date(y, mo, 0).getDate(), fd = dayRate(+u.tea || 0); let acc = 0, accHoy = null, sum = 0; const dias = [];
  const intMes = f => u.mov.filter(m => m.t === 'int' && m.f === f && (m.mc || m.f.slice(0, 7)) === ym).reduce((t, m) => t + m.m, 0);
  for (let d = 1; d <= dim; d++) { const f = `${ym}-${pad(d)}`; let b = usdBal(u, f); for (let dd = 1; dd <= d; dd++) b -= intMes(`${ym}-${pad(dd)}`); const x = Math.max(0, b + acc) * fd; acc += x; sum += b; dias.push({ f, b: r2(b), tea: +u.tea || 0, x }); if (f === today()) accHoy = acc; }
  const pag = r2(u.mov.filter(m => m.t === 'int' && (m.mc || m.f.slice(0, 7)) === ym).reduce((t, m) => t + m.m, 0));
  return { cta: u.n, usd: true, ym, dim, prom: sum / dim, tea: +u.tea || 0, esp: Math.floor(acc * 100 + 1e-6) / 100, espExacto: acc, hoy: accHoy, pag, dias, enCurso: ym === today().slice(0, 7), bal0: usdBal(u, ymd(new Date(y, mo - 1, 0))) }; }
const usd$ = v => `US$ ${(+v || 0).toLocaleString('es-PE', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
function usdCard() { const L = (C().usd || []).map(usdFix), tc = +C().tcUsd || 3.35; if (!L.length) return '';
  return `<div class="card" style="margin-top:14px"><h3 style="margin:0 0 6px">💵 Tus cuentas en dólares</h3>${L.map((u, i) => { const b = usdBal(u), ob = +u.obj || 0, pm = ob ? Math.min(1, b / ob) : 0;
    return `<button type="button" data-usdi="${i}" class="card" style="display:block;width:100%;text-align:left;margin:6px 0;padding:10px 12px;font:inherit"><div class="row sp"><b>${esc(u.n)}</b><b class="num">${usd$(b)}</b></div><div class="row sp xs sl"><span>TEA ${((+u.tea || 0) * 100).toFixed(2)}% · ${u.mov.length} movimientos</span><span>≈ ${esc(fmt(b * tc))} (× ${tc})</span></div>
    ${ob ? `<div class="bar" style="margin:6px 0 3px"><i style="width:${pm * 100}%;background:var(--g)"></i></div><div class="row sp xs"><span>🎯 ${esc(u.objN || 'Meta')}: ${usd$(Math.min(b, ob))} de ${usd$(ob)}${b < ob ? ` · faltan ${usd$(ob - b)}` : ' ✓'}</span><span>${b > ob ? `tuyo: <b>${usd$(b - ob)}</b>` : ''}</span></div>` : ''}<span class="xs sl">toca para ver y anotar movimientos</span></button>`; }).join('')}</div>`; }
function usdDlg(i) { const u = usdFix(C().usd[i]), tc = +C().tcUsd || 3.35, b = usdBal(u), L = [...u.mov].sort((a, b2) => a.f < b2.f ? 1 : -1), ic = { dep: '💵', ret: '↩️', int: '📈' }, lab = { dep: 'Depósito / compra', ret: 'Retiro', int: 'Interés' };
  dialog(`<div class="row sp"><h3>💵 ${esc(u.n)}</h3><button class="ghost" data-close>✕</button></div>
  <div class="row sp" style="margin:6px 0"><span>Saldo hoy</span><b class="num" style="font-size:20px">${usd$(b)}</b></div>
  <div class="row" style="gap:6px;flex-wrap:wrap"><button class="pri" id="u-add" style="flex:1">＋ Anotar movimiento</button><button id="u-cfg">⚙️ Ajustes</button></div>
  <div class="lst" style="margin-top:10px;max-height:45vh;overflow:auto">${L.map(m => `<button type="button" class="r" data-umv="${m.id}" style="width:100%;border:0;background:none;font:inherit;text-align:left;cursor:pointer"><span>${ic[m.t]} ${esc(lab[m.t])}${m.t === 'int' && m.mc && m.mc !== m.f.slice(0, 7) ? ` <span class="xs">📅 es de ${esc(MES[+m.mc.slice(5) - 1].toLowerCase())}</span>` : ''}<br><span class="xs sl">${esc(dshort(m.f))}${m.tc ? ` · TC ${m.tc} = ${esc(fmt(m.m * m.tc))}` : ''}${m.org ? ` · de ${esc(m.org)}` : ''}${m.det ? ' · ' + esc(m.det) : ''}</span></span><b class="num ${m.t === 'ret' ? 'neg' : 'pos'}">${m.t === 'ret' ? '−' : '+'}${usd$(m.m)}</b></button>`).join('')}
  <div class="r"><span>🏁 Saldo inicial<br><span class="xs sl">${esc(dshort(u.ini.f))}</span></span><b class="num">${usd$(u.ini.s)}</b></div></div>
  <p class="xs sl" style="margin:8px 0 0">No se mezcla con tus soles: solo entra a tu Intocable y Patrimonio × ${tc}. Sus intereses los revisas en Análisis → Cuentas → «¿Cuánto te debe pagar cada cuenta?».</p>`, () => {
    $('u-add').onclick = () => usdMovDlg(i); $('u-cfg').onclick = () => usdCfgDlg(i);
    document.querySelectorAll('[data-umv]').forEach(x => x.onclick = () => usdMovDlg(i, x.dataset.umv)); }); }
function usdMovDlg(i, id) { const u = usdFix(C().usd[i]), m = id ? u.mov.find(x => x.id === id) : null, ctas = C().cuentas.filter(c => !c.off && c.t !== 'Tarjeta de crédito').map(c => c.n), tc0 = +C().tcUsd || 3.35;
  let t = m?.t || 'dep';
  dialog(`<h3>${m ? '✏️ Editar' : '＋ Anotar'} · ${esc(u.n)}</h3>
  <div class="seg" role="group" aria-label="Tipo" id="um-t"><button type="button" data-umt="dep" aria-pressed="${t === 'dep'}">💵 Depósito</button><button type="button" data-umt="ret" aria-pressed="${t === 'ret'}">↩️ Retiro</button><button type="button" data-umt="int" aria-pressed="${t === 'int'}">📈 Interés</button></div>
  <div class="f2" style="margin-top:8px"><div><label for="um-f">Fecha (la del banco)</label><input id="um-f" type="date" value="${esc(m?.f || today())}"></div><div><label for="um-m">Monto (US$)</label><input id="um-m" inputmode="decimal" value="${m ? m.m : ''}"></div></div>
  <div id="um-x" style="margin-top:8px"></div>
  <div style="margin-top:8px"><label for="um-d">Detalle</label><input id="um-d" value="${esc(m?.det || '')}" placeholder="Ej. compra para papá"></div>
  <div class="row" style="margin-top:12px"><button class="pri" id="um-ok">Guardar</button>${m ? '<button class="del" id="um-del">Borrar</button>' : ''}<button id="um-no">Volver</button></div>`, () => {
    const wx = () => { const f = $('um-f').value || today();
      $('um-x').innerHTML = t === 'dep' ? `<label class="sm" style="display:flex;gap:8px;align-items:center"><input type="checkbox" id="um-cp" style="width:20px;min-height:20px"${m?.org || !m ? ' checked' : ''}> Compré los dólares con mis soles</label><div class="f2" id="um-cpw" style="margin-top:6px"><div><label for="um-tc">Tipo de cambio</label><input id="um-tc" inputmode="decimal" value="${m?.tc || tc0}"></div><div><label for="um-org">¿De qué cuenta salieron los soles?</label><select id="um-org">${ctas.map(c => opt(c, c, c === (m?.org || 'PIBANK Ahorro'))).join('')}</select></div></div><p class="xs sl" id="um-cpn" style="margin:4px 0 0">Dodo anota también la salida en soles de esa cuenta (como traslado entre tus cuentas: no es gasto).</p>`
        : t === 'int' ? mcField(f, m?.mc, true).replace('id="e-mc"', 'id="um-mc"').replace('for="e-mc"', 'for="um-mc"') : '';
      const cp = $('um-cp'); if (cp) { const up = () => { $('um-cpw').hidden = !cp.checked; $('um-cpn').hidden = !cp.checked; }; cp.onchange = up; up(); } };
    $('um-t').querySelectorAll('[data-umt]').forEach(b => b.onclick = () => { t = b.dataset.umt; $('um-t').querySelectorAll('[data-umt]').forEach(x => x.setAttribute('aria-pressed', x === b)); wx(); });
    $('um-f').addEventListener('change', wx); wx(); $('um-no').onclick = () => usdDlg(i);
    const dropSol = mm => { if (mm?.mid) { S.D.movs = S.D.movs.filter(x => x.id !== mm.mid); for (const g of C().metas || []) if (g.ap) g.ap = g.ap.filter(a => a.mid !== mm.mid); } };
    if ($('um-del')) $('um-del').onclick = () => { dropSol(m); u.mov = u.mov.filter(x => x !== m); usdSync(); changed(false); toast('Borrado'); usdDlg(i); };
    $('um-ok').onclick = () => { const f = $('um-f').value, v = r2(Math.abs(num($('um-m').value) || 0)); if (!/^\d{4}-\d{2}-\d{2}$/.test(f)) return toast('Elige la fecha'); if (!(v > 0)) return toast('Escribe el monto en US$');
      const o = m || { id: uid() }; dropSol(o); Object.assign(o, { f, t, m: v, det: $('um-d').value.trim() }); delete o.tc; delete o.org; delete o.mid; delete o.mc;
      if (t === 'dep' && $('um-cp')?.checked) { const tcv = num($('um-tc').value); if (!(tcv > 0)) return toast('Escribe el tipo de cambio'); o.tc = tcv; o.org = $('um-org').value; o.mid = uid(); S.D.movs.push({ id: o.mid, f, c: o.org, d: `Compra de ${usd$(v)} a ${tcv} → ${u.n}`, cg: r2(v * tcv), ab: 0, sm: 'Transferencia entre cuentas propias', det: o.det, ts: Date.now() });
        { const g = (C().metas || []).find(g => g.cta === o.org && /d[oó]lar|pap[aá]/i.test(g.n)); if (g && metaSaldo(g) > 0.004) { const x = Math.min(metaSaldo(g), r2(v * tcv)); (g.ap ??= []).push({ f, m: -x, nota: `Compra de ${usd$(v)} → ${u.n}`, mid: o.mid }); toast(`También saqué ${fmt(x)} de tu meta «${g.n}»`); } } }
      if (t === 'int') { const mc = $('um-mc')?.value; if (mc && mc !== f.slice(0, 7)) o.mc = mc; }
      if (!m) u.mov.push(o); if (f === u.ini.f) o.post = true; usdSync(); changed(false); toast('Guardado ✓'); usdDlg(i); };
  }); }
function usdCfgDlg(i) { const u = usdFix(C().usd[i]);
  dialog(`<h3>⚙️ ${esc(u.n)}</h3><div class="f2"><div><label for="uc-tea">TEA (%)</label><input id="uc-tea" inputmode="decimal" value="${((+u.tea || 0) * 100).toFixed(2)}"></div><div><label for="uc-obj">Meta (US$, opcional)</label><input id="uc-obj" inputmode="decimal" value="${u.obj || ''}"></div></div>
  <div style="margin-top:8px"><label for="uc-objn">Nombre de la meta</label><input id="uc-objn" value="${esc(u.objN || '')}" placeholder="Ej. Devolver a papá"></div>
  <div class="f2" style="margin-top:8px"><div><label for="uc-if">Saldo inicial al</label><input id="uc-if" type="date" value="${esc(u.ini.f)}"></div><div><label for="uc-is">Saldo inicial (US$)</label><input id="uc-is" inputmode="decimal" value="${u.ini.s}"></div></div>
  <p class="xs sl" style="margin:6px 0 0">El saldo inicial es lo que tenías ese día (al cierre); los movimientos de después se suman.</p>
  <div class="row" style="margin-top:12px"><button class="pri" id="uc-ok">Guardar</button><button id="uc-no">Volver</button></div>`, () => {
    $('uc-no').onclick = () => usdDlg(i);
    $('uc-ok').onclick = () => { const tea = num($('uc-tea').value), ob = num($('uc-obj').value), is = num($('uc-is').value), f = $('uc-if').value; if (!(tea >= 0)) return toast('Revisa la TEA'); if (!/^\d{4}-\d{2}-\d{2}$/.test(f) || !isFinite(is)) return toast('Revisa el saldo inicial');
      u.tea = tea / 100; u.obj = ob > 0 ? r2(ob) : 0; u.objN = $('uc-objn').value.trim(); u.ini = { f, s: r2(is) }; usdSync(); changed(false); toast('Guardado ✓'); usdDlg(i); }; }); }
/* 📈 ¿CUÁNTO TE DEBE PAGAR CADA CUENTA? Igual que los bancos (SBS): factor diario = (1 + TEA)^(1/360) − 1; cada día del mes,
   interés del día = (saldo al final del día + lo ya devengado en el mes) × factor; se abona a fin de mes, truncado a 2 decimales. */
const INT_SKIP = new Set(['etf', 'cero']); // el ETF no paga interés (sube o baja con el mercado); el efectivo no gana
function intMes(cta, r, ym) { const [y, mo] = ym.split('-').map(Number), dim = new Date(y, mo, 0).getDate(), hoy = today(), rate = rateFn({ ...TASAS0, ...(C().tasas || {}) }, tasasProg());
  const bal0 = E.balances(S.P, S.D.movs, ymd(new Date(y, mo - 1, 0))).bal.get(cta) || 0, mv = new Map();
  for (const m of S.D.movs) if (m.c === cta && m.f.slice(0, 7) === ym && !m.nb && !(m._k.sub === 'Intereses ganados' && m._k.ym < ym)) mv.set(m.f, (mv.get(m.f) || 0) + m._k.neto);
  // el interés del mes anterior que te abonan este mes sí es saldo (ya es tuyo); el de ESTE mes aún no entra
  for (const m of S.D.movs) if (m.c === cta && m.f.slice(0, 7) === ym && m._k.sub === 'Intereses ganados' && m._k.ym < ym) mv.set(m.f, (mv.get(m.f) || 0) + m._k.neto);
  for (const m of S.D.movs) if (m.c === cta && m.f.slice(0, 7) === ym && m._k.sub === 'Intereses ganados' && m._k.ym === ym) mv.set(m.f, (mv.get(m.f) || 0) - m._k.neto);
  let b = bal0, acc = 0, accHoy = null, sum = 0; const dias = [];
  for (let d = 1; d <= dim; d++) { const f = `${ym}-${pad(d)}`, tea = rate(r, f), fd = dayRate(tea); b += mv.get(f) || 0; const x = Math.max(0, b + acc) * fd; acc += x; sum += b; dias.push({ f, b: r2(b), tea, x }); if (f === hoy) accHoy = acc; }
  const pag = S.D.movs.filter(m => m.c === cta && m._k.sub === 'Intereses ganados' && m._k.ym === ym).reduce((t, m) => t + m._k.ic, 0);
  return { cta, ym, dim, bal0, prom: sum / dim, tea: rate(r, `${ym}-15`), esp: Math.floor(acc * 100 + 1e-6) / 100, espExacto: acc, hoy: accHoy, pag: r2(pag), dias, enCurso: ym === hoy.slice(0, 7) }; }
function intCheckCard() { const ym0 = today().slice(0, 7), [y, mo] = ym0.split('-').map(Number), ymP = ymd(new Date(y, mo - 2, 1)).slice(0, 7), cur = S.intYm || ym0;
  const L = []; for (const b of BUCKETS) if (!INT_SKIP.has(b.r)) for (const c of b.c) { if (/plazo/i.test(c)) continue; const o = intMes(c, b.r, cur); if (Math.abs(o.bal0) > 0.5 || o.dias.some(d => Math.abs(d.b) > 0.5) || o.pag) L.push({ ...o, r: b.r }); }
  const LU = (C().usd || []).map(usdFix).filter(u => +u.tea > 0).map(u => ({ ...intMesUsd(u, cur), r: 'usd', ui: C().usd.indexOf(u) })).filter(o => o.bal0 > 0.004 || o.dias.some(d => d.b > 0.004) || o.pag);
  const f2 = v => esc(fmt(v)), tot = L.reduce((t, o) => t + o.esp, 0), totP = L.reduce((t, o) => t + o.pag, 0);
  let h = `<div class="card" style="margin-top:14px"><div class="row sp"><h3 style="margin:0">📈 ¿Cuánto te debe pagar cada cuenta?</h3></div><div class="seg" role="group" aria-label="Mes" style="margin:8px 0"><button type="button" data-intym="${ymP}" aria-pressed="${cur === ymP}">${esc(MESL[+ymP.slice(5) - 1])} (revisar)</button><button type="button" data-intym="${ym0}" aria-pressed="${cur === ym0}">${esc(MESL[mo - 1])} (en curso)</button></div>`;
  h += L.map(o => { const dif = o.pag - o.esp, ok = Math.abs(dif) <= 0.02; return `<button type="button" data-intdet="${esc(o.cta)}|${o.r}|${o.ym}" class="card" style="display:block;width:100%;text-align:left;margin:6px 0;padding:10px 12px;font:inherit"><div class="row sp"><b>${esc(o.cta)}</b><span class="xs sl">TEA ${(o.tea * 100).toFixed(2)}%</span></div>
    <div class="row sp sm" style="margin-top:4px"><span>${o.enCurso ? 'Al cierre del mes (si no mueves nada)' : 'Te debían pagar'}</span><b class="num">${f2(o.esp)}</b></div>
    ${o.enCurso && o.hoy != null ? `<div class="row sp xs sl"><span>Ya devengado hasta hoy</span><span class="num">${f2(o.hoy)}</span></div>` : ''}
    ${!o.enCurso || o.pag ? `<div class="row sp sm"><span>Te pagaron (anotado)</span><b class="num">${o.pag ? f2(o.pag) : '—'}</b></div><div class="xs ${o.pag ? (ok ? 'pos' : 'neg') : 'sl'}" style="margin-top:2px">${o.pag ? (ok ? `✓ Correcto${Math.abs(dif) >= 0.005 ? ` (${dif > 0 ? '+' : '−'}${f2(Math.abs(dif))}, por redondeo)` : ''}` : `⚠️ Diferencia ${dif > 0 ? '+' : '−'}${f2(Math.abs(dif))}: revisa tus movimientos o pregúntale al banco`) : 'Aún no anotas el interés de este mes.'}</div>` : ''}
    <span class="xs sl">saldo promedio ${f2(o.prom)} · ${o.dim} días · toca para ver día por día</span></button>`; }).join('');
  h += LU.map(o => { const dif = o.pag - o.esp, ok = Math.abs(dif) <= 0.02, g = v => usd$(v); return `<button type="button" data-intdet="${esc(o.cta)}|usd|${o.ym}" class="card" style="display:block;width:100%;text-align:left;margin:6px 0;padding:10px 12px;font:inherit"><div class="row sp"><b>💵 ${esc(o.cta)}</b><span class="xs sl">TEA ${(o.tea * 100).toFixed(2)}%</span></div>
    <div class="row sp sm" style="margin-top:4px"><span>${o.enCurso ? 'Al cierre del mes (si no mueves nada)' : 'Te debían pagar'}</span><b class="num">${g(o.esp)}</b></div>
    ${o.enCurso && o.hoy != null ? `<div class="row sp xs sl"><span>Ya devengado hasta hoy</span><span class="num">${g(o.hoy)}</span></div>` : ''}
    ${!o.enCurso || o.pag ? `<div class="row sp sm"><span>Te pagaron (anotado)</span><b class="num">${o.pag ? g(o.pag) : '—'}</b></div><div class="xs ${o.pag ? (ok ? 'pos' : 'neg') : 'sl'}" style="margin-top:2px">${o.pag ? (ok ? '✓ Correcto' : `⚠️ Diferencia ${dif > 0 ? '+' : '−'}${g(Math.abs(dif))}`) : 'Aún no anotas el interés de este mes (en Más → 💵).'}</div>` : ''}
    <span class="xs sl">saldo promedio ${g(o.prom)} · en dólares, aparte de los soles</span></button>`; }).join('');
  h += `<div class="row sp sm" style="margin-top:6px;font-weight:700"><span>Total ${cur === ym0 ? 'esperado al cierre' : 'esperado'} (soles)</span><span class="num">${f2(tot)}${cur !== ym0 ? ` · pagado ${f2(totP)}` : ''}</span></div>
  <p class="xs sl" style="margin:6px 0 0">Así lo calculan los bancos en Perú: factor diario = (1 + TEA)<sup>1/360</sup> − 1; cada día, (saldo al final del día + lo ya ganado en el mes) × factor; te lo abonan a fin de mes con 2 decimales (sin redondear). El interés que te abonan de un mes anterior sí cuenta como saldo. El ETF no paga interés. Las tasas se cambian en Más → Tasas.</p></div>`;
  return h; }
function intDetDlg(cta, r, ym) { const uu = r === 'usd' ? (C().usd || []).find(u => u.n === cta) : null, o = uu ? intMesUsd(uu, ym) : intMes(cta, r, ym), f2 = v => uu ? usd$(v) : esc(fmt(v));
  dialog(`<div class="row sp"><h3>📈 ${esc(cta)} · ${esc(MESL[+ym.slice(5) - 1])}</h3><button class="ghost" data-close>✕</button></div>
  <p class="sm" style="margin:6px 0">TEA ${(o.tea * 100).toFixed(2)}% → factor diario = (1 + ${(o.tea).toFixed(4)})<sup>1/360</sup> − 1 = <b>${(dayRate(o.tea) * 100).toFixed(6)}%</b></p>
  <div style="overflow:auto;max-height:55vh"><table style="font-size:12px;width:100%"><thead><tr><th style="text-align:left;padding:4px">Día</th><th class="num" style="padding:4px">Saldo</th><th class="num" style="padding:4px">Interés del día</th><th class="num" style="padding:4px">Acumulado</th></tr></thead><tbody>${(() => { let a = 0; return o.dias.map(d => { a += d.x; return `<tr${d.f === today() ? ' style="font-weight:700"' : ''}><td style="padding:3px 4px">${+d.f.slice(8)}</td><td class="num" style="padding:3px 4px">${f2(d.b)}</td><td class="num" style="padding:3px 4px">${d.x.toFixed(4)}</td><td class="num" style="padding:3px 4px">${a.toFixed(4)}</td></tr>`; }).join(''); })()}</tbody></table></div>
  <p class="sm" style="margin:8px 0 0">Total del mes: <b>${o.espExacto.toFixed(4)}</b> → te abonan <b>${f2(o.esp)}</b> (2 decimales, sin redondear).${o.pag ? ` Anotaste: <b>${f2(o.pag)}</b>.` : ''}</p>`, null, true); }
function aCta() {
  $('a-tit').textContent = 'Tus cuentas';
  const y = S.ay, cs = C().cuentas;
  const cl = Array.from({ length: 12 }, (_, i) => { const end = ymd(new Date(y, i + 1, 0)); return end <= today() || (y === yearNow() && i === new Date().getMonth()) ? E.balances(S.P, S.D.movs, end > today() ? today() : end).bal : null; });
  let tot = 0; for (const [, v] of S.bal.bal) tot += v;
  const pos = cs.map(c => ({ k: c.n, v: Math.max(0, S.bal.bal.get(c.n) || 0) })).filter(x => x.v > 0.5).sort((a, b) => b.v - a.v);
  let h = `<button type="button" class="pri" data-cuad="" style="width:100%;margin-bottom:12px">🔎 Cuadrar todas mis cuentas</button><div class="kpis"><div class="hl">Total hoy (cuentas − tarjetas)<b class="num">${esc(fmt(tot))}</b></div>${(C().usd || []).map(u => `<div>${esc(u.n)}<b class="num">US$ ${esc((+u.s).toFixed(2))}</b><small>al ${esc(u.f || '')} · se edita en Más</small></div>`).join('')}</div>`;
  { const TC = ['#4f46e5', '#0ea5e9', '#10b981', '#8b5cf6', '#ec4899', '#f59e0b', '#14b8a6', '#6366f1', '#ef4444', '#84cc16', '#06b6d4', '#d946ef'], live = cs.filter(c => Math.abs(S.bal.bal.get(c.n) || 0) > 0.5);
    if (live.length) h += `<div class="tiles" style="margin-top:12px">${live.map((c, i) => { const v = S.bal.bal.get(c.n) || 0, col = c.t === 'Tarjeta de crédito' ? '#ef4444' : TC[i % TC.length]; const q = C().cuadre?.[c.n]; return `<button type="button" class="tile" data-cuad="${esc(c.n)}" style="background:${col};border:0;text-align:left;font:inherit;cursor:pointer"><span>${esc(c.n)}</span><b class="num">${esc(fmt(v))}</b><small style="font-size:11px;opacity:.9">${q ? (q.ok ? '✔ cuadró el ' : '⚠ revisado el ') + esc(dshort(q.f)) : 'toca para cuadrar'}</small></button>`; }).join('')}</div><p class="xs sl" style="margin:6px 0 0">🔎 Toca una cuenta (o el botón de arriba) para compararlas todas con tus bancos.</p>`; }
  try { h += intCheckCard(); } catch (e) { console.error(e); }
  try { h += usdCard(); } catch (e) { console.error(e); }
  if (pos.length) h += `<div class="card" style="margin-top:14px"><h3 style="margin-bottom:8px">Dónde está tu plata</h3>${donut(pos, { center: fmt0(pos.reduce((s, x) => s + x.v, 0)), sub: 'en cuentas', id: 'cta' })}</div>`;
  for (const [t, lab] of [['Cuenta', 'Cuentas'], ['Reserva pago tarjeta', 'Reservas para pagar tarjetas'], ['Tarjeta de crédito', 'Tarjetas (negativo = lo que debes)']]) {
    const L = cs.filter(c => c.t === t); if (!L.length) continue;
    h += `<h3 style="margin:18px 0 6px">${esc(lab)}</h3><div class="lst">${L.map(c => { const v = S.bal.bal.get(c.n) || 0, l = S.bal.last.get(c.n); return `<div class="r"><span><b>${esc(c.n)}</b><br><span class="xs sl">${l ? 'último mov. ' + esc(dshort(l)) + ' ' + l.slice(0, 4) : 'sin movimientos'}</span></span><b class="num ${v < -0.004 ? 'neg' : ''}">${esc(fmt(v))}</b></div>`; }).join('')}</div>`;
  }
  h += `<div class="row sp" style="margin:22px 0 6px"><h3>Saldo al cierre de cada mes</h3><select id="a-y2" style="width:auto">${years().map(v => opt(v, v, v === y)).join('')}</select></div><div class="scroll"><table><thead><tr><th>Cuenta</th>${MES.map(m => `<th>${m}</th>`).join('')}</tr></thead><tbody>${cs.filter(c => cl.some(b => b && Math.abs(b.get(c.n) || 0) > 0.004)).map(c => `<tr><td>${esc(c.n)}</td>${cl.map(b => `<td class="num">${b ? esc(Math.round(b.get(c.n) || 0).toLocaleString('es-PE')) : ''}</td>`).join('')}</tr>`).join('')}<tr><td><b>Total</b></td>${cl.map(b => { if (!b) return '<td></td>'; let s = 0; for (const [, v] of b) s += v; return `<td class="num"><b>${esc(Math.round(s).toLocaleString('es-PE'))}</b></td>`; }).join('')}</tr></tbody></table></div>`;
  return h;
}
$('a-body').addEventListener('input', e => { if (e.target.id === 'a-y2') { S.ay = +e.target.value; renderA(); } });
// 💳 CICLOS DE TARJETA: fechas exactas del banco (cronograma que manda cada año) o, si no lo tienes, calculadas con el día de cierre y de pago
const habil = f => { const d = pd(f).getDay(); return d !== 0 && d !== 6 && !esFeriado(f); };
const habAntes = f => { while (!habil(f)) f = addDays(f, -1); return f; }, habDesp = f => { while (!habil(f)) f = addDays(f, 1); return f; };
const BCP_VISA10_2026 = [['2026-01-09', '2026-02-05'], ['2026-02-10', '2026-03-05'], ['2026-03-10', '2026-04-07'], ['2026-04-10', '2026-05-05'], ['2026-05-08', '2026-06-08'], ['2026-06-10', '2026-07-06'], ['2026-07-10', '2026-08-05'], ['2026-08-10', '2026-09-07'], ['2026-09-10', '2026-10-05'], ['2026-10-09', '2026-11-05'], ['2026-11-10', '2026-12-07'], ['2026-12-10', '2027-01-05']];
// todos los ciclos entre dos fechas: {ci: cierre, pa: último día de pago, mi: tu día (N días antes), src: 'banco'|'calc'}
function tjCiclos(t, from, to) { const out = [], av = +t.aviso >= 0 && t.aviso !== '' && t.aviso != null ? +t.aviso : 5, cron = (t.cron || []).filter(x => x.ci && x.pa).sort((a, b) => a.ci < b.ci ? -1 : 1);
  const d = pd(from); d.setDate(1); d.setMonth(d.getMonth() - 2); const end = addDays(to, 40);
  for (let k = 0; k < 60; k++) { const y = d.getFullYear(), m = d.getMonth(); const ym = `${y}-${pad(m + 1)}`; d.setMonth(d.getMonth() + 1); if (ym > end.slice(0, 7)) break;
    const c = cron.find(x => x.ci.slice(0, 7) === ym); let ci, pa, src = 'banco';
    if (c) { ci = c.ci; pa = c.pa; } else { if (!t.cierre || !t.pago) continue; src = 'calc'; ci = habAntes(`${ym}-${pad(Math.min(+t.cierre, new Date(y, m + 1, 0).getDate()))}`); const n = new Date(y, m + 1, 1); pa = habDesp(`${n.getFullYear()}-${pad(n.getMonth() + 1)}-${pad(Math.min(+t.pago, new Date(n.getFullYear(), n.getMonth() + 1, 0).getDate()))}`); }
    const mi = habAntes(addDays(pa, -av)); out.push({ ci, pa, mi, av, src }); }
  return out; }
function tjCicloAct(t, ref = today()) { const L = tjCiclos(t, addDays(ref, -70), addDays(ref, 70)), cur = [...L].reverse().find(x => x.ci <= ref) || L[0], nx = L.find(x => x.ci > ref); return { cur, nx }; }
// 📅 cronograma del banco: lo copias de lo que te manda (ej. BCP, cada año)
function tjCronDlg(cta, Y) { const t = (C().tarjetas || []).find(x => x.c === cta); if (!t) return toast('Primero guarda el ciclo de la tarjeta'); Y = Y || +today().slice(0, 4);
  const cur = tjCiclos(t, `${Y}-01-01`, `${Y}-12-31`).filter(x => x.ci.startsWith(String(Y)));
  const row = (i, x) => `<div class="f2" style="align-items:end"><div><label for="cr-ci${i}">${cap(MESL[i])} · cierre</label><input id="cr-ci${i}" type="date" value="${x?.ci || ''}"></div><div><label for="cr-pa${i}">Último día de pago</label><input id="cr-pa${i}" type="date" value="${x?.pa || ''}"></div></div>`;
  dialog(`<h3>📅 Cronograma ${esc(t.n || cta)} · ${Y}</h3><p class="xs sl" style="margin:0 0 8px">Copia las fechas del cronograma que te manda tu banco (BCP lo envía cada año). Con esto Dodo usa las fechas exactas, aunque cambien de mes a mes. Si dejas un mes vacío, Dodo lo calcula con tu día de cierre y de pago (y lo corre si cae fin de semana o feriado).</p>
  <div class="row" style="gap:6px;flex-wrap:wrap;margin-bottom:8px"><button type="button" class="ghost" data-crY="${Y - 1}" style="min-height:36px">‹ ${Y - 1}</button><button type="button" class="ghost" data-crY="${Y + 1}" style="min-height:36px">${Y + 1} ›</button>${Y === 2026 ? '<button type="button" class="ghost" id="cr-bcp" style="min-height:36px">⬇ Poner cronograma BCP Visa (cierre 10) 2026</button>' : ''}</div>
  <div class="grid" style="gap:6px">${MESL.map((_, i) => row(i, cur.find(x => +x.ci.slice(5, 7) === i + 1 && x.src === 'banco') || null)).join('')}</div>
  <div class="row" style="margin-top:10px"><button class="pri" id="cr-ok">Guardar ${Y}</button><button data-close>Cancelar</button></div>`, d => {
    d.querySelectorAll('[data-crY]').forEach(b => b.onclick = () => tjCronDlg(cta, +b.dataset.cry));
    if ($('cr-bcp')) $('cr-bcp').onclick = () => BCP_VISA10_2026.forEach(([ci, pa]) => { const i = +ci.slice(5, 7) - 1; $(`cr-ci${i}`).value = ci; $(`cr-pa${i}`).value = pa; });
    $('cr-ok').onclick = () => { const L = []; for (let i = 0; i < 12; i++) { const ci = $(`cr-ci${i}`).value, pa = $(`cr-pa${i}`).value; if (!ci && !pa) continue; if (!ci || !pa || pa <= ci) return toast(`Revisa ${MESL[i]}: el pago va después del cierre`); L.push({ ci, pa }); }
      t.cron = [...(t.cron || []).filter(x => !x.ci.startsWith(String(Y))), ...L].sort((a, b) => a.ci < b.ci ? -1 : 1); d.close(); changed(true); toast(`Cronograma ${Y} guardado ✓ (${L.length} meses)`); }; }); }

function tarjetasInfo() {
  const T = C().tarjetas || []; const t0 = today(), out = [];
  for (const t of T) {
    if (!S.bal.bal.has(t.c) && !S.D.movs.some(m => m.c === t.c)) continue;
    const deuda = -(S.bal.bal.get(t.c) || 0), CY = tjCicloAct(t, t0); if (!CY.cur) continue;
    const cs = CY.cur.ci, deudaC = -(E.balances(S.P, S.D.movs.filter(m => m.c === t.c), cs).bal.get(t.c) || 0);
    let pagos = 0, ciclo = 0; for (const m of S.D.movs) if (m.c === t.c && m.f > cs && !m.cq && !m.nb) { if (m.ab) pagos += m.ab; if (m.cg) ciclo += m.cg; }
    const pendC = cuotaPend(t.c, cs), falta = Math.max(0, r2(deudaC - pendC - pagos)), cuoP = cuotaPend(t.c); const lim = CY.cur.pa, prox = CY.nx?.ci || addDays(cs, 30);
    out.push({ ...t, deuda, deudaMes: r2(deuda - cuoP), cuoP, deudaC, falta, ciclo, cierreAnt: cs, limite: lim, miDia: CY.cur.mi, aviso: CY.cur.av, cronSrc: CY.cur.src, proxCierre: prox, uso: t.linea ? deuda / t.linea : 0 });
  }
  return out;
}
// cuenta donde separas la plata para pagar cada tarjeta (BCP Tarjeta VISA → BCP Pago Tarjeta, Ripley Tarjeta → Ripley Soles)
function resFor(t) { if (t.res) return t.res; const w = (t.c || '').split(' ')[0].toLowerCase(); return C().cuentas.find(c => c.t === 'Reserva pago tarjeta' && c.n.toLowerCase().startsWith(w))?.n || null; }
function separar() { const out = []; for (const t of tarjetasInfo()) { const res = resFor(t); if (!res) continue; const tiene = S.bal.bal.get(res) || 0, sep = r2(t.deudaMes - tiene); out.push({ t, res, tiene, deuda: t.deudaMes, sep }); } return out; }
// 🔎 CUADRE de todas las cuentas en una sola pantalla: pones lo que dice cada banco HOY y Dodo compara todo junto.
// Compara con el saldo de Dodo a la fecha de hoy (no cuenta movimientos con fecha futura). En tarjetas pones la deuda (positiva).
function cuadreTodo(focus) {
  const t0 = today(), B = E.balances(S.P, S.D.movs, t0).bal, Q = (C().cuadre ??= {});
  const L = C().cuentas.filter(c => S.D.movs.some(m => m.c === c.n) || Math.abs(B.get(c.n) || 0) > 0.004);
  const tc = c => c.t === 'Tarjeta de crédito', dodo = c => B.get(c.n) || 0;
  const fut = c => S.D.movs.filter(m => m.c === c.n && m.f > t0).length;
  dialog(`<h3>🔎 Cuadrar mis cuentas</h3><p class="xs sl" style="margin:0">Escribe lo que dice cada banco <b>hoy</b> (deja vacío lo que no quieras revisar) y toca <b>Comparar todo</b>. En tarjetas pon lo que <b>debes</b>, sin signo.</p>
  <div id="cq-sum" class="sm" style="margin:10px 0 0"></div>
  <div class="cqlist" style="margin-top:8px;max-height:56vh;overflow:auto">${L.map((c, i) => { const v = dodo(c), q = Q[c.n], pre = q && q.f === t0 && q.banco != null ? (tc(c) ? Math.abs(q.banco) : q.banco) : '', nf = fut(c);
    return `<div class="cqr" data-i="${i}" style="padding:10px 0;border-bottom:1px solid var(--ln)"><div class="row sp" style="gap:8px;align-items:center"><span style="flex:1;min-width:0"><b class="sm">${esc(c.n)}</b><br><span class="xs sl">Dodo: ${tc(c) ? (v > 0.004 ? 'a favor ' + esc(fmt(v)) : 'debes ' + esc(fmt(-v))) : esc(fmt(v))}</span></span><input data-cq="${i}" inputmode="decimal" placeholder="${tc(c) ? (v > 0.004 ? 'A favor' : 'Deuda') : 'Saldo'}" value="${pre}" aria-label="${esc(c.n)}: ${tc(c) ? 'deuda en tu banco' : 'saldo en tu banco'}" style="width:118px;text-align:right"></div>${tc(c) && cuotaPend(c.n) > 0.004 ? `<p class="xs sl" style="margin:4px 0 0">🧾 Incluye ${esc(fmt(cuotaPend(c.n)))} de cuotas por venir: compáralo con la <b>deuda total</b> de tu banco.</p>` : ''}${nf ? `<p class="xs sl" style="margin:4px 0 0">🗓️ Tiene ${nf} movimiento${nf === 1 ? '' : 's'} con fecha futura: no cuenta${nf === 1 ? '' : 'n'} hoy.</p>` : ''}<div class="cqres xs" style="margin-top:4px"></div></div>`; }).join('')}</div>
  <div class="row" style="margin-top:12px"><button class="pri" id="cq-ok">Comparar todo</button><button data-close>Cerrar</button></div>`, d => {
    const run = () => { let okN = 0, bad = 0, vac = 0, sd = 0, sb = 0;
      L.forEach((c, i) => { const inp = d.querySelector(`[data-cq="${i}"]`), out = d.querySelector(`.cqr[data-i="${i}"] .cqres`), raw = inp.value.trim(); if (!raw) { vac++; out.innerHTML = ''; return; }
        const x = num(raw); if (!isFinite(x)) { out.innerHTML = '<span class="neg">Número no válido</span>'; return; }
        const v = dodo(c), banco = tc(c) ? (v > 0.004 ? Math.abs(x) : -Math.abs(x)) : x, dif = r2(banco - v), ok = Math.abs(dif) < 0.01; Q[c.n] = { f: t0, banco, ok }; sd += v; sb += banco;
        if (ok) { okN++; out.innerHTML = '<span class="pos" style="font-weight:700">✅ Cuadra</span>'; return; } bad++;
        const why = tc(c) ? (dif < 0 ? 'Tu banco dice que debes MÁS: falta anotar una compra o cobro.' : 'Tu banco dice que debes MENOS: falta anotar un pago o una devolución.') : (dif < 0 ? 'En el banco hay MENOS: falta anotar un gasto o un traslado.' : 'En el banco hay MÁS: falta anotar un ingreso o un traslado.');
        out.innerHTML = `<span class="neg" style="font-weight:700">⚠️ Diferencia ${esc(fmt(Math.abs(dif)))}</span> · ${why}${Math.abs(dif) < 1 ? ' <span class="sl">(si son céntimos, suele ser el tipo de cambio de una compra en dólares)</span>' : ''}<div class="row" style="gap:6px;margin-top:6px"><button type="button" class="ghost xs" data-cqmov="${i}" style="min-height:32px;padding:2px 10px">Ver movimientos</button><button type="button" class="ghost xs" data-cqaj="${i}|${dif}" style="min-height:32px;padding:2px 10px">Ajustar ${esc(fmt(Math.abs(dif)))}</button></div>`; });
      save(); const n = okN + bad;
      $('cq-sum').innerHTML = n ? `<div style="padding:10px 12px;border-radius:12px;background:${bad ? '#fef3c7' : '#ecfdf5'};color:#101418">${bad ? `⚠️ <b>${bad}</b> no cuadra${bad === 1 ? '' : 'n'} · ✅ ${okN} cuadra${okN === 1 ? '' : 'n'}` : `✅ <b>¡Todo cuadra!</b> (${okN} cuenta${okN === 1 ? '' : 's'})`}${vac ? ` · ${vac} sin llenar` : ''}<br><span class="xs">Total de lo que revisaste · Dodo ${esc(fmt(sd))} · bancos ${esc(fmt(sb))}</span></div>` : '<span class="neg">Escribe al menos un saldo.</span>'; };
    $('cq-ok').onclick = run;
    d.querySelector('.cqlist').onclick = e => {
      const mv = e.target.closest('[data-cqmov]'); if (mv) { const c = L[+mv.dataset.cqmov], box = mv.closest('.cqr'); let lst = box.querySelector('.list'); if (lst) return lst.remove(); box.insertAdjacentHTML('beforeend', `<div class="list" style="margin-top:6px">${S.D.movs.filter(m => m.c === c.n && m.f <= t0).sort((a, b) => a.f < b.f ? 1 : -1).slice(0, 8).map(mvRow).join('')}</div>`); return; }
      const aj = e.target.closest('[data-cqaj]'); if (aj) { const [i, dv] = aj.dataset.cqaj.split('|'), c = L[+i], dif = +dv;
        ask('¿Ajustar la diferencia?', `En ${c.n} se anota ${fmt(Math.abs(dif))} como «ajuste de cuadre» (no cuenta como gasto ni ingreso) para que Dodo quede igual a tu banco. Mejor primero busca el movimiento que falta.`, 'Sí, ajustar', () => { S.D.movs.push({ id: uid(), f: t0, c: c.n, d: 'Ajuste de cuadre', cg: dif < 0 ? -dif : 0, ab: dif > 0 ? dif : 0, sm: 'Traslado desde/hacia cuenta no registrada', det: 'cuadre con el banco', ts: Date.now() }); Q[c.n].ok = true; changed(false); toast('Ajustado'); cuadreTodo(c.n); }); } };
    d.querySelector('.cqlist').oninput = e => { if (e.target.matches('[data-cq]')) e.target.closest('.cqr').querySelector('.cqres').innerHTML = ''; };
    if (focus) { const i = L.findIndex(c => c.n === focus); const el = d.querySelector(`[data-cq="${i}"]`); if (el) setTimeout(() => { el.scrollIntoView({ block: 'center' }); el.focus(); }, 80); }
    if (L.some((c, i) => d.querySelector(`[data-cq="${i}"]`).value)) run();
  });
}
/* AYUDA: el manual con fotos (datos inventados) vive en /manual y se abre aquí dentro */
function ayuda() {
  const sec = { hoy: 'hoy', movs: 'movs', metas: S.g === 'fx' ? 'midia' : 'metas', mas: 'mas', analisis: { plan: 'pf', pres: 'sobres', cta: 'tarjeta', tar: 'tarjeta', panel: 'analisis' }[S.a] || 'analisis' }[S.view] || 'abrir';
  let o = $('manual'); if (!o) { o = document.createElement('div'); o.id = 'manual'; o.innerHTML = `<div class="mbar"><b>📖 Manual de Dodo</b><button type="button" id="man-x" aria-label="Cerrar">✕</button></div><iframe title="Manual de Dodo"></iframe>`; document.body.appendChild(o); o.querySelector('#man-x').onclick = () => { o.style.display = 'none'; document.body.style.overflow = ''; }; }
  const fr = o.querySelector('iframe'); fr.onload = () => setTimeout(() => { try { fr.contentDocument.getElementById(sec)?.scrollIntoView(); } catch {} }, 250); fr.src = 'manual.html#' + sec; o.style.display = 'flex'; document.body.style.overflow = 'hidden';
}
$('helpbtn').addEventListener('click', ayuda);
function aTar() {
  $('a-tit').textContent = 'Tus tarjetas'; const T = tarjetasInfo();
  if (!T.length) return '<p class="sl">No tienes tarjetas configuradas.</p>' + cuotasCard();
  const SEP = separar();
  return T.map(t => { const x = SEP.find(z => z.t.c === t.c); return (x ? `<div class="card" style="margin-top:10px;background:${x.sep > 0.5 ? '#fef3c7' : 'var(--cd)'}"><b>🐷 ${esc(x.res)}</b><p class="sm" style="margin:4px 0 0">Debes <b class="num">${esc(fmt(x.deuda))}</b> en tu ${esc(t.n)} · separaste <b class="num">${esc(fmt(x.tiene))}</b> → ${x.sep > 0.5 ? `<b class="neg">falta separar ${esc(fmt(x.sep))}</b>` : '✅ ya tienes todo separado'}</p></div>` : '') + `<div class="card" style="margin-top:10px"><div class="row sp"><h3>💳 ${esc(t.n)}</h3><span class="xs sl">línea ${esc(fmt0(t.linea))}</span></div><p class="xs sl" style="margin:4px 0 10px">${esc(t.est)} · cierra el día ${t.cierre}, pagas hasta el día ${t.pago} del mes siguiente.</p>
  <div class="kpis"><div class="${t.falta > 0.5 ? 'hl' : ''}">Te falta pagar<b class="num">${esc(fmt(t.falta))}</b><small>${t.falta > 0.5 ? `antes del ${esc(dlong(t.limite))}` : '✔ Nada pendiente'}</small></div><div>Ciclo abierto<b class="num">${esc(fmt(t.ciclo))}</b><small>cierra el ${esc(dshort(t.proxCierre))}</small></div><div>Deuda total hoy<b class="num">${esc(fmt(t.deuda))}</b><small>uso de línea ${pct(t.uso)} · ideal 10%–30%${t.cuoP > 0.004 ? ` · incluye ${esc(fmt(t.cuoP))} de cuotas por venir` : ''}</small></div></div></div>`; }).join('') + cuotasCard();
}
/* ================= 🧾 COMPRAS EN CUOTAS =================
   La compra entra COMPLETA a la tarjeta el día que compras (así cuadra con tu banco), pero NO cuenta como gasto.
   Cada cuota se anota sola el día del cierre de tu tarjeta (cuando el banco te la cobra) y cuenta como gasto de ese mes.
   Esas cuotas no vuelven a sumar a la deuda (ya estaba completa). */
const SUB_CUO = 'Compra en cuotas (deuda)';
const CUO = () => (C().cuotas ??= []);
function cuotaPlan(q) {
  const t = (C().tarjetas || []).find(x => x.c === q.c), d0 = pd(q.f), dim = (y, m) => new Date(y, m + 1, 0).getDate();
  let fy = d0.getFullYear(), fm = d0.getMonth(), day;
  if (t?.cierre) { day = t.cierre; if (ymd(new Date(fy, fm, Math.min(day, dim(fy, fm)))) <= q.f) fm++; } else { day = d0.getDate(); fm++; }
  const amt = r2(q.tot / q.k), out = [];
  for (let i = 0; i < q.k; i++) { const y = fy + Math.floor((fm + i) / 12), m = (fm + i) % 12; let f = ymd(new Date(y, m, Math.min(day, dim(y, m)))); if (q.adel && f > q.adel) f = q.adel; out.push({ i, f, m: i < q.k - 1 ? amt : r2(q.tot - amt * (q.k - 1)) }); }
  return out;
}
// lo que aún no te cobran (cuotas por venir) de las compras en cuotas de una tarjeta, a una fecha
function cuotaPend(cta, f = today()) { let v = 0; for (const q of CUO()) if (q.c === cta && q.f <= f) for (const x of cuotaPlan(q)) if (x.f > f) v += x.m; return r2(v); }
function genCuotas() { let n = 0; const t0 = today();
  for (const q of CUO()) { q.gen ??= -1; for (const x of cuotaPlan(q)) if (x.i > q.gen && x.f <= t0) {
    S.D.movs.push({ id: uid(), f: x.f, c: q.c, d: `Cuota ${x.i + 1}/${q.k} ${q.n}`, cg: x.m, ab: 0, sm: q.sub || '', det: q.per ? '@' + q.per : '', nb: 1, cu: q.id, ci: x.i, ts: Date.now() + x.i }); q.gen = x.i; n++; } }
  return n; }
function ensureSubs() { const c = C(); c.subs ??= []; if (!c.subs.some(s => s.s === SUB_CUO)) c.subs.push({ s: SUB_CUO, c: 'Movimientos propios', t: 'Excluir', na: 'Sin definir', h: false, p: 0 }); }
// ⚙ Ciclo de una tarjeta: de esto dependen «paga S/ X antes del…», las cuotas y los recordatorios del Calendario
function tarjetaCfg(cta) { const T = (C().tarjetas ??= []); let t = T.find(x => x.c === cta); const res = C().cuentas.filter(c => c.t === 'Reserva pago tarjeta' && !c.off).map(c => c.n);
  dialog(`<h3>⚙ ${esc(cta)}</h3><p class="xs sl" style="margin:0">Míralo en tu estado de cuenta o en la app de tu banco.</p><div class="grid" style="gap:8px;margin-top:8px">
  <div class="f2"><div><label for="tc-ci">Día de cierre (corte)</label><input id="tc-ci" inputmode="numeric" value="${t?.cierre || ''}" placeholder="Ej. 10"></div><div><label for="tc-pa">Último día de pago</label><input id="tc-pa" inputmode="numeric" value="${t?.pago || ''}" placeholder="Ej. 5"></div></div>
  <div class="f2"><div><label for="tc-li">Línea de crédito (S/)</label><input id="tc-li" inputmode="decimal" value="${t?.linea || ''}" placeholder="Ej. 8500"></div><div><label for="tc-n">Nombre corto</label><input id="tc-n" value="${esc(t?.n || cta)}"></div></div>
  <div class="f2"><div><label for="tc-av">⏰ Avisarme días antes</label><input id="tc-av" inputmode="numeric" value="${t?.aviso ?? 5}"></div><div style="align-self:end"><button type="button" class="ghost" id="tc-cron" style="min-height:44px;width:100%">📅 Cronograma del banco${t?.cron?.length ? ` (${t.cron.length})` : ''}</button></div></div>
  ${res.length ? `<div><label for="tc-r">Cuenta donde separas para pagarla</label><select id="tc-r"><option value="">— ninguna —</option>${res.map(r => opt(r, r, r === (t?.res || resFor({ c: cta })))).join('')}</select></div>` : ''}</div>
  <div class="row" style="margin-top:10px"><button class="pri" id="tc-ok">Guardar</button><button data-close>Cancelar</button></div>`, d => {
    $('tc-ok').onclick = () => { const ci = Math.round(num($('tc-ci').value)), pa = Math.round(num($('tc-pa').value)); if (!(ci >= 1 && ci <= 31) || !(pa >= 1 && pa <= 31)) return toast('Pon días entre 1 y 31');
      if (!t) { t = { c: cta }; T.push(t); } t.cierre = ci; t.pago = pa; t.linea = num($('tc-li').value) || 0; t.n = $('tc-n').value.trim() || cta; { const av = Math.round(num($('tc-av').value)); t.aviso = av >= 0 && av <= 20 ? av : 5; } if ($('tc-r')) { if ($('tc-r').value) t.res = $('tc-r').value; else delete t.res; }
      d.close(); changed(true); toast('Guardado ✓ · si cambiaste las fechas, vuelve a pasar tus fechas al Calendario'); };
    $('tc-cron').onclick = () => { if (!t) { const ci = Math.round(num($('tc-ci').value)), pa = Math.round(num($('tc-pa').value)); if (!(ci >= 1 && ci <= 31) || !(pa >= 1 && pa <= 31)) return toast('Primero pon el día de cierre y de pago'); t = { c: cta, cierre: ci, pago: pa, n: $('tc-n').value.trim() || cta }; T.push(t); save(); } tjCronDlg(cta); };
  }); }
function cuotaAdel(id) { const q = CUO().find(x => x.id === id); if (!q) return; const P = cuotaPlan(q), rest = P.filter(x => x.f > today()), m = r2(rest.reduce((t, x) => t + x.m, 0));
  ask(`¿Pagaste el resto de «${q.n}»?`, `Las ${rest.length} cuotas que faltan (${fmt(m)}) se anotan hoy de golpe y la compra queda terminada. Úsalo si adelantaste o pagaste todo con tu banco.`, 'Sí, lo pagué todo', () => { q.adel = today(); genCuotas(); changed(true); toast('Listo ✓ compra terminada'); }); }
function cuotasCard() {
  const L = CUO(); const t0 = today();
  return `<div class="card" style="margin-top:14px"><div class="row sp"><h3 style="margin:0">🧾 Compras en cuotas</h3><button type="button" class="ghost" data-cuonew style="min-height:36px;padding:2px 12px">＋ Nueva</button></div>
  <p class="xs sl" style="margin:4px 0 8px">La deuda entra completa a tu tarjeta (como en tu banco), pero en tu presupuesto solo cuenta la cuota de cada mes. Cada cuota se anota sola el día del cierre.</p>
  ${L.length ? L.map(q => { const P = cuotaPlan(q), b = P.filter(x => x.f <= t0).length, falta = r2(P.filter(x => x.f > t0).reduce((t, x) => t + x.m, 0)), nx = P.find(x => x.f > t0);
    return `<div style="padding:8px 0;border-top:1px solid var(--ln)"><div class="row sp"><b>${esc(q.n)}</b><span class="row" style="gap:4px;flex-wrap:nowrap">${falta > 0.004 ? `<button type="button" class="ghost xs" data-cuoadel="${esc(q.id)}" style="min-height:30px;padding:2px 8px">Pagué todo</button>` : ''}<button type="button" class="ghost xs" data-cuodel="${esc(q.id)}" style="min-height:30px;padding:2px 8px">Quitar</button></span></div><span class="xs sl">${esc(q.c)} · ${q.k} cuotas de ${esc(fmt(P[0].m))}${q.per ? ' · te lo devuelve @' + esc(q.per) : ''}</span>
    <div class="bar" style="margin-top:6px"><i style="width:${b / q.k * 100}%;background:var(--g)"></i></div><span class="xs">${b ? `Cuota ${b} de ${q.k}` : 'Aún no te cobran la 1.ª'} · ${falta > 0.004 ? `te faltan <b class="num">${esc(fmt(falta))}</b>${nx ? ` · la siguiente el ${esc(dshort(nx.f))}` : ''}` : '✔ terminada'}</span></div>`; }).join('') : '<p class="sm sl" style="margin:0">No tienes compras en cuotas. Si compras algo en cuotas, anótalo aquí (no en el formulario normal).</p>'}</div>`;
}
function cuotaNew() {
  const tcs = C().cuentas.filter(c => c.t === 'Tarjeta de crédito' && !c.off).map(c => c.n); if (!tcs.length) return toast('Primero añade tu tarjeta en Más → Cuentas');
  dialog(`<h3>🧾 Nueva compra en cuotas</h3><div class="grid" style="gap:8px">
  <div><label for="cu-n">¿Qué compraste?</label><input id="cu-n" placeholder="Ej. iPad para mi hermano"></div>
  <div class="f2"><div><label for="cu-t">Monto total (S/)</label><input id="cu-t" inputmode="decimal" placeholder="3399"></div><div><label for="cu-k">N.º de cuotas</label><input id="cu-k" inputmode="numeric" value="12"></div></div>
  <div class="f2"><div><label for="cu-c">Tarjeta</label><select id="cu-c">${tcs.map(c => opt(c)).join('')}</select></div><div><label for="cu-f">Fecha de compra</label><input id="cu-f" type="date" value="${today()}"></div></div>
  <div><label for="cu-s">Subcategoría (para tu presupuesto)</label><select id="cu-s">${subOptions('', 'Elige')}</select></div>
  <div><label for="cu-p">¿Alguien te lo devuelve? (opcional)</label><input id="cu-p" placeholder="Ej. Mamá"></div>
  <p id="cu-pv" class="sm" style="margin:0"></p></div>
  <div class="row" style="margin-top:10px"><button class="pri" id="cu-ok">Guardar</button><button data-close>Cancelar</button></div>`, d => {
    const read = () => ({ id: uid(), n: $('cu-n').value.trim(), tot: num($('cu-t').value), k: Math.round(num($('cu-k').value)), c: $('cu-c').value, f: $('cu-f').value || today(), sub: $('cu-s').value, per: $('cu-p').value.trim().replace(/^@/, '').split(/\s+/)[0] || '' });
    const pv = () => { const q = read(); if (!(q.tot > 0) || !(q.k >= 2)) { $('cu-pv').textContent = ''; return; } const P = cuotaPlan(q); $('cu-pv').innerHTML = `${q.k} cuotas de <b class="num">${esc(fmt(P[0].m))}</b> · la 1.ª entra en tu estado de cuenta del <b>${esc(dshort(P[0].f))}</b> y la última el ${esc(dshort(P.at(-1).f))}.${q.per ? ` Cada cuota quedará como que @${esc(q.per)} te la debe.` : ''}`; };
    ['cu-t', 'cu-k', 'cu-c', 'cu-f', 'cu-p'].forEach(i => $(i).addEventListener('input', pv)); pv();
    $('cu-p').addEventListener('change', () => { if ($('cu-p').value.trim() && [...$('cu-s').options].some(o => o.value === 'Préstamo o favor (se devuelve)')) { $('cu-s').value = 'Préstamo o favor (se devuelve)'; toast('Como te lo devuelven, lo puse como «Préstamo o favor»: no cuenta como gasto tuyo'); } });
    $('cu-ok').onclick = () => { const q = read(); if (!q.n) return toast('Escribe qué compraste'); if (!(q.tot > 0)) return toast('Escribe el monto total'); if (!(q.k >= 2 && q.k <= 60)) return toast('Pon entre 2 y 60 cuotas'); if (!q.sub) return toast('Elige la subcategoría');
      if (q.per && !(C().personas || []).some(p => p.n.toLowerCase() === q.per.toLowerCase())) (C().personas ??= []).push({ n: q.per, sd: 0 });
      ensureSubs(); q.gen = -1; CUO().push(q);
      S.D.movs.push({ id: uid(), f: q.f, c: q.c, d: `${q.n} (${q.k} cuotas)`, cg: q.tot, ab: 0, sm: SUB_CUO, det: 'compra en cuotas', cq: q.id, ts: Date.now() });
      const n = genCuotas(); d.close(); changed(true); toast(`Guardado ✓${n ? ` · ya anoté ${n} cuota${n === 1 ? '' : 's'} cobrada${n === 1 ? '' : 's'}` : ''}`); };
  });
}
function cuotaDel(id) { const q = CUO().find(x => x.id === id); if (!q) return;
  ask(`¿Quitar «${q.n}»?`, 'Se borran la compra y sus cuotas anotadas. Úsalo solo si la anotaste mal (si ya la terminaste de pagar, déjala: no molesta).', 'Sí, quitar', () => { S.D.movs = S.D.movs.filter(m => m.cq !== id && m.cu !== id); C().cuotas = CUO().filter(x => x.id !== id); changed(true); toast('Quitada'); }); }

/* ================= 📌 FIJOS DEL MES EN UN TOQUE ================= */
const FIJ = () => (C().fijos ??= []);
function fijosCard() { const ym = today().slice(0, 7), L = FIJ();
  if (!L.length) return C().fijosNo ? '' : `<div class="alert" style="background:var(--cd);color:var(--ink)">📌 <b>Tus fijos en un toque:</b> arma la lista de lo que pagas todos los meses (aporte, internet, celular…) y cada mes los anotas de golpe.<div class="row" style="gap:8px;margin-top:8px"><button type="button" class="pri" data-fijosed style="flex:1">Armar mi lista</button><button type="button" class="ghost" data-fijosno style="flex:1">Ahora no</button></div></div>`;
  if (C().fijosMes?.[ym]) return '';
  const tot = L.reduce((t, x) => t + (+x.m || 0), 0);
  return `<button type="button" class="alert" data-fijos style="width:100%;text-align:left;background:#e0f2fe;color:#101418">📌 Anota tus <b>${L.length} fijos de ${esc(MESL[+ym.slice(5) - 1])}</b> (${esc(fmt0(tot))}) · un toque</button>`; }
function fijosDlg() { const ym = today().slice(0, 7), L = FIJ(), cs = cuentasAct();
  const ya = x => S.D.movs.some(m => m._k.ym === ym && !m.nb && (m.fj === x.id || (norm2(m.d) === norm2(x.d) && (x.sm ? m._k.sub === x.sm : true))));
  dialog(`<h3>📌 Fijos de ${esc(MESL[+ym.slice(5) - 1])}</h3><p class="xs sl" style="margin:0">Marca los que ya pagaste o vas a pagar. Si un monto cambió, corrígelo aquí.</p>
  <div style="margin-top:8px">${L.map((x, i) => { const y = ya(x); return `<div style="display:grid;grid-template-columns:auto 1fr 96px;gap:8px;align-items:center;padding:8px 0;border-bottom:1px solid var(--ln)"><input type="checkbox" data-fk="${i}" ${y ? '' : 'checked'} style="width:22px;min-height:22px" aria-label="Anotar ${esc(x.d)}"><span><b class="sm">${esc(x.d)}</b><br><span class="xs sl">${esc(x.c)}${y ? ' · <span class="pos">ya anotado este mes</span>' : ''}</span></span><input data-fm="${i}" inputmode="decimal" value="${(+x.m).toFixed(2)}" aria-label="Monto ${esc(x.d)}" style="text-align:right"></div>`; }).join('')}</div>
  <div style="margin-top:8px"><label for="fj-f">Fecha</label><input id="fj-f" type="date" value="${today()}"></div>
  <div class="row" style="margin-top:10px"><button class="pri" id="fj-ok">Anotar los marcados</button><button class="ghost" id="fj-ed">✎ Editar mi lista</button></div><button class="ghost" id="fj-ya" style="margin-top:6px">Ya los anoté todos este mes</button>`, d => {
    $('fj-ed').onclick = () => fijosEdit();
    $('fj-ya').onclick = () => { (C().fijosMes ??= {})[ym] = 1; save(); d.close(); render(); toast('Listo, hasta el próximo mes'); };
    $('fj-ok').onclick = () => { const f = $('fj-f').value || today(), ts = Date.now(), add = [];
      L.forEach((x, i) => { if (!d.querySelector(`[data-fk="${i}"]`).checked) return; const m = num(d.querySelector(`[data-fm="${i}"]`).value); if (!(m > 0)) return; add.push({ id: uid(), f, c: cs.includes(x.c) ? x.c : cs[0], d: x.d, cg: m, ab: 0, sm: x.sm || '', det: x.det || '', fj: x.id, ts: ts + i }); });
      if (!add.length) return toast('Marca al menos uno'); S.D.movs.push(...add); (C().fijosMes ??= {})[ym] = 1; d.close(); changed(false);
      toast(`${add.length} fijo${add.length === 1 ? '' : 's'} anotado${add.length === 1 ? '' : 's'} ✓`, () => { const ids = new Set(add.map(a => a.id)); S.D.movs = S.D.movs.filter(m => !ids.has(m.id)); delete C().fijosMes[ym]; changed(false); toast('Deshecho'); }); };
  }); }
const norm2 = s => String(s || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/\s+/g, ' ').trim();
function fijosEdit() { const L = FIJ().map(x => ({ ...x })), cs = cuentasAct();
  const draw = () => dialog(`<h3>✎ Mis fijos</h3><p class="xs sl" style="margin:0">Lo que pagas todos los meses. El nombre es como quieres que salga en tus movimientos.</p>
  <div id="fe-l">${L.map((x, i) => `<div class="grid" style="gap:6px;padding:10px 0;border-bottom:1px solid var(--ln)"><div class="f2"><input data-e="d" data-i="${i}" value="${esc(x.d)}" placeholder="Ej. Internet Movistar" aria-label="Nombre"><input data-e="m" data-i="${i}" inputmode="decimal" value="${x.m ? (+x.m).toFixed(2) : ''}" placeholder="Monto" aria-label="Monto"></div><div class="f2"><select data-e="c" data-i="${i}" aria-label="Cuenta">${cs.map(c => opt(c, c, c === x.c)).join('')}</select><select data-e="sm" data-i="${i}" aria-label="Subcategoría">${subOptions(x.sm)}</select></div><button type="button" class="ghost xs" data-fdel="${i}" style="color:var(--r);min-height:32px">Quitar</button></div>`).join('') || '<p class="sm sl">Aún no hay fijos.</p>'}</div>
  <div class="row" style="margin-top:8px"><button type="button" id="fe-add">＋ Añadir uno</button><button type="button" class="ghost" id="fe-sug">✨ Sugerir de mis movimientos</button></div>
  <div class="row" style="margin-top:10px"><button class="pri" id="fe-ok">Guardar lista</button><button data-close>Cancelar</button></div>`, d => {
    const sync = () => d.querySelectorAll('[data-e]').forEach(el => { const x = L[+el.dataset.i]; x[el.dataset.e] = el.dataset.e === 'm' ? num(el.value) : el.value; });
    $('fe-add').onclick = () => { sync(); L.push({ id: uid(), d: '', m: 0, c: S.D.meta?.lastCta || cs[0], sm: '' }); draw(); };
    d.querySelector('#fe-l').onclick = e => { const b = e.target.closest('[data-fdel]'); if (!b) return; sync(); L.splice(+b.dataset.fdel, 1); draw(); };
    $('fe-sug').onclick = () => { sync(); const desde = addDays(today(), -62), seen = new Set(L.map(x => norm2(x.d))); let k = 0;
      for (const m of S.D.movs) { if (m.f < desde || m.nb || !(m._k.gc > 0) || grupo(m._k.sub) !== 'Fijos') continue; const key = norm2(m.d); if (seen.has(key)) continue; seen.add(key); L.push({ id: uid(), d: m.d, m: m._k.gc, c: m.c, sm: m.sm || m._k.sub }); k++; }
      draw(); toast(k ? `Agregué ${k} de tus gastos fijos de los últimos 2 meses: revisa montos y quita los que no van` : 'No encontré gastos fijos recientes: añádelos a mano'); };
    $('fe-ok').onclick = () => { sync(); const ok = L.filter(x => x.d.trim() && x.m > 0); C().fijos = ok.map(x => ({ id: x.id || uid(), d: x.d.trim(), m: r2(x.m), c: x.c, sm: x.sm || '' })); save(); d.close(); render(); toast(`Lista guardada · ${ok.length} fijo${ok.length === 1 ? '' : 's'}`); };
  }); draw(); }

/* ================= ⚡ GASTOS FRECUENTES: un toque y queda anotado ================= */
function frecuentes() {
  const desde = addDays(today(), -90), G = new Map(), no = new Set(C().frecNo || []);
  for (const m of S.D.movs) { if (m.f < desde || m.nb || m.cq || m.fj || m.g || !(m._k.gc > 0) || m._k.per.length) continue; const sub = m.sm || m._k.sub, key = norm2(m.d) + '|' + m.c + '|' + sub; if (no.has(key)) continue;
    const o = G.get(key) || { key, d: m.d, c: m.c, sm: sub, n: 0, am: new Map(), last: '' }; o.n++; o.am.set(m._k.gc, (o.am.get(m._k.gc) || 0) + 1); if (m.f > o.last) o.last = m.f; G.set(key, o); }
  return [...G.values()].map(o => { const [a, c] = [...o.am].sort((x, y) => y[1] - x[1] || (y[0] < x[0] ? -1 : 1))[0]; return { ...o, m: a, mc: c }; }).filter(o => o.n >= 3 && o.mc >= 2).sort((a, b) => b.n - a.n || (a.last < b.last ? 1 : -1)).slice(0, 6);
}
function frecRender() { const el = $('f-frec'); if (!el) return; const L = frecuentes(); S.frec = L;
  el.innerHTML = L.length ? `<p class="xs sl" style="margin:0 0 4px">⚡ Toca y queda anotado (hoy):</p><div class="chips">${L.map((o, i) => `<button type="button" class="chip" data-frec="${i}" style="border:1.5px solid var(--ln);background:var(--bg);cursor:pointer;font:inherit;font-weight:700;min-height:40px;padding:6px 12px">${SUBICO[o.sm] || '⚡'} ${esc(o.d.length > 16 ? o.d.slice(0, 15) + '…' : o.d)} ${esc(Number.isInteger(o.m) ? fmt0(o.m) : fmt(o.m))}</button>`).join('')}</div>` : ''; el.hidden = !L.length || S.ft !== 'g'; }

/* ================= 📅 PASAR FECHAS AL CALENDARIO DEL IPHONE (.ics) ================= */
function icsFile() {
  const ev = [], esc2 = s => String(s).replace(/[\\;,]/g, m => '\\' + m).replace(/\n/g, '\\n'), dt = f => f.replace(/-/g, ''), stamp = new Date().toISOString().replace(/[-:]/g, '').slice(0, 15) + 'Z';
  const add = (uidk, f, tit, desc = '', rr = '', hora = '', alarmDays = 1) => { const st = hora ? `DTSTART;TZID=America/Lima:${dt(f)}T${hora}00` : `DTSTART;VALUE=DATE:${dt(f)}`, en = hora ? '' : `DTEND;VALUE=DATE:${dt(addDays(f, 1))}`;
    ev.push(['BEGIN:VEVENT', `UID:dodo-${String(uidk).replace(/[^\w-]/g, '')}@dodo`, `DTSTAMP:${stamp}`, st, en, rr ? 'RRULE:' + rr : '', `SUMMARY:${esc2(tit)}`, desc ? `DESCRIPTION:${esc2(desc)}` : '', 'BEGIN:VALARM', 'ACTION:DISPLAY', `DESCRIPTION:${esc2(tit)}`, hora ? 'TRIGGER:PT0M' : (alarmDays ? `TRIGGER:-PT${24 * alarmDays - 9}H` : 'TRIGGER:PT9H'), 'END:VALARM', 'END:VEVENT'].filter(Boolean).join('\r\n')); };
  const t0 = today(), y0 = +t0.slice(0, 4), m0 = +t0.slice(5, 7) - 1; let n = 0;
  for (const t of C().tarjetas || []) for (const x of tjCiclos(t, t0, addDays(t0, 365))) { if (x.pa < t0) continue; if (x.mi >= t0) { add(`mi-${t.c}-${x.mi}`, x.mi, `⏰ Hoy pagas tu ${t.n || t.c}`, `Tu día: ${x.av} días antes de que venza (${x.pa}). Revisa en Dodo cuánto pagar. Paga el total, nunca el mínimo.`, '', '', 1); n++; } add(`pago-${t.c}-${x.pa}`, x.pa, `💳 Vence ${t.n || t.c}`, 'Último día del banco. Si no pagaste el total, págalo hoy.', '', '', 0); n++; }
  add('respaldo-semanal', (() => { let d = pd(t0); while (d.getDay() !== 0) d.setDate(d.getDate() + 1); return ymd(d); })(), '☁ Dodo: cuadrar cuentas y respaldar', 'Análisis → Cuentas → Cuadrar todas mis cuentas. Luego Más → Respaldar → OneDrive → E.C.', 'FREQ=WEEKLY;BYDAY=SU', '2000'); n++;
  const nm = ymd(new Date(y0, m0 + 1, 1));
  if (FIJ().length) { add('fijos-mes', nm, '📌 Dodo: anota tus fijos del mes', 'Abre Dodo → Hoy → «Anota tus fijos».', 'FREQ=MONTHLY;BYMONTHDAY=1', '0900'); n++; }
  add('fotos-mes', ymd(new Date(y0, m0 + 1, 2)), '📸 Dodo: respalda tus fotos del mes pasado', 'Metas → Mi día → Respaldar fotos.', 'FREQ=MONTHLY;BYMONTHDAY=2', '2000'); n++;
  add('plan-mes', ymd(new Date(y0, m0 + (+t0.slice(8, 10) > 24 ? 1 : 0), 24)), '📝 Dodo: haz tu P del mes que viene', 'Última semana del mes: revisa y ajusta en Mi plan → 🎯 Presupuesto tu plan del mes que viene en adelante, y termina de anotar este mes. Dodo la congela el día 5 (PF·PG·PA).', 'FREQ=MONTHLY;BYMONTHDAY=24', '0900'); n++;
  add('plan-anio', `${m0 >= 9 ? y0 + 1 : y0}-10-01`, '🗓️ Dodo: arma tu presupuesto del próximo año (P0)', 'Lo ideal: 3 meses antes. Congélalo antes del 1 de enero.', 'FREQ=YEARLY', '0900'); n++;
  add('cierre-anio', `${y0}-12-31`, '🎉 Dodo: cierre del año', 'Anota todo, cuadra todas tus cuentas, respalda y descarga tu Excel del año.', 'FREQ=YEARLY', '1800'); n++;
  add('utilidades', `${m0 >= 5 ? y0 + 1 : y0}-05-15`, '💰 ¿Llegaron tus utilidades?', 'Si llegaron, anótalas en Dodo con la empresa en Detalle.', 'FREQ=YEARLY', '', 0); n++;
  for (const a of [...(C().agenda || []), ...(C().plan?.cal || [])]) if (!a.ok && a.f >= t0 && a.q) { add(`ag-${a.f}-${norm2(a.q).slice(0, 20).replace(/\W/g, '')}`, a.f, `📌 ${a.q}${a.m ? ' · ' + fmt0(a.m) : ''}`, 'De tu Agenda en Dodo'); n++; }
  const fold = l => { const enc = new TextEncoder(); if (enc.encode(l).length <= 74) return l; const out = []; let cur = '', n = 0; for (const ch of l) { const b = enc.encode(ch).length; if (n + b > 73) { out.push(cur); cur = ' '; n = 1; } cur += ch; n += b; } out.push(cur); return out.join('\r\n'); };
  const txt = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Dodo//ES', 'CALSCALE:GREGORIAN', 'BEGIN:VTIMEZONE', 'TZID:America/Lima', 'BEGIN:STANDARD', 'DTSTART:19700101T000000', 'TZOFFSETFROM:-0500', 'TZOFFSETTO:-0500', 'TZNAME:-05', 'END:STANDARD', 'END:VTIMEZONE', ...ev, 'END:VCALENDAR'].join('\r\n').split('\r\n').map(fold).join('\r\n');
  return { file: new File([txt], 'Dodo_fechas.ics', { type: 'text/calendar' }), n };
}
async function exportCal() { const { file, n } = icsFile(); C().icsF = today(); save(); await shareFile(file, `Listo · ${n} recordatorios. Ábrelo y toca «Añadir todo»`); }

document.addEventListener('click', e => {
  const t = e.target;
  if (t.closest('[data-cuonew]')) return cuotaNew();
  const cd = t.closest('[data-cuodel]'); if (cd) return cuotaDel(cd.dataset.cuodel);
  const ca = t.closest('[data-cuoadel]'); if (ca) return cuotaAdel(ca.dataset.cuoadel);
  if (t.closest('[data-fijos]')) return fijosDlg();
  if (t.closest('[data-fijosed]')) return fijosEdit();
  if (t.closest('[data-fijosno]')) { C().fijosNo = 1; save(); render(); return toast('Ok · puedes armarla cuando quieras en Más'); }
  if (t.closest('[data-ics]')) return exportCal();
  const pg = t.closest('[data-prevgo]'); if (pg) return prevDlg(pg.dataset.prevgo);
  const fr = t.closest('[data-frec]'); if (fr) { const o = S.frec?.[+fr.dataset.frec]; if (!o) return; const m = { id: uid(), f: today(), c: o.c, d: o.d, cg: o.m, ab: 0, sm: o.sm, det: '', ts: Date.now() }; S.D.movs.push(m); changed(false); setTimeout(() => sugPrev(m.id), 50);
    return toast(`Anotado: ${o.d} ${fmt(o.m)}`, () => { S.D.movs = S.D.movs.filter(x => x.id !== m.id); changed(false); toast('Deshecho'); }); }
});

/* SUELDOS: concepto de cada pago (sale del Detalle que escribes: «grati», «liquidación», «utilidades», «quincena»…) */
function supEmp(m) { const emp = C().empresas || [], t = ((m.det || '') + ' ' + m.d).toUpperCase(); return emp.find(x => t.includes(String(x).toUpperCase())) || 'Sin empresa'; }
function supCon(m) {
  const t = ((m.det || '') + ' ' + m.d).toUpperCase(), d = +m.f.slice(8, 10);
  if (/LIQUID/.test(t)) return '🧾 Liquidación'; if (/UTILIDAD/.test(t)) return '💰 Utilidades'; if (/GRATI/.test(t)) return '🎁 Gratificación';
  if (/\bCTS\b/.test(t)) return '🏦 CTS'; if (/VACAC/.test(t)) return '🏖️ Vacaciones'; if (/BONO|BONIF/.test(t)) return '✨ Bono';
  if (/QUINCENA|ADELANTO|\bQ1\b/.test(t) || d <= 20) return '🌓 Quincena'; return '🌕 Fin de mes';
}
function supRow(m) { const c = supCon(m); return `<button type="button" class="mv" data-id="${esc(m.id)}">${ico(m._k.sub, m._k.cat)}<span><b>${esc(supEmp(m))}</b><span class="s"><span class="tag" style="--tc:var(--g)">${esc(c)}</span> ${esc(dshort(m.f))} · ${esc(m.c)}${m.det ? ' · ' + esc(m.det) : ''}</span></span><span class="a num pos">+${esc(fmt(m._k.ic).replace(/^S\/ /, ''))}</span></button>`; }
function aSue() {
  const y = S.ay; $('a-tit').textContent = `Tus sueldos · ${y}`;
  const L = S.D.movs.filter(m => m._k.y === y && m._k.sub === 'Sueldo / pagos PPA' && m._k.ic).sort((a, b) => a.f < b.f ? 1 : -1);
  if (!L.length) return '<p class="sl">No hay sueldos en este año.</p>';
  const by = Array(12).fill(0), E2 = {}, K2 = {}; for (const m of L) { by[+m.f.slice(5, 7) - 1] += m._k.ic; const e = supEmp(m), k = supCon(m); E2[e] = (E2[e] || 0) + m._k.ic; K2[k] = (K2[k] || 0) + m._k.ic; }
  const tot = by.reduce((s, x) => s + x, 0), meses = by.filter(x => x).length, best = by.indexOf(Math.max(...by)), lastM = L[0];
  const F = (S.supF ??= { e: '', c: '' }); if (F.e && !E2[F.e]) F.e = ''; if (F.c && !K2[F.c]) F.c = '';
  const LF = L.filter(m => (!F.e || supEmp(m) === F.e) && (!F.c || supCon(m) === F.c)), totF = LF.reduce((s, m) => s + m._k.ic, 0);
  const chips = (A, cur, at) => `<div class="chips" style="margin:6px 0">${['', ...A].map(k => `<button type="button" class="chip${cur === k ? ' ok' : ''}" ${at}="${esc(k)}" aria-pressed="${cur === k}" style="border:0;font:inherit;font-size:13px;font-weight:700">${k ? esc(k) : 'Todas'}</button>`).join('')}</div>`;
  const M = {}; for (const m of LF) (M[m.f.slice(0, 7)] ??= []).push(m);
  return `<div class="kpis"><div class="hl">Total del año<b class="num">${esc(fmt0(tot))}</b></div><div>Promedio por mes<b class="num">${esc(fmt0(tot / meses))}</b><small>en ${meses} meses con pago</small></div><div>Mejor mes<b>${MES[best]}</b><small>${esc(fmt0(by[best]))}</small></div><div>Último pago<b class="num">${esc(fmt0(lastM._k.ic))}</b><small>${esc(dshort(lastM.f))} · ${esc(supCon(lastM))}</small></div></div>
  <div class="card" style="margin-top:14px"><h3>Cada mes</h3><p class="xs sl" style="margin:2px 0 6px">Toca una barra para ver qué te pagaron ese mes.</p>${vbars(by.map((v, i) => ({ l: MES[i], v: [v], c: ['var(--g)'] })), { id: 'su' })}</div>
  <div class="card" style="margin-top:14px"><h3 style="margin-bottom:4px">Por empresa</h3><p class="xs sl" style="margin:0 0 6px">Toca una empresa para ver cada pago y su concepto.</p>${donut(Object.entries(E2).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ k, v })), { center: fmt0(tot), sub: 'sueldo', id: 'emp' })}</div>
  <div class="card" style="margin-top:14px"><h3 style="margin-bottom:4px">Por concepto</h3><p class="xs sl" style="margin:0 0 6px">Toca un concepto para ver sus pagos.</p>${donut(Object.entries(K2).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ k, v })), { center: fmt0(tot), sub: 'sueldo', id: 'con' })}</div>
  <div class="card" style="margin-top:14px"><h3>Cada pago</h3><p class="xs sl" style="margin:6px 0 0">🔎 Filtra por empresa</p>${chips(Object.keys(E2).sort(), F.e, 'data-supe')}<p class="xs sl" style="margin:4px 0 0">y por concepto</p>${chips(Object.keys(K2).sort(), F.c, 'data-supc')}<div class="row sp" style="margin-top:8px;padding:10px 12px;border-radius:12px;background:color-mix(in srgb,var(--g) 14%,transparent)"><b class="sm">${F.e || F.c ? esc([F.e, F.c].filter(Boolean).join(' · ')) : 'Todo ' + y} · ${LF.length} pagos</b><b class="num">${esc(fmt(totF))}</b></div>${Object.entries(M).map(([ym, A]) => `<div class="row sp" style="margin:12px 0 2px"><b class="sm">${esc(cap(MESL[+ym.slice(5) - 1]))}</b><b class="num sm">${esc(fmt(A.reduce((s, m) => s + m._k.ic, 0)))}</b></div>${A.map(supRow).join('')}`).join('')}
  <p class="xs sl" style="margin:10px 0 0">💡 El concepto sale de lo que escribes en <b>Detalle</b>: «grati», «liquidación», «utilidades», «CTS», «bono», «vacaciones» o «quincena». Si no dice nada, los pagos hasta el día 20 cuentan como quincena y los demás como fin de mes. Toca un pago para corregirlo.</p></div>`;
}
function meDeben() {
  const P = new Map((C().personas || []).map(p => [p.n.toLowerCase(), { n: p.n, sd: +p.sd || 0, pag: 0, dev: 0, last: '', movs: [] }]));
  const sinN = { n: 'Sin nombre (préstamos sin @)', sd: 0, pag: 0, dev: 0, last: '', movs: [] };
  for (const m of S.D.movs) { const k = m._k;
    if (k.per.length) for (const p of k.per) { let o = P.get(p.n.toLowerCase()); if (!o) { o = { n: p.n, sd: 0, pag: 0, dev: 0, last: '', movs: [], nuevo: true }; P.set(p.n.toLowerCase(), o); } if (k.neto < 0) o.pag += p.a; else o.dev += p.a; if (m.f > o.last) o.last = m.f; o.movs.push([m, p.a]); }
    else if (k.tipo === 'Préstamo') { if (k.neto < 0) sinN.pag -= k.neto; else sinN.dev += k.neto; sinN.movs.push([m, Math.abs(k.neto)]); } }
  const L = [...P.values()]; if (sinN.movs.length) L.push(sinN); for (const o of L) o.pend = r2(o.sd + o.pag - o.dev); return L;
}
function aDeb() {
  $('a-tit').textContent = 'Me deben';
  const L = meDeben(), te = L.reduce((s, o) => s + Math.max(0, o.pend), 0), le = L.reduce((s, o) => s + Math.max(0, -o.pend), 0);
  return `<div class="kpis"><div class="hl">Te deben<b class="num">${esc(fmt(te))}</b></div><div>Le debes tú<b class="num">${esc(fmt(le))}</b></div></div>
  <p class="xs sl">Se arma solo con el detalle de cada movimiento: «cena @Ana 60» = S/ 60 de ese pago son de Ana · «@Ana» = todo el pago fue por Ana · «@Ana» en un ingreso = Ana te devolvió.</p>
  <div class="lst">${L.sort((a, b) => Math.abs(b.pend) - Math.abs(a.pend)).map((o, i) => `<div class="r" style="cursor:pointer" data-p="${i}"><span><b>${esc(o.n)}</b>${o.nuevo ? ' <span class="badge">nuevo</span>' : ''}<br><span class="xs sl">Sin detalle ${esc(fmt0(o.sd))} · le pagaste ${esc(fmt0(o.pag))} · te devolvió ${esc(fmt0(o.dev))}${o.last ? ' · último ' + esc(dshort(o.last)) : ''}</span></span><b class="num ${o.pend > 0.004 ? 'pos' : o.pend < -0.004 ? 'neg' : 'sl'}">${Math.abs(o.pend) < 0.005 ? '✔ Al día' : (o.pend > 0 ? 'Te debe ' : 'Le debes ') + esc(fmt(Math.abs(o.pend)))}</b></div>`).join('')}</div><div id="deb-mv"></div>`;
}
function nextAgenda() { const A = [...(C().agenda || []).filter(x => !x.ok && x.f >= today()), ...(C().plan?.cal || []).filter(x => !x.ok && x.f >= today()).map(x => ({ f: x.f, q: x.q, m: x.e }))]; return A.sort((a, b) => a.f < b.f ? -1 : 1)[0] || null; }
function aAge() {
  $('a-tit').textContent = 'Agenda'; const A = (C().agenda || []).map((x, i) => [x, i]).sort((a, b) => a[0].f < b[0].f ? -1 : 1); const nx = A.find(([x]) => !x.ok && x.f >= today());
  return `<p class="sm sl" style="margin-top:0">Lo que tienes que hacer y cuándo. Toca ✔ cuando lo hagas.</p><div class="lst">${A.map(([x, i]) => { const d = Math.round((pd(x.f) - pd(today())) / 864e5); return `<div class="r"${nx && nx[1] === i ? ' style="background:var(--y);color:#101418;border-radius:10px;padding:8px"' : ''}><span><b>${esc(dshort(x.f))} ${x.f.slice(0, 4)}</b> · ${esc(x.q)}<br><span class="xs" style="opacity:.75">${esc(x.d.slice(0, 160))}${x.m ? ' · ' + esc(fmt0(x.m)) : ''}${!x.ok ? ` · ${d < 0 ? 'pasó' : d === 0 ? 'hoy' : 'en ' + d + ' días'}` : ''}</span></span><button class="${x.ok ? 'pri' : 'ghost'}" data-ag="${i}" aria-pressed="${!!x.ok}" aria-label="Hecho" style="min-height:38px;padding:4px 10px">✔</button></div>`; }).join('')}</div><button id="ag-add" style="margin-top:12px;width:100%">Agregar a la agenda</button>`;
}
function addAgenda() {
  dialog(`<h3>Nuevo en la agenda</h3><div><label for="ag-f">Fecha</label><input id="ag-f" type="date" value="${S.a === 'plan' && S.cd ? S.cd : today()}"></div><div><label for="ag-q">Qué hacer</label><input id="ag-q"></div><div><label for="ag-d">Dónde / cómo (opcional)</label><input id="ag-d"></div><div><label for="ag-m">Monto (opcional)</label><input id="ag-m" inputmode="decimal"></div><div class="row"><button class="pri" id="ag-ok">Guardar</button><button data-close>Cancelar</button></div>`, d => {
    $('ag-ok').onclick = () => { const q = $('ag-q').value.trim(); if (!q) return toast('Escribe qué hacer'); (C().agenda ??= []).push({ f: $('ag-f').value || today(), q, d: $('ag-d').value.trim(), p: '', m: num($('ag-m').value) || 0, ok: false }); d.close(); save(); renderA(); };
  });
}
/* ---------- 🗺️ MI PLAN (v14): ingresos como partidas + reparto por cuenta → calendario, escenarios, historial ---------- */
// feriados nacionales del Perú (fijos + Jueves y Viernes Santo)
const FER_PE = ['01-01', '05-01', '06-07', '06-29', '07-23', '07-28', '07-29', '08-06', '08-30', '10-08', '11-01', '12-08', '12-09', '12-25'];
const _ferC = {};
function feriadosPE(y) { if (_ferC[y]) return _ferC[y]; const a = y % 19, b = Math.floor(y / 100), c = y % 100, d = Math.floor(b / 4), e = b % 4, f = Math.floor((b + 8) / 25), g = Math.floor((b - f + 1) / 3), h = (19 * a + b - d - g + 15) % 30, i = Math.floor(c / 4), k = c % 4, l = (32 + 2 * e + 2 * i - h - k) % 7, m = Math.floor((a + 11 * h + 22 * l) / 451), mo = Math.floor((h + l - 7 * m + 114) / 31), dy = ((h + l - 7 * m + 114) % 31) + 1;
  const pas = new Date(y, mo - 1, dy), jue = new Date(pas), vie = new Date(pas); jue.setDate(pas.getDate() - 3); vie.setDate(pas.getDate() - 2);
  return (_ferC[y] = new Set([...FER_PE.map(x => `${y}-${x}`), ymd(jue), ymd(vie)])); }
const esFeriado = f => feriadosPE(+f.slice(0, 4)).has(f);
const ING_T = { q: ['🌓', 'Quincena', 15], fm: ['🌕', 'Fin de mes', 30], g: ['🎁', 'Gratificación', 15], cts: ['🏦', 'CTS', 15], o: ['✨', 'Otro ingreso', 30] };
const REP_B = () => [['g', `🛒 Gasto del mes (${C().plan?.ctaGastos || 'BCP Presupuesto'})`], ...BUCKETS.map(b => [b.k, b.n]), ['cta', '💵 Se queda en una cuenta (sin intereses)']];
const REP_K = { fijo: 'S/ fijo', meta: 'Hasta completar tu fondo de paz mental', pres: 'El presupuesto del mes siguiente', resto: 'Todo lo que queda' };
// tus ingresos de siempre → partidas (una sola vez)
function migrarIngresos(p) {
  if (!p || p.ingP || !p.ingresos) return; const half = r2((p.conciertos || 0) / 2), v = k => p.ingresos.map(r => r2(+r[k] || 0));
  const L = [{ id: uid(), d: 'Quincena', t: 'q', dia: 15, e0: 'c', v: v('q'), rep: [...(half ? [{ b: 'co', k: 'fijo', m: half }] : []), { b: 'pi', k: 'meta' }, { b: 'al', k: 'resto' }] },
    { id: uid(), d: 'Fin de mes', t: 'fm', dia: 30, e0: 'c', v: v('fm'), rep: [{ b: 'g', k: 'pres' }, ...(half ? [{ b: 'co', k: 'fijo', m: half }] : []), ...(p.etf ? [{ b: 'in', k: 'fijo', m: p.etf, from: p.etfMes || 1 }] : []), { b: 'pi', k: 'meta' }, { b: 'al', k: 'resto' }] }];
  if (v('g').some(x => x)) L.push({ id: uid(), d: 'Gratificación + bonificación', t: 'g', dia: 15, e0: 'c', v: v('g'), rep: [{ b: 'pi', k: 'meta' }, { b: 'al', k: 'resto' }] });
  if (v('cts').some(x => x)) L.push({ id: uid(), d: 'CTS', t: 'cts', dia: 15, e0: 'c', v: v('cts'), rep: [{ b: 'cts', k: 'resto' }] });
  if (v('o').some(x => x)) L.push({ id: uid(), d: 'Otros ingresos', t: 'o', dia: 30, e0: 'c', v: v('o'), rep: [{ b: 'pi', k: 'meta' }, { b: 'al', k: 'resto' }] });
  const y = p.anio, old = p.cal || []; p.cal0 = old.filter(c => c.f < `${y}-01-01`).map(c => ({ ...c, pre: true }));
  p.calOk = {}; for (const c of old) if (c.ok && c.f >= `${y}-01-01`) { const t = /quincena/i.test(c.q) ? 'q' : /cts/i.test(c.q) ? 'cts' : 'fm', x = L.find(z => z.t === t); if (x) p.calOk[`${x.id}|${c.f.slice(0, 7)}`] = true; }
  p.ingP = L; p.migr14 = today();
}
const ingHab = x => x.hab ?? x.t !== 'o'; // el sueldo se adelanta si cae feriado; un regalo en efectivo llega el día que es
const ingDate = (x, y, m) => { const d = +x.dia || ING_T[x.t]?.[2] || 30, f0 = new Date(y, m - 1, Math.min(d, new Date(y, m, 0).getDate())); if (ingHab(x)) while (f0.getDay() === 0 || f0.getDay() === 6 || esFeriado(ymd(f0))) f0.setDate(f0.getDate() - 1); return ymd(f0); };
// arma «qué haces cada día que entra plata» con tus reglas de reparto
function genCal(p, conPos) {
  const y = p.anio, out = [], fb = BUCKETS[0]; let need = Math.max(0, (p.metaFondo || 0) - bucketReal(fb, today() < `${y - 1}-12-31` ? today() : `${y - 1}-12-31`) - (today() <= `${y - 1}-12-31` ? (p.cal0 || []).filter(c => !c.ok).reduce((t, c) => t + (+c.pi || 0), 0) : 0));
  const ev = []; for (const x of p.ingP || []) { if (x.e0 === 'v' && !conPos) continue; for (let i = 0; i < 12; i++) { const amt = r2(+x.v?.[i] || 0); if (amt > 0) ev.push({ x, i, f: ingDate(x, y, i + 1), amt }); } }
  ev.sort((a, b) => a.f < b.f ? -1 : a.f > b.f ? 1 : (p.ingP.indexOf(a.x) - p.ingP.indexOf(b.x)));
  for (const { x, i, f, amt } of ev) { const o = { f, q: `${x.d} de ${MESL[i]}`, e: amt, g: 0, co: 0, pi: 0, al: 0, in: 0, cts: 0, key: `${x.id}|${y}-${pad(i + 1)}`, pid: x.id, pos: x.e0 === 'v' }; let rem = amt;
    for (const r of x.rep || [{ b: 'al', k: 'resto' }]) { if (rem <= 0) break; if (r.from && i + 1 < r.from) continue; let v = 0;
      if (r.k === 'fijo') v = Math.min(+r.m || 0, rem); else if (r.k === 'meta') { v = Math.min(need, rem); need -= v; } else if (r.k === 'pres') { const nx = i === 11 ? `${y + 1}-01` : `${y}-${pad(i + 2)}`, need = r2(conPos ? topeOpt(nx) : topeMonth(nx)); v = Math.min(need, rem); if (v) o.q = `${x.d} de ${MESL[i]} → separa ${i === 11 ? 'ENERO ' + (y + 1) : MESL[i + 1].toUpperCase()}`;
        if (need > rem) { const falta = r2(need - rem); o.g = r2((o.g || 0) + falta); o.al = r2((o.al || 0) - falta); o.q += ` (no alcanza: saca ${fmt0(falta)} de tu ahorro)`; } } else v = rem;
      v = r2(v); if (v > 0) { if (r.b === 'cta') { const bk = BUCKETS.find(b => b.c.includes(r.c || 'Efectivo')); if (bk) o[bk.k] = r2((o[bk.k] || 0) + v); else (o.cta ??= {})[r.c || 'Efectivo'] = r2((o.cta[r.c || 'Efectivo'] || 0) + v); } else o[r.b] = r2((o[r.b] || 0) + v); rem = r2(rem - v); } }
    if (rem > 0) o.al = r2(o.al + rem); // lo que ninguna regla tomó va a tu ahorro de resto
    o.ok = !!p.calOk?.[o.key]; out.push(o); }
  return out;
}
// el calendario y los ingresos de cada mes se rearman solos cada vez que cambias algo
function syncPlan() { const p = C().plan; if (!p) return; migrarIngresos(p); if (!p.ingP) return;
  // la separación de ENERO del fin de mes de diciembre anterior sigue a tu presupuesto de enero (lo que no se usa va a Pibank)
  for (const c of p.cal0 || []) if (/separa ENERO/i.test(c.q)) { const tot = r2((+c.g || 0) + (+c.pi || 0)), g = Math.min(topeMonth(`${p.anio}-01`), tot); c.g = r2(g); c.pi = r2(tot - g); }
  p.ingresos = MESL.map((m, i) => { const o = { m: cap(m), q: 0, fm: 0, g: 0, cts: 0, o: 0 }; for (const x of p.ingP) if (x.e0 !== 'v') o[x.t in o ? x.t : 'o'] = r2(o[x.t in o ? x.t : 'o'] + (+x.v?.[i] || 0)); return o; });
  p.cal = [...(p.cal0 || []), ...genCal(p, false)].sort((a, b) => a.f < b.f ? -1 : 1); }
// cuánto cambia tu 31-dic con una decisión
function planEnd() { try { const SP = savingsPlan(); return SP ? SP.liveEnd : null; } catch (e) { return null; } }
function conImpacto(fn, msg = 'Guardado ✓') { const a = planEnd(); fn(); syncPlan(); recompute(true); const b = planEnd(); save(); render();
  if (a != null && b != null && Math.abs(b - a) >= 1) toast(`${msg} · tu 31-dic: ${fmt0(a)} → ${fmt0(b)} (${b > a ? '+' : '−'}${fmt0(Math.abs(b - a))})`); else toast(msg); }
function ingEdit(id) {
  const p = C().plan, x = id ? p.ingP.find(z => z.id === id) : null, y = p.anio, t0 = x?.t || 'o', v0 = x?.v || Array(12).fill(0), rep0 = x?.rep || [{ b: 'pi', k: 'meta' }, { b: 'al', k: 'resto' }];
  const repRow = (r, j) => `<div class="row" data-rr="${j}" style="gap:4px;flex-wrap:wrap;margin:4px 0;padding:6px;border-radius:10px;background:var(--cd)"><select data-rb style="flex:1;min-width:140px">${REP_B().map(([k, n]) => `<option value="${k}"${r.b === k ? ' selected' : ''}>${esc(n)}</option>`).join('')}</select><select data-rc style="flex:1;min-width:140px${r.b === 'cta' ? '' : ';display:none'}" aria-label="Cuenta">${cuentasAct().map(c => `<option${(r.c || 'Efectivo') === c ? ' selected' : ''}>${esc(c)}</option>`).join('')}</select><select data-rk style="flex:1;min-width:140px">${Object.entries(REP_K).map(([k, n]) => `<option value="${k}"${r.k === k ? ' selected' : ''}>${esc(n)}</option>`).join('')}</select><input data-rm inputmode="decimal" placeholder="S/" value="${r.m ?? ''}" style="width:80px" aria-label="Monto fijo"><input data-rf inputmode="numeric" placeholder="desde mes (1–12)" value="${r.from ?? ''}" style="width:120px" aria-label="Desde el mes"><button type="button" class="ghost" data-rx aria-label="Quitar regla" style="min-height:36px">✕</button></div>`;
  dialog(`<h3>${x ? '✏️ ' + esc(x.d) : '➕ Nuevo ingreso'}</h3>
  <div><label for="ig-d">Nombre</label><input id="ig-d" value="${esc(x?.d || '')}" placeholder="Ej. Mesada de papá · Bono navideño · Utilidades"></div>
  <div class="f2" style="margin-top:8px"><div><label for="ig-t">Tipo</label><select id="ig-t">${Object.entries(ING_T).map(([k, [i, n]]) => `<option value="${k}"${t0 === k ? ' selected' : ''}>${i} ${n}</option>`).join('')}</select></div><div><label for="ig-dia">Día que llega</label><input id="ig-dia" inputmode="numeric" value="${x?.dia || ING_T[t0][2]}"></div></div>
  <label class="sm" style="display:flex;gap:8px;align-items:center;margin-top:6px"><input type="checkbox" id="ig-hab" style="width:20px;min-height:20px"${(x ? ingHab(x) : t0 !== 'o') ? ' checked' : ''}> Si cae sábado, domingo o feriado, llega el día hábil anterior (como el sueldo). Desmárcalo para un regalo o efectivo que llega ese día sí o sí.</label>
  <div style="margin-top:8px"><label for="ig-e">¿Qué tan seguro?</label><select id="ig-e"><option value="c"${(x?.e0 || 'c') === 'c' ? ' selected' : ''}>✅ Seguro · cuenta en tu plan</option><option value="v"${x?.e0 === 'v' ? ' selected' : ''}>❔ Iniciativa · puede ser (solo en 🚀 Con iniciativas)</option></select></div>
  <p class="sm" style="margin:12px 0 4px"><b>¿Cuánto llega cada mes de ${y}?</b> <span class="xs sl">Escribe solo en los meses en que llega; deja vacíos los demás.</span></p>

  <div style="display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px">${MESL.map((m, i) => `<div><label for="ig-v${i}" class="xs">${cap(m)}</label><input id="ig-v${i}" data-igv="${i}" inputmode="decimal" value="${v0[i] || ''}" style="text-align:right"></div>`).join('')}</div>
  <div class="row" style="gap:6px;flex-wrap:wrap;margin-top:8px;padding:6px 8px;border-radius:10px;background:var(--cd)"><span class="xs sl" style="width:100%">⚡ Atajo (opcional): pon un monto y llena varios meses de golpe</span><input id="ig-all" inputmode="decimal" placeholder="S/" style="width:90px" aria-label="Monto para todos los meses"><button type="button" class="ghost" id="ig-allb" style="min-height:38px">En los 12 meses</button><span class="xs sl">o solo desde</span><select id="ig-from" aria-label="Desde el mes">${MESL.map((m, i) => `<option value="${i}">${cap(m)}</option>`).join('')}</select><button type="button" class="ghost" id="ig-fromb" style="min-height:38px">hasta dic</button></div>
  ${t0 === 'fm' || t0 === 'q' ? `<details style="margin-top:10px"><summary class="sm"><b>🧮 Calcular con mi sueldo</b> (quincena, fin de mes y grati de los 12 meses)</summary>
    <p class="xs sl">Fin de mes = sueldo + movilidad × días hábiles (sin feriados) − AFP − seguro − quincena. Pon el aumento si ya te lo confirmaron.</p>
    <div class="f2"><div><label for="sc-b">Sueldo base (S/)</label><input id="sc-b" inputmode="decimal" value="${p.sueldoCalc?.b || 2200}"></div><div><label for="sc-mv">Movilidad por día (S/)</label><input id="sc-mv" inputmode="decimal" value="${p.sueldoCalc?.mv ?? 10}"></div></div>
    <div class="f2"><div><label for="sc-afp">AFP + prima (%)</label><input id="sc-afp" inputmode="decimal" value="${p.sueldoCalc?.afp ?? 11.37}"></div><div><label for="sc-seg">Seguro particular (S/ al mes)</label><input id="sc-seg" inputmode="decimal" value="${p.sueldoCalc?.seg ?? 12.92}"></div></div>
    <div class="f2"><div><label for="sc-q">Quincena (% del sueldo)</label><input id="sc-q" inputmode="decimal" value="${p.sueldoCalc?.q ?? 40}"></div><div><label for="sc-bon">Bonificación de la grati (%)</label><input id="sc-bon" inputmode="decimal" value="${p.sueldoCalc?.bon ?? 6.75}"></div></div>
    <div class="f2"><div><label for="sc-am">Aumento desde (mes)</label><select id="sc-am"><option value="">Sin aumento</option>${MESL.map((m, i) => `<option value="${i}"${p.sueldoCalc?.am === i ? ' selected' : ''}>${cap(m)}</option>`).join('')}</select></div><div><label for="sc-ab">Nuevo sueldo (S/)</label><input id="sc-ab" inputmode="decimal" value="${p.sueldoCalc?.ab || ''}"></div></div>
    <button type="button" class="pri" id="sc-go" style="margin-top:6px">Calcular y llenar quincena, fin de mes y grati</button></details>` : ''}
  <p class="sm" style="margin:12px 0 4px"><b>🔀 ¿A dónde va?</b> <span class="xs sl">(en orden: cada regla toma su parte de lo que queda)</span></p>
  <div id="ig-rep">${rep0.map(repRow).join('')}</div><button type="button" class="ghost" id="ig-radd" style="min-height:38px">➕ Añadir regla</button>
  <p id="ig-prev" class="sm" aria-live="polite" style="margin:10px 0 0;padding:8px 10px;border-radius:10px;background:var(--cd)"></p>
  <div class="row" style="margin-top:12px"><button class="pri" id="ig-ok">Guardar</button>${x ? '<button id="ig-del">Borrar</button>' : ''}<button data-close>Cancelar</button></div>`, d => {
    const readRep = () => [...$('ig-rep').querySelectorAll('[data-rr]')].map(r => { const o = { b: r.querySelector('[data-rb]').value, k: r.querySelector('[data-rk]').value }; if (o.b === 'cta') o.c = r.querySelector('[data-rc]').value; const m = num(r.querySelector('[data-rm]').value), f = +r.querySelector('[data-rf]').value; if (o.k === 'fijo') o.m = r2(m || 0); if (f >= 1 && f <= 12) o.from = f; return o; });
    const readV = () => MESL.map((_, i) => r2(num($('ig-v' + i).value) || 0));
    const pv = () => { const v = readV(), tot = r2(v.reduce((a, b) => a + b, 0)), i = v.findIndex(z => z > 0); if (i < 0) { $('ig-prev').textContent = 'Pon el monto de al menos un mes.'; return; }
      const fake = { ...C().plan, ingP: [{ id: 'tmp', d: $('ig-d').value || 'Ingreso', t: $('ig-t').value, dia: +$('ig-dia').value || 30, hab: $('ig-hab').checked, e0: 'c', v, rep: readRep() }], calOk: {} }, c = genCal(fake, true).find(z => z.key.endsWith(`${y}-${pad(i + 1)}`));
      $('ig-prev').innerHTML = `En ${y}: <b>${esc(fmt(tot))}</b>.${c ? ` Ej. ${esc(dshort(c.f))}: ${esc(fmt(c.e))} → ${[...REP_B().filter(([k]) => k !== 'cta' && c[k]).map(([k, n]) => esc(n.replace(/ \(.*\)/, '')) + ' ' + esc(fmt0(c[k]))), ...Object.entries(c.cta || {}).map(([n, v]) => esc(n) + ' ' + esc(fmt0(v)))].join(' · ')}` : ''}${$('ig-e').value === 'v' ? '<br>❔ No entra en tu plan base: solo en «🚀 Con iniciativas».' : ''}`; };
    const wire = () => { $('ig-rep').querySelectorAll('[data-rb]').forEach(sl => sl.onchange = () => { sl.closest('[data-rr]').querySelector('[data-rc]').style.display = sl.value === 'cta' ? '' : 'none'; pv(); }); $('ig-rep').querySelectorAll('[data-rx]').forEach(b => b.onclick = () => { b.closest('[data-rr]').remove(); pv(); }); $('ig-rep').querySelectorAll('input,select').forEach(i => i.oninput = pv); };
    wire(); d.querySelectorAll('[data-igv],#ig-e,#ig-t,#ig-dia,#ig-d').forEach(i => i.addEventListener('input', pv)); pv();
    $('ig-t').addEventListener('change', () => { $('ig-dia').value = ING_T[$('ig-t').value][2]; $('ig-hab').checked = $('ig-t').value !== 'o'; pv(); }); $('ig-hab').addEventListener('change', pv);
    $('ig-radd').onclick = () => { const rs = readRep(); $('ig-rep').innerHTML = [...rs, { b: 'al', k: 'resto' }].map(repRow).join(''); wire(); pv(); };
    $('ig-allb').onclick = () => { const v = num($('ig-all').value); if (!(v >= 0)) return toast('Escribe el monto'); MESL.forEach((_, i) => $('ig-v' + i).value = v); pv(); };
    $('ig-fromb').onclick = () => { const v = num($('ig-all').value), f = +$('ig-from').value; if (!(v >= 0)) return toast('Escribe el monto arriba'); for (let i = f; i < 12; i++) $('ig-v' + i).value = v; pv(); };
    if ($('sc-go')) $('sc-go').onclick = () => { const sc = { b: num($('sc-b').value), mv: num($('sc-mv').value) || 0, afp: num($('sc-afp').value) || 0, seg: num($('sc-seg').value) || 0, q: num($('sc-q').value) || 0, bon: num($('sc-bon').value) || 0, am: $('sc-am').value === '' ? null : +$('sc-am').value, ab: num($('sc-ab').value) || 0 };
      if (!(sc.b > 0)) return toast('Escribe tu sueldo base'); if (sc.am != null && !(sc.ab > 0)) return toast('Escribe el nuevo sueldo');
      const base = i => sc.am != null && i >= sc.am ? sc.ab : sc.b, qv = MESL.map((_, i) => r2(base(i) * sc.q / 100)), fmv = MESL.map((_, i) => r2(base(i) + sc.mv * diasHab(`${y}-${pad(i + 1)}`) - base(i) * sc.afp / 100 - sc.seg - qv[i])), gv = MESL.map((_, i) => i === 6 || i === 11 ? r2(base(i) * (1 + sc.bon / 100)) : 0);
      conImpacto(() => { p.sueldoCalc = sc; const put = (t, d, v, dia, rep) => { let z = p.ingP.find(q => q.t === t && q.e0 !== 'v'); if (!z) p.ingP.push(z = { id: uid(), d, t, dia, e0: 'c', rep }); z.v = v; };
        put('q', 'Quincena', qv, 15, [{ b: 'pi', k: 'meta' }, { b: 'al', k: 'resto' }]); put('fm', 'Fin de mes', fmv, 30, [{ b: 'g', k: 'pres' }, { b: 'pi', k: 'meta' }, { b: 'al', k: 'resto' }]); put('g', 'Gratificación + bonificación', gv, 15, [{ b: 'pi', k: 'meta' }, { b: 'al', k: 'resto' }]); }, 'Sueldo calculado ✓');
      d.close(); };
    $('ig-ok').onclick = () => { const o = { d: $('ig-d').value.trim(), t: $('ig-t').value, dia: Math.min(31, Math.max(1, +$('ig-dia').value || 30)), hab: $('ig-hab').checked, e0: $('ig-e').value, v: readV(), rep: readRep() };
      if (!o.d) return toast('Ponle un nombre'); if (!o.v.some(z => z > 0)) return toast('Pon el monto de al menos un mes');
      d.close(); conImpacto(() => { if (x) Object.assign(x, o); else p.ingP.push({ id: uid(), ...o }); }, o.e0 === 'v' ? 'Guardado como ❔ iniciativa' : 'Guardado ✓'); };
    if (x) $('ig-del').onclick = () => { d.close(); const i = p.ingP.indexOf(x); conImpacto(() => p.ingP.splice(i, 1), 'Ingreso borrado'); };
  });
}
// 🛡️ seguro vs 🚀 con lo posible (lo ❔ que llegue va TODO al ahorro: tus gastos no suben)
function altCal(p, desde) { const base = p.cal || [], alt = genCal(p, true); return desde ? [...base.filter(c => c.f <= desde), ...alt.filter(c => c.f > desde)] : [...(p.cal0 || []), ...alt]; }
const hayIniciativas = () => (C().plan?.ingP || []).some(x => x.e0 === 'v') || (C().part || []).some(x => x.e0 === 'v' || Object.values(x.est || {}).includes('v'));
function posibleEnd(SP) { const p = C().plan; if (!hayIniciativas()) return null; const t = today(), y = p.anio, T = { ...TASAS0, ...(C().tasas || {}) }, sv = p.cal, end = r => BUCKETS.reduce((s, b) => s + (r[b.k][12]?.s || 0), 0);
  const base = runDaily(y, 1, SP.pres.start, T); let alt; try { p.cal = altCal(p, t); alt = runDaily(y, 1, SP.pres.start, T); } finally { p.cal = sv; }
  const t2 = today(), cta = genCal(p, true).filter(c => c.pos && c.f > t2).reduce((s, c) => s + Object.values(c.cta || {}).reduce((a, b) => a + b, 0), 0);
  return { end: r2(SP.liveEnd + end(alt) - end(base) + cta) }; }
const posMes = i => r2((C().plan?.ingP || []).filter(x => x.e0 === 'v').reduce((t, x) => t + (+x.v?.[i] || 0), 0));
// presupuesto «con iniciativas»: tu PF0 + lo que darían tus ingresos ❔ (con sus días e intereses)
function posPF0(y, pres) { const p = C().plan; if (!hayIniciativas()) return null;
  const T = { ...TASAS0, ...(pres.T || C().tasas || {}) }, end = r => BUCKETS.reduce((s, b) => s + (r[b.k][12]?.s || 0), 0), base = runDaily(y, 1, pres.start, T), sv = p.cal; let alt;
  try { p.cal = altCal(p); alt = runDaily(y, 1, pres.start, T); } finally { p.cal = sv; }
  const presEnd = BUCKETS.reduce((t, b) => t + (pres.b[b.k][11]?.s || 0), 0);
  const cta = genCal(p, true).filter(c => c.pos && c.f >= `${y}-01-01`).reduce((s, c) => s + Object.values(c.cta || {}).reduce((a, b) => a + b, 0), 0);
  return { end: r2(presEnd + end(alt) - end(base) + cta), e: MESL.map((_, i) => posMes(i)), g: MESL.map((_, i) => topeOpt(`${y}-${pad(i + 1)}`)) }; }
function planCardTop(SP) { const p = C().plan, y = p.anio, fr = !!p.snap, hasPos = hayIniciativas();
  const presC = SP ? SP.presEnd : null, projC = SP ? SP.liveEnd : null;
  const presI = hasPos ? (fr ? p.snap.pos?.end ?? null : (SP && posPF0(y, SP.pres)?.end)) : null, projI = hasPos && SP ? (posibleEnd(SP)?.end ?? projC) : null;
  const realHoy = r2(BUCKETS.reduce((s, b) => s + bucketReal(b, today()), 0)), L = [...new Set((p.ingP || []).filter(x => x.e0 === 'v').map(x => x.d))], LG = [...new Set((C().part || []).filter(x => x.e0 === 'v' || Object.values(x.est || {}).includes('v')).map(x => x.d))];
  const c = v => v == null ? '—' : esc(fmt0(v));
  const pend = fr ? [] : (p.cal0 || []).filter(x => !x.ok && x.f <= today());
  return `<div class="card" style="margin-bottom:12px"><h3 style="margin:0 0 6px">¿Cuánto tendrás al 31-dic-${y}?</h3>
  <table style="width:100%;table-layout:fixed;font-size:13.5px"><colgroup><col style="width:40%"><col style="width:30%"><col style="width:30%"></colgroup><thead><tr><th></th><th style="text-align:right;white-space:normal;line-height:1.2">🛡️<br>Base</th><th style="text-align:right;white-space:normal;line-height:1.2">🚀<br>Iniciativas</th></tr></thead><tbody>
  <tr><th scope="row" style="text-align:left;white-space:normal">🎯 Presupuesto<br><span class="xs sl">${fr ? 'PF0 · PF0i' : 'se congela'}</span></th><td class="num"><b>${c(presC)}</b></td><td class="num">${c(presI)}</td></tr>
  <tr><th scope="row" style="text-align:left;white-space:normal">🔮 Proyección<br><span class="xs sl">PFx · PFxi</span></th><td class="num"><b>${c(projC)}</b></td><td class="num">${c(projI)}</td></tr>
  <tr><th scope="row" style="text-align:left;white-space:normal">✅ Real<br><span class="xs sl">lo que tienes hoy</span></th><td class="num" colspan="2" style="text-align:center"><b>${c(realHoy)}</b></td></tr></tbody></table>
  ${pend.length ? `<p class="xs" style="margin:8px 0 0;padding:6px 8px;border-radius:8px;background:var(--y);color:#101418">⚠️ Antes de congelar: en 📅 Calendario marca ✔ lo que ya hiciste de diciembre (${pend.map(x => esc(dshort(x.f))).join(', ')}). Si no, Dodo lo contaría dos veces.</p>` : ''}
  <p class="xs sl" style="margin:6px 0 0">🛡️ <b>Base</b> (tu base oficial): solo lo ✅ comprometido, en ingresos y en gastos. 🚀 <b>Con iniciativas</b>: tu base + tus iniciativas ❔, con su ingreso${L.length ? ' (' + esc(L.join(', ')) + ')' : ''} y su gasto${LG.length ? ' (' + esc(LG.slice(0, 4).join(', ')) + (LG.length > 4 ? '…' : '') + ')' : ''}. Lo demás es igual: si entra más, <b>no gastas más</b> 💪, va al ahorro.${hasPos ? '' : ' Marca algo como ❔ para ver la diferencia.'}</p>
  <div class="row sp" style="margin-top:8px;gap:8px;flex-wrap:wrap"><span class="sm">${fr ? `🧊 Presupuesto congelado el ${esc(dshort(p.snap.at))} (PF0)${(() => { const sn = p.snap, tot = o => BUCKETS.reduce((t, b) => t + (+o?.[b.k] || 0), 0); if (sn.ini === 'prov' && !sn.start0) return `<br><span class="xs sl">🏁 Tus saldos de partida se cambiarán por los reales del 31-dic (quedan fijos el 5-ene).</span>`; if (sn.start0) return `<br><span class="xs sl">🏁 Saldos de partida: proyectados ${esc(fmt0(tot(sn.start0)))} → reales del 31-dic ${esc(fmt0(tot(sn.start)))}${sn.ini === 'prov' ? ' (se siguen ajustando hasta el 5-ene)' : ' ✓ fijos'}</span>`; return ''; })()}` : `🧊 Tu presupuesto (PF0) aún no está congelado`}</span>${fr ? '' : `<button type="button" class="pri" data-pfreeze style="min-height:40px">🧊 Congelar mi plan ${y}</button>`}</div>
  ${fr ? '' : `<p class="xs sl" style="margin:6px 0 0">Congélalo cuando termines de revisar ingresos, gastos y reparto (y de anotar todo diciembre). Si no, se congela solo cuando abras Dodo el 1 de enero. Se congelan los dos presupuestos: 🛡️ base y 🚀 con iniciativas.</p>`}</div>`; }
// cómo se calculan tus intereses: saldo de cada día × tasa diaria (TEA en 360 días), abonado a fin de mes
function intCard(SP) { if (!SP?.now) return ''; const p = C().plan, y = p.anio, t = today(), i0 = t.slice(0, 4) === String(y) ? +t.slice(5, 7) : 1, T = SP.T, rate = rateFn(T, tasasProg()), f0 = `${y}-${pad(i0)}-15`;
  const rows = BUCKETS.map(b => { const m = SP.now[b.k][i0 - 1] || {}, isPF = b.k === 'al' && m.pf, r = rate(isPF ? 'plazo' : b.r, f0), year = SP.now[b.k].reduce((a, x) => a + (+x?.g || 0), 0); return { b, avg: m.avg || 0, r, g: m.g || 0, year, isPF }; });
  return `<details class="card" style="margin-top:14px"><summary class="sm"><b>🧮 ¿Cómo se calculan tus intereses?</b></summary>
  <p class="xs" style="margin:8px 0">Cada cuenta gana su propia TEA. Cada día Dodo hace lo que hace el banco: <b>saldo de ese día × tasa diaria</b> (la TEA llevada a un año de 360 días). A fin de mes te abona la suma: es lo mismo que <b>tu saldo promedio del mes × la tasa del mes</b>. Por eso importa <b>qué día</b> entra la plata y <b>a qué cuenta</b> va: la quincena gana desde el 15, el fin de mes desde el 30 y un ingreso extra desde su día. El plazo fijo no se abona cada mes: se va ganando y lo cobras al vencer.</p>
  <div class="scroll"><table><thead><tr><th style="text-align:left">Cuenta</th><th>TEA</th><th>Saldo promedio ${esc(MES[i0 - 1])}</th><th>Interés ${esc(MES[i0 - 1])}</th><th>Interés ${y}</th></tr></thead><tbody>${rows.map(x => `<tr><td>${esc(x.b.n)}${x.isPF ? ' <span class="xs sl">(plazo fijo)</span>' : ''}</td><td class="num">${pct(x.r)}</td><td class="num">${esc(fmt0(x.avg))}</td><td class="num">${esc(fmt(x.g))}</td><td class="num"><b>${esc(fmt0(x.year))}</b></td></tr>`).join('')}</tbody></table></div>
  <p class="xs sl" style="margin:6px 0 0">Proyección con tu plan de hoy. Las tasas se cambian en ⚙️ Tasas (si una baja en cierta fecha, como BanBif en noviembre, Dodo lo aplica desde ese día).</p></details>`; }
function ingCard() { const p = C().plan, y = p.anio, L = p.ingP || [], tot = i => r2(L.filter(x => x.e0 !== 'v').reduce((s, x) => s + (+x.v?.[i] || 0), 0)), T = r2(MESL.reduce((s, _, i) => s + tot(i), 0));
  return `<h3 style="margin:18px 0 4px">💰 Lo que entra</h3><p class="xs sl" style="margin:0 0 8px">Toca un ingreso para cambiar montos, si es ✅ seguro o ❔ iniciativa, y a dónde va cada sol.</p>
  <div class="scroll"><table><thead><tr><th style="text-align:left">Ingreso</th>${MES.map(m => `<th>${m}</th>`).join('')}<th>${y}</th></tr></thead><tbody>${L.map(x => `<tr${x.e0 === 'v' ? ' style="opacity:.7"' : ''}><th scope="row" style="text-align:left;padding:4px 6px;min-width:120px"><button type="button" data-ing14="${x.id}" style="border:0;background:none;font:inherit;font-weight:700;color:inherit;cursor:pointer;padding:0;text-align:left;min-height:34px">${ING_T[x.t]?.[0] || '✨'} ${esc(x.d)}${x.e0 === 'v' ? ' ❔' : ''}</button></th>${MESL.map((_, i) => `<td class="num">${x.v?.[i] ? esc(fmt0(x.v[i])) : '·'}</td>`).join('')}<td class="num"><b>${esc(fmt0((x.v || []).reduce((a, b) => a + (+b || 0), 0)))}</b></td></tr>`).join('')}
  <tr><th scope="row" style="text-align:left;padding:4px 6px">🛡️ Total base</th>${MESL.map((_, i) => `<td class="num"><b>${esc(fmt0(tot(i)))}</b></td>`).join('')}<td class="num"><b>${esc(fmt0(T))}</b></td></tr></tbody></table></div>
  <button type="button" class="ghost" data-ing14="" style="margin-top:6px;min-height:40px">➕ Añadir ingreso (bono, mesada, utilidades…)</button>`; }
function gasCard() { const p = C().plan, y = p.anio, v = MESL.map((_, i) => topeMonth(`${y}-${pad(i + 1)}`));
  return `<h3 style="margin:18px 0 4px">🛒 Lo que gastas</h3><div class="scroll"><table><thead><tr>${MES.map(m => `<th>${m}</th>`).join('')}<th>${y}</th></tr></thead><tbody><tr>${v.map(x => `<td class="num">${esc(fmt0(x))}</td>`).join('')}<td class="num"><b>${esc(fmt0(v.reduce((a, b) => a + b, 0)))}</b></td></tr></tbody></table></div>
  <button type="button" class="ghost" data-gopres="${y}" style="margin-top:6px;min-height:40px">📋 Abrir la tabla del presupuesto ${y} (partidas)</button>`; }
function planesHist() { const H = C().planes || {}, p = C().plan, ys = [...Object.keys(H).map(Number), p.anio].sort((a, b) => b - a);
  const fila = (y, pl) => { const sn = pl?.snap, pf0 = sn?.b ? BUCKETS.reduce((s, b) => s + (sn.b[b.k]?.[11]?.s || 0), 0) : null, fin = y < yearNow() || (y === yearNow() && today() >= `${y}-12-31`) ? BUCKETS.reduce((s, b) => s + bucketReal(b, `${y}-12-31`), 0) : null;
    return `<button type="button" class="r" data-planh="${y}" style="width:100%;border:0;background:none;color:inherit;font:inherit;text-align:left;cursor:pointer;padding:10px 0;border-bottom:1px solid var(--ln)"><span><b>${y === p.anio ? '🗺️' : '📘'} Plan ${y}</b><br><span class="xs sl">${pf0 != null ? '🎯 PF0 🛡️ ' + esc(fmt0(pf0)) + (sn.pos ? ' · 🚀 ' + esc(fmt0(sn.pos.end)) : '') : 'PF0 aún no congelado'}${fin != null ? ' · real al 31-dic: ' + esc(fmt0(fin)) : ''} · meta ${pct(pl?.meta || 0)}</span></span><span>▶</span></button>`; };
  return `<h3 style="margin:22px 0 4px">📚 Mis planes</h3><p class="xs sl" style="margin:0 0 6px">Cada año se guarda: lo que planeaste (PF0), cómo fue cambiando (PF1…PF12) y cómo terminó.</p><div>${ys.map(y => fila(y, y === p.anio ? p : H[y])).join('')}</div>`; }
function planHistDlg(y) { const p = C().plan, pl = y === p.anio ? p : C().planes?.[y]; if (!pl) return; const A = monthAgg(y), sn = pl.snap;
  dialog(`<h3>📘 Plan ${y}</h3><p class="xs sl">Meta: ahorrar ${pct(pl.meta || 0)} · ${sn ? 'congelado el ' + esc(dshort(sn.at)) : 'sin congelar'}</p>
  <div class="scroll"><table><thead><tr><th>Mes</th><th>Entra · presupuesto</th><th>Gasto · presupuesto</th><th>Entró · real</th><th>Gastaste · real</th></tr></thead><tbody>${MESL.map((m, i) => { const e = sn?.m?.[i]?.e ?? (pl.ingresos?.[i] ? ['q', 'fm', 'g', 'cts', 'o'].reduce((s, k) => s + (+pl.ingresos[i][k] || 0), 0) : 0), g = sn?.m?.[i]?.g ?? 0; return `<tr><td>${cap(m).slice(0, 3)}</td><td class="num">${esc(fmt0(e))}</td><td class="num">${esc(fmt0(g))}</td><td class="num">${A[i].ing ? esc(fmt0(A[i].ing)) : ''}</td><td class="num">${A[i].gas ? esc(fmt0(A[i].gas)) : ''}</td></tr>`; }).join('')}</tbody></table></div>
  ${pl.fotos && Object.keys(pl.fotos).length ? `<p class="sm" style="margin:10px 0 4px"><b>Tus fotos de fin de año</b></p>${Object.entries(pl.fotos).map(([k, f]) => `<div class="row sp sm"><span>P${k} · proyección de ${MESL[k - 1]}</span><b class="num">${esc(fmt0(f.end))}</b></div>`).join('')}` : ''}
  <div class="row" style="margin-top:12px"><button data-close>Cerrar</button></div>`); }

// 📊 diferencias vs tu presupuesto (PF0): mes a mes, acumulado al mes y al año, en S/ y %
function difCard(SP) { const R = SP?.live?.rows; if (!R?.length) return ''; const y = SP.y; let a0 = 0, a1 = 0;
  const pc = (d, b) => b ? `${d >= 0 ? '+' : ''}${(d / Math.abs(b) * 100).toFixed(1)}%` : '—', cl = d => d > 0.5 ? 'pos' : d < -0.5 ? 'neg' : '';
  const rows = R.map(r => { a0 += r.aho0; a1 += r.aho; const d = r.aho - r.aho0, da = a1 - a0, tag = r.kind === 'real' ? '✅' : r.kind === 'curso' ? '⏳' : '🔮';
    return `<tr><td>${esc(MES[r.i - 1])} ${tag}</td><td class="num">${esc(fmt0(r.aho0))}</td><td class="num">${esc(fmt0(r.aho))}</td><td class="num ${cl(d)}">${d >= 0 ? '+' : '−'}${esc(fmt0(Math.abs(d)))}</td><td class="num ${cl(d)}">${pc(d, r.aho0)}</td><td class="num">${esc(fmt0(a0))}</td><td class="num">${esc(fmt0(a1))}</td><td class="num ${cl(da)}">${da >= 0 ? '+' : '−'}${esc(fmt0(Math.abs(da)))}</td><td class="num ${cl(da)}">${pc(da, a0)}</td></tr>`; }).join('');
  const dE = SP.liveEnd - SP.presEnd;
  return `<h3 style="margin:22px 0 4px">📊 ¿Cómo vas? Diferencias vs tu presupuesto</h3>
  <p class="xs sl" style="margin:0 0 6px">Lo que ahorras (entra − gastas), comparado con tu presupuesto 🛡️ (PF0). ✅ mes cerrado (real) · ⏳ en curso · 🔮 proyección. <span class="pos">+ verde = vas mejor</span> · <span class="neg">− rojo = vas peor</span>.</p>
  <div class="scroll"><table><thead><tr><th rowspan="2">Mes</th><th colspan="4">En el mes</th><th colspan="4">Acumulado al mes</th></tr><tr><th>🎯 Presup.</th><th>✅/🔮</th><th>Dif S/</th><th>Dif %</th><th>🎯 Presup.</th><th>✅/🔮</th><th>Dif S/</th><th>Dif %</th></tr></thead><tbody>${rows}
  <tr><td><b>Año ${y}</b></td><td class="num"><b>${esc(fmt0(a0))}</b></td><td class="num"><b>${esc(fmt0(a1))}</b></td><td class="num ${cl(a1 - a0)}"><b>${a1 - a0 >= 0 ? '+' : '−'}${esc(fmt0(Math.abs(a1 - a0)))}</b></td><td class="num ${cl(a1 - a0)}"><b>${pc(a1 - a0, a0)}</b></td><td colspan="4"></td></tr></tbody></table></div>
  <p class="sm" style="margin:8px 0 0">🏁 <b>Al 31-dic</b> (con lo que ya tenías e intereses): 🎯 presupuesto <b>${esc(fmt0(SP.presEnd))}</b> · 🔮 proyección <b>${esc(fmt0(SP.liveEnd))}</b> · diferencia <b class="${cl(dE)}">${dE >= 0 ? '+' : '−'}${esc(fmt0(Math.abs(dE)))} (${pc(dE, SP.presEnd)})</b></p>`; }

/* ---------- 🗺️ MI PLAN en hojas (v15): 📅 Calendario · 🎯 Presupuesto · 🔮 Proyección · ✅ Real · 📊 Resumen ---------- */
const HOJAS = [['cal', '📅 Calendario'], ['mes', '📆 Este mes'], ['pres', '✏️ Editar plan'], ['misp', '📸 Mis P'], ['real', '✅ Real'], ['res', '📊 Resultados'], ['kpi', '📈 KPIs']];
const DOW = ['Lu', 'Ma', 'Mi', 'Ju', 'Vi', 'Sá', 'Do'];
function calItems(ym) { const p = C().plan, out = {}; const add = (f, o) => { if (f.slice(0, 7) === ym) (out[f] ??= []).push(o); };
  (p?.cal || []).forEach((c, i) => add(c.f, { t: 'cal', i, c, ico: c.pos ? '❔' : '💰' }));
  (C().agenda || []).forEach((x, i) => add(x.f, { t: 'ag', i, x, ico: '📌' }));
  const [y, m] = ym.split('-').map(Number), dim = new Date(y, m, 0).getDate();
  for (const t of C().tarjetas || []) for (const x of tjCiclos(t, `${ym}-01`, `${ym}-${pad(dim)}`)) { add(x.pa, { t: 'tj', ico: '💳', q: `Vence tu ${t.n || t.c}: último día del banco para pagar el total${x.src === 'banco' ? ' (cronograma del banco)' : ''}` }); add(x.mi, { t: 'tj', ico: '⏰', q: `Tu día para pagar tu ${t.n || t.c} (${x.av} días antes de que venza el ${dshort(x.pa)}). Paga el total, nunca el mínimo.` }); add(x.ci, { t: 'tj', ico: '🧾', q: `Cierra el ciclo de tu ${t.n || t.c}` }); }
  for (const f of feriadosPE(y)) add(f, { t: 'fer', ico: '🎉', q: 'Feriado' });
  if (p && y === p.anio) { let SP = null; try { SP = savingsPlan(); } catch (e) {}
    if (SP?.pfOpen) add(SP.pfOpen.f, { t: 'tj', ico: '🏦', q: `Abre tu plazo fijo: pasa todo lo de Alfin, con la quincena y grati de hoy (≈ ${fmt0(SP.pfOpen.cap)}), a plazo fijo (TEA ${pct(SP.T.plazo)}; revisa la tasa real ese mes). Desde mañana lo nuevo que ahorres sigue en Alfin.` });
    if (SP?.now) { const L = BUCKETS.map(b => { const x = SP.now[b.k]?.[m - 1]; if (!x) return ''; const pfx = x.pf ? r2(x.pf.dev - (SP.now[b.k]?.[m - 2]?.pf?.dev || 0)) : 0, g = r2((x.g || 0) - pfx); return [g >= 0.5 ? `${b.n.replace(/ \(.*\)/, '')} ${fmt(g)}` : '', pfx >= 0.5 ? `plazo fijo ${fmt(pfx)} (se acumula: lo cobras al vencer)` : ''].filter(Boolean).join(' · '); }).filter(Boolean);
      if (L.length) add(`${ym}-${pad(dim)}`, { t: 'tj', ico: '📈', q: `Intereses del mes (aprox.): ${L.join(' · ')}. Dodo los pone a fin de mes; cuando tu banco los abone, anótalos como ingreso «Intereses».` }); } }
  return out; }
function calLine(c) { const B = [['g', `Gastos del mes (${C().plan?.ctaGastos || 'BCP Presupuesto'})`], ...BUCKETS.map(b => [b.k, b.n])];
  const L = B.filter(([k]) => Math.abs(+c[k] || 0) >= 0.5).map(([k, n]) => +c[k] < 0 ? `<li class="neg">Saca ${esc(fmt0(-c[k]))} de ${esc(n)}</li>` : `<li>Pasa <b>${esc(fmt0(c[k]))}</b> a ${esc(n)}</li>`);
  for (const [n, v] of Object.entries(c.cta || {})) if (v >= 0.5) L.push(`<li>Se queda <b>${esc(fmt0(v))}</b> en ${esc(n)}</li>`);
  return L.length ? `<ul class="sm" style="margin:4px 0 0;padding-left:18px">${L.join('')}</ul>` : ''; }
function calView() { const t = today(), ym = S.cm || t.slice(0, 7), [y, m] = ym.split('-').map(Number), dim = new Date(y, m, 0).getDate(), first = (new Date(y, m - 1, 1).getDay() + 6) % 7, I = calItems(ym);
  const sel = S.cd && S.cd.slice(0, 7) === ym ? S.cd : (t.slice(0, 7) === ym ? t : Object.keys(I).sort()[0] || `${ym}-01`);
  let cells = ''; for (let k = 0; k < first; k++) cells += '<span></span>';
  for (let d = 1; d <= dim; d++) { const f = `${ym}-${pad(d)}`, it = I[f] || [], ic = [...new Set(it.map(x => x.ico))].slice(0, 3).join(''), pend = it.some(x => (x.t === 'cal' && !x.c.ok) || (x.t === 'ag' && !x.x.ok)), isSel = f === sel;
    cells += `<button type="button" data-cd="${f}" aria-pressed="${isSel}" aria-label="${d} ${MESL[m - 1]}${it.length ? ', ' + it.length + ' cosas' : ''}" style="min-height:52px;padding:4px 2px;border-radius:10px;border:${f === t ? '2px solid var(--ink)' : '1px solid var(--ln)'};background:${isSel ? 'var(--ink)' : pend ? 'var(--y)' : 'var(--cd)'};color:${isSel ? 'var(--bg)' : pend ? '#101418' : 'inherit'};font:inherit;cursor:pointer;display:flex;flex-direction:column;align-items:center;gap:2px"><b style="font-size:13px">${d}</b><span style="font-size:11px;line-height:1">${ic}</span></button>`; }
  const it = (I[sel] || []), dl = pd(sel).toLocaleDateString('es-PE', { weekday: 'long', day: 'numeric', month: 'long' });
  const det = it.length ? it.map(o => o.t === 'cal' ? `<div class="r" style="align-items:flex-start"><span><b>${o.ico} ${esc(o.c.q)}</b> · ${esc(fmt(o.c.e))}${o.c.pos ? ' <span class="xs sl">(iniciativa ❔: solo si llega)</span>' : ''}${calLine(o.c)}</span><button class="${o.c.ok ? 'pri' : 'ghost'}" data-cal="${o.i}" aria-pressed="${!!o.c.ok}" aria-label="Hecho" style="min-height:40px">✔</button></div>`
    : o.t === 'ag' ? `<div class="r" style="align-items:flex-start"><span><b>📌 ${esc(o.x.q)}</b>${o.x.m ? ' · ' + esc(fmt0(o.x.m)) : ''}${o.x.d ? `<br><span class="xs sl">${esc(o.x.d.slice(0, 220))}</span>` : ''}</span><button class="${o.x.ok ? 'pri' : 'ghost'}" data-ag="${o.i}" aria-pressed="${!!o.x.ok}" aria-label="Hecho" style="min-height:40px">✔</button></div>`
    : `<div class="r"><span>${o.ico} ${esc(o.q)}</span></div>`).join('') : '<p class="sm sl" style="margin:6px 0">Nada para este día. 🌿</p>';
  const PT = ptMes(ym).filter(x => ptPend(x, ym)), F = (C().fijos || []).length;
  return `<div class="row sp" style="margin:0 0 8px"><button type="button" class="ghost" data-cm="-1" aria-label="Mes anterior" style="min-height:40px">‹</button><b>${esc(cap(MESL[m - 1]))} ${y}</b><button type="button" class="ghost" data-cm="1" aria-label="Mes siguiente" style="min-height:40px">›</button></div>
  <div style="display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:4px">${DOW.map(d => `<span class="xs sl" style="text-align:center">${d}</span>`).join('')}${cells}</div>
  <p class="xs sl" style="margin:6px 0 0">💰 entra plata · 📌 agenda · 💳 pago de tarjeta · 🧾 cierre · 🏦 plazo fijo · 📈 intereses · 🎉 feriado · ❔ iniciativa · <span style="background:var(--y);color:#101418;padding:0 4px;border-radius:4px">amarillo</span> = algo por hacer</p>
  <div class="card" style="margin-top:10px"><h3 style="margin:0 0 6px;text-transform:capitalize">${esc(dl)}</h3>${det}<button type="button" class="ghost" id="ag-add" style="margin-top:8px;min-height:40px">➕ Añadir a la agenda</button></div>
  ${PT.length || F ? `<div class="card" style="margin-top:10px"><h3 style="margin:0 0 4px">📋 En ${esc(MESL[m - 1])} también</h3>${PT.length ? `<p class="sm" style="margin:0">🧮 Partidas por pagar: ${PT.map(x => esc(x.d) + ' ' + esc(fmt0(ptMonto(x, ym)))).join(' · ')}</p>` : ''}${F ? `<p class="sm" style="margin:4px 0 0">📌 Tus ${F} fijos del mes (en Hoy → Fijos en un toque).</p>` : ''}</div>` : ''}`; }
// mismas filas para presupuesto, proyección y real
const ING_ROWS = [['q', '🌓 Quincena'], ['fm', '🌕 Fin de mes'], ['g', '🎁 Gratificación'], ['cts', '🏦 CTS'], ['o', '✨ Otros ingresos']];
function ingRealMes(y) { const R = Array.from({ length: 12 }, () => ({ q: 0, fm: 0, g: 0, cts: 0, o: 0 })), A = monthAgg(y), map = { '🌓 Quincena': 'q', '🌕 Fin de mes': 'fm', '🎁 Gratificación': 'g', '🏦 CTS': 'cts' };
  for (const m of S.D.movs) { const k = m._k; if (k.y !== y || !(k.ic > 0) || k.sub !== 'Sueldo / pagos PPA') continue; R[+k.ym.slice(5) - 1][map[supCon(m)] || 'o'] += k.ic; }
  R.forEach((r, i) => { const s = r.q + r.fm + r.g + r.cts + r.o; r.o += Math.max(0, A[i].ing - A[i].int - s); }); return R; }
function gasRealMes(y) { const R = {}; for (const m of S.D.movs) { const k = m._k; if (k.y !== y || !(k.gc > 0)) continue; const c = k.cat || 'Otros'; (R[c] ??= { t: Array(12).fill(0), s: {} }); const i = +k.ym.slice(5) - 1; R[c].t[i] += k.gc; (R[c].s[k.sub] ??= Array(12).fill(0))[i] += k.gc; } return R; }
// 📸 tus fotos: PF0 = tu presupuesto congelado · PF1…PF12 = cómo pensabas terminar el año al cierre de cada mes
function pfSel(SP) { const ks = Object.keys(SP?.fotos || {}).map(Number).sort((a, b) => a - b), cur = String(S.pfv ?? 'live'), opts = [['live', '🔮 Hoy'], ...(C().plan?.snap ? [['0', '🎯 P0 · presupuesto']] : []), ...ks.map(k => [String(k), `📸 P${k} · ${MES[k - 1]}`])];
  return `<div class="row" role="group" aria-label="Fotos de tu proyección" style="gap:4px;flex-wrap:wrap;margin:0 0 8px">${opts.map(([k, n]) => `<button type="button" class="chip" data-pfv="${k}" aria-pressed="${cur === k}">${n}</button>`).join('')}</div>${opts.length < 3 ? '<p class="xs sl" style="margin:-4px 0 8px">Tu P de cada mes (P1 = enero … P12 = diciembre) la haces la última semana del mes anterior y Dodo la congela el día 5 de ese mes. Aparece aquí completa.</p>' : ''}`; }
function fotoTabla(SP, k) { const p = C().plan, y = SP.y, F = k === 0 ? { at: p.snap?.at || today(), m: (p.snap?.m || []).map(x => ({ e: x.e, g: x.g, k: 'plan' })), b: SP.pres.b, end: SP.presEnd } : SP.fotos?.[k];
  if (!F) return '<p class="sl">Esa foto aún no existe.</p>';
  if (!F.m?.length || !F.b) return `<p class="sm">📸 P${k}: tendrías al 31-dic <b>${esc(fmt0(F.end))}</b>. Esta foto se tomó con una versión anterior de Dodo y no guardó el detalle mes a mes.</p>`;
  const f0 = v => v == null ? '' : Math.abs(v) < 0.5 ? '·' : esc(fmt0(v)), stk = 'position:sticky;left:0;background:var(--bg);z-index:1;', real = i => F.m[i]?.k === 'real';
  const row = (lab, vals, o = {}) => `<tr><th scope="row" style="${stk}text-align:left;padding:5px 6px;min-width:118px;max-width:150px;white-space:normal;font-weight:${o.b ? 800 : 600}">${lab}</th>${vals.map(v => `<td class="num ${o.cls ? o.cls(v) : ''}" style="padding:5px 6px">${o.b ? `<b>${f0(v)}</b>` : f0(v)}</td>`).join('')}<td class="num" style="padding:5px 6px"><b>${o.tot === false ? '' : f0(o.tot ?? vals.reduce((a, b) => a + (+b || 0), 0))}</b></td></tr>`;
  const sec = t => `<tr><th colspan="14" style="${stk}text-align:left;padding:10px 6px 4px;font-size:13px">${t}</th></tr>`;
  const E = F.m.map(x => x.e), G = F.m.map(x => x.g), A = E.map((e, i) => e - G[i]);
  let h = sec('💰 Entra · 🛒 Gasta · 🌱 Ahorra') + row('= Total entra', E, { b: 1 }) + row('= Total gasta', G, { b: 1 }) + row('= Entra − gasta', A, { b: 1, cls: v => v >= 0 ? 'pos' : 'neg' });
  h += sec('🏦 Tus cuentas en esa foto'); const T = Array(12).fill(0), I = Array(12).fill(0);
  for (const b of BUCKETS) { const sv = MESL.map((_, i) => +F.b[b.k]?.[i]?.s || 0), g = MESL.map((_, i) => +F.b[b.k]?.[i]?.g || 0); sv.forEach((v, i) => T[i] += v); g.forEach((v, i) => I[i] += v); if (!sv.some(v => Math.abs(v) >= 0.5)) continue; h += row(`${esc(b.n)}`, sv, { tot: sv[11] }); }
  h += row('📈 Total intereses', I, { b: 1 }) + row('= 🏦 Tendrás al cierre del mes', T, { b: 1, tot: T[11] });
  const head = MES.map((m, i) => `<th style="padding:6px">${m}${k ? (real(i) ? ' ✅' : ' 🔮') : ''}</th>`).join(''), dE = (F.end ?? T[11]) - SP.presEnd;
  return `<p class="xs sl" style="margin:0 0 6px">${k ? `📸 <b>P${k}</b> · tu proyección de ${esc(MESL[k - 1])}, congelada el ${esc(dshort(F.at)).replace(/\.$/, '')}: ${k === 1 ? '🔮 todo era plan (aún no cerraba ningún mes)' : `✅ lo real ${k === 2 ? 'de enero' : `de enero a ${esc(MESL[k - 2])}`} + 🔮 tu plan de ese momento de ${esc(MESL[k - 1])} en adelante`}.` : `🎯 <b>P0</b> · tu presupuesto congelado el ${esc(dshort(F.at)).replace(/\.$/, '')}.`} Al 31-dic tendrías <b>${esc(fmt0(F.end ?? T[11]))}</b>${k ? ` (${dE >= 0 ? '+' : '−'}${esc(fmt0(Math.abs(dE)))} vs P0)` : ''}.</p>
  <div class="scroll stk"><table style="font-size:13px"><thead><tr><th style="${stk}text-align:left;padding:6px;z-index:3">${y}</th>${head}<th style="padding:6px">Año</th></tr></thead><tbody>${h}</tbody></table></div>`; }

// ➕ Añadir gasto: eliges (o creas) la subcategoría y armas la partida
function addGastoDlg(y) { const c = C(), cats = [...new Set(c.subs.filter(s => s.t === 'Gasto').map(s => s.c))], m0 = y === yearNow() ? new Date().getMonth() + 1 : 1;
  dialog(`<h3>➕ Añadir gasto a tu plan ${y}</h3><p class="xs sl" style="margin:0 0 8px">Un gasto que proyectas = una <b>partida</b> dentro de una subcategoría. Elige dónde va; después le pones monto, cuándo pasa y si es ✅ confirmado (va en tu base) o ❔ iniciativa (solo en 🚀).</p>
  <div><label for="ag-s">Subcategoría</label><select id="ag-s">${cats.map(k => `<optgroup label="${esc(k)}">${c.subs.filter(s => s.t === 'Gasto' && s.c === k).map(s => `<option value="${esc(s.s)}">${esc(s.s)}</option>`).join('')}</optgroup>`).join('')}<option value="__new">➕ Una subcategoría nueva…</option></select></div>
  <div id="ag-new" hidden style="margin-top:8px"><div class="grid"><input id="ag-n" maxlength="40" placeholder="Nombre (ej. Cursos online)" aria-label="Nombre de la subcategoría"><div class="f2"><select id="ag-c" aria-label="Categoría">${cats.map(k => opt(k)).join('')}</select><select id="ag-g" aria-label="Tipo de gasto">${[['Fijos', '📌 Fijo'], ['Variables', '🛒 Variable'], ['Gustos', '🎈 Gusto']].map(([g, l]) => `<option value="${g}">${l}</option>`).join('')}</select></div></div></div>
  <div style="margin-top:8px"><label for="ag-m">¿Desde qué mes?</label><select id="ag-m">${MESL.map((m, i) => `<option value="${i + 1}"${i + 1 === m0 ? ' selected' : ''}>${cap(m)}</option>`).join('')}</select></div>
  <div class="row" style="margin-top:12px"><button class="pri" id="ag-ok">Seguir → la partida</button><button data-close>Cancelar</button></div>`, d => {
    $('ag-s').onchange = () => { $('ag-new').hidden = $('ag-s').value !== '__new'; };
    $('ag-ok').onclick = () => { let sub = $('ag-s').value; if (sub === '__new') { const n = $('ag-n').value.trim(); if (!n) return toast('Ponle nombre a la subcategoría'); if (c.subs.some(s => s.s.toLowerCase() === n.toLowerCase())) return toast('Esa subcategoría ya existe: elígela de la lista');
        c.subs.push({ s: n, c: $('ag-c').value, t: 'Gasto', na: 'Sin definir', h: false, p: 0 }); (c.grupos ??= {})[n] = $('ag-g').value; (c.pres ??= {})[n] = { b: 0, m: {} }; sub = n; recompute(true); save(); }
      const i = +$('ag-m').value, ym = `${y}-${pad(i)}`; (S.phx ??= new Set()).add(c.subs.find(s => s.s === sub)?.c); (S.phs ??= new Set()).add(sub); ptEdit(null, ym, sub, () => { $('dlg').close(); renderA(); }); }; }); }

// 📊 RESULTADOS: mes a mes y acumulado, como en tu trabajo. PF = ingresos · PG = gastos · PA = ahorro · PT = tendrás
function hojaRes(SP) { const p = C().plan, y = p.anio, sn = p.snap, A = monthAgg(y), A1 = monthAgg(y - 1), R = SP?.live?.rows || [], nowY = yearNow(), nowM = new Date().getMonth();
  const closedN = y < nowY ? 12 : y > nowY ? 0 : nowM, cur = y === nowY ? nowM : -1, has = i => i < closedN || i === cur;
  const pf0 = i => sn?.m?.[i] ? { e: sn.m[i].e, g: sn.m[i].g } : planMonth(y, i + 1), pf0i = i => { const b = pf0(i); return { e: b.e + (sn?.pos?.e?.[i] ?? posMes(i)), g: sn?.pos?.g?.[i] ?? topeOpt(`${y}-${pad(i + 1)}`) }; };
  const real = i => ({ e: A[i].ing - A[i].int, g: A[i].gas }), ant = i => ({ e: A1[i].ing - A1[i].int, g: A1[i].gas }), pfx = i => R[i] ? { e: R[i].e, g: R[i].g } : pf0(i);
  const sumB = (src, i) => BUCKETS.reduce((t, b) => t + (+src?.[b.k]?.[i]?.s || 0), 0), realT = i => BUCKETS.reduce((t, b) => t + (+SP?.real?.[b.k]?.[i] || 0), 0);
  const gB = (src, i) => BUCKETS.reduce((t, b) => t + (+src?.[b.k]?.[i]?.g || 0), 0), N = K0 => K0 === 'n'; const K = S.rc || 'a', pre = { f: 'PF', g: 'PG', a: 'PA', t: 'PT', n: 'PN' }[K], val = o => o == null ? null : K === 'f' ? o.e : K === 'g' ? o.g : o.e - o.g, lowGood = K === 'g', rows = [];
  if (K !== 't') rows.push({ n: `${y - 1} (real)`, v: MESL.map((_, i) => val(ant(i)) + (N(K) ? A1[i].int : 0)), ant: 1 });
  if (SP) rows.push({ n: `${pre}0 🛡️`, v: MESL.map((_, i) => K === 't' ? sumB(SP.pres.b, i) : val(pf0(i)) + (N(K) ? gB(SP.pres.b, i) : 0)), z: 1 });
  if (K !== 't' && sn) rows.push({ n: `${pre}0i 🚀`, v: MESL.map((_, i) => val(pf0i(i)) + (N(K) ? gB(SP.pres.b, i) : 0)) });
  const ks = Object.keys(SP?.fotos || {}).map(Number).sort((a, b) => a - b);
  for (const k of ks) { const f = SP.fotos[k]; rows.push({ n: `${pre}${k} 📸`, v: MESL.map((_, i) => K === 't' ? (f.b ? BUCKETS.reduce((t, b) => t + (+f.b?.[b.k]?.[i]?.s || 0), 0) : null) : (f.m?.[i] ? val(f.m[i]) + (N(K) ? (f.b ? gB(f.b, i) : 0) : 0) : null)) }); }
  if (SP) rows.push({ n: `${pre}x 🔮 hoy`, v: MESL.map((_, i) => K === 't' ? (i < closedN ? realT(i) : sumB(SP.proj, i)) : val(pfx(i)) + (N(K) ? (i < closedN ? A[i].int : gB(SP.proj, i)) : 0)) });
  const RE = MESL.map((_, i) => has(i) ? (K === 't' ? realT(i) : val(real(i)) + (N(K) ? A[i].int : 0)) : null); rows.push({ n: '✅ Real', v: RE, b: 1 });
  const base = rows.find(r => r.z), prev = rows.find(r => r.ant);
  const nf = v => v == null ? '' : Math.abs(v) < 0.5 ? '0' : Math.round(v).toLocaleString('es-PE'), pc = (a, b) => a == null || !b ? '' : Math.round(a / b * 100) + '%';
  const bad = (a, b) => a != null && b ? (lowGood ? a / b > 1.005 : a / b < 0.995) : false, cc = i => i === cur ? 'background:color-mix(in srgb,var(--ln) 70%,var(--bg));' : '';
  const cum = x => { let t = 0, ok = true; return x.map(v => { if (v == null) { ok = false; return null; } t += v; return ok ? t : null; }); };
  const line = (r, acc) => { const vv = acc ? cum(r.v) : r.v, yr = K === 't' ? [...r.v].reverse().find(v => v != null) : r.v.every(v => v == null) ? null : r.v.reduce((a, b) => a + (+b || 0), 0);
    return `<tr><th scope="row" style="text-align:left;${r.b ? 'font-weight:800' : 'font-weight:600'}">${esc(r.n)}</th>${vv.map((v, i) => `<td class="num" style="${cc(i)}${r.b ? 'font-weight:800' : ''}">${nf(v)}</td>`).join('')}${acc ? '' : `<td class="num"><b>${nf(yr)}</b></td>`}</tr>`; };
  const pctRow = (lab, a, b, acc) => { const A_ = acc ? cum(a) : a, B_ = acc ? cum(b) : b, sa = a.filter(v => v != null).reduce((x, z) => x + z, 0), sb = b.reduce((x, z, i) => x + (a[i] != null ? +z || 0 : 0), 0);
    return `<tr><th scope="row" style="text-align:left;font-weight:600">${lab}</th>${A_.map((v, i) => `<td class="num ${bad(v, B_[i]) ? 'neg' : ''}" style="${cc(i)}">${pc(v, B_[i])}</td>`).join('')}${acc ? '' : `<td class="num ${bad(sa, sb) ? 'neg' : ''}"><b>${pc(sa, sb)}</b></td>`}</tr>`; };
  const pcts = acc => (base ? pctRow(`% Real/${pre}0`, RE, base.v, acc) : '') + (prev ? pctRow(`% Real/${y - 1}`, RE, prev.v, acc) : '');
  const head = acc => `<tr><th style="text-align:left;z-index:3">${acc ? 'Acumulado' : 'Mes'}</th>${MES.map((m, i) => `<th style="${cc(i)}">${m}${i < closedN ? ' ✅' : i === cur ? ' ⏳' : ''}</th>`).join('')}${acc ? '' : '<th>Año</th>'}</tr>`;
  const tbl = acc => `<p class="sm" style="margin:12px 0 4px"><b>${acc ? 'Acumulado al mes' : 'Mes a mes'}</b> <span class="xs sl">en S/</span></p><div class="scroll stk"><table style="font-size:12.5px"><thead>${head(acc)}</thead><tbody>${rows.map(r => line(r, acc)).join('')}${pcts(acc)}</tbody></table></div>`;
  const chips = [['f', '💰 Ingresos · PF'], ['g', '🛒 Gastos · PG'], ['a', '🌱 Ahorro · PA'], ['n', '💵 Ganancia · PN'], ['t', '🏦 Tendrás · PT']].map(([k, l]) => `<button type="button" class="chip" data-rc="${k}" aria-pressed="${K === k}" style="min-height:38px">${l}</button>`).join('');
  const qué = { f: 'lo que te entra (sueldo, grati, CTS, extras; sin intereses)', g: 'lo que gastas', a: 'lo que ahorras = entra − gastas (sin intereses)', n: 'lo que ganaste ese mes, sin arrastrar lo anterior = entra − gastas + intereses del mes', t: 'el saldo de todas tus cuentas al cierre del mes (con intereses)' }[K];
  const L = []; for (let i = 0; i < closedN; i++) { const r = real(i), b0 = pf0(i); L.push({ i, e: r.e, g: r.g, a: r.e - r.g, t: r.e ? (r.e - r.g) / r.e : 0, b0: b0.e - b0.g }); }
  const mx = Math.max(1, ...L.map(x => Math.abs(x.a))), best = L.length ? L.reduce((a, b) => b.a > a.a ? b : a) : null, worst = L.length > 1 ? L.reduce((a, b) => b.a < a.a ? b : a) : null;
  const rank = !L.length ? `<p class="sm sl" style="margin:0">Tu ranking empieza cuando cierres ${MESL[0]} ${y} (desde el 1 de ${MESL[1]}).</p>` : `<div class="scroll stk"><table style="font-size:12.5px"><thead><tr><th style="text-align:left;z-index:3">Mes</th><th>Entró</th><th>Gastó</th><th style="text-align:left">Ahorró</th><th>% ahorro</th><th>vs mes ant.</th><th>vs PA0</th></tr></thead><tbody>${[...L].sort((a, b) => b.a - a.a).map(x => { const pv = L[x.i - 1], d = pv ? x.a - pv.a : null;
      return `<tr><th scope="row" style="text-align:left">${x === best ? '🥇 ' : x === worst ? '🔻 ' : ''}${cap(MESL[x.i])}</th><td class="num">${nf(x.e)}</td><td class="num">${nf(x.g)}</td><td style="text-align:left;min-width:120px"><div class="row" style="gap:6px;flex-wrap:nowrap"><span class="bar" style="flex:1;height:8px"><i style="width:${Math.max(0, x.a) / mx * 100}%;background:${x.a >= x.b0 - 0.5 ? 'var(--g)' : 'var(--y)'}"></i></span><b class="num">${nf(x.a)}</b></div></td><td class="num">${Math.round(x.t * 100)}%</td><td class="num ${d == null ? '' : d >= 0 ? 'pos' : 'neg'}">${d == null ? '—' : (d >= 0 ? '+' : '') + nf(d)}</td><td class="num ${x.b0 && x.a / x.b0 < 0.995 ? 'neg' : ''}">${pc(x.a, x.b0)}</td></tr>`; }).join('')}</tbody></table></div>`;
  return `<div class="card" style="margin-top:12px"><h3 style="margin:0">📊 Resultados ${y}</h3><p class="xs sl" style="margin:4px 0 8px">Como en tu trabajo. Elige qué medir: <b>PF</b> ingresos · <b>PG</b> gastos · <b>PA</b> ahorro · <b>PT</b> tendrás. Filas: <b>${y - 1}</b> lo real del año pasado · <b>${pre}0</b> 🛡️ tu presupuesto congelado · <b>${pre}0i</b> 🚀 con iniciativas · <b>${pre}1…${pre}12</b> 📸 tu proyección de cada mes (la haces la última semana del mes anterior; Dodo la congela el día 5) · <b>${pre}x</b> 🔮 tu proyección de hoy · <b>Real</b> lo que pasó. ✅ cerrado · ⏳ en curso. % en rojo = vas peor que lo planeado.</p>
  <div class="row" role="group" aria-label="Qué medir" style="gap:6px;flex-wrap:wrap">${chips}</div><p class="xs" style="margin:8px 0 0">Estás viendo <b>${pre}</b>: ${qué}.</p>
  ${tbl(false)}${K === 't' ? '<p class="xs sl" style="margin:6px 0 0">🏦 Tendrás es un saldo (no un flujo), por eso no se acumula: el «Año» es el saldo de diciembre.</p>' : tbl(true)}</div>
  ${(() => { const L = ks.filter(k => Math.abs(SP.fotos[k].ini || 0) > 0.5); return L.length ? `<div class="card" style="margin-top:10px;padding:10px 12px"><p class="sm" style="margin:0">🏁 <b>Tus P parten de tus saldos reales del 31-dic</b>; tu P0 partió de los que proyectaste al congelarlo. Esa diferencia ya va en su PT: ${L.map(k => `P${k} <b class="num ${SP.fotos[k].ini < 0 ? 'neg' : 'pos'}">${SP.fotos[k].ini >= 0 ? '+' : '−'}${esc(fmt0(Math.abs(SP.fotos[k].ini)))}</b>`).join(' · ')} (con los intereses que eso gana hasta diciembre).</p></div>` : ''; })()}
  ${resGraficos(y, closedN, cur, pf0, real)}
  <div class="card" style="margin-top:12px"><h3 style="margin:0 0 6px">🏆 Tus meses, del mejor al peor</h3><p class="xs sl" style="margin:0 0 6px">Meses cerrados, ordenados por lo que ahorraste de verdad (entra − gastas). Barra verde = llegaste a tu PA0 de ese mes · amarilla = no. «vs mes ant.» = cuánto más (o menos) ahorraste que el mes anterior.</p>${rank}</div>`; }

// ⚙️ tus metas de KPIs: las cambias tú (vacía = la automática)
function kpiCfgDlg() { const L = S._kpiL || [], MK = C().kpiMeta || {}, p = C().plan, toIn = (v, u) => v == null || v === '' ? '' : u === 'mes' || u === 'sol' ? String(+(+v).toFixed(1)) : String(Math.round(v * 1000) / 10);
  const auto = { fu: '100% − tu meta de ahorro', gf: 'el % que planeaste', gv: 'el % que planeaste', gg: 'el % que planeaste', gh: `el % de ${(p?.anio || yearNow()) - 1} (o 5%)`, fe: `tus ${p?.mesesFondo || 6} meses de paz mental`, cb: 'S/ 0' };
  dialog(`<h3>⚙️ Mis metas de KPIs</h3><p class="xs sl" style="margin:0 0 8px">Escribe tu meta. Si la dejas <b>vacía</b>, Dodo usa la automática (te dice cuál). Los % van en porcentaje (ej. 20), el fondo en meses y los cargos en S/.</p>
  <div class="grid">${L.map(k => `<div><label for="km-${k.id}">${esc(k.n)} <span class="xs sl">(${k.d === '>=' ? 'mínimo' : 'máximo'}, en ${k.u === 'mes' ? 'meses' : k.u === 'sol' ? 'S/' : '%'})</span></label><input id="km-${k.id}" inputmode="decimal" value="${k.id === 'ah' ? toIn(p?.meta ?? 0.75) : esc(toIn(MK[k.id], k.u))}" placeholder="${k.id === 'ah' ? '' : esc('automática: ' + (auto[k.id] || '100%'))}"></div>`).join('')}
  <div><label for="km-mg">🟡 Margen para «cerca» (%)</label><input id="km-mg" inputmode="decimal" value="${Math.round((C().kpiMg ?? 0.05) * 1000) / 10}"></div>
  <div><label for="km-mgs">🟡 Margen para cargos de banco (S/)</label><input id="km-mgs" inputmode="decimal" value="${C().kpiMgSol ?? 20}"></div></div>
  <div class="row" style="margin-top:12px"><button class="pri" id="km-ok">Guardar metas</button><button data-close>Cancelar</button></div>`, d => {
    $('km-ok').onclick = () => { const M = {}; for (const k of L) { const raw = $(`km-${k.id}`).value.trim(); if (k.id === 'ah') { const v = num(raw); if (!(v > 0 && v <= 100)) return toast('Tu meta de ahorro va de 1 a 100%'); p.meta = v / 100; continue; } if (raw === '') continue; const v = num(raw); if (!isFinite(v) || v < 0) return toast(`Revisa: ${k.n}`); M[k.id] = k.u === 'mes' || k.u === 'sol' ? v : v / 100; }
      const mg = num($('km-mg').value), mgs = num($('km-mgs').value); if (!(mg >= 0 && mg <= 50) || !(mgs >= 0)) return toast('Revisa los márgenes'); C().kpiMeta = M; C().kpiMg = mg / 100; C().kpiMgSol = mgs; save(); d.close(); renderA(); toast('Metas guardadas ✓'); }; }); }
// 📈 KPIs: alcance acumulado al cierre de cada mes, con semáforo (como el control de tu trabajo)
function hojaKpi(SP) { const p = C().plan, y = p.anio, sn = p.snap, A = monthAgg(y), A1 = monthAgg(y - 1), R = SP?.live?.rows || [], nowY = yearNow(), nowM = new Date().getMonth(), t0 = today();
  const closedN = y < nowY ? 12 : y > nowY ? 0 : nowM, cur = y === nowY ? nowM : -1, N = cur >= 0 ? cur + 1 : closedN;
  const pf0 = i => sn?.m?.[i] ? { e: sn.m[i].e, g: sn.m[i].g } : planMonth(y, i + 1), pfx = i => R[i] ? { e: R[i].e, g: R[i].g } : pf0(i);
  const acc = (f, n) => { let e = 0, g = 0, h = 0, it = 0; for (let i = 0; i < n; i++) { const v = f(i); e += +v.e || 0; g += +v.g || 0; h += +v.h || 0; it += +v.int || 0; } return { e, g, a: e - g, h, int: it }; };
  const re = i => ({ e: A[i].ing - A[i].int, g: A[i].gas, h: A[i].hor, int: A[i].int }), an = i => ({ e: A1[i].ing - A1[i].int, g: A1[i].gas, h: A1[i].hor });
  const GG = Array.from({ length: 12 }, () => ({ Fijos: 0, Variables: 0, Gustos: 0, ban: 0 }));
  for (const m of S.D.movs) { const k = m._k; if (k.y !== y || !(k.gc > 0)) continue; const i = +k.ym.slice(5) - 1, g0 = grupo(k.sub), g = g0 === 'Fijos' || g0 === 'Gustos' ? g0 : 'Variables'; GG[i][g] += k.gc; if (k.cat === 'Bancos y comisiones') GG[i].ban += k.gc; }
  const plG = { Fijos: 0, Variables: 0, Gustos: 0 }; for (const s of C().subs) if (s.t === 'Gasto') { const g0 = grupo(s.s), g = g0 === 'Fijos' || g0 === 'Gustos' ? g0 : 'Variables'; for (let i = 1; i <= 12; i++) plG[g] += presSub(s.s, `${y}-${pad(i)}`); }
  const plT = plG.Fijos + plG.Variables + plG.Gustos || 1, gs = (g, n) => { let a = 0, t = 0; for (let i = 0; i < n; i++) { a += GG[i][g]; t += GG[i].Fijos + GG[i].Variables + GG[i].Gustos; } return t ? a / t : null; };
  const endOf = i => { const d = `${y}-${pad(i + 1)}-${pad(new Date(y, i + 1, 0).getDate())}`; return d < t0 ? d : t0; };
  const cal = (p.cal || []).filter(c => !c.pos && c.f.startsWith(String(y))), pases = n => { const L = cal.filter(c => c.f <= endOf(n - 1)); return L.length ? L.filter(c => c.ok).length / L.length : null; };
  const gm = +p.gastoMes || +C().tope || 1, intP = n => { let t = 0; for (let i = 0; i < n; i++) t += BUCKETS.reduce((s, b) => s + (+SP?.pres?.b?.[b.k]?.[i]?.g || 0), 0); return t; };
  const MK = C().kpiMeta || {}, mk = (id, d) => MK[id] != null && MK[id] !== '' ? +MK[id] : d, MG = C().kpiMg ?? 0.05, MGS = C().kpiMgSol ?? 20;
  const meta = +p.meta || 0.75, Y0 = acc(pf0, 12), YX = acc(pfx, 12), horAnt = n => { const a = acc(an, n); return a.g && a.h ? a.h / a.g : 0.05; };
  const K = [
    { id: 'ah', n: '🌱 Tasa de ahorro', how: 'Ahorro real ÷ ingresos (acum.)', meta, d: '>=', f: n => { const a = acc(re, n); return a.e ? a.a / a.e : null; }, py: YX.e ? YX.a / YX.e : null },
    { id: 'fu', n: '💸 Tasa de fuga', how: 'Gastos ÷ ingresos (acum.)', meta: mk('fu', 1 - meta), d: '<=', f: n => { const a = acc(re, n); return a.e ? a.g / a.e : null; }, py: YX.e ? YX.g / YX.e : null },
    { id: 'pf', n: '💰 Ingresos vs PF0', how: 'Ingreso real acum. ÷ PF0 acum.', meta: mk('pf', 1), d: '>=', f: n => { const a = acc(re, n), b = acc(pf0, n); return b.e ? a.e / b.e : null; }, py: Y0.e ? YX.e / Y0.e : null },
    { id: 'pg', n: '🛒 Gastos vs PG0', how: 'Gasto real acum. ÷ PG0 acum.', meta: mk('pg', 1), d: '<=', f: n => { const a = acc(re, n), b = acc(pf0, n); return b.g ? a.g / b.g : null; }, py: Y0.g ? YX.g / Y0.g : null },
    { id: 'ta', n: '🎯 Gasto vs tu tope anual', how: `Gasto real acum. ÷ (tope ${fmt0(gm)} × meses)`, meta: mk('ta', 1), d: '<=', f: n => { const a = acc(re, n); return a.g / (gm * n); }, py: YX.g / (gm * 12) },
    { id: 'pa', n: '🌱 Ahorro vs PA0', how: 'Ahorro real acum. ÷ PA0 acum.', meta: mk('pa', 1), d: '>=', f: n => { const a = acc(re, n), b = acc(pf0, n); return b.a ? a.a / b.a : null; }, py: Y0.a ? YX.a / Y0.a : null },
    { id: 'pt', n: '🏦 Cierre de año vs PT0', how: 'Tendrás al 31-dic: tu P del mes siguiente ÷ PT0', meta: mk('pt', 1), d: '>=', f: n => { const F = SP?.fotos?.[n + 1]; return F && SP.presEnd ? F.end / SP.presEnd : n - 1 === cur && SP?.presEnd ? SP.liveEnd / SP.presEnd : null; }, py: SP?.presEnd ? SP.liveEnd / SP.presEnd : null },
    { id: 'yo', n: `📈 Ahorro vs ${y - 1}`, how: `Ahorro real acum. ÷ el de ${y - 1} a la misma fecha`, meta: mk('yo', 1), d: '>=', f: n => { const a = acc(re, n), b = acc(an, n); return b.a > 0 ? a.a / b.a : null; }, py: null },
    { id: 'fe', n: '🛟 Fondo de emergencia', how: `Saldo Pibank ÷ tu gasto del mes (${fmt0(gm)}) = meses cubiertos`, meta: mk('fe', +p.mesesFondo || 6), d: '>=', u: 'mes', f: n => SP?.real?.pi ? (+SP.real.pi[n - 1] || 0) / gm : null, py: SP?.proj?.pi?.[11]?.s ? SP.proj.pi[11].s / gm : null },
    { id: 'gf', n: '📌 Gasto fijo', how: MK.gf != null && MK.gf !== '' ? '% de tu gasto · tu meta' : '% de tu gasto · meta = % que planeaste', meta: mk('gf', plG.Fijos / plT), d: '<=', f: n => gs('Fijos', n), py: null },
    { id: 'gv', n: '🛒 Gasto variable', how: MK.gv != null && MK.gv !== '' ? '% de tu gasto · tu meta' : '% de tu gasto · meta = % que planeaste', meta: mk('gv', plG.Variables / plT), d: '<=', f: n => gs('Variables', n), py: null },
    { id: 'gg', n: '🎈 Gasto gusto', how: MK.gg != null && MK.gg !== '' ? '% de tu gasto · tu meta' : '% de tu gasto · meta = % que planeaste', meta: mk('gg', plG.Gustos / plT), d: '<=', f: n => gs('Gustos', n), py: null },
    { id: 'gh', n: '🐜 Gasto hormiga', how: MK.gh != null && MK.gh !== '' ? '% de tu gasto · tu meta' : `% de tu gasto · meta = el % de ${y - 1} (o 5%)`, meta: mk('gh', null), d: '<=', f: n => { const a = acc(re, n); return a.g ? a.h / a.g : null; }, mf: MK.gh != null && MK.gh !== '' ? null : horAnt, py: null },
    { id: 'ps', n: '✔ Pases a tiempo', how: 'Pases del Calendario marcados ✔ ÷ los que tocaban', meta: mk('ps', 1), d: '>=', f: n => pases(n), py: null },
    { id: 'cb', n: '💳 Cargos de bancos y tarjeta', how: 'Intereses de tarjeta, desgravamen, comisiones, ITF (S/ acum.)', meta: mk('cb', 0), d: '<=', u: 'sol', f: n => { let t = 0; for (let i = 0; i < n; i++) t += GG[i].ban; return t; }, py: null },
    { id: 'ig', n: '🪙 Intereses ganados vs plan', how: 'Intereses que te abonaron ÷ los que calculó Dodo', meta: mk('ig', 1), d: '>=', f: n => { const pl = intP(n); return pl > 0.5 ? acc(re, n).int / pl : null; }, py: null }];
  S._kpiL = K.map(k => ({ id: k.id, n: k.n, u: k.u, d: k.d }));
  const fm = (v, u) => v == null ? '' : u === 'mes' ? v.toFixed(1) : u === 'sol' ? fmt0(v) : Math.round(v * 100) + '%';
  const sem = (v, m, d, u) => { if (v == null || m == null) return ''; if (u === 'sol') return v <= m + 0.5 ? 'g' : v <= m + MGS ? 'y' : 'r'; if (d === '>=') return v >= m - 1e-9 ? 'g' : v >= m * (1 - MG) ? 'y' : 'r'; return v <= m + 1e-9 ? 'g' : v <= m * (1 + MG) + 0.005 ? 'y' : 'r'; };
  const alc = (v, m, d, u) => { if (v == null || m == null) return null; if (d === '>=') return m > 1e-9 ? v / m : null; if (u === 'sol' && m <= 0.5) return v <= 0.5 ? 1 : 0; return v <= 1e-9 ? 1 : m / v; };
  const cel = (v, m, d, u, cur) => { if (v == null) return ''; const a = alc(v, m, d, u); return `<b>${a == null ? '—' : Math.round(a * 100) + '%'}</b>${cur ? '⏳' : ''}<br><span class="xs sl" style="font-weight:500">${fm(v, u)}</span>`; };
  const dot = c => c ? `<span style="display:inline-block;width:12px;height:12px;border-radius:50%;background:var(--${c})" role="img" aria-label="${c === 'g' ? 'bien' : c === 'y' ? 'cerca' : 'por mejorar'}"></span>` : '';
  const cnt = { g: 0, y: 0, r: 0 }, cc = i => i === cur ? 'background:color-mix(in srgb,var(--ln) 70%,var(--bg));' : '';
  const body = K.map(k => { const vals = MESL.map((_, i) => i < N ? k.f(i + 1) : null), li = vals.reduce((a, v, i) => v != null ? i : a, -1), mt = n => k.mf ? k.mf(n) : k.meta, c = li >= 0 ? sem(vals[li], mt(li + 1), k.d, k.u) : ''; if (c) cnt[c]++;
    return `<tr><th scope="row" style="text-align:left;white-space:normal;min-width:140px;max-width:160px"><b>${esc(k.n)}</b><br><span class="xs sl" style="font-weight:500">${esc(k.how)}</span></th><td class="num"><b>${(k.d === '>=' ? '≥ ' : '≤ ') + fm(mt(Math.max(1, N)), k.u)}</b></td><td class="num">${cel(k.py, mt(12), k.d, k.u)}</td>${vals.map((v, i) => `<td class="num ${sem(v, mt(i + 1), k.d, k.u) === 'r' ? 'neg' : ''}" style="${cc(i)}">${cel(v, mt(i + 1), k.d, k.u, i === cur)}</td>`).join('')}<td style="text-align:center">${dot(c)}</td></tr>`; }).join('');
  const resumen = N ? `<p class="sm" style="margin:0 0 8px">🟢 <b>${cnt.g}</b> bien · 🟡 <b>${cnt.y}</b> cerca · 🔴 <b>${cnt.r}</b> por mejorar</p>` : `<p class="sm" style="margin:0 0 8px">Tus KPIs se llenan solos al cerrar cada mes: el primero (${MESL[0]} ${y}) sale el 1 de ${MESL[1]}. Mientras, ya ves tus metas y cómo cerrarías el año (Proy.).</p>`;
  return `<div class="card"><h3 style="margin:0">📈 KPIs ${y} · alcance acumulado al mes</h3><p class="xs sl" style="margin:4px 0 8px">Cada columna = lo acumulado de enero hasta ese mes (como el «alcance acumulado» de tu trabajo). Arriba en grande el <b>% de alcance</b> (100% = llegaste a la meta; más de 100% = la superaste; en «máximos» como gastos, gastar menos que la meta da más de 100%) y abajo en gris el valor. <b>Meta</b> = a dónde quieres llegar · <b>Proy.</b> = cómo cerrarías el año con tu proyección de hoy · <b>Control</b> = el último mes: 🟢 llegas · 🟡 a menos de ${Math.round(MG * 100)}% · 🔴 lejos (en rojo los meses que no llegaste).</p>${resumen}<button type="button" class="ghost" data-kpicfg="1" style="min-height:40px;margin:0 0 8px">⚙️ Cambiar mis metas</button>
  <div class="scroll stk"><table style="font-size:12.5px"><thead><tr><th style="text-align:left;z-index:3">KPI · cómo se calcula</th><th>Meta</th><th>Proy.</th>${MES.map((m, i) => `<th style="${cc(i)}">${m}</th>`).join('')}<th>Control</th></tr></thead><tbody>${body}</tbody></table></div>
  <p class="xs sl" style="margin:8px 0 0">Las metas las cambias tú en ⚙️ Cambiar mis metas; si dejas una vacía, Dodo usa la automática: tasa de ahorro = tu meta de ahorro (${pct(meta)}) y fuga = el resto · fijo, variable y gusto = el % que les diste en tu presupuesto · fondo = los meses de tu meta de paz mental · cargos de banco = todo lo de la categoría «Bancos y comisiones» · pases = tus ✔ del 📅 Calendario (no es el pago de la tarjeta).</p></div>`; }
/* 📸 MIS P: P0 (presupuesto) → P1…P12 (proyección de cada mes). Cada P = lo real de los meses cerrados + tu plan del resto. */
// detalle que se guarda al congelar cada P: ingresos por tipo, gastos por subcategoría (🛡️ y 🚀), tus partidas y lo real de los meses cerrados
function mpDet(y, cer, cur = -1) { const p = C().plan, ym = i => `${y}-${pad(i + 1)}`, M = [...Array(12).keys()];
  const ing = {}; for (const [k] of ING_ROWS) ing[k] = M.map(i => r2(+p.ingresos?.[i]?.[k] || 0));
  const sub = {}; for (const s of C().subs) if (s.t === 'Gasto') { const b = M.map(i => presSub(s.s, ym(i), false)), ii = M.map(i => presSub(s.s, ym(i), true)); if (b.some(v => Math.abs(v) > 0.004) || ii.some(v => Math.abs(v) > 0.004)) sub[s.s] = { c: s.c, b, i: ii }; }
  const part = PART().map(q => ({ id: q.id, s: q.s, d: q.d, m: M.map(i => ptActive(q, ym(i)) ? ptMonto(q, ym(i)) : 0), e: M.map(i => ptActive(q, ym(i)) ? ptEst(q, ym(i)) : '') })).filter(q => q.m.some(v => v > 0.004));
  const upto = Math.max(cer, cur + 1), IR = upto ? ingRealMes(y) : null, GR = upto ? gasRealMes(y) : {};
  const rI = M.map(i => i < upto ? { ...IR[i] } : null), rG = {};
  for (const [c, o] of Object.entries(GR)) for (const [s, v] of Object.entries(o.s)) rG[s] = { c, v: M.map(i => i < upto ? r2(v[i]) : 0) };
  return { v: 1, cer, cur, ing, ingI: M.map(i => posMes(i)), ingP: (p.ingP || []).map(x => ({ d: x.d, t: x.t, e0: x.e0, v: M.map(i => r2(+x.v?.[i] || 0)) })), sub, part, rI, rG, tope: +p.gastoMes || 0, meta: +p.meta || 0.75 }; }
const mpTipo = k => ING_ROWS.find(r => r[0] === k)?.[1] || k;
function mpNext(SP) { const p = C().plan; if (!p.snap) return 0; for (let k = 1; k <= 12; k++) if (!SP.fotos?.[k]) return k; return 13; }
// fuente de un P: su detalle + su total por cuenta (PT)
function mpSrc(SP, key) { const p = C().plan, y = SP.y, nowY = yearNow(), nowM = new Date().getMonth(), cerNow = y < nowY ? 12 : y > nowY ? 0 : nowM, nx = mpNext(SP);
  const bArr = src => BUCKETS.map(b => (src?.[b.k] || []).map(x => +x?.s || 0));
  if (key === 'live') { const det = mpDet(y, cerNow, y === nowY ? nowM : -1), B = BUCKETS.map(b => [...Array(12).keys()].map(i => i < cerNow ? (+SP.real?.[b.k]?.[i] || 0) : (+SP.proj?.[b.k]?.[i]?.s || 0)));
    const raw = Object.fromEntries(BUCKETS.map((b, j) => [b.k, [...Array(12).keys()].map(i => ({ ...(SP.proj?.[b.k]?.[i] || {}), s: B[j][i] }))]));
    return { key, k: nx > 12 ? 12 : nx, lab: nx === 0 ? 'P0' : nx > 12 ? 'Hoy' : `P${nx}`, live: true, det, B, raw, T: SP.T, at: today() }; }
  if (+key === 0) { if (!p.snap) return null; return { key: '0', k: 0, lab: 'P0', det: p.snap.det || null, B: bArr(SP.pres.b), raw: SP.pres.b, T: SP.pres.T ? { ...TASAS0, ...SP.pres.T } : SP.T, at: p.snap.at, tot: p.snap.m }; }
  const f = SP.fotos?.[+key]; if (!f) return null; return { key: String(+key), k: +key, lab: `P${+key}`, det: f.det || null, B: f.b ? bArr(f.b) : null, raw: f.b || null, T: SP.T, at: f.at, tot: f.m }; }
// valores por mes de un P (🛡️ base o 🚀 con iniciativas)
function mpPF(det, i, ini) { const o = {}; for (const [k] of ING_ROWS) { const pl = (det.ing[k]?.[i] || 0) + (k === 'o' && ini ? det.ingI[i] || 0 : 0), re = det.rI?.[i]?.[k] || 0; o[k] = i < det.cer ? re : i === det.cur ? Math.max(re, pl) : pl; } return o; }
function mpPGs(det, s, i, ini) { const pl = det.sub[s] ? (ini ? det.sub[s].i[i] : det.sub[s].b[i]) : 0, re = det.rG?.[s]?.v[i] || 0; return i < det.cer ? re : i === det.cur ? Math.max(re, pl) : pl; }
function mpSubs(det) { const S2 = new Map(); for (const [s, o] of Object.entries(det.sub)) S2.set(s, o.c); for (const [s, o] of Object.entries(det.rG || {})) if (!S2.has(s)) S2.set(s, o.c); return S2; }
function mpTot(src, ini) { const M = [...Array(12).keys()];
  if (!src.det) { const m = src.tot || []; const F = M.map(i => +m[i]?.e || 0), G = M.map(i => +m[i]?.g || 0); return { F, G, A: M.map(i => F[i] - G[i]), T: src.B ? M.map(i => src.B.reduce((t, b) => t + (b[i] || 0), 0)) : null, aprox: false }; }
  const d = src.det, SB = mpSubs(d), F = M.map(i => Object.values(mpPF(d, i, ini)).reduce((a, b) => a + b, 0)), G = M.map(i => [...SB.keys()].reduce((t, s) => t + mpPGs(d, s, i, ini), 0)), A = M.map(i => F[i] - G[i]);
  let T = src.B ? M.map(i => src.B.reduce((t, b) => t + (b[i] || 0), 0)) : null, aprox = false;
  if (T && ini) { const F0 = M.map(i => Object.values(mpPF(d, i, false)).reduce((a, b) => a + b, 0)), G0 = M.map(i => [...SB.keys()].reduce((t, s) => t + mpPGs(d, s, i, false), 0));
    if (src.raw && src.T) { try { const R = bucketsFromRows(src.raw, M.map(i => ({ aho: F[i] - G[i], aho0: F0[i] - G0[i] })), src.T); T = M.map(i => BUCKETS.reduce((t, b) => t + (+R[b.k][i]?.s || 0), 0)); } catch (e) { console.error(e); aprox = true; } }
    else { let ac = 0; T = T.map((v, i) => { ac += (F[i] - G[i]) - (F0[i] - G0[i]); return v + ac; }); aprox = M.some(i => Math.abs(F[i] - F0[i]) > 0.5 || Math.abs(G[i] - G0[i]) > 0.5); } }
  return { F, G, A, T, aprox }; }
// filas del reporte (por tipo de ingreso, categoría → subcategoría → partida, o por cuenta)
function mpRows(src, m, ini) { const d = src.det, M = [...Array(12).keys()];
  if (m === 't') return src.B ? BUCKETS.map((b, j) => ({ id: 'b:' + b.k, lab: b.n, v: src.B[j], pt: 1 })) : [];
  if (m === 'a') { const T = mpTot(src, ini); return [{ id: 'a:f', lab: '💰 Entra', v: T.F }, { id: 'a:g', lab: '🛒 Gastas', v: T.G }, { id: 'a:a', lab: '🌱 Ahorras', v: T.A, b: 1 }]; }
  if (!d) return [];
  if (m === 'f') return ING_ROWS.map(([k, n]) => ({ id: 'f:' + k, lab: n, v: M.map(i => mpPF(d, i, ini)[k]), kids: d.ingP.filter(x => (x.t === k || (k === 'o' && !ING_ROWS.some(r => r[0] === x.t))) && (ini || x.e0 !== 'v')).map(x => ({ id: 'fi:' + x.d, lab: `${x.d}${x.e0 === 'v' ? ' ❔' : ''}`, v: M.map(i => i < d.cer ? 0 : x.v[i]), plan: 1 })) })).filter(r => r.v.some(v => Math.abs(v) > 0.5) || r.kids.length);
  if (m === 'g') { const SB = mpSubs(d), cats = [...new Set(SB.values())];
    return cats.map(c => { const subs = [...SB].filter(([, cc]) => cc === c).map(([s]) => s), kids = subs.map(s => { const pt = d.part.filter(q => q.s === s && (ini || !q.e.includes('v') || q.e.some((e, i) => e && e !== 'v' && q.m[i]))); return { id: 'gs:' + s, lab: s, v: M.map(i => mpPGs(d, s, i, ini)), kids: pt.map(q => ({ id: 'gp:' + q.id, lab: `🧮 ${q.d}`, v: M.map(i => i < d.cer || q.e[i] === 'x' || (!ini && q.e[i] === 'v') ? 0 : q.m[i]), plan: 1 })) }; }).filter(r => r.v.some(v => Math.abs(v) > 0.5));
      return { id: 'gc:' + c, lab: c, v: M.map(i => kids.reduce((t, r) => t + r.v[i], 0)), kids }; }).filter(r => r.kids.length); }
  const T = mpTot(src, ini); return [{ id: 'a:f', lab: '💰 Entra', v: T.F }, { id: 'a:g', lab: '🛒 Gastas', v: T.G }, { id: 'a:a', lab: '🌱 Ahorras', v: T.A, b: 1 }]; }
// lo real (de este año y del anterior) con las mismas filas
function mpRealRows(y, m, upto) { const M = [...Array(12).keys()], cut = v => M.map(i => i < upto ? v[i] : 0);
  if (m === 't') { (S._mpPT ??= {}); const key = `${y}|${upto}|${S.D.movs.length}`; if (!S._mpPT[key]) S._mpPT[key] = BUCKETS.map(b => M.map(i => i < upto ? bucketReal(b, ymd(new Date(y, i + 1, 0))) : 0)); const V = S._mpPT[key]; const o = {}; BUCKETS.forEach((b, j) => o['b:' + b.k] = V[j]); return o; }
  const IR = ingRealMes(y), GR = gasRealMes(y), o = {};
  for (const [k] of ING_ROWS) o['f:' + k] = cut(M.map(i => IR[i][k] || 0));
  for (const [c, x] of Object.entries(GR)) { o['gc:' + c] = cut(x.t); for (const [s, v] of Object.entries(x.s)) o['gs:' + s] = cut(v); }
  const F = M.map(i => ING_ROWS.reduce((t, [k]) => t + (o['f:' + k][i] || 0), 0)), G = M.map(i => Object.keys(GR).reduce((t, c) => t + (o['gc:' + c][i] || 0), 0));
  o['a:f'] = F; o['a:g'] = G; o['a:a'] = M.map(i => F[i] - G[i]); return o; }
// qué cambió entre dos P (ingresos, gastos por subcategoría, partidas)
function mpDiff(A, B) { if (!A?.det || !B?.det) return null; const out = [], sum = v => v.reduce((a, b) => a + b, 0), a = A.det, b = B.det, f = v => esc(fmt0(v));
  const ia = new Map(a.ingP.map(x => [x.d, x])), ib = new Map(b.ingP.map(x => [x.d, x]));
  for (const [d, x] of ib) { const o = ia.get(d); if (!o) out.push(['➕', `Ingreso nuevo: ${esc(d)}${x.e0 === 'v' ? ' ❔' : ''} · ${f(sum(x.v))} al año`]); else { if (Math.abs(sum(o.v) - sum(x.v)) > 0.5) out.push(['✏️', `${esc(d)}: ${f(sum(o.v))} → ${f(sum(x.v))} al año`]); if (o.e0 !== x.e0) out.push([x.e0 === 'v' ? '❔' : '✅', `${esc(d)}: ${o.e0 === 'v' ? '❔ iniciativa → ✅ seguro' : '✅ seguro → ❔ iniciativa'}`]); } }
  for (const [d, o] of ia) if (!ib.has(d)) out.push(['❌', `Quitaste el ingreso ${esc(d)} (${f(sum(o.v))} al año)`]);
  const pa = new Map(a.part.map(q => [q.id, q])), pb = new Map(b.part.map(q => [q.id, q])), tot = q => sum(q.m.map((v, i) => q.e[i] === 'x' ? 0 : v));
  for (const [id, q] of pb) { const o = pa.get(id); if (!o) out.push(['➕', `Partida nueva en ${esc(q.s)}: ${esc(q.d)} · ${f(tot(q))}${q.e.includes('v') ? ' ❔' : ''}`]); else { if (Math.abs(tot(o) - tot(q)) > 0.5) out.push(['✏️', `${esc(q.d)} (${esc(q.s)}): ${f(tot(o))} → ${f(tot(q))}`]); const ov = o.e.filter(e => e === 'v').length, nv = q.e.filter(e => e === 'v').length; if (ov && !nv) out.push(['✅', `${esc(q.d)}: de ❔ iniciativa a ✅ seguro`]); else if (!ov && nv) out.push(['❔', `${esc(q.d)}: pasó a ❔ iniciativa`]); } }
  for (const [id, o] of pa) if (!pb.has(id)) out.push(['❌', `Quitaste la partida ${esc(o.d)} (${esc(o.s)}, ${f(tot(o))})`]);
  const sa = a.sub, sb = b.sub; for (const s of new Set([...Object.keys(sa), ...Object.keys(sb)])) { const va = sa[s] ? sum(sa[s].b) : 0, vb = sb[s] ? sum(sb[s].b) : 0; if (Math.abs(va - vb) > 0.5 && !b.part.some(q => q.s === s) && !a.part.some(q => q.s === s)) out.push([vb > va ? '🔺' : '🔻', `${esc(s)}: presupuesto ${f(va)} → ${f(vb)} al año`]); }
  return out; }
function mpView(SP) { const p = C().plan, y = SP.y, nx = mpNext(SP), ini = S.esc === 'i', nowY = yearNow(), nowM = new Date().getMonth(), cerNow = y < nowY ? 12 : y > nowY ? 0 : nowM;
  const keys = [...(p.snap ? ['0'] : []), ...Object.keys(SP.fotos || {}).map(Number).sort((a, b) => a - b).map(String), ...(nx <= 12 ? ['live'] : [])];
  let kx = String(S.mpk ?? 'live'); if (!keys.includes(kx)) kx = keys.at(-1); let kb = String(S.mpb ?? '0'); if (!keys.includes(kb) || kb === kx) kb = keys.find(k => k !== kx) ?? kx;
  const X = mpSrc(SP, kx), B = mpSrc(SP, kb), TX = mpTot(X, ini), TB = mpTot(B, ini), sm = v => v.reduce((a, b) => a + b, 0), f0 = v => esc(fmt0(v)), sg = v => (v >= 0 ? '+' : '−') + esc(fmt0(Math.abs(v))), pc = (a, b) => b ? Math.round(a / b * 100) + '%' : '—';
  // 1) en qué P estás
  const frz = k => k === 0 ? (p.anio > nowY ? null : `${y}-01-15`) : ymd(new Date(y, k - 1, 5)), desde = k => k <= 1 ? null : ymd(new Date(y, k - 2, 24));
  let head; if (nx === 0) head = `<b>✏️ Estás armando tu P0</b> · tu presupuesto ${y}<br><span class="xs sl">Congélalo con 🧊 en Resultados apenas lo termines (plazo: 15 de enero).</span>`;
  else if (nx > 12) head = `<b>✅ Ya congelaste tus 12 P de ${y}</b>`;
  else { const fz = frz(nx), dd = Math.round((pd(fz) - pd(today())) / 864e5), ds = desde(nx), yaToca = !ds || today() >= ds;
    head = yaToca ? `<div class="row sp"><b>✏️ Estás haciendo tu P${nx}</b><span class="xs" style="background:color-mix(in srgb,var(--y) 35%,transparent);padding:2px 8px;border-radius:8px">${dd > 0 ? `faltan ${dd} ${dd === 1 ? 'día' : 'días'}` : 'se congela hoy'}</span></div><span class="xs sl">${cerNow ? `${MES[0]}${cerNow > 1 ? `–${MES[cerNow - 1]}` : ''} real ✓ · ` : ''}${y === nowY && nowM < nx - 1 ? `${MES[nowM]} en curso ⏳ · ` : ''}${MES[nx - 1]}–Dic proyectado · se congela el ${esc(dshort(fz))} · ajústalo en ✏️ Editar plan</span>`
      : `<b>🔜 Tu próximo P es el P${nx}</b> (proyección de ${esc(MESL[nx - 1])})<br><span class="xs sl">Lo haces del ${esc(dshort(ds))} al ${esc(dshort(addDays(fz, -1)))}; Dodo lo congela el ${esc(dshort(fz))} · mientras, el chip ✏️ te muestra cómo va</span>`; }
  const canNow = nx >= 1 && nx <= 12 && p.snap && today() >= ymd(new Date(y, nx - 1, 1)) && today() < ymd(new Date(y, nx - 1, 5));
  let h = `<div class="card" style="padding:12px 14px">${head}${canNow ? `<p class="xs sl" style="margin:8px 0 6px">¿Ya terminaste? Puedes congelarlo desde hoy (${MESL[nx - 2] ? esc(MESL[nx - 2]) : 'diciembre'} ya cerró); si no, Dodo lo congela solo el día 5.</p><button type="button" class="pri" data-fotonow="${nx}" style="min-height:40px">📸 Congelar mi P${nx} ahora</button>` : ''}</div>`;
  h += `<div class="seg" role="group" aria-label="Escenario" style="margin:10px 0 8px"><button type="button" data-esc="c" aria-pressed="${!ini}">🛡️ Base</button><button type="button" data-esc="i" aria-pressed="${ini}">🚀 Con iniciativas</button></div>`;
  // 2) P0 … P12
  const chip = k => { const L = k === 'live' ? (nx === 0 ? 'P0 ✏️' : `${X && kx === 'live' ? X.lab : 'P' + nx} ✏️`) : `P${k} 🔒`; return `<button type="button" class="chip" data-mpk="${k}" aria-pressed="${kx === k}" style="min-height:36px">${L}</button>`; };
  const fut = []; for (let k = (nx > 12 ? 13 : nx + 1); k <= 12; k++) fut.push(`<span class="chip" style="min-height:36px;opacity:.45;border-style:dashed">P${k}</span>`);
  h += `<div class="row" role="group" aria-label="Tus P" style="gap:5px;flex-wrap:wrap;margin:0 0 8px">${keys.map(chip).join('')}${fut.join('')}</div>`;
  if (!X) return h + '<p class="sl">Aún no hay nada que mostrar.</p>';
  if (X.key === '0') { const sinP = !Object.keys(SP.fotos || {}).length;
    if (sinP) h += `<div class="card" style="padding:10px 12px;margin-bottom:10px;border:2px solid var(--y)"><p class="sm" style="margin:0 0 6px">🔒 Tu P0 está congelado desde el ${esc(dshort(p.snap.at))}.${!X.det ? ' Se congeló con una versión anterior, sin el detalle de tus partidas.' : ''}</p><p class="xs sl" style="margin:0 0 8px">Mientras tu P1 no se congele (${esc(dshort(`${y}-01-05`))}), puedes <b>descongelarlo</b>, seguir editándolo en ✏️ Editar plan y volver a congelarlo con 🧊 en Resultados.</p><button type="button" class="ghost" data-p0open style="min-height:40px">🔓 Descongelar mi P0 para editarlo</button></div>`;
    else if (!X.det) h += `<p class="xs sl" style="margin:0 0 10px">Tu P0 se congeló con una versión anterior de Dodo: solo guarda sus totales por mes, no tus partidas.</p>`; }
  if (keys.length > 1) h += `<div class="row" style="gap:8px;align-items:center;margin:0 0 10px"><label for="mp-b" class="xs sl">Comparar ${esc(X.lab)} contra</label><select id="mp-b" data-mpb style="max-width:150px">${keys.filter(k => k !== kx).map(k => `<option value="${k}"${k === kb ? ' selected' : ''}>${k === 'live' ? (nx === 0 ? 'P0 (armando)' : `P${nx} (haciendo)`) : 'P' + k}</option>`).join('')}</select></div>`;
  const same = kb === kx;
  // 3) tarjetas 2×2
  const endX = TX.T ? TX.T[11] : null, endB = TB.T ? TB.T[11] : null, m = S.mpm || 'a';
  const card = (mk, lab, vx, vb, lowGood, note) => { const d = vx - vb, good = lowGood ? d <= 0.5 : d >= -0.5, al = vb ? vx / vb : 1;
    return `<button type="button" data-mpm="${mk}" aria-pressed="${m === mk}" class="card" style="text-align:left;padding:10px 12px;margin:0;${m === mk ? 'border:2px solid var(--ink)' : ''}"><span class="xs sl">${lab}</span><b class="num" style="display:block;font-size:19px">${vx == null ? '—' : f0(vx)}</b>${!same && vx != null && vb != null ? `<span class="bar" style="display:block;height:5px;margin:5px 0 3px"><i style="width:${Math.min(100, al * 100)}%;background:${good ? 'var(--g)' : 'var(--r)'}"></i></span><span class="xs ${good ? 'pos' : 'neg'}">${pc(vx, vb)} vs ${esc(B.lab)} · ${sg(d)}</span>` : ''}${note ? `<span class="xs sl" style="display:block">${note}</span>` : ''}</button>`; };
  h += `<div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin-bottom:10px">${card('f', `PF${X.k} · ingresos del año`, sm(TX.F), sm(TB.F))}${card('g', `PG${X.k} · gastos del año`, sm(TX.G), sm(TB.G), true)}${card('a', `PA${X.k} · ahorro del año`, sm(TX.A), sm(TB.A), false, `${pc(sm(TX.A), sm(TX.F))} de lo que entra · meta ${Math.round((X.det?.meta || p.meta || .75) * 100)}%`)}${card('t', `PT${X.k} · total al 31-dic`, endX, endB, false, TX.aprox ? '🚀 aprox.: suma lo extra de tus iniciativas, sin sus intereses' : ini ? '🚀 con los intereses de lo que ahorras de más' : '')}</div>`;
  // 4) la línea: total al 31-dic de cada P
  { const pts = keys.map(k => { const s = mpSrc(SP, k), t = mpTot(s, ini); return t.T ? { l: k === 'live' ? (nx === 0 ? 'P0✏️' : `P${nx}✏️`) : 'P' + k, v: t.T[11] } : null; }).filter(Boolean);
    if (pts.length >= 2) { const dl = pts.at(-1).v - pts[0].v; h += `<div class="card" style="margin-bottom:10px"><div class="row sp"><h3 style="margin:0">📈 ¿Tu año mejora o empeora?</h3><span class="xs ${dl >= 0 ? 'pos' : 'neg'}" style="font-weight:700">${dl >= 0 ? '▲' : '▼'} ${f0(Math.abs(dl))}</span></div><p class="xs sl" style="margin:2px 0 6px">Lo que tendrías al 31-dic según cada P (${ini ? '🚀 con iniciativas' : '🛡️ base'}).</p>${areaChart(pts)}<div class="row sp xs sl" style="margin-top:4px"><span>${esc(pts[0].l)}: ${f0(pts[0].v)}</span><span>${esc(pts.at(-1).l)}: ${f0(pts.at(-1).v)}</span></div></div>`; } }
  // 5) tu reporte: Año · A la fecha · Mes (como el de tu trabajo), por filas que se abren
  const v = S.mpv || 'y', mi = X.k >= 1 ? Math.min(11, X.k - 1) : (y === nowY ? nowM : 0), RX = mpRows(X, m, ini), RB = new Map(flatR(mpRows(B, m, ini)).map(r => [r.id, r])), R1 = mpRealRows(y - 1, m, 12), R0 = mpRealRows(y, m, cerNow + (y === nowY ? 1 : 0)), isT = m === 't';
  const agg = (arr, mode) => { if (!arr) return null; if (isT) return mode === 'y' ? arr[11] : mode === 't' ? (cerNow ? arr[cerNow - 1] : null) : arr[mi]; return mode === 'y' ? sm(arr) : mode === 't' ? sm(arr.slice(0, cerNow)) : arr[mi]; };
  const mLab = { f: 'ingresos', g: 'gastos', a: 'ahorro', t: 'total por cuenta' }[m];
  const cols = v === 'y' ? [`${y - 1}`, B.lab, X.lab, `${X.lab}/${B.lab}`] : v === 't' ? [`${y - 1}`, B.lab, 'Real', `Real/${B.lab}`] : [`${y - 1}`, X.lab, 'Real', `Real/${X.lab}`];
  const cellsOf = r => { const b = RB.get(r.id), a1 = agg(R1[r.id], v), pb = b ? agg(b.v, v) : 0, px = agg(r.v, v), re = agg(R0[r.id], v);
    if (v === 'y') return [a1, pb, px, same ? null : (pb ? px / pb : null)];
    if (v === 't') return [a1, pb, re, pb ? re / pb : null];
    const has = y < nowY || (y === nowY && mi <= nowM); return [a1, px, has ? re : null, has && px ? re / px : null]; };
  const lowGood = m === 'g', clsP = q => q == null ? 'sl' : (lowGood ? q <= 1.005 : q >= 0.995) ? 'pos' : 'neg';
  const open = (S.mpo ??= new Set()), td = (x, o = {}) => `<td class="num ${o.c || ''}" style="padding:4px 4px">${x == null ? '' : o.p ? Math.round(x * 100) + '%' : Math.abs(x) < 0.5 ? '·' : esc(fmt0(x)).replace('S/ ', '')}</td>`;
  const trR = (r, lvl) => { const c = cellsOf(r), kids = r.kids?.length, op = open.has(r.id);
    let s = `<tr${lvl ? ' style="font-size:12px"' : ''}><th scope="row" style="text-align:left;padding:4px 4px 4px ${4 + lvl * 12}px;font-weight:${lvl ? 500 : r.b ? 800 : 600};white-space:normal">${kids ? `<button type="button" data-mpo="${esc(r.id)}" style="border:0;background:none;font:inherit;color:inherit;padding:0;text-align:left;min-height:30px;cursor:pointer">${op ? '▾' : '▸'} ${esc(r.lab)}</button>` : esc(r.lab)}${r.plan ? ' <span class="xs sl">(plan)</span>' : ''}</th>${td(c[0])}${td(c[1])}${td(c[2])}${td(c[3], { p: 1, c: clsP(c[3]) })}</tr>`;
    if (kids && op) for (const k2 of r.kids) s += trR(k2, lvl + 1); return s; };
  let body = RX.map(r => trR(r, 0)).join('');
  if (m !== 'a' && RX.length) { const T = { id: '_t', lab: 'Total', b: 1, v: [...Array(12).keys()].map(i => RX.reduce((t, r) => t + (r.v[i] || 0), 0)) }; const top = mpRows(B, m, ini), pre = m === 'f' ? 'f:' : m === 'g' ? 'gc:' : 'b:', sumPre = R => [...Array(12).keys()].map(i => Object.entries(R).filter(([k]) => k.startsWith(pre)).reduce((t, [, a]) => t + (a[i] || 0), 0)); RB.set('_t', { v: [...Array(12).keys()].map(i => top.reduce((t, r) => t + (r.v[i] || 0), 0)) }); R1._t = sumPre(R1); R0._t = sumPre(R0); body += trR(T, 0).replace('<tr>', '<tr style="border-top:2px solid var(--ink)">'); }
  if (m === 'a' && RX.length === 3) { const F = RX[0], A = RX[2], cF = cellsOf(F), cA = cellsOf(A); body += `<tr style="font-size:12px"><th scope="row" style="text-align:left;padding:4px">% ahorro</th>${[0, 1, 2].map(j => `<td class="num" style="padding:4px">${cF[j] ? Math.round(cA[j] / cF[j] * 100) + '%' : ''}</td>`).join('')}<td></td></tr>`; }
  const vLab = { y: `Año ${y}`, t: cerNow ? `A la fecha · ${MES[0]}${cerNow > 1 ? '–' + MES[cerNow - 1] : ''}` : 'A la fecha', m: `Mes · ${MES[mi]}` };
  h += `<div class="card" style="margin-bottom:10px"><h3 style="margin:0 0 4px">📋 Tu reporte · ${esc(X.lab)} · ${mLab}</h3><p class="xs sl" style="margin:0 0 6px">Como el de tu trabajo. Toca ▸ para abrir categorías, subcategorías y partidas. Cambia PF/PG/PA/PT con las tarjetas de arriba.</p>
  <div class="seg" role="group" aria-label="Periodo" style="margin:0 0 8px">${['y', 't', 'm'].map(k => `<button type="button" data-mpv="${k}" aria-pressed="${v === k}">${esc(vLab[k])}</button>`).join('')}</div>
  ${v === 't' && !cerNow ? '<p class="sm sl">Aún no hay meses cerrados este año.</p>' : !RX.length ? `<p class="sm sl">${X.det ? 'Sin datos.' : 'Este P se congeló antes de que Dodo guardara el detalle: solo tiene sus totales (arriba).'}</p>` : `<div style="overflow:auto"><table style="font-size:12.5px;width:100%;table-layout:fixed"><colgroup><col style="width:34%"><col><col><col><col style="width:14%"></colgroup><thead><tr><th style="text-align:left;padding:4px"></th>${cols.map(c => `<th class="num" style="padding:4px;font-size:11.5px">${esc(c)}</th>`).join('')}</tr></thead><tbody>${body}</tbody></table></div>`}
  <p class="xs sl" style="margin:6px 0 0">${v === 'y' ? `Año completo: ${esc(X.lab)} = ${X.det?.cer ? `real de ${MES[0]}${X.det.cer > 1 ? '–' + MES[X.det.cer - 1] : ''} + ` : ''}plan del resto.` : v === 't' ? 'Solo los meses ya cerrados: lo real contra lo que esperabas.' : `El mes de tu ${esc(X.lab)}: lo que proyectaste contra lo que va pasando.`}${isT ? ' En PT cada valor es el saldo al cierre (no se suma).' : ''} «(plan)» = lo que pusiste para los meses que vienen.</p></div>`;
  // 6) mes a mes
  const arr = T => m === 'f' ? T.F : m === 'g' ? T.G : m === 'a' ? T.A : T.T;
  if (arr(TX)) { const ax = arr(TX), ab = arr(TB) || [], cer = X.det?.cer ?? (X.k >= 1 ? X.k - 1 : 0);
    h += `<div class="card" style="margin-bottom:10px"><h3 style="margin:0 0 6px">📅 Mes a mes · P${m.toUpperCase()}${X.k}</h3><table style="font-size:12.5px;width:100%"><thead><tr><th style="text-align:left;padding:4px">Mes</th><th class="num" style="padding:4px">${esc(B.lab)}</th><th class="num" style="padding:4px">${esc(X.lab)}</th><th class="num" style="padding:4px">±</th></tr></thead><tbody>${[...Array(12).keys()].map(i => { const d = (ax[i] || 0) - (+ab[i] || 0), good = lowGood ? d <= 0.5 : d >= -0.5; return `<tr><td style="padding:4px">${MES[i]}${i < cer ? ' ✓' : ''}</td><td class="num" style="padding:4px">${f0(+ab[i] || 0)}</td><td class="num" style="padding:4px">${f0(ax[i] || 0)}</td><td class="num ${Math.abs(d) < 0.5 ? 'sl' : good ? 'pos' : 'neg'}" style="padding:4px">${Math.abs(d) < 0.5 ? '—' : sg(d)}</td></tr>`; }).join('')}</tbody></table><p class="xs sl" style="margin:6px 0 0">✓ = mes real (ya cerrado cuando se hizo ${esc(X.lab)}).${isT ? ' Saldos al cierre de cada mes.' : ''}</p></div>`; }
  // 7) qué cambiaste
  { const D = same ? null : mpDiff(B, X); h += `<div class="card" style="margin-bottom:10px"><h3 style="margin:0 0 6px">🔁 Qué cambió de ${esc(B.lab)} a ${esc(X.lab)}</h3>${same ? '<p class="sm sl">Elige otro P para comparar.</p>' : D == null ? '<p class="sm sl">Uno de estos P se congeló antes de que Dodo guardara el detalle de tus partidas.</p>' : D.length ? `<ul class="ins sm" style="margin:0;padding-left:0;list-style:none">${D.slice(0, S.mpAll ? 999 : 15).map(([ic, t]) => `<li style="margin:3px 0">${ic} ${t}</li>`).join('')}</ul>${D.length > 15 && !S.mpAll ? `<button type="button" class="ghost" data-mpall style="min-height:34px;margin-top:6px">Ver los ${D.length}</button>` : ''}` : '<p class="sm sl">No cambiaste nada de tu plan.</p>'}${!same && X.det && B.det && (X.det.cer !== B.det.cer) ? (() => { const [M2, O] = X.det.cer > B.det.cer ? [X, B] : [B, X], n = M2.det.cer; return `<p class="xs sl" style="margin:6px 0 0">Además, ${esc(M2.lab)} ya tiene ${MES[0]}${n > 1 ? '–' + MES[n - 1] : ''} con lo real; ${esc(O.lab)} ${O.det.cer ? `solo ${MES[0]}${O.det.cer > 1 ? '–' + MES[O.det.cer - 1] : ''}` : 'lo tenía con el plan'}.</p>`; })() : ''}</div>`; }
  // 8) la tabla completa de siempre (solo del P que estás haciendo)
  if (kx === 'live') h += `<details class="card" ${S.mpFull ? 'open' : ''} data-mpfull style="margin-bottom:10px"><summary style="cursor:pointer;font-weight:700">🔎 Tabla completa de ${esc(X.lab)} (mes a mes, con el reparto a tus cuentas)</summary>${S.mpFull ? `<div style="margin-top:8px">${(() => { S._inMp = 1; try { return hojaTabla('proy', SP); } finally { S._inMp = 0; } })()}</div>` : ''}</details>`;
  return h; }
// 🔒 ver un P congelado con todo su detalle (solo lectura), en Editar plan
function epChips(SP) { const p = C().plan, ks = [...(p.snap ? ['0'] : []), ...Object.keys(SP.fotos || {}).map(Number).sort((a, b) => a - b).map(String)]; if (!ks.length) return '';
  const cur = S.epk ?? 'edit';
  return `<div class="row" role="group" aria-label="Qué P ver" style="gap:5px;flex-wrap:wrap;margin:0 0 8px"><span class="xs sl" style="align-self:center">Ver:</span><button type="button" class="chip" data-epk="edit" aria-pressed="${cur === 'edit'}" style="min-height:36px">✏️ Mi plan (editar)</button>${ks.map(k => `<button type="button" class="chip" data-epk="${k}" aria-pressed="${cur === k}" style="min-height:36px">P${k} 🔒</button>`).join('')}</div>`; }
function epView(SP, key) { const X = mpSrc(SP, key), ini = S.esc === 'i', y = SP.y, M = [...Array(12).keys()], f0 = v => Math.abs(v) < 0.5 ? '·' : esc(fmt0(v)).replace('S/ ', ''), sm = a => a.reduce((x, z) => x + (z || 0), 0);
  if (!X) return '<p class="sl">Ese P no existe.</p>';
  let h = `<div class="card" style="padding:10px 12px;margin:0 0 8px;border:2px solid var(--ink)"><p class="sm" style="margin:0">🔒 Estás viendo tu <b>${esc(X.lab)}</b> tal como quedó el ${esc(dshort(X.at))} · solo se puede ver, no editar.${X.det?.cer ? ` ${MES[0]}${X.det.cer > 1 ? '–' + MES[X.det.cer - 1] : ''} es lo real (✓); el resto, lo que planeabas.` : ''}</p></div>`;
  h += `<div class="seg" role="group" aria-label="Escenario" style="margin:0 0 8px"><button type="button" data-esc="c" aria-pressed="${!ini}">🛡️ Base</button><button type="button" data-esc="i" aria-pressed="${ini}">🚀 Con iniciativas</button></div>`;
  if (!X.det) return h + `<p class="sm sl">Este P se congeló con una versión anterior de Dodo: solo guardó sus totales por mes.</p>` + (() => { const T = mpTot(X, ini); return tabla([{ id: 'x:f', lab: '💰 Entra', v: T.F }, { id: 'x:g', lab: '🛒 Gastas', v: T.G }, { id: 'x:a', lab: '🌱 Ahorras', v: T.A, b: 1 }]); })();
  const cer = X.det.cer, open = (S.mpo ??= new Set());
  function tabla(rows) { const tr = (r, l) => { const k = r.kids?.length, op = open.has('ep' + r.id); let t = `<tr${r.b ? ' style="font-weight:800;border-top:2px solid var(--ink)"' : l ? ' style="font-size:12px"' : ''}><th scope="row" style="text-align:left;padding:4px 6px 4px ${6 + l * 12}px;position:sticky;left:0;background:var(--bg);min-width:150px;white-space:normal;font-weight:${l ? 500 : 700}">${k ? `<button type="button" data-epo="${esc(r.id)}" style="border:0;background:none;font:inherit;color:inherit;padding:0;text-align:left;min-height:30px;cursor:pointer">${op ? '▾' : '▸'} ${esc(r.lab)}</button>` : esc(r.lab)}</th>${M.map(i => `<td class="num" style="padding:4px 6px">${f0(r.v[i] || 0)}</td>`).join('')}<td class="num" style="padding:4px 6px;font-weight:700">${f0(sm(r.v))}</td></tr>`; if (k && op) for (const c of r.kids) t += tr(c, l + 1); return t; };
    return `<div class="stk" style="overflow:auto"><table style="font-size:12.5px;white-space:nowrap"><thead><tr><th style="position:sticky;left:0;background:var(--bg);text-align:left;padding:4px 6px">${y}</th>${MES.map((m, i) => `<th style="padding:4px 6px">${m}${i < cer ? ' ✓' : ''}</th>`).join('')}<th style="padding:4px 6px">Año</th></tr></thead><tbody>${rows.map(r => tr(r, 0)).join('')}</tbody></table></div>`; }
  const F = mpRows(X, 'f', ini), G = mpRows(X, 'g', ini), T = mpTot(X, ini);
  const TF = { id: 'tf', lab: '= 💰 Total entra', v: M.map(i => F.reduce((t, r) => t + (r.v[i] || 0), 0)), b: 1 }, TG = { id: 'tg', lab: '= 🛒 Total gastas', v: M.map(i => G.reduce((t, r) => t + (r.v[i] || 0), 0)), b: 1 };
  h += `<h3 style="margin:12px 0 6px">💰 Ingresos</h3>${tabla([...F, TF])}<h3 style="margin:14px 0 6px">🛒 Gastos <span class="xs sl">(toca ▸ para ver subcategorías y partidas)</span></h3>${tabla([...G, TG])}`;
  h += `<h3 style="margin:14px 0 6px">🌱 Ahorro y total</h3>${tabla([{ id: 'a1', lab: '🌱 Ahorras (entra − gastas)', v: T.A, b: 1 }, ...(T.T ? [{ id: 'a2', lab: '🏦 Tendrías en tus cuentas de ahorro (al cierre)', v: T.T }] : [])]).replace(/(<td class="num" style="padding:4px 6px;font-weight:700">)[^<]*(<\/td><\/tr><\/tbody>)/, (m0, a, b) => T.T ? `${a}${f0(T.T[11])}${b}` : m0)}`;
  h += `<p class="xs sl" style="margin:8px 0 0">«Año» de 🏦 = saldo de diciembre (no se suma). Para comparar este P con otro, usa 📸 Mis P.</p>`;
  return h; }
// 🛡️ vs 🚀: en qué cambia tu plan con iniciativas (por ingreso, categoría y partida)
function escDiff(y) { const p = C().plan, M = [...Array(12).keys()], ym = i => `${y}-${pad(i + 1)}`, f0 = v => esc(fmt0(v)), sum = a => a.reduce((x, z) => x + z, 0);
  const II = (p.ingP || []).filter(x => x.e0 === 'v').map(x => ({ d: x.d, v: M.map(i => +x.v?.[i] || 0) })).filter(x => sum(x.v) > 0.5);
  const GP = PART().map(q => ({ q, v: M.map(i => ptCuenta(q, ym(i)) && ptEst(q, ym(i)) === 'v' ? ptMonto(q, ym(i)) : 0) })).filter(x => sum(x.v) > 0.5);
  const subC = new Map(C().subs.map(z => [z.s, z.c])), byC = new Map(); for (const x of GP) { const c = subC.get(x.q.s) || 'Otros'; if (!byC.has(c)) byC.set(c, []); byC.get(c).push(x); }
  const EB = M.map(i => (p.ingP || []).filter(x => x.e0 !== 'v').reduce((t, x) => t + (+x.v?.[i] || 0), 0)), EI = M.map(i => EB[i] + II.reduce((t, x) => t + x.v[i], 0));
  const GB = M.map(i => C().subs.filter(z => z.t === 'Gasto').reduce((t, z) => t + presSub(z.s, ym(i), false), 0)), GI = M.map(i => C().subs.filter(z => z.t === 'Gasto').reduce((t, z) => t + presSub(z.s, ym(i), true), 0));
  const eB = sum(EB), eI = sum(EI), gB = sum(GB), gI = sum(GI), aB = eB - gB, aI = eI - gI, pc = (a, e) => e ? Math.round(a / e * 100) + '%' : '—';
  const meses = v => { const L = M.filter(i => v[i] > 0.5); return L.length === 12 ? 'todo el año' : L.map(i => MES[i]).join(', '); };
  const n = II.length + GP.length, o = S.escDifOpen;
  let h = `<details class="card" data-escdif ${o ? 'open' : ''} style="margin:0 0 10px;padding:10px 12px"><summary style="cursor:pointer;font-weight:700">🛡️ vs 🚀 · qué cambia con tus iniciativas <span class="xs sl">(${n} ❔)</span></summary>`;
  if (!o) return h + '</details>';
  h += `<table style="font-size:12.5px;width:100%;margin-top:8px"><thead><tr><th style="text-align:left;padding:4px">${y}</th><th class="num" style="padding:4px">🛡️ Base</th><th class="num" style="padding:4px">🚀 Inic.</th><th class="num" style="padding:4px">Diferencia</th></tr></thead><tbody>
  ${[['💰 Entra', eB, eI], ['🛒 Gastas', gB, gI], ['🌱 Ahorras', aB, aI]].map(([l, b, i]) => `<tr><th scope="row" style="text-align:left;padding:4px">${l}</th><td class="num" style="padding:4px">${f0(b)}</td><td class="num" style="padding:4px">${f0(i)}</td><td class="num" style="padding:4px">${Math.abs(i - b) < 0.5 ? '—' : (i > b ? '+' : '−') + f0(Math.abs(i - b))}</td></tr>`).join('')}
  <tr><th scope="row" style="text-align:left;padding:4px">% ahorro</th><td class="num" style="padding:4px">${pc(aB, eB)}</td><td class="num" style="padding:4px">${pc(aI, eI)}</td><td></td></tr></tbody></table>`;
  h += `<p class="sm" style="margin:10px 0 4px"><b>💰 Ingresos ❔ que solo entran en 🚀</b></p>${II.length ? II.map(x => `<div class="row sp sm" style="padding:3px 0"><span>${esc(x.d)} <span class="xs sl">· ${meses(x.v)}</span></span><b class="num pos">+${f0(sum(x.v))}</b></div>`).join('') : '<p class="xs sl" style="margin:0">Ninguno.</p>'}`;
  h += `<p class="sm" style="margin:10px 0 4px"><b>🛒 Gastos ❔ que solo entran en 🚀</b></p>${byC.size ? [...byC].map(([c, L]) => `<div class="row sp sm" style="padding:3px 0;font-weight:700"><span>${esc(c)}</span><span class="num neg">+${f0(L.reduce((t, x) => t + sum(x.v), 0))}</span></div>${L.map(x => `<div class="row sp xs" style="padding:2px 0 2px 12px"><span>🧮 ${esc(x.q.d)} <span class="sl">· ${esc(x.q.s)} · ${meses(x.v)}</span></span><span class="num">${f0(sum(x.v))}</span></div>`).join('')}`).join('') : '<p class="xs sl" style="margin:0">Ninguno.</p>'}`;
  h += `<p class="xs sl" style="margin:8px 0 0">🛡️ Base = solo lo ✅ seguro. 🚀 = 🛡️ + lo ❔ iniciativa. Los montos son de todo ${y}.</p></details>`;
  return h; }
function mpEditBanner(SP) { const p = C().plan, nx = mpNext(SP); const t = nx === 0 ? `✏️ Estás armando tu <b>P0</b> (presupuesto ${p.anio}). Cuando lo termines, congélalo con 🧊 en 📊 Resultados.` : nx > 12 ? '✅ Ya congelaste tus 12 P.' : `✏️ Lo que cambies aquí va a tu <b>P${nx}</b> (proyección de ${esc(MESL[nx - 1])}), que Dodo congela el ${esc(dshort(ymd(new Date(p.anio, nx - 1, 5))))} · Tu P0${nx > 1 ? ` y tus P1${nx > 2 ? '–P' + (nx - 1) : ''}` : ''} ya están congelados 🔒: los ves en 📸 Mis P.`;
  const op = p.snap && !Object.keys(p.fotos || {}).length; return `<div class="card" style="padding:10px 12px;margin:0 0 8px;border:2px solid var(--y)"><p class="sm" style="margin:0">${t}</p>${op ? `<p class="xs sl" style="margin:6px 0">¿Aún querías ajustar tu P0? Puedes descongelarlo hasta que se congele tu P1.</p><button type="button" class="ghost" data-p0open style="min-height:38px">🔓 Descongelar mi P0</button>` : ''}</div>`; }
const flatR = L => L.flatMap(r => [r, ...(r.kids ? flatR(r.kids) : [])]);

function hojaTabla(mode, SP) { S._tend = null; S._inMes = null; const p = C().plan, y = p.anio, ei = S.esc === 'i' && mode !== 'real', nowY = yearNow(), nowM = new Date().getMonth(), A = monthAgg(y);
  const st = i => y < nowY || (y === nowY && i < nowM) ? 'c' : y === nowY && i === nowM ? 'a' : 'f', usaReal = i => mode !== 'pres' && st(i) !== 'f';
  const IR = mode === 'pres' ? null : ingRealMes(y), GR = mode === 'pres' ? null : gasRealMes(y), ymI = i => `${y}-${pad(i + 1)}`, PG = i => ei ? topeOpt(ymI(i)) : topeMonth(ymI(i));
  const pick = (pres, real, i) => mode === 'pres' ? pres : st(i) === 'f' ? (mode === 'real' ? null : pres) : st(i) === 'c' || mode === 'real' ? real : Math.max(real, pres);
  const f0 = v => v == null ? '' : Math.abs(v) < 0.5 ? '·' : esc(fmt0(v)), stk = 'position:sticky;left:0;background:var(--bg);z-index:1;';
  const row = (lab, vals, o = {}) => `<tr${o.sub ? ' style="font-size:12.5px"' : ''}><th scope="row" style="${stk}text-align:left;padding:5px 6px;min-width:118px;max-width:140px;white-space:normal;${o.b ? 'font-weight:800' : 'font-weight:600'}">${lab}</th>${vals.map((v, i) => `<td class="num ${o.cls ? o.cls(v) : ''}" style="padding:5px 6px">${o.cell ? o.cell(v, i) : (o.b ? `<b>${f0(v)}</b>` : f0(v))}</td>`).join('')}<td class="num" style="padding:5px 6px"><b>${o.tot === false ? '' : (o.ft || f0)(o.tot ?? vals.reduce((a, b) => a + (+b || 0), 0))}</b></td></tr>`;
  const sec = t => `<tr><th colspan="14" style="${stk}text-align:left;padding:10px 6px 4px;font-size:13px">${t}</th></tr>`;
  const sumEG = eX => { const E2 = Array(12).fill(0), G2 = Array(12).fill(0);
    if (mode === 'pres') for (const x of (p.ingP || []).filter(x => x.e0 !== 'v' || eX)) MESL.forEach((_, i) => E2[i] += +x.v?.[i] || 0);
    else for (const [k] of ING_ROWS) MESL.forEach((_, i) => { const pr = (+p.ingresos?.[i]?.[k] || 0) + (k === 'o' && eX ? posMes(i) : 0); E2[i] += +pick(pr, IR[i][k], i) || 0; });
    for (const c of [...new Set(C().subs.filter(s => s.t === 'Gasto').map(s => s.c))]) { const subs = C().subs.filter(s => s.t === 'Gasto' && s.c === c).map(s => s.s); MESL.forEach((_, i) => { G2[i] += +pick(subs.reduce((t, s) => t + presSub(s, ymI(i), eX), 0), GR?.[c]?.t[i] || 0, i) || 0; }); }
    return { E: E2, G: G2 }; };
  let html = sec('💰 Lo que entra'), E = Array(12).fill(0), G = Array(12).fill(0), hI = '', hG = '', hA = '';
  if (mode === 'pres') { for (const x of (p.ingP || []).filter(x => x.e0 !== 'v' || ei)) { const v = MESL.map((_, i) => +x.v?.[i] || 0); v.forEach((a, i) => E[i] += a); html += row(`<button type="button" data-ing14="${x.id}" style="border:0;background:none;font:inherit;color:inherit;cursor:pointer;padding:0;text-align:left;min-height:32px">${ING_T[x.t]?.[0] || '✨'} ${esc(x.d)}${x.e0 === 'v' ? ' ❔' : ''} ✏️</button>`, v, { sub: 1 }); }
    html += `<tr><td colspan="14" style="padding:2px 6px"><button type="button" class="ghost" data-ing14="" style="min-height:36px">➕ Añadir ingreso</button></td></tr>`; }
  else for (const [k, n] of ING_ROWS) { const v = MESL.map((_, i) => { const pr = (+p.ingresos?.[i]?.[k] || 0) + (k === 'o' && ei ? posMes(i) : 0); return pick(pr, IR[i][k], i); }); if (!v.some(a => Math.abs(+a || 0) >= 0.5)) continue; v.forEach((a, i) => E[i] += +a || 0); html += row(n, v, { sub: 1 }); }
  html += row('= Total entra', E.map((v, i) => mode === 'real' && st(i) === 'f' ? null : v), { b: 1 });
  hI = html; html = '';
  html += sec('🛒 Lo que gastas') + (mode === 'pres' ? `<tr><td colspan="14" style="padding:2px 6px 6px"><button type="button" class="ghost" data-addg="${y}" style="min-height:36px">➕ Añadir gasto</button></td></tr>` : '');
  const cats = [...new Set(C().subs.filter(s => s.t === 'Gasto').map(s => s.c))], open = (S.phx ??= new Set());
  for (const c of cats) { const subs = C().subs.filter(s => s.t === 'Gasto' && s.c === c).map(s => s.s), prC = i => subs.reduce((t, s) => t + presSub(s, ymI(i), ei), 0), v = MESL.map((_, i) => pick(prC(i), GR?.[c]?.t[i] || 0, i)); v.forEach((a, i) => G[i] += +a || 0);
    html += row(`<button type="button" data-phc="${esc(c)}" style="border:0;background:none;font:inherit;color:inherit;cursor:pointer;padding:0;text-align:left;min-height:32px">${open.has(c) ? '▾' : '▸'} ${esc(c)}</button>`, v);
    if (open.has(c)) for (const s of subs) { const sv = MESL.map((_, i) => pick(presSub(s, ymI(i), ei), GR?.[c]?.s[s]?.[i] || 0, i));
      if (mode !== 'pres') { html += row(`<span style="padding-left:12px;display:inline-block">${esc(s)}</span>`, sv, { sub: 1 }); continue; }
      const PL = PART().filter(q => q.s === s && MESL.some((_, i) => ptActive(q, ymI(i)))), dirV = MESL.map((_, i) => presDir(s, ymI(i))), so = (S.phs ??= new Set()).has(s), hayD = PL.length > 0;
      const fd = v => Math.abs(v) < 0.005 ? '·' : Math.abs(v - Math.round(v)) > 0.004 ? esc(fmt(v)) : esc(fmt0(v)), btn = (attr, txt) => `<button type="button" ${attr} style="border:0;background:none;font:inherit;color:inherit;cursor:pointer;padding:0;min-height:30px;min-width:36px">${txt}</button>`;
      html += row(`<button type="button" data-phs="${esc(s)}" style="border:0;background:none;font:inherit;color:inherit;cursor:pointer;padding:0 0 0 10px;text-align:left;min-height:32px">${so ? '▾' : '▸'} ${esc(s)}${hayD ? ` <span class="xs sl">🧮${PL.length}</span>` : ''}</button>`, sv, { sub: 1, ft: fd, cell: (v, i) => { const nt = C().presNota?.[s]?.[`${y}${pad(i + 1)}`] ? ' 💬' : ''; return so ? fd(v) + nt : btn(`data-pc="${esc(s)}|${i + 1}"`, fd(v) + nt); } });
      if (!so) continue;
      const ind = 'padding-left:26px;display:inline-block;font-weight:500';
      for (const q of PL) { const vals = MESL.map((_, i) => ptActive(q, ymI(i)) ? ptMonto(q, ymI(i)) : 0);
        html += row(`<span style="${ind}">🧮 ${esc(q.d)}${q.dev ? ' ↩️' : ''}</span>`, vals, { sub: 1, ft: fd, tot: r2(MESL.reduce((t, _, i) => t + (ptCuenta(q, ymI(i)) && !(!ei && ptEst(q, ymI(i)) === 'v') ? vals[i] : 0), 0)), cell: (v, i) => { if (!ptActive(q, ymI(i))) return btn(`data-ptc="${q.id}|${ymI(i)}|${esc(s)}"`, '<span class="sl">·</span>'); const e = ptEst(q, ymI(i)), no = !ptCuenta(q, ymI(i)) || (ei && e === 'v'); return btn(`data-ptc="${q.id}|${ymI(i)}|${esc(s)}"`, `<span${no ? ' style="text-decoration:line-through;opacity:.55"' : ''}>${fd(v)}</span>${e === 'v' ? '❔' : e === 'x' ? '❌' : e === 'p' ? '✔️' : ''}`); } }); }
      const lbl = C().presLbl?.[s] ? '🧺 ' + C().presLbl[s] : hayD ? '🧺 Colchón (sin detallar)' : '📝 Monto (sin partidas)';
      html += row(`<span style="${ind}">${esc(lbl)}</span>`, dirV, { sub: 1, ft: fd, cell: (v, i) => btn(`data-pc="${esc(s)}|${i + 1}"`, fd(v)) });
      html += `<tr><td colspan="14" style="padding:0 6px 6px 32px"><button type="button" class="ghost xs" data-ptc="|${ymI(Math.max(0, Math.min(11, y === nowY ? nowM : 0)))}|${esc(s)}" style="min-height:32px">➕ Partida en ${esc(s)}</button></td></tr>`; } }
  html += row('= Total gasta', G.map((v, i) => mode === 'real' && st(i) === 'f' ? null : v), { b: 1 });
  { const tp = +p.gastoMes || +C().tope || 0; if (tp) { const live = i => !(mode === 'real' && st(i) === 'f'), TP = MESL.map((_, i) => live(i) ? tp : null);
    let ca = 0, ct = 0; const AC = G.map((g, i) => { if (!live(i)) return null; ca += g; ct += tp; return r2(ca - ct); });
    html += sec(`🎯 Tu tope: ${esc(fmt0(tp * 12))} al año (${esc(fmt0(tp))} al mes en promedio)`)
      + row('<span style="padding-left:12px">Tope del mes (promedio)</span>', TP, { sub: 1 })
      + row('<span style="padding-left:12px">± del mes</span>', G.map((g, i) => TP[i] == null ? null : r2(g - tp)), { sub: 1, cls: () => 'sl', cell: v => v == null ? '' : Math.abs(v) < 0.5 ? '✓' : `${v > 0 ? '+' : '−'}${esc(fmt0(Math.abs(v)))}` })
      + row('<b>± acumulado</b> <span class="xs sl">(lo que cuenta)</span>', AC, { b: 1, tot: AC.filter(v => v != null).slice(-1)[0] ?? 0, cls: v => v == null ? '' : v > 0.5 ? 'neg' : 'pos', cell: v => v == null ? '' : Math.abs(v) < 0.5 ? '✓ justo' : v > 0 ? `🔴 +${esc(fmt0(v))}` : `🟢 −${esc(fmt0(-v))}` });
    S._topeInfo = { tp, anual: tp * 12, plan: G.reduce((a, b) => a + b, 0), E: E.reduce((a, b) => a + b, 0) }; } }
  hG = html; html = '';
  const Ah = E.map((e, i) => mode === 'real' && st(i) === 'f' ? null : e - G[i]);
  html += sec('🌱 Lo que ahorras') + row('= Entra − gasta', Ah, { b: 1, cls: v => v == null ? '' : v >= 0 ? 'pos' : 'neg' });
  html += row('% de lo que entra', Ah.map((a, i) => a == null || !E[i] ? null : a / E[i]), { cell: v => v == null ? '' : `${Math.round(v * 100)}%`, tot: false });
  const EGc = ei ? sumEG(false) : { E, G }, EGi = ei ? { E, G } : mode !== 'real' ? sumEG(true) : null;
  const adj = src => { if (!ei || !src) return src; const rows = MESL.map((_, i) => ({ aho: (E[i] - G[i]) || 0, aho0: (EGc.E[i] - EGc.G[i]) || 0 })); if (mode === 'proy') rows.forEach((r, i) => { if (st(i) === 'c') r.aho = r.aho0; }); try { return bucketsFromRows(src, rows, SP.T); } catch (e) { return src; } };
  const SRC = SP && mode !== 'real' ? adj(mode === 'pres' ? SP.pres.b : SP.proj) : null;
  if (SP) { // 🏦 cuenta por cuenta: lo que le pasas + lo que gana = su saldo → tendrás
    const T = Array(12).fill(0), AP = Array(12).fill(0), IN = Array(12).fill(0), closedOnly = i => mode === 'real' && st(i) === 'f', cl = (S.phb ??= new Set());
    let det = '';
    for (const b of BUCKETS) { const s0 = mode === 'real' ? bucketReal(b, `${y - 1}-12-31`) : (+SP.pres.start?.[b.k] || 0);
      const sal = MESL.map((_, i) => closedOnly(i) ? null : mode === 'pres' ? +SRC[b.k][i]?.s || 0 : mode === 'proy' ? (st(i) === 'c' ? +SP.real[b.k][i] || 0 : +SRC[b.k][i]?.s || 0) : +SP.real[b.k][i] || 0);
      const intR = i => S.D.movs.reduce((t, m) => t + (+m.f.slice(0, 4) === y && +m.f.slice(5, 7) === i + 1 && m._k.sub === 'Intereses ganados' && b.c.includes(m.c) ? m._k.ic : 0), 0);
      const int = MESL.map((_, i) => sal[i] == null ? null : (mode === 'real' || (mode === 'proy' && st(i) === 'c')) ? intR(i) : +SRC[b.k][i]?.g || 0);
      const ap = MESL.map((_, i) => sal[i] == null ? null : sal[i] - (i ? (sal[i - 1] ?? 0) : s0) - int[i]);
      if (!sal.some(v => Math.abs(+v || 0) >= 0.5) && !s0) continue;
      sal.forEach((v, i) => { T[i] += +v || 0; AP[i] += +ap[i] || 0; IN[i] += +int[i] || 0; });
      const op = !cl.has(b.k), rate = (() => { try { return pct(rateFn(SP.T, tasasProg())(b.r, `${y}-06-15`)); } catch (e) { return ''; } })();
      det += row(`<button type="button" data-phb="${b.k}" style="border:0;background:none;font:inherit;color:inherit;cursor:pointer;padding:0;text-align:left;min-height:32px">${op ? '▾' : '▸'} ${esc(b.n)} <span class="xs sl">${rate}</span><br><span class="xs sl">empieza con ${esc(fmt(s0))}</span></button>`, sal, { tot: sal.filter(v => v != null).slice(-1)[0] ?? 0 });
      if (op) { det += row('<span style="padding-left:12px">➕ Le pasas <span class="xs sl">(sin intereses)</span></span>', ap, { sub: 1, cell: v => v == null ? '' : Math.abs(v) < 0.005 ? '·' : Math.abs(v) < 10 ? esc(fmt(v)) : esc(fmt0(v)) }); det += row('<span style="padding-left:12px">📈 Gana (interés)</span>', int, { sub: 1, cell: v => v == null ? '' : Math.abs(v) < 0.005 ? '·' : esc(fmt(v)) });
        if (b.k === 'al' && mode !== 'real') { const src = SRC, pf = MESL.map((_, i) => { const x = src[b.k][i]?.pf; return x ? x.cap + x.dev : 0; });
          if (pf.some(v => v > 0.5)) { det += row('<span style="padding-left:12px">🏦 De eso, en tu plazo fijo<br><span class="xs sl">capital + interés acumulado (lo cobras al vencer)</span></span>', pf, { sub: 1, tot: pf[11] }); det += row('<span style="padding-left:12px">🐷 Y en Alfin (lo nuevo)</span>', sal.map((v, i) => v == null ? null : v - pf[i]), { sub: 1, tot: (sal[11] ?? 0) - pf[11] }); } } } }
    const nul = i => closedOnly(i) ? null : 0;
    html += sec('🏦 Tu ahorro, cuenta por cuenta (con su interés)') + det;
    html += row('➕ Total que pasas a tus cuentas', AP.map((v, i) => closedOnly(i) ? null : v), { b: 1 });
    html += row('📈 Total intereses', IN.map((v, i) => closedOnly(i) ? null : v), { b: 1, cell: v => v == null ? '' : esc(fmt(v)) });
    html += row('🔎 Ahorro del mes − lo que pasas', Ah.map((a, i) => a == null ? null : a - AP[i]), { sub: 1, tot: false });
    html += row('= 🏦 Tendrás en tus cuentas de ahorro al cierre del mes<br><span class="xs sl">solo estas cuentas; tu plata del día a día no entra aquí</span>', T.map((v, i) => closedOnly(i) ? null : v), { b: 1, tot: T.filter((v, i) => !closedOnly(i)).slice(-1)[0] ?? 0 }); S._tend = T.map((v, i) => closedOnly(i) ? null : v);
    S._inMes = IN.map((v, i) => closedOnly(i) ? null : v); }
  hA = html; html = '';
  // 📋 final: todo junto, y 🛡️ vs 🚀 mes a mes
  const fin = (lab, arr, o) => row(lab, arr.map((v, i) => mode === 'real' && st(i) === 'f' ? null : v), o);
  let hR = sec(`📋 Tu ${y} en una mirada ${mode === 'real' ? '' : ei ? '· 🚀 con iniciativas' : '· 🛡️ base'}`) + fin('💰 Entra', E, { b: 1 }) + fin('🛒 Gasta', G, { b: 1 }) + fin('🌱 Ahorras (entra − gasta)', E.map((e, i) => e - G[i]), { b: 1, cls: v => v == null ? '' : v >= 0 ? 'pos' : 'neg' }) + row('% de lo que entra', E.map((e, i) => mode === 'real' && st(i) === 'f' || !e ? null : (e - G[i]) / e), { cell: v => v == null ? '' : `${Math.round(v * 100)}%`, tot: false }) + (S._tend ? row('🏦 Tendrás en tus cuentas de ahorro al cierre', S._tend, { b: 1, tot: S._tend.filter(v => v != null).slice(-1)[0] ?? 0 }) : '');
  if (S._inMes) { const IN = S._inMes, gan = EG => MESL.map((_, i) => IN[i] == null || (mode === 'real' && st(i) === 'f') ? null : (EG.E[i] || 0) - (EG.G[i] || 0) + (IN[i] || 0)), GB = gan(EGc), tt = v => v.reduce((a, b) => a + (+b || 0), 0);
    hR += sec('💵 Lo que ganaste en el mes (sin arrastrar lo anterior)') + row('📈 Intereses del mes', IN, { cell: v => v == null ? '' : esc(fmt(v)) });
    hR += row(mode === 'real' ? '💵 Ganancia real = entra − gastas + intereses' : '💵 Ganancia 🛡️ base = entra − gastas + intereses', GB, { b: 1, tot: tt(GB), cls: v => v == null ? '' : v >= 0 ? 'pos' : 'neg' });
    if (EGi) { let INx = IN.map(() => 0); if (SP) { try { const src = mode === 'pres' ? SP.pres.b : SP.proj, rws = MESL.map((_, i) => { const a0 = (EGc.E[i] || 0) - (EGc.G[i] || 0); return { aho0: a0, aho: mode === 'proy' && st(i) === 'c' ? a0 : (EGi.E[i] || 0) - (EGi.G[i] || 0) }; }), B = bucketsFromRows(src, rws, SP.T); INx = MESL.map((_, i) => (+B.al[i]?.g || 0) - (+src.al[i]?.g || 0)); } catch (e) { console.error(e); } }
      const GI = gan(EGi).map((v, i) => v == null ? null : v + INx[i]); if (INx.some(v => Math.abs(v) >= 0.005)) hR += row('<span style="padding-left:12px">📈 + intereses de lo que ahorras de más (🚀, en Alfin)</span>', INx.map((v, i) => GI[i] == null ? null : v), { sub: 1, cell: v => v == null ? '' : esc(fmt(v)) });
      hR += row('💵 Ganancia 🚀 con iniciativas', GI, { b: 1, tot: tt(GI), cls: v => v == null ? '' : v >= 0 ? 'pos' : 'neg' }) + row('<span style="padding-left:12px">= 🚀 − 🛡️</span>', GI.map((v, i) => v == null ? null : v - GB[i]), { sub: 1, tot: tt(GI) - tt(GB) }); } }
  let hD = '';
  if (EGi && SP) { const c = EGc, I = EGi, aC = c.E.map((e, i) => e - c.G[i]), aI = I.E.map((e, i) => e - I.G[i]);
    const tC = (() => { const src = mode === 'pres' ? SP.pres.b : SP.proj; return MESL.map((_, i) => BUCKETS.reduce((t, b) => t + (mode === 'proy' && st(i) === 'c' ? +SP.real[b.k][i] || 0 : +src[b.k][i]?.s || 0), 0)); })();
    const tI = (() => { const rows = MESL.map((_, i) => ({ aho: aI[i], aho0: aC[i] })); if (mode === 'proy') rows.forEach((r, i) => { if (st(i) === 'c') r.aho = r.aho0; }); const B = bucketsFromRows(mode === 'pres' ? SP.pres.b : SP.proj, rows, SP.T); return MESL.map((_, i) => BUCKETS.reduce((t, b) => t + (mode === 'proy' && st(i) === 'c' ? +SP.real[b.k][i] || 0 : +B[b.k][i]?.s || 0), 0)); })();
    const dif = (a, b, low) => row('<span style="padding-left:12px">= 🚀 − 🛡️</span>', a.map((v, i) => b[i] - v), { sub: 1, cls: v => Math.abs(v) < 0.5 ? '' : (low ? v < 0 : v > 0) ? 'pos' : 'neg', cell: v => Math.abs(v) < 0.5 ? '·' : `${v > 0 ? '+' : '−'}${esc(fmt0(Math.abs(v)))}` });
    const par = (t, a, b, low, last) => sec(t) + row('<span style="padding-left:12px">🛡️ Base</span>', a, { sub: 1, ...(last ? { tot: a[11] } : {}) }) + row('<span style="padding-left:12px">🚀 Con iniciativas</span>', b, { sub: 1, ...(last ? { tot: b[11] } : {}) }) + dif(a, b, low);
    hD = par('💰 Entra', c.E, I.E) + par('🛒 Gasta', c.G, I.G, true) + par('🌱 Ahorras', aC, aI) + par('🏦 Tendrás al cierre', tC, tI, false, true); }
  const head = MES.map((m, i) => `<th style="padding:6px">${m}${mode === 'pres' ? '' : st(i) === 'c' ? ' ✅' : st(i) === 'a' ? ' ⏳' : mode === 'proy' ? ' 🔮' : ''}</th>`).join('');
  const intro = mode === 'pres' ? `Tu plan ${y}: lo que esperas que entre, lo que piensas gastar y lo que ahorras. Toca ✏️ en un ingreso para cambiarlo. En gastos: ▸ abre la categoría, ▸ abre la subcategoría y ves sus filas: 🧮 cada partida + 🧺 el colchón (lo que sobra; toca un monto y ponle nombre). Toca cualquier monto para editarlo. ➕ Añadir gasto = una partida nueva en la subcategoría que elijas (o una nueva). ${p.snap ? `🧊 Congelado el ${esc(dshort(p.snap.at))}: lo que cambies ahora mueve la proyección.` : '🧊 Aún no congelado.'}`
    : mode === 'proy' ? 'Cómo terminarías: ✅ lo real de los meses cerrados, ⏳ el mes en curso (lo mayor entre lo real y el presupuesto) y 🔮 tu presupuesto en lo que falta.' : 'Solo lo que de verdad pasó, mes a mes (✅ cerrado · ⏳ en curso).';
  if (mode === 'proy' && !S._inMp && S.pfv != null && S.pfv !== 'live') return pfSel(SP) + fotoTabla(SP, +S.pfv);
  return `${mode === 'proy' && !S._inMp ? pfSel(SP) : ''}${mode === 'pres' ? mpEditBanner(SP) + escDiff(y) : ''}<p class="xs sl" style="margin:0 0 8px">${intro}</p>${mode !== 'real' ? `<div class="seg" role="group" aria-label="Escenario" style="margin:0 0 8px"><button type="button" data-esc="c" aria-pressed="${!ei}">🛡️ Base</button><button type="button" data-esc="i" aria-pressed="${ei}">🚀 Con iniciativas</button></div>` : ''}
  ${(() => { const K = S.hsg || 'i', tb = (h, t) => `${t ? `<p class="sm" style="margin:10px 0 4px"><b>${t}</b></p>` : ''}<div class="scroll stk" data-stk="${mode}-${K}-${t ? 1 : 0}"><table style="font-size:13px"><thead><tr><th style="${stk}text-align:left;padding:6px;z-index:3">${y}</th>${head}<th style="padding:6px">Año</th></tr></thead><tbody>${h}</tbody></table></div>`;
    const seg = `<div class="seg" role="group" aria-label="Qué ver" style="margin:0 0 8px">${[['i', '💰 Ingresos'], ['g', '🛒 Gastos'], ['a', '🌱 Ahorro'], ['r', '📋 Final']].map(([k, l]) => `<button type="button" data-hsg="${k}" aria-pressed="${K === k}">${l}</button>`).join('')}</div>`;
    const TI = S._topeInfo, meta = +p.meta || 0.75, nota = K === 'g' && TI && mode !== 'real' ? `<div class="card" style="margin:0 0 8px;padding:10px 12px"><p class="sm" style="margin:0">🎯 <b>Tu tope es anual: ${esc(fmt0(TI.anual))}</b>. Tu plan suma <b>${esc(fmt0(TI.plan))}</b> → ${TI.plan - TI.anual > 0.5 ? `<span class="neg">te pasas ${esc(fmt0(TI.plan - TI.anual))}</span>` : `<span class="pos">te sobran ${esc(fmt0(TI.anual - TI.plan))}</span>`}.</p><p class="xs sl" style="margin:4px 0 0">Un mes puede pasar de ${esc(fmt0(TI.tp))} (ej. un concierto) si otros meses gastas menos: lo que importa es el <b>± acumulado</b> de abajo. Con tu meta de ahorro (${pct(meta)}), de lo que entra este año (${esc(fmt0(TI.E))}) podrías gastar hasta <b>${esc(fmt0(TI.E * (1 - meta)))}</b>${TI.anual <= TI.E * (1 - meta) + 0.5 ? ': tu tope cumple tu meta ✓' : ': tu tope es más alto que eso'}.</p></div>` : '';
    return seg + nota + (K === 'i' ? tb(hI) : K === 'g' ? tb(hG) : K === 'a' ? tb(hA) : tb(hR) + (hD ? `<p class="xs sl" style="margin:10px 0 0">🛡️ vs 🚀 mes a mes: 🛡️ es tu base: solo lo ✅ comprometido. 🚀 es tu base + tus iniciativas ❔, con lo que te darían (ingresos ❔) y lo que te costarían (gastos ❔). La fila «= 🚀 − 🛡️» es el efecto de tus iniciativas: en ingresos y ahorro, verde si suman; en gastos, lo que te cuestan.</p>` + tb(hD, '🛡️ Base vs 🚀 Con iniciativas')  : '')); })()}
  ${mode === 'pres' ? `<div class="row" style="gap:8px;margin-top:8px;flex-wrap:wrap"><button type="button" class="ghost" data-phall="1" style="min-height:40px">${(S.phx?.size || 0) ? '➖ Cerrar todo' : '➕ Abrir todo (con partidas)'}</button><button type="button" class="ghost" data-pvcopy="${y}" style="min-height:40px">📋 Copiar presupuesto de ${y - 1}</button></div>` : ''}`; }

// 📋 Tablero estilo «AÑO · YTD · MES» (como en tu trabajo): PF0 / PF0i / PFx / real / año anterior
function tablero(SP) { const p = C().plan, y = p.anio, sn = p.snap, A = monthAgg(y), A1 = monthAgg(y - 1), R = SP?.live?.rows || [], nowY = yearNow(), nowM = new Date().getMonth();
  const pf0 = i => sn?.m?.[i] ? { e: sn.m[i].e, g: sn.m[i].g } : planMonth(y, i + 1), pf0i = i => { const b = pf0(i); return { e: b.e + (sn?.pos?.e?.[i] ?? posMes(i)), g: sn?.pos?.g?.[i] ?? topeOpt(`${y}-${pad(i + 1)}`) }; };
  const real = i => ({ e: A[i].ing - A[i].int, g: A[i].gas }), ant = i => ({ e: A1[i].ing - A1[i].int, g: A1[i].gas }), pfx = i => R[i] ? { e: R[i].e, g: R[i].g } : pf0(i);
  const sum = (f, n = 12, from = 0) => { let e = 0, g = 0; for (let i = from; i < n; i++) { const v = f(i); e += +v.e || 0; g += +v.g || 0; } return { e, g, a: e - g }; };
  const closedN = y < nowY ? 12 : y > nowY ? 0 : nowM, cur = y === nowY ? nowM : -1;
  const pc = (a, b) => b ? `${Math.round(a / b * 100)}%` : '—', n0 = v => esc(fmt0(v)), lbl = [['e', '💰 Entra'], ['g', '🛒 Gasta'], ['a', '🌱 Ahorra']];
  const tbl = (tit, cols, rows) => `<p class="sm" style="margin:12px 0 4px"><b>${tit}</b></p><div class="scroll"><table style="font-size:12.5px"><thead><tr><th></th>${cols.map(c => `<th style="padding:5px">${c}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
  const Y = { ant: sum(ant), p0: sum(pf0), p0i: sum(pf0i), px: sum(pfx) };
  const year = tbl(`AÑO ${y}`, [`${y - 1} real`, 'PF0 🛡️', 'PF0i 🚀', 'PFx (proy.)', 'PFx/PF0', `PFx/${y - 1}`], lbl.map(([k, n]) => `<tr><th scope="row" style="text-align:left;padding:5px">${n}</th><td class="num">${n0(Y.ant[k])}</td><td class="num">${n0(Y.p0[k])}</td><td class="num">${n0(Y.p0i[k])}</td><td class="num"><b>${n0(Y.px[k])}</b></td><td class="num">${pc(Y.px[k], Y.p0[k])}</td><td class="num">${pc(Y.px[k], Y.ant[k])}</td></tr>`));
  let ytd = '', mes = '';
  if (closedN > 0) { const T = { ant: sum(ant, closedN), p0: sum(pf0, closedN), re: sum(real, closedN) };
    ytd = tbl(`YTD · ${MESL[0].slice(0, 3)}–${MESL[closedN - 1].slice(0, 3)} (meses cerrados)`, [`${y - 1}`, 'PF0', 'Real', 'Real/PF0', `Real/${y - 1}`], lbl.map(([k, n]) => `<tr><th scope="row" style="text-align:left;padding:5px">${n}</th><td class="num">${n0(T.ant[k])}</td><td class="num">${n0(T.p0[k])}</td><td class="num"><b>${n0(T.re[k])}</b></td><td class="num">${pc(T.re[k], T.p0[k])}</td><td class="num">${pc(T.re[k], T.ant[k])}</td></tr>`)); }
  if (cur >= 0) { const dim = new Date(y, cur + 1, 0).getDate(), d = new Date().getDate(), M = { ant: sum(ant, cur + 1, cur), p0: sum(pf0, cur + 1, cur), re: sum(real, cur + 1, cur) };
    mes = tbl(`MES · ${cap(MESL[cur])} (avance en días: ${Math.round(d / dim * 100)}%)`, [`${y - 1}`, 'PF0', 'Real a hoy', 'Dif.', 'Real/PF0'], lbl.map(([k, n]) => `<tr><th scope="row" style="text-align:left;padding:5px">${n}</th><td class="num">${n0(M.ant[k])}</td><td class="num">${n0(M.p0[k])}</td><td class="num"><b>${n0(M.re[k])}</b></td><td class="num ${(k === 'g' ? M.p0[k] - M.re[k] : M.re[k] - M.p0[k]) >= 0 ? 'pos' : 'neg'}">${n0(M.re[k] - M.p0[k])}</td><td class="num">${pc(M.re[k], M.p0[k])}</td></tr>`)); }
  return `<div class="card" style="margin-top:12px"><h3 style="margin:0">📋 Tablero ${y}</h3><p class="xs sl" style="margin:4px 0 0">Como en tu trabajo: <b>PF0</b> 🛡️ base y <b>PF0i</b> 🚀 con iniciativas (tus presupuestos congelados), <b>PFx</b> = tu proyección de hoy (real + presupuesto de lo que falta), <b>real</b> y el año anterior. Sin intereses: solo lo que entra y lo que gastas.</p>${year}${ytd}${mes}</div>`; }

function aPlan() {
  const p = C().plan; if (!p) return '<p class="sl">Aún no tienes un plan anual cargado.</p>';
  syncPlan(); const SP0 = savingsPlan();
  const y = p.anio, A = monthAgg(y), meta = p.meta, nowY = yearNow(), nowM = new Date().getMonth();
  const mkRows = esc_i => p.ingresos.map((r, i) => { const entra = r.q + r.fm + r.g + r.cts + r.o + (esc_i ? posMes(i) : 0), gasto = (esc_i ? topeOpt(`${y}-${pad(i + 1)}`) : topeMonth(`${y}-${pad(i + 1)}`)) || p.gastoMes, a = A[i], real = a.ing || a.gas, ingSin = a.ing - a.int;
    const closed = y < nowY || (y === nowY && i < nowM), curr = y === nowY && i === nowM; const proj = closed ? (a.ing - a.gas) : curr ? Math.max(a.ing, entra) - Math.max(a.gas, gasto) : entra - gasto;
    return { m: r.m, entra, gasto, pp: (entra - gasto) / entra, ing: a.ing, gas: a.gas, pr: ingSin ? (ingSin - a.gas) / ingSin : null, proj, real, closed, curr }; });
  const esc_i = S.esc === 'i', rows = mkRows(esc_i), sumR = R => R.reduce((s, r) => (s.e += r.entra, s.g += r.gasto, s.p += r.proj, s), { e: 0, g: 0, p: 0 }), TB = sumR(mkRows(false)), TI = sumR(mkRows(true));
  const T = rows.reduce((s, r) => (s.e += r.entra, s.g += r.gasto, s.i += r.ing, s.r += r.gas, s.p += r.proj, s), { e: 0, g: 0, i: 0, r: 0, p: 0 });
  const pib = S.bal.bal.get(p.ctaFondo) || 0, fm = (C().metas || []).find(m => m.cta === p.ctaFondo && /paz/i.test(m.n)), fondo = fm ? metaSaldo(fm) : pib, fondoP = Math.min(1, fondo / (p.metaFondo || 1));
  const cal = p.cal || [], nx = cal.find(x => !x.ok && x.f >= today()), projPct = T.e ? T.p / T.e : 0;
  $('a-tit').textContent = `Mi plan ${y}`;
  const ph = S.ph || 'cal', tabs = `<div class="row" role="group" aria-label="Hojas de tu plan" style="gap:6px;flex-wrap:wrap;margin:0 0 12px">${HOJAS.map(([k, n]) => `<button type="button" class="chip" data-ph="${k}" aria-pressed="${ph === k}" style="min-height:40px">${n}</button>`).join('')}</div>`;
  if (ph === 'cal') return tabs + calView();
  if (ph === 'mes') { const h = hojaMes(p); $('a-tit').textContent = `Mi plan ${y}`; return tabs + h; }
  if (ph === 'kpi') return tabs + hojaKpi(SP0);
  if (ph === 'misp' || ph === 'proy') return tabs.replace('data-ph="misp" aria-pressed="false"', 'data-ph="misp" aria-pressed="true"') + (() => { try { return mpView(SP0); } catch (e) { console.error(e); return `<div class="card"><p class="neg">⚠️ Algo falló al mostrar este P: ${esc(e.message)}</p><p class="xs sl">Mándale una captura a Claude. Puedes seguir usando las otras hojas.</p></div>`; } })();
  if (ph === 'pres' && S.epk && S.epk !== 'edit') return tabs + epChips(SP0) + (() => { try { return epView(SP0, S.epk); } catch (e) { console.error(e); return `<p class="neg">⚠️ ${esc(e.message)}</p>`; } })();
  if (ph === 'pres') return tabs + epChips(SP0) + hojaTabla(ph, SP0);
  if (ph !== 'res') return tabs + hojaTabla(ph, SP0);
  const pp = t => t.e ? t.p / t.e : 0, dual = (b, i, f = v => esc(fmt0(v))) => `<span style="display:block">🛡️ <b class="num">${f(b)}</b></span><span style="display:block;font-size:.82em">🚀 <b class="num">${f(i)}</b>${Math.abs(i - b) > 0.5 ? ` <span class="xs">(${i > b ? '+' : '−'}${esc(fmt0(Math.abs(i - b)))})</span>` : ''}</span>`;
  const ingTxt = esc_i2 => { const L = ING_ROWS.map(([k, n]) => [n, p.ingresos.reduce((t, r) => t + (+r[k] || 0), 0)]); if (esc_i2) L.push(['❔ iniciativas', p.ingresos.reduce((t, _, i) => t + posMes(i), 0)]); return L.filter(x => Math.abs(x[1]) > 0.5).map(([n, v]) => `${esc(n)} ${esc(fmt0(v))}`).join(' + '); };
  return tabs + `<p class="sl" style="margin:0 0 14px">Proyectas ahorrar 🛡️ <b>${pct(pp(TB))}</b> · 🚀 <b>${pct(pp(TI))}</b> de lo que entra (meta ${pct(meta)}) ${pp(TB) >= meta ? '✔' : pp(TI) >= meta ? '· 🛡️ aún no llega, 🚀 sí' : '· aún no llegas'}.</p>
  <div class="kpis"><div class="hl">Gastas en el año${dual(TB.g, TI.g)}<small>tu plan de hoy (≈ ${esc(fmt0(TB.g / 12))} al mes en 🛡️) · tu tope: ${esc(fmt0((+p.gastoMes || 0) * 12))}</small></div><div>Meta de ahorro<b>${pct(meta)}</b><small>de lo que entra, sin intereses</small></div><div>Entra en el año${dual(TB.e, TI.e)}<small>🛡️ = ${ingTxt(false)}${Math.abs(TI.e - TB.e) > 0.5 ? ` · 🚀 suma tus ❔ ${esc(fmt0(TI.e - TB.e))}` : ''} · sin intereses</small></div><div>Fondo de paz mental<b class="num">${esc(fmt0(fondo))}</b><small>${pct(fondoP)} de ${esc(fmt0(p.metaFondo))}</small><div class="bar" style="margin-top:6px"><i style="width:${fondoP * 100}%;background:var(--g)"></i></div></div></div>
  ${planCardTop(SP0)}${hojaRes(SP0)}${intCard(SP0)}
  <h3 style="margin:22px 0 8px">Ajustar el plan</h3><div class="card grid"><div class="f2"><div><label for="p-g">Tope de gasto al mes (S/) · ×12 = tu tope anual</label><input id="p-g" inputmode="decimal" value="${p.gastoMes}"></div><div><label for="p-m">Meta de ahorro (%)</label><input id="p-m" inputmode="decimal" value="${Math.round(meta * 100)}"></div></div><p class="xs sl" style="margin:0">«Gasto del mes» es tu tope de respaldo: tu presupuesto real sale de la tabla (con partidas). Tus ingresos se cambian arriba, en 💰 Lo que entra.</p><button class="pri" id="p-save">Guardar cambios del plan</button></div>${planesHist()}`;
}
function savePlan() { const p = C().plan, g = num($('p-g').value), m = num($('p-m').value); if (!(g > 0) || !(m > 0 && m <= 100)) return toast('Revisa los números'); p.gastoMes = g; p.meta = m / 100; C().tope = g; document.querySelectorAll('[data-ing]').forEach(i => { const v = num(i.value); p.ingresos[+i.dataset.ing][i.dataset.k] = isFinite(v) ? v : 0; }); save(); renderA(); toast('Plan guardado'); }

/* ---------- METAS (sobres dentro de una cuenta) ---------- */
const metaSaldo = g => (g.ap || []).reduce((s, a) => s + (+a.m || 0), 0);
function metaRitmo(g) { const lim = addDays(today(), -90); return (g.ap || []).filter(a => a.f >= lim && a.m > 0).reduce((s, a) => s + a.m, 0) / 3; }
function renderMetas() {
  const t = S.g || 'aho';
  const seg = `<div class="seg" role="group" aria-label="Sección" id="g-seg" style="margin-bottom:14px"><button type="button" data-gt="aho" aria-pressed="${t === 'aho'}">💰 Ahorro</button><button type="button" data-gt="mi" aria-pressed="${t === 'mi'}">🧭 Mi ${miYear()}</button><button type="button" data-gt="apr" aria-pressed="${t === 'apr'}">📚 Aprendizaje</button><button type="button" data-gt="fx" aria-pressed="${t === 'fx'}">📸 Mi día</button></div>`;
  $('g-body').innerHTML = seg + (t === 'fx' ? fotosView() : t === 'mi' ? miView() : t === 'apr' ? aprView() : metasAho());
  if (t === 'fx') fotosAfter();
}
function metasAho() {
  const M = C().metas ??= []; const ctas = [...new Set(M.map(g => g.cta).filter(Boolean))];
  const tot = M.reduce((s, g) => s + metaSaldo(g), 0), obj = M.reduce((s, g) => s + (+g.obj || 0), 0);
  let h = `<div class="row sp"><h2>Metas de ahorro</h2><button class="pri" id="g-new">+ Nueva meta</button></div><p class="sl sm" style="margin:6px 0 14px">Separa tu plata en metas aunque esté en una misma cuenta: por ejemplo, tu cuenta de conciertos se reparte entre EXO, Super Junior… Apartar no mueve dinero del banco: solo le pone nombre.</p>
  <div class="kpis"><div class="hl">Apartado en metas<b class="num">${esc(fmt0(tot))}</b><small>de ${esc(fmt0(obj))} que quieres juntar</small></div></div>`;
  h += aportesCard();
  for (const c of ctas) { const saldo = S.bal.bal.get(c) || 0, asig = M.filter(g => g.cta === c).reduce((s, g) => s + metaSaldo(g), 0), libre = saldo - asig;
    h += `<div class="card" style="margin-top:12px;padding:12px"><div class="row sp"><b>🏦 ${esc(c)}</b><span class="num">${esc(fmt(saldo))}</span></div><div class="bar" style="margin-top:8px;height:12px;display:flex">${M.filter(g => g.cta === c).map((g, i) => `<i style="width:${Math.max(0, metaSaldo(g)) / Math.max(saldo, asig, 1) * 100}%;background:${COLS[i % 12]};border-radius:0"></i>`).join('')}</div><p class="xs ${libre < -0.5 ? 'neg' : 'sl'}" style="margin:6px 0 0">${libre < -0.5 ? `Apartaste ${esc(fmt0(-libre))} más de lo que hay en la cuenta` : `Sin asignar: ${esc(fmt0(libre))}`}</p></div>`; }
  h += `<div class="grid" style="margin-top:14px">${M.map((g, i) => { const s = metaSaldo(g), p = g.obj ? s / g.obj : null, rit = metaRitmo(g); let fx = '';
    if (p >= 1) fx = '🎉 ¡Meta cumplida!'; else if (g.obj && g.f && g.f > today()) { const mm = Math.max(1, (pd(g.f) - pd(today())) / (30.4 * 864e5)); fx = `Para el ${esc(dshort(g.f))} ${g.f.slice(0, 4)} necesitas ${esc(fmt0((g.obj - s) / mm))} al mes`; } else if (g.obj && rit > 0) { const d = new Date(); d.setMonth(d.getMonth() + Math.ceil((g.obj - s) / rit)); fx = `A tu ritmo (${esc(fmt0(rit))}/mes) llegas en ${MESL[d.getMonth()]} ${d.getFullYear()}`; } else if (g.obj) fx = `Te faltan ${esc(fmt0(g.obj - s))}`;
    return `<div class="card goal">${ring(p ?? 0, p >= 1 ? 'var(--g)' : COLS[i % 12], g.e || '🎯')}<div><div class="row sp"><b>${esc(g.n)}</b><span class="xs sl">${esc(g.cta || '')}</span></div><div class="num" style="margin-top:2px"><b>${esc(fmt(s))}</b>${g.obj ? ` <span class="sl">de ${esc(fmt0(g.obj))} · ${pct(p)}</span>` : ''}</div><div class="xs sl" style="margin-top:2px">${fx}</div><div class="row" style="gap:6px;margin-top:8px"><button class="pri" data-gap="${i}" style="min-height:38px;padding:4px 12px">+ Apartar</button><button class="ghost" data-gsa="${i}" style="min-height:38px;padding:4px 12px">− Usar</button><button class="ghost" data-ged="${i}" style="min-height:38px;padding:4px 12px">✎</button></div></div></div>`; }).join('') || '<p class="sl">Aún no tienes metas.</p>'}</div>`;
  const conc = C().conciertos || []; if (conc.length) h += `<details class="card" style="margin-top:14px"><summary style="cursor:pointer;font-weight:700">🎤 Ideas de tu hoja Conciertos</summary><div class="lst" style="margin-top:8px">${conc.map((c, i) => `<div class="r"><span><b>${esc(c.a)}</b><br><span class="xs sl">${esc(c.est || '')} · prob. ${pct(c.prob)} · ${esc(c.zona || '')}</span></span><button class="ghost" data-gconc="${i}" style="min-height:36px;padding:2px 10px">${esc(fmt0(c.total || c.precio))} · crear</button></div>`).join('')}</div></details>`;
  return h;
}
$('g-body').addEventListener('change', e => { fotosChange(e); });
document.addEventListener('click', e => { if (e.target.closest('[data-fxsin2]')) fotosSin(); });
document.addEventListener('click', e => { if (e.target.closest('[data-wkdet]')) return semanaDet(); if (e.target.closest('[data-topedet]')) return topeDet(); if (e.target.closest('[data-tcusd]')) { dialog(`<h3>💵 Tipo de cambio</h3><p class="xs sl" style="margin:0 0 6px">Para pasar tus dólares a soles en tu patrimonio. Usa el de venta de tu casa de cambio (ej. TuCambista).</p><div><label for="tc-v">S/ por cada US$ 1</label><input id="tc-v" inputmode="decimal" value="${+C().tcUsd || 3.35}"></div><div class="row" style="margin-top:12px"><button class="pri" id="tc-ok">Guardar</button><button data-close>Cancelar</button></div>`, d => { $('tc-ok').onclick = () => { const v = num($('tc-v').value); if (!(v > 2 && v < 6)) return toast('Revisa el tipo de cambio'); C().tcUsd = v; save(); d.close(); route(); toast('Tipo de cambio guardado ✓'); }; }); } });
document.addEventListener('click', e => { const dz = e.target.closest('[data-fxdiario]'); if (dz) { const k = dz.dataset.fxdiario; S.fxv = 'dia'; S.fxm = k.length === 4 ? (k === today().slice(0, 4) ? today().slice(0, 7) : k + '-12') : k; S.g = 'fx'; clearTimeout(stT); $('story').dataset.bg = ''; $('story').style.display = 'none'; document.body.style.overflow = ''; if (location.hash === '#metas') renderMetas(); else location.hash = 'metas'; return; } });
document.addEventListener('click', e => { if (e.target.closest('[data-fxrestgo]')) return $('fx-rest')?.click();
  const h = e.target.closest('[data-fxhoy]'); if (h) return fotoDia(h.dataset.fxhoy); const b = e.target.closest('[data-fxbk]'); if (b) backupFotos(b.dataset.fxbk); });
$('g-body').addEventListener('click', e => {
  const M = C().metas; const t = e.target;
  const gt = t.closest('[data-gt]'); if (gt) { S.g = gt.dataset.gt; return renderMetas(); }
  if (fotosClick(e) || miClick(e) || aprClick(e)) return;
  if (t.id === 'g-new') return editMeta(null);
  if (t.dataset.ged != null) return editMeta(+t.dataset.ged);
  if (t.dataset.gconc != null) { const c = C().conciertos[+t.dataset.gconc]; return editMeta(null, { n: 'Concierto ' + c.a, e: '🎤', cta: 'Concierto Ahorro', obj: c.total || c.precio }); }
  const ap = t.dataset.gap ?? t.dataset.gsa; if (ap != null) { const g = M[+ap], sign = t.dataset.gap != null ? 1 : -1;
    dialog(`<h3>${sign > 0 ? 'Apartar para' : 'Usar de'} ${esc(g.n)}</h3><div><label for="ga-m">Monto (S/)</label><input id="ga-m" class="monto" inputmode="decimal"></div><div><label for="ga-n">Nota (opcional)</label><input id="ga-n" placeholder="${sign > 0 ? 'Ej. quincena' : 'Ej. compré la entrada'}"></div><div class="row"><button class="pri" id="ga-ok">Guardar</button><button data-close>Cancelar</button></div>`, d => {
      $('ga-m').focus(); $('ga-ok').onclick = () => { const v = num($('ga-m').value); if (!(v > 0)) return toast('Escribe un monto'); (g.ap ??= []).push({ f: today(), m: sign * v, nota: $('ga-n').value.trim() }); d.close(); save(); renderMetas(); const p = g.obj ? metaSaldo(g) / g.obj : 0; toast(p >= 1 ? '🎉 ¡Cumpliste tu meta!' : sign > 0 ? `Apartado · vas en ${pct(p)}` : 'Listo'); };
    }); }
});
function editMeta(i, preset) {
  const M = C().metas, g = i == null ? { n: '', e: '🎯', cta: cuentas()[0], obj: 0, f: '', ap: [], ...(preset || {}) } : M[i];
  const EM = ['🎯', '🎤', '🛡️', '✈️', '💻', '🎓', '🏠', '🚗', '💵', '🎁', '💍', '🐶'];
  dialog(`<h3>${i == null ? 'Nueva meta' : 'Editar meta'}</h3><div><label for="gm-n">Nombre</label><input id="gm-n" value="${esc(g.n)}" placeholder="Ej. Concierto EXO"></div><div><label>Ícono</label><div class="moodrow" id="gm-e">${EM.map(x => `<button type="button" data-e="${x}" aria-pressed="${g.e === x}">${x}</button>`).join('')}</div></div>
  <div class="f2"><div><label for="gm-o">Cuánto quieres juntar (S/)</label><input id="gm-o" inputmode="decimal" value="${g.obj || ''}"></div><div><label for="gm-f">Para cuándo (opcional)</label><input id="gm-f" type="date" value="${esc(g.f || '')}"></div></div><div><label for="gm-c">¿En qué cuenta está la plata?</label><select id="gm-c">${cuentas().map(c => opt(c, c, c === g.cta)).join('')}</select></div>
  ${i != null && g.ap?.length ? `<details><summary class="sm" style="cursor:pointer;font-weight:700">Historial (${g.ap.length})</summary><div class="lst">${g.ap.slice().reverse().map(a => `<div class="r"><span class="sm">${esc(dshort(a.f))} · ${esc(a.nota || '')}</span><b class="num ${a.m < 0 ? 'neg' : ''}">${esc(fmt(a.m))}</b></div>`).join('')}</div></details>` : ''}
  <div class="row"><button class="pri" id="gm-ok" style="flex:1">Guardar</button>${i != null ? '<button class="del" id="gm-del">Borrar</button>' : ''}<button data-close>Cancelar</button></div>`, d => {
    let em = g.e; $('gm-e').onclick = e => { const b = e.target.closest('button'); if (!b) return; em = b.dataset.e; $('gm-e').querySelectorAll('button').forEach(z => z.setAttribute('aria-pressed', z === b)); };
    $('gm-ok').onclick = () => { const n = $('gm-n').value.trim(); if (!n) return toast('Ponle un nombre'); Object.assign(g, { n, e: em, obj: num($('gm-o').value) || 0, f: $('gm-f').value, cta: $('gm-c').value }); if (i == null) M.push({ id: uid(), ...g }); d.close(); save(); renderMetas(); };
    if (i != null) $('gm-del').onclick = () => { M.splice(i, 1); d.close(); save(); renderMetas(); toast('Meta borrada', () => { M.splice(i, 0, g); save(); renderMetas(); }); };
  }, true);
}

/* ---------- MI 2027 (hábitos, metas personales, hitos) ---------- */
const MI = () => (C().mi2027 ??= { metas: [], hitos: [], ajustes: {}, dias: {}, habitos: ['🏋️ Entreno', '🚶 Caminata', '📖 Leí', '🇬🇧 Inglés'] });
const APR = () => (C().aprendizaje ??= { libros: [], cursos: [], reg: [], qmeta: {} });
const miYear = () => C().plan?.anio || yearNow() + 1;
function autoKey(n) { const t = n.toLowerCase(); if (/entren/.test(t)) return 'h0'; if (/caminata/.test(t)) return 'h1'; if (/libros/.test(t)) return 'lib'; if (/leer/.test(t)) return 'h2'; if (/ingl/.test(t)) return 'h3'; if (/tesis|estudio/.test(t)) return 'hrs'; if (/autocap/.test(t)) return 'cap'; if (/hitos/.test(t)) return 'hit'; if (/ahorrar/.test(t)) return 'aho'; return ''; }
function miStats(y = miYear()) {
  const M = MI(), A = APR(), d = Object.entries(M.dias).filter(([f]) => +f.slice(0, 4) === y);
  const hc = M.habitos.map((_, i) => d.filter(([, x]) => x.ck?.[i]).length);
  const hrs = d.reduce((s, [, x]) => s + (+x.h || 0), 0), cap = A.reg.filter(r => +r.f.slice(0, 4) === y).reduce((s, r) => s + (+r.h || 0), 0);
  const lib = A.libros.filter(l => /termin/i.test(l.st)).length, hit = M.hitos.filter(h => h.ok).length;
  let ing = 0, gas = 0; for (const m of S.D.movs) if (m._k.y === y) { ing += m._k.ic; gas += m._k.gc; }
  return { hc, hrs, cap, lib, hit, aho: ing ? (ing - gas) / ing : 0 };
}
function metaVal(m, st) { const k = m.k ?? autoKey(m.n); if (k.startsWith('h') && k.length === 2) return st.hc[+k[1]] || 0; return { hrs: st.hrs, cap: st.cap, lib: st.lib, hit: st.hit, aho: st.aho }[k] ?? (+m.v || 0); }
function todayCard(f, dy) {
  const H = MI().habitos, ck = dy.ck || [];
  const plan = [['☀️', dy.e], ['🗓️', dy.dia], ['🚶', dy.cam], ['🌙', dy.noche], ['📖', dy.libro], ['📌', dy.no]].filter(x => x[1]);
  return `<div class="card grid" style="gap:10px"><div class="row sp"><b>🧭 Tu día · Mi ${miYear()}</b><button class="ghost xs" data-goday="${f}" style="min-height:32px;padding:2px 10px">Editar</button></div>${plan.map(([i, t]) => `<div class="sm">${i} ${esc(t)}</div>`).join('')}<div class="moodrow">${H.map((h, i) => `<button type="button" data-hk="${i}" data-f="${f}" aria-pressed="${!!ck[i]}">${ck[i] ? '✔ ' : ''}${esc(h)}</button>`).join('')}</div><div class="row"><label for="hh-${f}" style="margin:0">⏱ Horas de estudio hoy</label><input id="hh-${f}" data-hh="${f}" inputmode="decimal" value="${dy.h || ''}" placeholder="${dy.ph || 0}" style="width:90px"></div></div>`;
}
document.addEventListener('click', e => {
  const b = e.target.closest('[data-hk]'); if (b) { const M = MI(), d = M.dias[b.dataset.f] ??= {}; d.ck ??= []; d.ck[+b.dataset.hk] = !d.ck[+b.dataset.hk]; save(); render(); if (d.ck.filter(Boolean).length === M.habitos.length) toast('🎉 ¡Día completo!'); return; }
  const g = e.target.closest('[data-goday]'); if (g) editDay(g.dataset.goday);
});
document.addEventListener('change', e => { const i = e.target.closest('[data-hh]'); if (!i) return; const d = MI().dias[i.dataset.hh] ??= {}; d.h = num(i.value) || 0; save(); toast('Horas guardadas'); });
function editDay(f) {
  const M = MI(), d = M.dias[f] ??= {}, H = M.habitos;
  dialog(`<div class="row sp"><h3>${esc(dlong(f))}</h3><button class="ghost" data-close>✕</button></div><div class="moodrow" id="ed-ck">${H.map((h, i) => `<button type="button" data-i="${i}" aria-pressed="${!!d.ck?.[i]}">${esc(h)}</button>`).join('')}</div>
  <div class="f2"><div><label for="ed-h">⏱ Horas de estudio</label><input id="ed-h" inputmode="decimal" value="${d.h || ''}"></div><div><label for="ed-ph">Plan (h)</label><input id="ed-ph" inputmode="decimal" value="${d.ph || ''}"></div></div>
  ${[['e', '☀️ Mañana / entreno'], ['dia', '🗓️ Durante el día'], ['cam', '🚶 Caminata'], ['noche', '🌙 Noche (19:00–21:00)'], ['libro', '📖 Libro'], ['no', '📌 No olvides'], ['nota', '✍️ Nota del día']].map(([k, l]) => `<div><label for="ed-${k}">${l}</label><input id="ed-${k}" value="${esc(d[k] || '')}"></div>`).join('')}
  <div class="row"><button class="pri" id="ed-ok" style="flex:1">Guardar</button><button class="del" id="ed-del">Borrar el día</button></div>`, dl => {
    const ck = [...(d.ck || [])]; $('ed-ck').onclick = e => { const b = e.target.closest('button'); if (!b) return; ck[+b.dataset.i] = !ck[+b.dataset.i]; b.setAttribute('aria-pressed', !!ck[+b.dataset.i]); };
    $('ed-ok').onclick = () => { Object.assign(d, { ck, h: num($('ed-h').value) || 0, ph: num($('ed-ph').value) || 0 }); for (const k of ['e', 'dia', 'cam', 'noche', 'libro', 'no', 'nota']) d[k] = $('ed-' + k).value.trim(); dl.close(); save(); render(); toast('Día guardado'); };
    $('ed-del').onclick = () => { delete M.dias[f]; dl.close(); save(); render(); toast('Día borrado'); };
  }, true);
}
function miView() {
  const M = MI(), y = miYear(), st = miStats(y), mo = S.miM ?? (new Date().getFullYear() === y ? new Date().getMonth() : 0);
  const metas = M.metas.map((m, i) => { const v = metaVal(m, st), p = m.obj ? v / m.obj : 0, isP = (m.k ?? autoKey(m.n)) === 'aho'; return `<button type="button" class="card goal mg" data-mim="${i}" style="border:0;text-align:left;width:100%;padding:12px;gap:10px">${ring(p, p >= 1 ? 'var(--g)' : COLS[i % 12], pct(p))}<span><b>${esc(m.n)}</b><br><span class="sm sl">${isP ? `llevas ${pct(v)} · meta ${pct(m.obj)}` : `llevas ${esc(Math.round(v * 10) / 10)} de ${esc(m.obj)}`}</span></span></button>`; }).join('');
  const first = new Date(y, mo, 1), dim = new Date(y, mo + 1, 0).getDate(), lead = (first.getDay() + 6) % 7;
  let cal = ''; for (let i = 0; i < lead; i++) cal += '<span></span>';
  for (let d = 1; d <= dim; d++) { const f = `${y}-${pad(mo + 1)}-${pad(d)}`, x = M.dias[f], n = (x?.ck || []).filter(Boolean).length, a = n / (M.habitos.length || 1); cal += `<button type="button" data-goday="${f}" class="cal${f === today() ? ' td' : ''}" style="background:${n ? `color-mix(in srgb,var(--g) ${Math.round(25 + a * 75)}%,transparent)` : 'var(--cd)'}" aria-label="${esc(f)}: ${n} hábitos"><b>${d}</b>${x?.h ? `<small>${x.h}h</small>` : ''}</button>`; }
  const mm = Array.from({ length: 12 }, (_, i) => { const D = Object.entries(M.dias).filter(([f]) => f.startsWith(`${y}-${pad(i + 1)}`)); return { hc: M.habitos.map((_, k) => D.filter(([, x]) => x.ck?.[k]).length), h: D.reduce((s, [, x]) => s + (+x.h || 0), 0), ph: D.reduce((s, [, x]) => s + (+x.ph || 0), 0), me: D.filter(([, x]) => x.e && !/^descanso/i.test(x.e)).length }; });
  return `<style>.cals{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:4px}.cals .cal{min-height:46px;padding:4px;border:0;border-radius:8px;display:flex;flex-direction:column;align-items:center;justify-content:center;font-weight:600}.cals .cal b{font-size:14px}.cals .cal small{font-size:10px}.cals .td{outline:2px solid var(--ink)}.cals .wd{font-size:11px;color:var(--sl);text-align:center;font-weight:700}.mg .ring{width:58px;height:58px}.mg b{font-size:14px}</style>
  <h2>Mi ${y}</h2><p class="sl sm" style="margin:6px 0 12px">Tu plan y tu registro: marca tus hábitos cada día (también desde Hoy). Todo se puede editar.</p>
  <div class="card" style="margin-top:4px"><div class="row sp"><button class="ghost" data-mimo="-1" aria-label="Mes anterior">←</button><h3>${cap(MESL[mo])} ${y}</h3><button class="ghost" data-mimo="1" aria-label="Mes siguiente">→</button></div><div class="cals" style="margin-top:10px">${['L', 'M', 'M', 'J', 'V', 'S', 'D'].map(x => `<span class="wd">${x}</span>`).join('')}${cal}</div><p class="xs sl" style="margin:8px 0 0">Más verde = más hábitos cumplidos ese día. Toca un día para ver tu plan y marcarlo.</p>
  <div class="chips" style="margin-top:10px">${M.habitos.map((h, k) => `<span class="chip">${esc(h)} · ${mm[mo].hc[k]}</span>`).join('')}<span class="chip">⏱ ${Math.round(mm[mo].h * 10) / 10} de ${mm[mo].ph} h</span></div>
  <div><label for="mi-aj" style="margin-top:10px">Una cosa a ajustar este mes ✎</label><input id="mi-aj" data-aj="${mo + 1}" value="${esc(M.ajustes[mo + 1] || '')}"></div></div>
  <div class="row sp" style="margin-top:16px"><h3>🎯 Mis metas ${y}</h3><button class="ghost" id="mi-addm" style="min-height:36px;padding:2px 10px">+ Meta</button></div><div class="grid" style="grid-template-columns:repeat(auto-fill,minmax(min(100%,165px),1fr));margin-top:8px;gap:10px">${metas || '<p class="sl">Sin metas aún.</p>'}</div>
  <div class="card" style="margin-top:14px"><h3>📊 Mes a mes</h3>${vbars(mm.map((x, i) => ({ l: MES[i], v: [x.hc[0] || 0, x.me], c: ['var(--g)', 'var(--ln)'] })), { id: 'mi' })}<p class="xs sl" style="margin:4px 0 0">🟩 ${esc(M.habitos[0] || '')} hechos · ⬜ planeados</p></div>
  <div class="card" style="margin-top:14px"><div class="row sp"><h3>📍 Hitos del año</h3><button class="ghost" id="mi-addh" style="min-height:36px;padding:2px 10px">+ Hito</button></div><div class="lst">${M.hitos.map((h, i) => `<div class="r"><span><b>${esc(h.n)}</b><br><span class="xs sl">${h.f ? esc(dshort(h.f)) + ' ' + h.f.slice(0, 4) : ''}</span></span><span class="row" style="gap:6px"><button class="ghost" data-mih="${i}" style="min-height:36px;padding:2px 8px">✎</button><button class="${h.ok ? 'pri' : 'ghost'}" data-mihok="${i}" aria-pressed="${!!h.ok}" style="min-height:36px;padding:2px 10px">✔</button></span></div>`).join('')}</div></div>
  <div class="card" style="margin-top:14px"><div class="row sp"><h3>Mis hábitos</h3><button class="ghost" id="mi-hab" style="min-height:36px;padding:2px 10px">Editar</button></div><div class="chips" style="margin-top:6px">${M.habitos.map(h => `<span class="chip">${esc(h)}</span>`).join('')}</div></div>`;
}
document.addEventListener('change', e => { const i = e.target.closest('[data-aj]'); if (!i) return; MI().ajustes[i.dataset.aj] = i.value.trim(); save(); toast('Guardado'); });
function miClick(e) {
  const t = e.target, M = MI();
  const mo = t.closest('[data-mimo]'); if (mo) { const cur = S.miM ?? (new Date().getFullYear() === miYear() ? new Date().getMonth() : 0); S.miM = (cur + +mo.dataset.mimo + 12) % 12; renderMetas(); return true; }
  const hk = t.closest('[data-mihok]'); if (hk) { const h = M.hitos[+hk.dataset.mihok]; h.ok = !h.ok; save(); renderMetas(); if (h.ok) toast('🎉 ¡Hito logrado!'); return true; }
  const mh = t.closest('[data-mih]'); if (mh || t.id === 'mi-addh') { const i = mh ? +mh.dataset.mih : null, h = i == null ? { n: '', f: '', ok: false } : M.hitos[i];
    dialog(`<h3>${i == null ? 'Nuevo hito' : 'Editar hito'}</h3><div><label for="hi-n">Hito</label><input id="hi-n" value="${esc(h.n)}"></div><div><label for="hi-f">Fecha</label><input id="hi-f" type="date" value="${esc(h.f)}"></div><div class="row"><button class="pri" id="hi-ok" style="flex:1">Guardar</button>${i != null ? '<button class="del" id="hi-del">Borrar</button>' : ''}<button data-close>Cancelar</button></div>`, d => {
      $('hi-ok').onclick = () => { const n = $('hi-n').value.trim(); if (!n) return; Object.assign(h, { n, f: $('hi-f').value }); if (i == null) M.hitos.push(h); M.hitos.sort((a, b) => (a.f || '9') < (b.f || '9') ? -1 : 1); d.close(); save(); renderMetas(); };
      if (i != null) $('hi-del').onclick = () => { M.hitos.splice(i, 1); d.close(); save(); renderMetas(); }; }); return true; }
  const mm = t.closest('[data-mim]'); if (mm || t.id === 'mi-addm') { const i = mm ? +mm.dataset.mim : null, m = i == null ? { n: '', obj: 0, k: '', v: 0 } : M.metas[i], k = m.k ?? autoKey(m.n), st = miStats();
    dialog(`<h3>${i == null ? 'Nueva meta' : 'Meta'}</h3><div><label for="mm-n">Meta</label><input id="mm-n" value="${esc(m.n)}"></div><div class="f2"><div><label for="mm-o">Objetivo</label><input id="mm-o" inputmode="decimal" value="${m.obj || ''}"></div><div><label for="mm-v">Llevas</label><input id="mm-v" inputmode="decimal" value="${k ? Math.round(metaVal(m, st) * 100) / 100 : (m.v || 0)}" ${k ? 'disabled' : ''}></div></div><p class="xs sl" style="margin:0">${k ? 'Se llena sola con tus hábitos, libros, horas o hitos.' : 'Esta la llevas tú: cambia «Llevas» cuando avances.'}</p><div class="row"><button class="pri" id="mm-ok" style="flex:1">Guardar</button>${i != null ? '<button class="del" id="mm-del">Borrar</button>' : ''}<button data-close>Cancelar</button></div>`, d => {
      $('mm-ok').onclick = () => { const n = $('mm-n').value.trim(); if (!n) return; Object.assign(m, { n, obj: num($('mm-o').value) || 0 }); if (!k) m.v = num($('mm-v').value) || 0; if (i == null) { m.k = autoKey(n); M.metas.push(m); } d.close(); save(); renderMetas(); };
      if (i != null) $('mm-del').onclick = () => { M.metas.splice(i, 1); d.close(); save(); renderMetas(); }; }); return true; }
  if (t.id === 'mi-hab') { dialog(`<h3>Mis hábitos</h3><p class="xs sl" style="margin:0">Uno por línea. El orden importa: el primero es el que se grafica mes a mes.</p><textarea id="hb" rows="6">${esc(M.habitos.join('\n'))}</textarea><div class="row"><button class="pri" id="hb-ok">Guardar</button><button data-close>Cancelar</button></div>`, d => { $('hb-ok').onclick = () => { const L = $('hb').value.split('\n').map(x => x.trim()).filter(Boolean); if (!L.length) return; M.habitos = L; d.close(); save(); renderMetas(); }; }); return true; }
  return false;
}

/* ---------- APRENDIZAJE ---------- */
const ST_L = ['Por leer', 'Leyendo', 'Terminado', 'Lo dejé'], ST_C = ['Por empezar', 'En curso', 'Terminado', 'Lo dejé'];
const safeUrl = u => /^https:\/\//.test(u || '') ? u : '';
function aprView() {
  const A = APR(), y = miYear(), meta = (MI().metas.find(m => (m.k ?? autoKey(m.n)) === 'lib')?.obj) || 20, lib = A.libros.filter(l => /termin/i.test(l.st)).length;
  const qh = ['Q1', 'Q2', 'Q3', 'Q4'].map(q => ({ q, m: A.qmeta[q] || 0, h: A.reg.filter(r => r.q === q && +r.f.slice(0, 4) === y).reduce((s, r) => s + (+r.h || 0), 0) }));
  const sc = st => /termin/i.test(st) ? 'ok' : /leyendo|curso/i.test(st) ? '' : /dej/i.test(st) ? 'no' : '';
  const nextReg = A.reg.filter(r => r.f >= today()).slice(0, 1)[0];
  return `<h2>Aprendizaje ${y}</h2><div class="kpis" style="margin-top:12px"><div class="hl">📚 Libros terminados<b>${lib} de ${meta}</b><div class="bar" style="margin-top:6px;background:rgba(0,0,0,.15)"><i style="width:${Math.min(100, lib / meta * 100)}%;background:#101418"></i></div></div><div>🎥 Horas de autocapacitación<b>${Math.round(qh.reduce((s, x) => s + x.h, 0) * 10) / 10} h</b><small>meta ${qh.reduce((s, x) => s + x.m, 0)} h</small></div></div>
  <div class="card" style="margin-top:14px"><h3>Horas por trimestre</h3>${qh.map(x => `<div style="margin-top:8px"><div class="row sp sm"><b>${x.q}</b><span>${Math.round(x.h * 10) / 10} de ${x.m} h · ${pct(x.m ? x.h / x.m : 0)}</span></div><div class="bar"><i style="width:${Math.min(100, x.m ? x.h / x.m * 100 : 0)}%;background:var(--g)"></i></div></div>`).join('')}</div>
  <div class="card" style="margin-top:14px"><div class="row sp"><h3>📖 Mis libros</h3><button class="ghost" data-lib="new" style="min-height:36px;padding:2px 10px">+ Libro</button></div><div class="lst">${A.libros.map((l, i) => `<div class="r" data-lib="${i}" style="cursor:pointer"><span><b>${esc(l.n)}</b>${l.bonus ? ' <span class="badge">bonus</span>' : ''}<br><span class="xs sl">${esc(l.a)}${l.cuando && !l.bonus ? ' · ' + esc(l.cuando) : ''}${l.op ? ' · «' + esc(l.op) + '»' : ''}</span></span><span class="chip ${sc(l.st)}">${esc(l.st)}</span></div>`).join('')}</div></div>
  <div class="card" style="margin-top:14px"><div class="row sp"><h3>🎓 Mis cursos (gratis)</h3><button class="ghost" data-cur="new" style="min-height:36px;padding:2px 10px">+ Curso</button></div><div class="lst">${A.cursos.map((c, i) => `<div class="r"><span data-cur="${i}" style="cursor:pointer"><b>${esc(c.n)}</b><br><span class="xs sl">${esc(c.cuando)} · ${esc(c.de)} · ${esc(c.dur)}</span></span><span class="row" style="gap:6px"><span class="chip ${sc(c.st)}">${esc(c.st)}</span>${safeUrl(c.url) ? `<a href="${esc(safeUrl(c.url))}" target="_blank" rel="noopener" class="chip" style="text-decoration:none;color:inherit">Entrar ↗</a>` : ''}</span></div>`).join('')}</div></div>
  <div class="card" style="margin-top:14px"><div class="row sp"><h3>📝 Mi registro</h3><button class="ghost" data-reg="new" style="min-height:36px;padding:2px 10px">+ Sesión</button></div>${nextReg ? `<p class="sm" style="margin:6px 0 0">Próxima: <b>${esc(dshort(nextReg.f))}</b> · ${esc(nextReg.que.slice(0, 80))}</p>` : ''}<div class="lst">${(L => { const k = Math.max(0, L.findIndex(([r]) => r.f >= today()) - 5); return S.regAll ? L : L.slice(k < 0 ? 0 : k, k + 20); })(A.reg.map((r, i) => [r, i]).sort((a, b) => a[0].f < b[0].f ? -1 : 1)).map(([r, i]) => `<div class="r" data-reg="${i}" style="cursor:pointer"><span><b>${esc(dshort(r.f))} ${r.f.slice(0, 4)}</b> · ${esc(r.act)} · ${esc(r.que.slice(0, 70))}<br><span class="xs sl">${r.apr ? esc(r.apr.slice(0, 90)) : 'toca para anotar horas y lo que aprendiste'}</span></span><b class="num">${r.h ? r.h + ' h' : ''}</b></div>`).join('')}</div>${!S.regAll && A.reg.length > 20 ? '<button class="ghost" id="reg-all" style="width:100%;margin-top:8px">Ver todo</button>' : ''}</div>`;
}
function aprClick(e) {
  const t = e.target, A = APR();
  if (t.id === 'reg-all') { S.regAll = 1; renderMetas(); return true; }
  const lb = t.closest('[data-lib]'); if (lb) { const i = lb.dataset.lib === 'new' ? null : +lb.dataset.lib, l = i == null ? { n: '', a: '', t: '', cuando: '', pq: '', st: 'Por leer', fin: '', op: '' } : A.libros[i];
    dialog(`<h3>${i == null ? 'Nuevo libro' : esc(l.n)}</h3><div><label for="lb-n">Libro</label><input id="lb-n" value="${esc(l.n)}"></div><div class="f2"><div><label for="lb-a">Autor</label><input id="lb-a" value="${esc(l.a)}"></div><div><label for="lb-c">Cuándo</label><input id="lb-c" value="${esc(l.cuando)}"></div></div>${l.pq ? `<p class="xs sl" style="margin:0">Por qué en ese momento: ${esc(l.pq)}</p>` : ''}<div class="f2"><div><label for="lb-s">Estado</label><select id="lb-s">${ST_L.map(x => opt(x, x, x === l.st)).join('')}</select></div><div><label for="lb-f">Terminé el</label><input id="lb-f" type="date" value="${esc(l.fin)}"></div></div><div><label for="lb-o">Mi opinión (1 línea)</label><input id="lb-o" value="${esc(l.op)}"></div><div class="row"><button class="pri" id="lb-ok" style="flex:1">Guardar</button>${i != null ? '<button class="del" id="lb-del">Borrar</button>' : ''}<button data-close>Cancelar</button></div>`, d => {
      $('lb-s').onchange = () => { if (/termin/i.test($('lb-s').value) && !$('lb-f').value) $('lb-f').value = today(); };
      $('lb-ok').onclick = () => { const n = $('lb-n').value.trim(); if (!n) return; Object.assign(l, { n, a: $('lb-a').value.trim(), cuando: $('lb-c').value.trim(), st: $('lb-s').value, fin: $('lb-f').value, op: $('lb-o').value.trim() }); if (i == null) A.libros.push(l); d.close(); save(); renderMetas(); if (/termin/i.test(l.st)) toast('📚 ¡Un libro más!'); };
      if (i != null) $('lb-del').onclick = () => { A.libros.splice(i, 1); d.close(); save(); renderMetas(); }; }); return true; }
  const cu = t.closest('[data-cur]'); if (cu) { const i = cu.dataset.cur === 'new' ? null : +cu.dataset.cur, c = i == null ? { cuando: '', n: '', de: '', dur: '', st: 'Por empezar', url: '' } : A.cursos[i];
    dialog(`<h3>${i == null ? 'Nuevo curso' : 'Curso'}</h3><div><label for="cu-n">Curso</label><input id="cu-n" value="${esc(c.n)}"></div><div class="f2"><div><label for="cu-de">De quién</label><input id="cu-de" value="${esc(c.de)}"></div><div><label for="cu-w">Cuándo</label><input id="cu-w" value="${esc(c.cuando)}"></div></div><div class="f2"><div><label for="cu-d">Duración</label><input id="cu-d" value="${esc(c.dur)}"></div><div><label for="cu-s">Estado</label><select id="cu-s">${ST_C.map(x => opt(x, x, x === c.st)).join('')}</select></div></div><div><label for="cu-u">Link (https://…)</label><input id="cu-u" value="${esc(c.url)}"></div><div class="row"><button class="pri" id="cu-ok" style="flex:1">Guardar</button>${i != null ? '<button class="del" id="cu-del">Borrar</button>' : ''}<button data-close>Cancelar</button></div>`, d => {
      $('cu-ok').onclick = () => { const n = $('cu-n').value.trim(); if (!n) return; Object.assign(c, { n, de: $('cu-de').value.trim(), cuando: $('cu-w').value.trim(), dur: $('cu-d').value.trim(), st: $('cu-s').value, url: $('cu-u').value.trim() }); if (i == null) A.cursos.push(c); d.close(); save(); renderMetas(); };
      if (i != null) $('cu-del').onclick = () => { A.cursos.splice(i, 1); d.close(); save(); renderMetas(); }; }); return true; }
  const rg = t.closest('[data-reg]'); if (rg) { const i = rg.dataset.reg === 'new' ? null : +rg.dataset.reg, r = i == null ? { f: today(), q: '', h: 0, act: 'Curso', que: '', url: '', apr: '' } : A.reg[i];
    dialog(`<h3>Sesión de aprendizaje</h3><div class="f2"><div><label for="rg-f">Fecha</label><input id="rg-f" type="date" value="${esc(r.f)}"></div><div><label for="rg-h">Horas</label><input id="rg-h" inputmode="decimal" value="${r.h || ''}"></div></div><div class="f2"><div><label for="rg-a">Actividad</label><input id="rg-a" value="${esc(r.act)}"></div><div><label for="rg-u">Link</label><input id="rg-u" value="${esc(r.url)}"></div></div><div><label for="rg-q">¿Qué viste?</label><input id="rg-q" value="${esc(r.que)}"></div><div><label for="rg-ap">Lo que aprendí</label><textarea id="rg-ap" rows="3">${esc(r.apr)}</textarea></div>${safeUrl(r.url) ? `<a href="${esc(safeUrl(r.url))}" target="_blank" rel="noopener">Entrar ↗</a>` : ''}<div class="row"><button class="pri" id="rg-ok" style="flex:1">Guardar</button>${i != null ? '<button class="del" id="rg-del">Borrar</button>' : ''}<button data-close>Cancelar</button></div>`, d => {
      $('rg-ok').onclick = () => { const f = $('rg-f').value || today(); Object.assign(r, { f, q: 'Q' + Math.ceil(+f.slice(5, 7) / 3), h: num($('rg-h').value) || 0, act: $('rg-a').value.trim(), url: $('rg-u').value.trim(), que: $('rg-q').value.trim(), apr: $('rg-ap').value.trim() }); if (i == null) A.reg.push(r); d.close(); save(); renderMetas(); };
      if (i != null) $('rg-del').onclick = () => { A.reg.splice(i, 1); d.close(); save(); renderMetas(); }; }, true); return true; }
  return false;
}

/* ---------- AHORRO DEL PLAN: presupuesto · proyección · real ---------- */
const BUCKETS = [{ k: 'pi', n: 'Pibank (paz mental)', c: ['PIBANK Ahorro'], r: 'pibank', col: 'var(--c0)' }, { k: 'al', n: 'Alfin (ahorro puente → plazo fijo)', c: ['Ahorro Puente', 'Plazo Fijo Caja'], r: 'puente', col: 'var(--c2)' }, { k: 'co', n: 'Conciertos', c: ['Concierto Ahorro'], r: 'conc', col: 'var(--c6)' }, { k: 'in', n: 'Inversión ETF', c: ['Inversión ETF'], r: 'etf', col: 'var(--c1)' }, { k: 'cts', n: 'CTS', c: ['BCP CTS'], r: 'cts', col: 'var(--c4)' }, { k: 'ef', n: 'Efectivo (ahorro sin intereses)', c: ['Efectivo'], r: 'cero', col: 'var(--c5)' }];
const TASAS0 = { pibank: .05, puente: .0525, plazo: .06, conc: .04, etf: .07, cts: .03, cero: 0 };
const mrate = a => Math.pow(1 + (+a || 0), 1 / 12) - 1;
function bucketReal(b, end) { const bal = E.balances(S.P, S.D.movs.filter(m => b.c.includes(m.c)), end).bal; let v = 0; for (const c of b.c) v += bal.get(c) || 0; for (const g of C().metas || []) if (b.c.includes(g.cta) && !/paz|concierto|exo|fondo/i.test(g.n) && g.obj) v -= Math.min(metaSaldo(g), g.obj); return Math.max(0, v); }
function planFlows(y) { const F = {}; for (const b of BUCKETS) F[b.k] = Array(13).fill(0); for (const c of C().plan?.cal || []) { const cy = +c.f.slice(0, 4), cm = +c.f.slice(5, 7); const i = cy === y ? cm : cy === y - 1 && cm === 12 ? 0 : -1; if (i < 0) continue; for (const b of BUCKETS) F[b.k][i] += +c[b.k] || 0; } return F; }
// Bancos en Perú: TEA con año de 360 días. El interés se calcula cada día sobre el saldo de ese día (= saldo promedio del mes)
// y se abona a fin de mes. El plazo fijo NO se abona cada mes: el interés se va ganando (devengado) y se cobra al vencer.
const dayRate = a => Math.pow(1 + (+a || 0), 1 / 360) - 1;
const TASA_N = { pibank: 'Pibank', puente: 'Alfin', plazo: 'Plazo fijo', conc: 'Conciertos (BanBif)', etf: 'ETF (estimado)', cts: 'CTS' };
// cambios de tasa programados: [{k, f:'aaaa-mm-dd', v}] — p. ej. BanBif baja de 4% a 0.50% al cumplir un año
const tasasProg = () => C().tasasProg ?? [{ k: 'conc', f: '2027-11-11', v: 0.005, n: 'BanBif: termina la tasa promocional de 1 año' }];
function rateFn(T, prog) { const L = (prog || []).slice().sort((a, b) => a.f < b.f ? -1 : 1); return (k, f) => { let v = T[k]; for (const x of L) if (x.k === k && x.f <= f) v = x.v; return v; }; }
const plazoInfo = y => { const pf = C().plazoFijo; return pf === null ? null : { f: pf?.f && pf.f.startsWith(String(y)) ? pf.f : `${y}-07-15` }; };
function runDaily(y, fromI, start, T, prog = tasasProg(), calArr) {
  const ev = {}; for (const b of BUCKETS) ev[b.k] = new Map();
  for (const c of calArr || C().plan?.cal || []) { if (+c.f.slice(0, 4) !== y || +c.f.slice(5, 7) < fromI) continue; for (const b of BUCKETS) { const v = +c[b.k] || 0; if (v) ev[b.k].set(c.f, (ev[b.k].get(c.f) || 0) + v); } }
  const rate = rateFn(T, prog), PF = plazoInfo(y), out = {};
  for (const b of BUCKETS) { let s = start[b.k] || 0, cap = 0, dev = 0; const arr = [], isAl = b.k === 'al' && PF;
    if (isAl && PF.f < `${y}-${pad(fromI)}-01`) { cap = s; s = 0; }
    for (let i = fromI; i <= 12; i++) { const dim = new Date(y, i, 0).getDate(); let e = 0, acc = 0, gp = 0, sum = 0;
      for (let d = 1; d <= dim; d++) { const f = `${y}-${pad(i)}-${pad(d)}`, v = ev[b.k].get(f) || 0; e += v;
        s += v; // lo que ahorras va a Alfin
        if (isAl && f === PF.f) { out._pf = { f, cap: r2(s) }; cap += s; s = 0; } // ese día todo lo juntado (con la quincena y grati de ese día) pasa a plazo fijo; desde mañana lo nuevo sigue en Alfin
        if (isAl && cap) { const x = cap * dayRate(rate('plazo', f)); dev += x; gp += x; } // el plazo fijo devenga: lo cobras al vencer
        sum += s + cap; if (s + acc > 0) acc += (s + acc) * dayRate(rate(b.r, f)); } // como los bancos: cada día, saldo al final del día (+ lo ya devengado) × factor diario; se abona a fin de mes
      s += acc; arr[i] = { s: s + cap + dev, g: acc + gp, e, avg: sum / dim, dim, pf: isAl && cap ? { cap, dev } : null }; }
    out[b.k] = arr; }
  return out;
}
function planMonth(y, i) { const p = C().plan, r = p.ingresos[i - 1] || {}; return { e: (+r.q || 0) + (+r.fm || 0) + (+r.g || 0) + (+r.cts || 0) + (+r.o || 0), g: topeMonth(`${y}-${pad(i)}`) || p.gastoMes || 0 }; }
/* PF: PF0 = tu plan congelado el 1-ene. PFk = cómo terminarías el año con lo REAL hasta el cierre del mes k + tu plan (ajustado si lo cambiaste) del mes k+1 a diciembre. */
function pfCalc(y, k, cur) {
  const p = C().plan, T = { ...TASAS0, ...(C().tasas || {}) }, r = mrate(T.puente), A = monthAgg(y), m0 = p.snap?.m;
  let D = 0; const parts = { ing: 0, gas: 0, plan: 0 }, rows = [];
  for (let i = 1; i <= 12; i++) { const now = planMonth(y, i), e0 = m0?.[i - 1]?.e ?? now.e, g0 = m0?.[i - 1]?.g ?? now.g, ar = A[i - 1], eR = ar.ing - ar.int, gR = ar.gas, gf = Math.pow(1 + r, 12 - i);
    let de, dg, kind; if (i <= k) { de = eR - e0; dg = gR - g0; kind = 'real'; } else if (i === cur) { de = Math.max(eR, now.e) - e0; dg = Math.max(gR, now.g) - g0; kind = 'curso'; } else { de = now.e - e0; dg = now.g - g0; kind = 'plan'; }
    D = D * (1 + r) + de - dg; if (kind === 'plan') parts.plan += (de - dg) * gf; else { parts.ing += de * gf; parts.gas -= dg * gf; }
    rows.push({ i, kind, e0, g0, e: e0 + de, g: g0 + dg, aho0: e0 - g0, aho: e0 + de - g0 - dg }); }
  return { D, parts, rows };
}
// tus cuentas mes a mes según un escenario: tu plan + lo que ahorras de más/menos (entra o sale de Alfin), con sus intereses
function bucketsFromRows(now, rows, T) { const r = mrate(T.puente), out = {}; let Dp = 0;
  for (const b of BUCKETS) out[b.k] = now[b.k].map(x => ({ ...x }));
  rows.forEach((row, i) => { const g = Dp * r, d = row.aho - row.aho0; Dp = Dp * (1 + r) + d; out.al[i].s = r2(out.al[i].s + Dp); out.al[i].g = r2(out.al[i].g + g); out.al[i].e = r2((+out.al[i].e || 0) + d); });
  return out; }
function savingsPlan() {
  const p = C().plan; if (!p) return null; const y = p.anio, T = { ...TASAS0, ...(C().tasas || {}) }, F = planFlows(y), t0 = today(), nowI = t0.slice(0, 4) < String(y) ? 0 : t0.slice(0, 4) > String(y) ? 13 : +t0.slice(5, 7);
  const decEnd = `${y - 1}-12-31`;
  // inicio: saldo real hoy + lo que falta del calendario de diciembre (si aún no termina). Desde el 1-ene: el saldo real al 31-dic.
  const start = {}; for (const b of BUCKETS) { start[b.k] = bucketReal(b, t0 < decEnd ? t0 : decEnd); if (t0 <= decEnd) for (const c of p.cal || []) if (c.f.startsWith(`${y - 1}-`) && c.f.slice(0, 7) >= t0.slice(0, 7) && !c.ok) start[b.k] += +c[b.k] || 0; }
  let pres = p.snap; const mk = () => { const r = runDaily(y, 1, start, T); return { v: 2, T: { ...T }, prog: tasasProg(), at: t0, b: Object.fromEntries(BUCKETS.map(b => [b.k, Array.from({ length: 12 }, (_, i) => ({ s: r2(r[b.k][i + 1].s), g: r2(r[b.k][i + 1].g), e: r[b.k][i + 1].e }))])), start, m: Array.from({ length: 12 }, (_, i) => planMonth(y, i + 1)), daily: true, cal: (p.cal || []).map(c => { const o = { f: c.f }; for (const b of BUCKETS) if (+c[b.k]) o[b.k] = +c[b.k]; return o; }) }; };
  if (!pres) { pres = mk(); if (t0 >= `${y}-01-16` || S._forceFreeze) { if (t0 < `${y}-01-05`) pres.ini = 'prov'; try { pres.det = mpDet(y, 0, -1); } catch (e) { console.error(e); } p.snap = pres; try { pres.pos = posPF0(y, pres); } catch (e) { console.error(e); } save(); } }
  // 🏁 P0 congelado antes del 5-ene: ingresos, gastos, partidas, reparto y tasas quedan fijos; los SALDOS DE PARTIDA se cambian por los reales del 31-dic
  // (y con ellos los intereses y el total). Del 1 al 4 de enero se recalcula con lo que vayas anotando de diciembre; el 5 de enero queda fijo.
  else if (pres.ini === 'prov' && t0 > decEnd) { const T0 = { ...TASAS0, ...(pres.T || {}) }, r = runDaily(y, 1, start, T0);
    pres.start0 = pres.start0 || pres.start; pres.start = start; pres.b = Object.fromEntries(BUCKETS.map(b => [b.k, Array.from({ length: 12 }, (_, i) => ({ s: r2(r[b.k][i + 1].s), g: r2(r[b.k][i + 1].g), e: r[b.k][i + 1].e }))]));
    if (t0 >= `${y}-01-05`) { pres.ini = 'real'; pres.iniAt = t0; } try { pres.pos = posPF0(y, pres); } catch (e) { console.error(e); } save(); }
  else if (!pres.m) { pres.m = Array.from({ length: 12 }, (_, i) => planMonth(y, i + 1)); save(); }
  const presEnd = BUCKETS.reduce((t, b) => t + (pres.b[b.k][11]?.s || 0), 0);
  // tu plan con las tasas de HOY (si una tasa cambió después del 1-ene, la proyección lo recalcula; el PF0 no se toca)
  const realIni = t0 > decEnd && !!p.snap, rnP = realIni ? runDaily(y, 1, pres.start, T, undefined, pres.cal) : null; // P0 con tasas de hoy (para separar el efecto tasas)
  const rn = runDaily(y, 1, realIni ? start : pres.start, T, undefined, pres.cal), now = Object.fromEntries(BUCKETS.map(b => [b.k, Array.from({ length: 12 }, (_, i) => ({ s: r2(rn[b.k][i + 1].s), g: r2(rn[b.k][i + 1].g), e: rn[b.k][i + 1].e, avg: rn[b.k][i + 1].avg, dim: rn[b.k][i + 1].dim, pf: rn[b.k][i + 1].pf }))]));
  const nowEnd = BUCKETS.reduce((t, b) => t + (now[b.k][11]?.s || 0), 0), endP = rnP ? BUCKETS.reduce((t, b) => t + (rnP[b.k][12]?.s || 0), 0) : nowEnd, tasasEf = r2(endP - presEnd), iniEf = r2(nowEnd - endP);
  // fotos de cierre: se toman el día 5 del mes siguiente (para que alcances a anotar lo atrasado)
  if (p.fotos && p.fotosV !== 2) { const o = p.fotos, nf = {}; for (const k in o) if (+k >= 1 && +k <= 11) nf[+k + 1] = o[k]; p.fotos = nf; p.fotosV = 2; save(); } // antes: foto k = cierre del mes k → ahora P(k+1)
  const fotos = (p.fotos ??= {}); p.fotosV = 2; let changedF = false;
  for (let m = 1; m <= 12; m++) { const k = m - 1, due = ymd(new Date(y, m - 1, 5)); if ((t0 >= due || (S._forceFoto === m && t0 >= ymd(new Date(y, m - 1, 1)))) && !fotos[m] && t0 >= `${y}-01-01`) { const c = pfCalc(y, k, null); const bb = bucketsFromRows(now, c.rows, T); fotos[m] = { at: t0, cer: k, end: r2(nowEnd + c.D), ing: r2(c.parts.ing), gas: r2(c.parts.gas), plan: r2(c.parts.plan), tasas: tasasEf, ini: iniEf, det: (() => { try { return mpDet(y, k, -1); } catch (e) { console.error(e); return null; } })(), m: c.rows.map(x => ({ e: r2(x.e), g: r2(x.g), k: x.kind })), b: Object.fromEntries(BUCKETS.map(b => [b.k, bb[b.k].map(x => ({ s: r2(x.s), g: r2(x.g), e: r2(+x.e || 0) }))])) }; changedF = true; } }
  if (changedF) save();
  const lastI = Math.min(12, Math.max(0, nowI - 1)), live = pfCalc(y, lastI, nowI >= 1 && nowI <= 12 ? nowI : null);
  const prov = nowI >= 1 && nowI <= 12 && !fotos[nowI] ? pfCalc(y, nowI - 1, null) : null;
  // real de tus cubetas
  const real = {}, proj = {};
  for (const b of BUCKETS) { real[b.k] = []; for (let i = 1; i <= 12; i++) { if (i > nowI) break; const end = ymd(new Date(y, i, 0)); real[b.k][i - 1] = bucketReal(b, end > t0 ? t0 : end); } }
  // proyección por cubeta: tu plan + lo que ahorras de más/menos (va o sale de tu cubeta de resto, Alfin), con sus intereses
  Object.assign(proj, bucketsFromRows(now, live.rows, T));
  return { y, pres, proj, real, nowI, T, F, presEnd, live, pfOpen: rn._pf, liveEnd: r2(nowEnd + live.D), tasasEf, iniEf, now, fotos, prov: prov && { k: nowI, end: r2(nowEnd + prov.D), ing: r2(prov.parts.ing), gas: r2(prov.parts.gas), plan: r2(prov.parts.plan), tasas: tasasEf, ini: iniEf } };
}
function cubetas(SP) {
  const p = C().plan, y = SP.y, A = monthAgg(y), concIn = Array(12).fill(0);
  for (const m of S.D.movs) if (m._k.y === y && m.c === 'Concierto Ahorro' && m._k.tipo !== 'Apertura' && m._k.neto > 0) concIn[+m.f.slice(5, 7) - 1] += m._k.neto;
  const mk = (kind) => { const o = { e: 0, g: 0, co: 0, fu: 0, gana: 0, months: [] }; for (let i = 0; i < 12; i++) { const r = p.ingresos[i], ePlan = r.q + r.fm + r.g + r.cts + r.o, gPlan = topeMonth(`${y}-${pad(i + 1)}`) || p.gastoMes, coPlan = SP.F.co[i + 1], closed = i + 1 < SP.nowI, curr = i + 1 === SP.nowI;
      let e, g, co; if (kind === 'pres') { e = SP.pres.m?.[i]?.e ?? ePlan; g = SP.pres.m?.[i]?.g ?? gPlan; co = coPlan; } else if (kind === 'proj' && !closed && !curr) { e = ePlan; g = gPlan; co = coPlan; } else if (kind === 'real') { if (i + 1 > SP.nowI) { o.months.push(null); continue; } e = A[i].ing - A[i].int; g = A[i].gas; co = concIn[i]; } else { e = closed ? A[i].ing - A[i].int : Math.max(A[i].ing - A[i].int, ePlan); g = closed ? A[i].gas : Math.max(A[i].gas, gPlan); co = closed ? concIn[i] : Math.max(concIn[i], coPlan); }
      const src = kind === 'pres' ? SP.pres.b : kind === 'proj' ? SP.proj : null; const gana = src ? BUCKETS.reduce((s, b) => s + (+src[b.k][i]?.g || 0), 0) : A[i].int;
      o.e += e; o.g += g; o.co += co; o.fu += e - g - co; o.gana += gana; o.months.push({ e, g, co, fu: e - g - co, gana }); } return o; };
  return { pres: mk('pres'), proj: mk('proj'), real: mk('real') };
}
function pfCard(SP) {
  const y = SP.y, P0 = SP.presEnd, F = SP.fotos, rows = [], sg = v => (v >= 0 ? '+' : '−') + fmt0(Math.abs(v)).replace('−', '');
  rows.push({ lab: 'PF0', sub: C().plan?.snap ? `Tu presupuesto · congelado el ${dshort(SP.pres.at)}${SP.pres.ini === 'prov' ? ' · saldos de partida: se fijan el 5-ene' : ''}` : 'Tu presupuesto · congélalo con 🧊 apenas lo termines', end: P0 });
  for (let k = 1; k <= 12; k++) if (F[k]) rows.push({ lab: `P${k}`, sub: `Proyección de ${MESL[k - 1]}`, end: F[k].end, f: F[k] });
  if (SP.prov) rows.push({ lab: `P${SP.prov.k}`, sub: `Proyección de ${MESL[SP.prov.k - 1]} · provisional: se congela el 5`, end: SP.prov.end, f: SP.prov, tag: 'prov' });
  if (SP.nowI >= 1 && SP.nowI <= 12) rows.push({ lab: 'Ahora', sub: `${cap(MESL[SP.nowI - 1])} en curso · se mueve con cada gasto`, end: SP.liveEnd, f: { ing: SP.live.parts.ing, gas: SP.live.parts.gas, plan: SP.live.parts.plan, tasas: SP.tasasEf, ini: SP.iniEf }, tag: 'live' });
  const mx = Math.max(1, ...rows.map(r => Math.abs(r.end - P0)));
  const body = rows.map((r, i) => { const d0 = r.end - P0, dp = i ? r.end - rows[i - 1].end : 0;
    return `<details class="pfrow" style="border-bottom:1px solid var(--ln);padding:8px 0${r.tag === 'live' ? ';background:color-mix(in srgb,var(--y) 22%,transparent);border-radius:10px;padding:8px' : ''}"><summary style="list-style:none;cursor:${r.f ? 'pointer' : 'default'};display:grid;grid-template-columns:52px minmax(0,1fr) auto;gap:8px;align-items:center"><b>${esc(r.lab)}</b><span class="xs sl">${esc(r.sub)}<br><span style="display:inline-block;width:110px;height:6px;background:var(--ln);border-radius:3px;position:relative;vertical-align:middle"><i style="position:absolute;top:0;bottom:0;${d0 >= 0 ? 'left:50%' : `right:50%`};width:${Math.abs(d0) / mx * 50}%;background:${d0 >= 0 ? 'var(--g)' : 'var(--r)'};border-radius:3px"></i></span></span><span class="num" style="text-align:right"><b>${esc(fmt0(r.end))}</b><br><span class="xs ${d0 < -0.5 ? 'neg' : d0 > 0.5 ? 'pos' : 'sl'}">${i ? esc(sg(d0)) + ' vs PF0' : 'tu meta'}</span>${i > 1 ? `<br><span class="xs sl">${esc(sg(dp))} vs anterior</span>` : ''}</span></summary>
      ${r.f ? `<div class="xs" style="margin:6px 0 0 60px;display:grid;gap:2px"><span>💰 Ingresos vs plan: <b class="num ${r.f.ing < 0 ? 'neg' : 'pos'}">${esc(sg(r.f.ing))}</b></span><span>🧾 Gastos vs plan: <b class="num ${r.f.gas < 0 ? 'neg' : 'pos'}">${esc(sg(r.f.gas))}</b>${r.f.gas < 0 ? ' (gastaste de más)' : r.f.gas > 0 ? ' (gastaste de menos)' : ''}</span>${Math.abs(r.f.plan) > 0.5 ? `<span>✏️ Cambios a tu plan de los meses que vienen: <b class="num">${esc(sg(r.f.plan))}</b></span>` : ''}${Math.abs(r.f.tasas || 0) > 0.5 ? `<span>📈 Cambios de tasas desde el 1-ene: <b class="num ${r.f.tasas < 0 ? 'neg' : 'pos'}">${esc(sg(r.f.tasas))}</b></span>` : ''}${Math.abs(r.f.ini || 0) > 0.5 ? `<span>🏁 Saldos reales del 31-dic vs los que proyectaste en tu P0: <b class="num ${r.f.ini < 0 ? 'neg' : 'pos'}">${esc(sg(r.f.ini))}</b></span>` : ''}<span class="sl">Incluye los intereses que esa plata gana (o deja de ganar) hasta diciembre.</span></div>` : ''}</details>`; }).join('');
  const mt = SP.live.rows.map(x => `<tr><td>${esc(cap(MESL[x.i - 1]).slice(0, 3))}${x.kind === 'curso' ? ' ⏳' : ''}</td><td class="num">${esc(fmt0(x.aho0))}</td><td class="num">${x.kind === 'plan' ? '<span class="sl">' + esc(fmt0(x.aho)) + '</span>' : esc(fmt0(x.aho))}</td><td class="num ${x.aho - x.aho0 < -0.5 ? 'neg' : x.aho - x.aho0 > 0.5 ? 'pos' : 'sl'}">${Math.abs(x.aho - x.aho0) > 0.5 ? esc(sg(x.aho - x.aho0)) : '—'}</td></tr>`).join('');
  const li = Math.min(12, Math.max(0, SP.nowI - 1)); let chk = '';
  if (li >= 1) { const exp = BUCKETS.reduce((t, b) => t + (SP.proj[b.k][li - 1]?.s || 0), 0), rea = BUCKETS.reduce((t, b) => t + (SP.real[b.k][li - 1] || 0), 0), df = rea - exp;
    chk = `<div style="margin-top:10px;padding:10px 12px;border-radius:12px;background:var(--cd)"><b class="sm">🔎 ¿Moviste la plata?</b><br><span class="sm">Al cierre de ${esc(MESL[li - 1])}, según lo que ahorraste, tus cubetas deberían tener <b class="num">${esc(fmt0(exp))}</b> y tienen <b class="num">${esc(fmt0(rea))}</b>. ${Math.abs(df) < 50 ? '✅ Cuadra.' : df < 0 ? `⚠️ Faltan ${esc(fmt0(-df))}: ese ahorro sigue en tus cuentas del día a día (o lo usaste). Pásalo a tus cubetas para que gane intereses.` : `✅ Tienes ${esc(fmt0(df))} de más en tus cubetas.`}</span></div>`; }
  return `<div class="card" style="margin-top:12px"><div class="row sp"><h3>📸 ¿Con cuánto terminas ${y}?</h3>${SP.nowI >= 1 && SP.nowI <= 12 ? `<b class="num ${SP.liveEnd < P0 - 0.5 ? 'neg' : 'pos'}">${esc(fmt0(SP.liveEnd))}</b>` : ''}</div>
  <p class="xs sl" style="margin:4px 0 10px"><b>PF0</b> = tu plan congelado (con 🧊 o el 1-ene). Cada mes Dodo toma una foto al cierre (<b>PF1, PF2…</b>): lo <b>real</b> hasta ese mes + tu plan del resto del año. <b>Ahora</b> cambia en tiempo real con cada gasto o ingreso. La foto se congela el día 5 del mes siguiente, para que alcances a anotar lo atrasado. Toca una fila para ver por qué cambió.</p>
  ${body}${!SP.nowI ? `<p class="xs sl" style="margin:8px 0 0">Hasta el 31-dic, PF0 se recalcula con tu saldo real: si el 30-dic separas menos de lo planeado, PF0 arranca con lo que de verdad separaste.</p>` : ''}
  ${chk}
  <details style="margin-top:10px"><summary style="cursor:pointer;font-weight:700" class="sm">Mes a mes: ahorro planeado vs real</summary><div class="scroll" style="margin-top:6px"><table><thead><tr><th>Mes</th><th>Plan (PF0)</th><th>Real / proy.</th><th>Diferencia</th></tr></thead><tbody>${mt}</tbody></table></div><p class="xs sl">Ahorro del mes = lo que entró − lo que gastaste. En gris: meses que aún no pasan (tu plan). ⏳ mes en curso: si ya gastaste más de lo planeado, cuenta lo real.</p></details></div>`;
}
// 🧮 de dónde sale lo que tendrás al 31-dic: lo que ya tienes + lo que ahorras en el año + lo que gana tu dinero
function puenteAhorro(SP, presEnd, projEnd) {
  const y = SP.y, ini = r2(BUCKETS.reduce((t, b) => t + (+SP.pres.start?.[b.k] || 0), 0)), gan = src => r2(BUCKETS.reduce((t, b) => t + src[b.k].reduce((s, x) => s + (+x?.g || 0), 0), 0));
  const intP = gan(SP.pres.b), intJ = gan(SP.proj), ahoP = r2(presEnd - ini - intP), ahoJ = r2(projEnd - ini - intJ);
  const R = SP.live?.rows || [], mes = R.map(x => ({ i: x.i, v: x.kind === 'plan' ? x.aho0 : x.aho })), vals = mes.map(x => x.v).sort((a, b) => a - b), med = vals.length ? vals[Math.floor(vals.length / 2)] : 0;
  const fuertes = mes.filter(x => x.v > med * 1.3 && x.v - med > 200), extra = r2(fuertes.reduce((t, x) => t + x.v - med, 0)), entra = R.reduce((t, x) => t + (x.kind === 'plan' ? x.e0 : x.e), 0), tasa = entra ? ahoJ / entra : 0, meta = C().plan?.meta || 0.75;
  const fila = (ic, n, v, cls = '') => `<div class="r"><span>${ic} ${n}</span><b class="num ${cls}">${esc(fmt0(v))}</b></div>`;
  return `<div class="card" style="margin-top:12px"><h3 style="margin:0 0 4px">🧮 ¿De dónde salen tus ${esc(fmt0(projEnd))}?</h3><p class="xs sl" style="margin:0 0 8px">Son dos cosas distintas: lo que <b>ahorras en ${y}</b> (lo que entra − lo que gastas, mes a mes; es el total de la tabla del Plan) y lo que <b>tendrás</b> al 31-dic, que además suma lo que ya tenías y lo que gana tu dinero.</p>
  <div class="lst">${fila('🏁', 'Con lo que empiezas', ini)}${fila('➕', `Lo que ahorras en ${y}`, ahoJ, 'pos')}${fila('➕', 'Lo que gana tu dinero (intereses)', intJ, 'pos')}<div class="r" style="border-top:2px solid var(--ink)"><b>= Tendrás al 31-dic</b><b class="num">${esc(fmt0(projEnd))}</b></div></div>
  ${S._ahoTabla != null && Math.abs(S._ahoTabla - ahoJ) > 1 ? `<p class="xs sl" style="margin:6px 0 0">La tabla del Plan dice ${esc(fmt0(S._ahoTabla))} porque ya usa tu presupuesto actualizado; este cálculo parte de tu plan congelado el 1-ene. La diferencia se irá ajustando en las fotos de cada mes (PF1, PF2…).</p>` : ''}
  ${Math.abs(projEnd - presEnd) > 0.5 ? `<p class="xs sl" style="margin:6px 0 0">Tu plan (congelado el 1-ene) era ${esc(fmt0(presEnd))}: ${esc(fmt0(ahoP))} de ahorro + ${esc(fmt0(intP))} de intereses.</p>` : ''}
  <h3 style="margin:14px 0 4px" class="sm">💡 Lo que dice tu plan</h3><ul class="ins sm">
  <li>Ahorras el <b>${pct(tasa)}</b> de lo que entra (tu meta: ${pct(meta)}) ${tasa >= meta ? '✅' : '⚠️'}.</li>
  ${med > 0 ? `<li>Un mes normal ahorras unos <b>${esc(fmt0(med))}</b>.${fuertes.length ? ` Tus meses fuertes son <b>${esc(fuertes.map(x => cap(MESL[x.i - 1])).join(', '))}</b> (gratificación, CTS, utilidades…): aportan <b>${esc(fmt0(extra))}</b> extra, el ${pct(extra / (ahoJ || 1))} de tu ahorro del año. Si esos ingresos no llegan, tu ahorro baja a unos ${esc(fmt0(ahoJ - extra))}.` : ''}</li>` : ''}
  ${intJ > 0.5 ? `<li>Tu dinero trabajando te da <b>${esc(fmt0(intJ))}</b> en el año, como ${(intJ / (med || 1)).toFixed(1).replace('.0', '')} ${intJ / (med || 1) >= 1.5 ? 'meses' : 'mes'} de ahorro normal sin hacer nada.</li>` : ''}
  </ul></div>`;
}
function savingsView() {
  const SP = savingsPlan(); if (!SP) return ''; const Cb = cubetas(SP), y = SP.y;
  const presEnd = BUCKETS.reduce((s, b) => s + (SP.pres.b[b.k][11]?.s || 0), 0), projEnd = BUCKETS.reduce((s, b) => s + (SP.proj[b.k][11]?.s || 0), 0), realNow = BUCKETS.reduce((s, b) => s + (SP.real[b.k].filter(v => v != null).at(-1) ?? SP.pres.start[b.k]), 0);
  const view = S.sv || 'proj', V = Cb[view], lab = { pres: 'Presupuesto', proj: 'Proyección', real: 'Real' };
  const stack = o => { const t = Math.max(1, o.e); return `<div style="display:flex;height:22px;border-radius:8px;overflow:hidden;margin-top:6px"><i title="Gastos" style="width:${o.g / t * 100}%;background:var(--c3)"></i><i title="Conciertos" style="width:${o.co / t * 100}%;background:var(--c6)"></i><i title="Futuro" style="width:${Math.max(0, o.fu) / t * 100}%;background:var(--c2)"></i></div>`; };
  const tot = BUCKETS.map(b => ({ b, pres: SP.pres.b[b.k][11]?.s || 0, proj: SP.proj[b.k][11]?.s || 0, real: SP.real[b.k].filter(v => v != null).at(-1) }));
  return `<h3 style="margin:22px 0 4px">🌱 Tu ahorro ${y}: presupuesto, proyección y real</h3><p class="xs sl" style="margin:0 0 10px"><b>Presupuesto</b> = tu plan, ${C().plan?.snap ? `congelado el ${esc(dshort(C().plan.snap.at))}` : 'se congela cuando toques 🧊 o al abrir Dodo el 1-ene'}. <b>Proyección</b> = cómo terminarías: lo real hasta hoy + tu plan en lo que falta. <b>Real</b> = lo que pasó.</p>
  <div class="kpis"><div>🎯 Tendrás al 31-dic · presupuesto<b class="num">${esc(fmt0(presEnd))}</b><small>en tus bolsillos de ahorro: lo que ya tienes + lo que ahorres + intereses</small></div><div class="hl">🔮 Tendrás al 31-dic · proyección<b class="num">${esc(fmt0(projEnd))}</b><small>${projEnd >= presEnd ? '▲ ' : '▼ '}${esc(fmt0(Math.abs(projEnd - presEnd)))} vs presupuesto</small></div><div>${SP.nowI ? 'Real hoy' : 'Con lo que empiezas'}<b class="num">${esc(fmt0(realNow))}</b><small>${SP.nowI ? 'lo que ya tienes' : 'incluye lo que falta separar en diciembre'}</small></div></div>
  ${puenteAhorro(SP, presEnd, projEnd)}
  ${pfCard(SP)}
  <div class="card" style="margin-top:12px"><div class="row sp"><h3>Saldo de tu ahorro mes a mes</h3><span class="xs sl">⬜ presupuesto · 🟨 proyección · 🟩 real</span></div>${vbars(MES.map((l, i) => ({ l, v: [BUCKETS.reduce((s, b) => s + (SP.pres.b[b.k][i]?.s || 0), 0), BUCKETS.reduce((s, b) => s + (SP.proj[b.k][i]?.s || 0), 0), i < SP.nowI ? BUCKETS.reduce((s, b) => s + (SP.real[b.k][i] || 0), 0) : 0], c: ['var(--ln)', 'var(--y)', 'var(--g)'] })), { id: 'sv' })}</div>
  <div class="card" style="margin-top:12px"><div class="row sp"><h3>🧺 Cubetas: ¿a dónde va cada sol?</h3></div><div class="seg" role="group" style="margin:10px 0" id="sv-seg">${['pres', 'proj', 'real'].map(k => `<button type="button" data-sv2="${k}" aria-pressed="${view === k}">${lab[k]}</button>`).join('')}</div>
  <div class="row sp sm"><span>Entra <b class="num">${esc(fmt0(V.e))}</b></span><span class="xs sl">🟥 gastos · 🟪 conciertos · 🟩 futuro</span></div>${stack(V)}
  <div class="lst" style="margin-top:8px">${[['🧾 Tus gastos del mes', V.g, 'var(--c3)'], ['🎤 Ahorro para conciertos', V.co, 'var(--c6)'], ['🌱 Ahorro para el futuro', V.fu, 'var(--c2)'], ['+ Lo que gana tu dinero', V.gana, 'var(--c1)']].map(([n, v, c]) => `<div class="r"><span><i style="display:inline-block;width:10px;height:10px;border-radius:3px;background:${c};margin-right:6px"></i>${n}</span><span class="num"><b>${esc(fmt0(v))}</b> <span class="xs sl">${pct(v / (V.e || 1))}</span></span></div>`).join('')}<div class="r"><b>AHORRO TOTAL (conciertos + futuro + gana)</b><b class="num">${esc(fmt0(V.co + V.fu + V.gana))} · ${pct((V.co + V.fu) / (V.e || 1))}</b></div></div>
  <div class="scroll" style="margin-top:10px"><table><thead><tr><th>Cubeta</th><th>Presupuesto</th><th>Proyección</th><th>Real</th></tr></thead><tbody>${[['Entra', 'e'], ['Gastos del mes', 'g'], ['Conciertos', 'co'], ['Futuro', 'fu'], ['Gana tu dinero', 'gana']].map(([n, k]) => `<tr><td>${n}</td>${['pres', 'proj', 'real'].map(v => `<td class="num">${esc(fmt0(Cb[v][k]))}</td>`).join('')}</tr>`).join('')}</tbody></table></div></div>
  <h3 style="margin:18px 0 8px">💼 Tu dinero trabajando</h3><div class="grid" style="grid-template-columns:repeat(auto-fill,minmax(min(100%,260px),1fr))">${tot.map(({ b, pres, proj, real }) => `<div class="card"><div class="row sp"><b><i style="display:inline-block;width:10px;height:10px;border-radius:3px;background:${b.col};margin-right:6px"></i>${esc(b.n)}</b><span class="xs sl">${pct(SP.T[b.r])} TEA</span></div><div class="row sp sm" style="margin-top:8px"><span>${real != null ? 'Hoy' : 'Al empezar el año'}</span><b class="num">${esc(fmt0(real ?? SP.pres.start[b.k]))}</b></div><div class="row sp sm"><span>Fin de año · presupuesto</span><span class="num">${esc(fmt0(pres))}</span></div><div class="row sp sm"><span>Fin de año · proyección</span><b class="num">${esc(fmt0(proj))}</b></div><div class="row sp xs sl"><span>Gana en el año (proy.)</span><span class="num">${esc(fmt0(SP.proj[b.k].reduce((s, x) => s + (x?.g || 0), 0)))}</span></div><div class="bar" style="margin-top:6px"><i style="width:${Math.min(100, (real ?? SP.pres.start[b.k]) / Math.max(1, proj) * 100)}%;background:${b.col}"></i></div></div>`).join('')}</div>
  <details class="card" style="margin-top:12px"><summary style="cursor:pointer;font-weight:700">📈 Tasas e intereses</summary>
  <p class="xs sl" style="margin:8px 0">Como en el banco: TEA con año de 360 días, interés calculado <b>cada día sobre el saldo de ese día</b> (= saldo promedio del mes) y abonado a fin de mes. El <b>plazo fijo</b> gana desde el día que lo abres, pero se cobra al vencer (aquí se muestra lo ganado hasta la fecha). El <b>ETF</b> no paga interés: es un rendimiento estimado, puede subir o bajar, y al vender pagas 6.25% de la ganancia. ${SP.nowI ? `<b>Tu PF0 quedó fijo el ${esc(dshort(SP.pres.at))}</b>: si cambias una tasa, solo se recalcula la proyección.` : 'Hasta el 31-dic, tu PF0 usa estas tasas; el 1-ene queda fijo.'}</p>
  <div class="f2">${Object.entries(SP.T).filter(([k]) => k !== 'cero').map(([k, v]) => `<div><label for="ts-${k}">TEA ${esc(TASA_N[k] || k)} (%)</label><input id="ts-${k}" data-ts="${k}" inputmode="decimal" value="${Math.round(v * 10000) / 100}"></div>`).join('')}</div>
  <div><label for="pf-f">Día que pasas lo juntado en Alfin a plazo fijo (lo nuevo sigue en Alfin)</label><input id="pf-f" type="date" value="${esc(plazoInfo(SP.y)?.f || '')}"><p class="xs sl" style="margin:2px 0 0">Déjalo vacío si no harás plazo fijo.</p></div>
  <button class="pri" id="ts-ok" style="margin-top:8px">Guardar tasas</button>
  <h4 style="margin:14px 0 6px">🗓️ Cambios de tasa programados</h4><p class="xs sl" style="margin:0 0 6px">Si sabes que una tasa cambiará (promoción que termina, aviso del banco con 45 días), prográmalo: la proyección lo usa desde esa fecha.</p>
  <div class="lst">${tasasProg().map((x, i) => `<div class="r"><span>${esc(TASA_N[x.k] || x.k)} → <b>${esc((x.v * 100).toFixed(2))}%</b><br><span class="xs sl">desde ${esc(dshort(x.f))} ${esc(x.f.slice(0, 4))}${x.n ? ' · ' + esc(x.n) : ''}</span></span><button class="ghost" data-tpdel="${i}" style="min-height:36px;padding:2px 10px">Quitar</button></div>`).join('') || '<p class="xs sl">Ninguno.</p>'}</div>
  <div class="f2" style="margin-top:8px"><div><label for="tp-k">Cuenta</label><select id="tp-k">${Object.keys(SP.T).map(k => `<option value="${k}">${esc(TASA_N[k] || k)}</option>`).join('')}</select></div><div><label for="tp-f">Desde</label><input id="tp-f" type="date"></div><div><label for="tp-v">Nueva TEA (%)</label><input id="tp-v" inputmode="decimal" placeholder="4.5"></div></div><button class="ghost" id="tp-add" style="margin-top:6px">Programar cambio</button></details>`;
}
$('a-body').addEventListener('click', e => {
  const s2 = e.target.closest('[data-sv2]'); if (s2) { S.sv = s2.dataset.sv2; renderA(); return; }
  const tpd = e.target.closest('[data-tpdel]'); if (tpd) { const L = tasasProg().slice(); L.splice(+tpd.dataset.tpdel, 1); C().tasasProg = L; save(); renderA(); return toast('Cambio quitado · proyección recalculada'); }
  if (e.target.id === 'tp-add') { const f = $('tp-f').value, v = num($('tp-v').value); if (!f || !isFinite(v)) return toast('Pon la fecha y la nueva tasa'); C().tasasProg = [...tasasProg(), { k: $('tp-k').value, f, v: v / 100 }]; save(); renderA(); return toast('Cambio programado · proyección recalculada'); }
  if (e.target.id === 'ts-ok') { const pff = $('pf-f')?.value; C().plazoFijo = pff ? { f: pff } : null; const T = (C().tasas ??= {}); document.querySelectorAll('[data-ts]').forEach(i => { const v = num(i.value); if (isFinite(v)) T[i.dataset.ts] = v / 100; }); if (today() < `${C().plan.anio}-01-01`) delete C().plan.snap; save(); renderA(); return toast(today() < `${C().plan.anio}-01-01` ? 'Tasas guardadas' : 'Tasas guardadas · tu proyección se recalculó (el PF0 no cambia)'); }
  // el PF0 no se puede volver a congelar: queda fijo desde el 1-ene
});

/* ---------- AÑO NUEVO (sin depender de nadie) ---------- */
const bizDay = (y, m, d) => { const x = new Date(y, m - 1, Math.min(d, new Date(y, m, 0).getDate())); while (x.getDay() === 0 || x.getDay() === 6 || esFeriado(ymd(x))) x.setDate(x.getDate() - 1); return ymd(x); };
function buildCal(Y, p, fondoHoy) {
  const cal = []; let need = Math.max(0, (p.metaFondo || 0) - fondoHoy); const half = r2((p.conciertos || 0) / 2);
  const take = (amt) => { const x = Math.min(need, amt); need -= x; return r2(x); };
  p.ingresos.forEach((r, i) => { const m = i + 1;
    const qIn = r2(r.q + (m === 7 || m === 12 ? r.g : 0)); if (qIn > 0) { const co = Math.min(half, qIn), pi = take(qIn - co); cal.push({ f: bizDay(Y, m, 15), q: `Quincena de ${MESL[i]}${m === 7 || m === 12 ? ' + gratificación' : ''}`, e: qIn, g: 0, co, pi, al: r2(qIn - co - pi), in: 0, cts: 0, ok: false }); }
    if (r.cts > 0) cal.push({ f: bizDay(Y, m, 15), q: `Depósito CTS de ${MESL[i]}`, e: r.cts, g: 0, co: 0, pi: 0, al: 0, in: 0, cts: r.cts, ok: false });
    const fIn = r2(r.fm + r.o + (m === 7 || m === 12 ? 0 : r.g)); if (fIn > 0) { const g = Math.min(p.gastoMes, fIn), co = Math.min(half, fIn - g), inv = m >= (p.etfMes || 13) ? Math.min(p.etf || 0, fIn - g - co) : 0, pi = take(fIn - g - co - inv);
      cal.push({ f: bizDay(Y, m, 30), q: `Fin de mes de ${MESL[i]} → separa ${m === 12 ? 'ENERO ' + (Y + 1) : MESL[m].toUpperCase()}`, e: fIn, g, co, pi, al: r2(fIn - g - co - inv - pi), in: inv, cts: 0, ok: false }); }
  });
  return cal.sort((a, b) => a.f < b.f ? -1 : 1);
}
// tu sueldo del año siguiente con los días hábiles de ese año (si te subieron, ya parte del sueldo nuevo)
function sueldoVals(sc, y, prev) { const b = sc.am != null && sc.ab > 0 ? sc.ab : sc.b;
  return MESL.map((m, i) => { const q = r2(b * sc.q / 100), r = prev?.[i] || {}; return { m: cap(m), q, fm: r2(b + sc.mv * diasHab(`${y}-${pad(i + 1)}`) - b * sc.afp / 100 - sc.seg - q), g: i === 6 || i === 11 ? r2(b * (1 + sc.bon / 100)) : 0, cts: +r.cts || 0, o: +r.o || 0 }; }); }

function newYearWizard() {
  const p = C().plan || { anio: yearNow(), gastoMes: C().tope || 685, meta: .75, ctaGastos: 'BCP Presupuesto', ctaFondo: 'PIBANK Ahorro', mesesFondo: 6, metaFondo: 0, conciertos: 0, etf: 0, etfMes: 1, ingresos: MESL.map(m => ({ m: cap(m), q: 0, fm: 0, g: 0, cts: 0, o: 0 })), cal: [] };
  const Y = (p.anio || yearNow()) + 1;
  dialog(`<div class="row sp"><h3>🎉 Armar mi ${Y}</h3><button class="ghost" data-close>✕</button></div><p class="sm sl" style="margin:0">Dodo copia tu ${Y - 1} y tú cambias lo que sea distinto. Tu historia no se toca: lo de ${Y - 1} queda guardado.</p>
  <div class="f2"><div><label for="ny-g">Tope de gasto al mes (S/) · ×12 = tu tope anual</label><input id="ny-g" inputmode="decimal" value="${p.gastoMes}"></div><div><label for="ny-m">Meta de ahorro (%)</label><input id="ny-m" inputmode="decimal" value="${Math.round((p.meta || .75) * 100)}"></div></div>
  <div class="f2"><div><label for="ny-c">Conciertos al mes (S/)</label><input id="ny-c" inputmode="decimal" value="${p.conciertos || 0}"></div><div><label for="ny-e">Inversión ETF al mes (S/)</label><input id="ny-e" inputmode="decimal" value="${p.etf || 0}"></div></div>
  <div class="f2"><div><label for="ny-f">Meta del fondo de paz mental (S/)</label><input id="ny-f" inputmode="decimal" value="${p.metaFondo || 0}"></div><div><label for="ny-em">ETF desde el mes (1–12)</label><input id="ny-em" inputmode="numeric" value="1"></div></div>
  <p class="sm" style="margin:6px 0 0"><b>Lo que te entra cada mes en ${Y}</b> <span class="xs sl">(neto, como en tu boleta)</span></p>
  <div class="scroll"><table><thead><tr><th>Mes</th><th>Quincena</th><th>Fin de mes</th><th>Grati + bono</th><th>CTS</th><th>Otros</th></tr></thead><tbody>${(p.sueldoCalc ? sueldoVals(p.sueldoCalc, Y, p.ingresos) : p.ingresos).map((r, i) => `<tr><td>${esc(cap(MESL[i]))}</td>${['q', 'fm', 'g', 'cts', 'o'].map(k => `<td><input data-ny="${i}" data-k="${k}" inputmode="decimal" value="${r[k] || 0}" style="min-width:80px;text-align:right" aria-label="${esc(MESL[i])} ${k}"></td>`).join('')}</tr>`).join('')}</tbody></table></div>
  <label class="row" style="color:var(--ink)"><input type="checkbox" id="ny-sub" checked style="width:22px;min-height:22px"> Si te suben el sueldo, el gasto se queda igual y la diferencia va al ahorro (regla de oro 7)</label>
  <p class="xs sl" style="margin:0">Se crea: plan ${Y} con su calendario de transferencias (quincena 100% ahorro; fin de mes separa el mes siguiente), presupuesto ${Y} igual al de ${Y - 1}, Mi ${Y} con tus hábitos y metas, y Aprendizaje ${Y} con los libros y cursos que te faltaron. Las fechas caen el día hábil anterior si es fin de semana (revisa los feriados).</p>
  <button class="pri" id="ny-ok">Crear mi ${Y}</button>`, d => {
    $('ny-ok').onclick = () => {
      const ing = p.ingresos.map((r, i) => { const o = { m: cap(MESL[i]) }; for (const k of ['q', 'fm', 'g', 'cts', 'o']) { const v = num(document.querySelector(`[data-ny="${i}"][data-k="${k}"]`).value); o[k] = isFinite(v) ? v : 0; } return o; });
      const np = { ...p, anio: Y, gastoMes: num($('ny-g').value) || p.gastoMes, meta: (num($('ny-m').value) || 75) / 100, conciertos: num($('ny-c').value) || 0, etf: num($('ny-e').value) || 0, metaFondo: num($('ny-f').value) || 0, etfMes: Math.min(12, Math.max(1, +$('ny-em').value || 1)), ingresos: ing };
      delete np.snap; delete np.fotos; if (p.sueldoCalc) np.sueldoCalc = { ...p.sueldoCalc, b: p.sueldoCalc.am != null && p.sueldoCalc.ab > 0 ? p.sueldoCalc.ab : p.sueldoCalc.b, am: null, ab: 0 }; const fb = BUCKETS[0], fondoHoy = bucketReal(fb, today()); np.cal = buildCal(Y, np, fondoHoy);
      if (p.ingP) { np.ingP = JSON.parse(JSON.stringify(p.ingP)); for (const k of ['q', 'fm', 'g', 'cts', 'o']) { const z = np.ingP.find(q => q.t === k && q.e0 !== 'v'); if (z) z.v = ing.map(r => r2(+r[k] || 0)); } np.calOk = {}; np.cal0 = (p.cal || []).filter(c => c.f >= `${Y - 1}-12-01` && c.f <= `${Y - 1}-12-31`).map(c => { const o = { ...c, pre: true }; delete o.key; delete o.pid; return o; }); }
      const c = C(); (c.planes ??= {})[p.anio] = p; c.plan = np; c.tope = np.gastoMes; if (np.ingP) syncPlan();
      for (const s of c.subs) if (s.t === 'Gasto') { const pr = (c.pres ??= {})[s.s] ??= { b: 0, m: {} }; for (let i = 1; i <= 12; i++) { const prev = pr.m?.[`${Y - 1}${pad(i)}`] ?? pr.b; pr.m[`${Y}${pad(i)}`] = prev; } }
      const M = MI(); (c.miArch ??= {})[Y - 1] = JSON.parse(JSON.stringify(M)); c.mi2027 = { metas: M.metas.map(m => ({ ...m, v: 0 })), hitos: [], ajustes: {}, dias: {}, habitos: [...M.habitos] };
      const A = APR(); (c.aprArch ??= {})[Y - 1] = JSON.parse(JSON.stringify(A)); c.aprendizaje = { libros: A.libros.filter(l => !/termin/i.test(l.st)), cursos: A.cursos.filter(x => !/termin/i.test(x.st)), reg: [], qmeta: { ...A.qmeta } };
      S.miM = 0; d.close(); changed(true); toast(`🎉 Tu ${Y} está listo`); S.a = 'plan'; location.hash = 'analisis';
    };
  }, true);
}
document.addEventListener('click', e => { if (e.target.closest('[data-newyear]')) newYearWizard(); });

/* ---------- RESÚMENES (historias semanales y mensuales) ---------- */
let SL = [], si = 0, stT;
function countUp(el) { const to = +el.dataset.to, t0 = performance.now(); const f = now => { const p = Math.min(1, (now - t0) / 900); el.textContent = fmt0(to * (1 - Math.pow(1 - p, 3))); if (p < 1) requestAnimationFrame(f); }; requestAnimationFrame(f); }
const big = v => `<div class="big num" data-to="${v}">${esc(fmt0(v))}</div>`;
function weekSlides(ws) {
  const w = weekInfo(ws), p = weekInfo(addDays(ws, -7)), d = diaryFor(ws), dn = ['Lun', 'Mar', 'Mié', 'Jue', 'Vie', 'Sáb', 'Dom'], mx = Math.max(1, ...w.days), top = w.cats[0], r = racha();
  const vs = p.g ? w.g - p.g : null, tip = TIPS[(weekNum(ws) + ws.length) % TIPS.length];
  return [
    `<p class="sm">Tu semana · ${esc(dshort(ws))} – ${esc(dshort(w.we))}</p><h2>Gastaste</h2>${big(w.g)}<p>${vs == null ? '' : vs > 0 ? `▲ ${esc(fmt0(vs))} más que la semana anterior` : `▼ ${esc(fmt0(-vs))} menos que la semana anterior 👏`}</p><p class="sm">Entró ${esc(fmt0(w.i))} · ${w.n} ${w.n === 1 ? 'gasto' : 'gastos'}</p>`,
    `<h2>Día a día</h2><div class="sb">${w.days.map((v, i) => `<div><i style="height:${Math.max(2, v / mx * 100)}%;animation-delay:${i * 80}ms"></i><span>${dn[i]}</span></div>`).join('')}</div><p>${w.g ? `Tu día más caro fue el <b>${dn[w.days.indexOf(Math.max(...w.days))]}</b>: ${esc(fmt0(Math.max(...w.days)))}.` : 'Una semana sin gastos. ¡Wow!'}</p>${w.big ? `<p class="sm">Tu gasto más grande: ${esc(fmt0(w.big._k.gc))} en ${esc(w.big.det || w.big._k.co)}</p>` : ''}`,
    `<h2>Donde más gastaste</h2>${top ? `<div class="big" style="font-size:40px">${esc(top[0])}</div><p>${esc(fmt0(top[1]))} · ${pct(top[1] / (w.g || 1))} de tu semana</p>${w.cats.slice(1, 4).map(([k, v]) => `<p class="sm">${esc(k)} · ${esc(fmt0(v))}</p>`).join('')}` : '<p>Nada que contar 😌</p>'}`,
    `<h2>Tu presupuesto de la semana</h2>${big(w.pres - w.gd)}<p class="sm">día a día: ${esc(fmt0(w.gd))}${w.g - w.gd > 0.5 ? ` · de tus sobres: ${esc(fmt0(w.g - w.gd))}` : ''}</p><p>${w.gd <= w.pres ? `te sobró de ${esc(fmt0(w.pres))} 🟢` : `te pasaste de ${esc(fmt0(w.pres))} 🔴`}</p><p class="sm">🐜 ${w.nh} compras hormiga = ${esc(fmt0(w.hor))}</p>${r ? `<p>🔥 Racha: ${r} días dentro de tu ritmo</p>` : ''}`,
    `<h2>¿Cómo te sentiste?</h2><div class="moods">${MOODS.map(m => `<button type="button" data-mood="${esc(m)}" data-ws="${ws}" aria-pressed="${d?.mood === m}">${esc(m)}</button>`).join('')}</div>${d?.next ? `<p class="sm">Tu meta de esa semana: «${esc(d.next)}»</p>` : ''}<p class="sm" style="margin-top:20px">💡 ${esc(tip)}</p>`
  ];
}
function monthSlides(ym) {
  const [y, mo] = ym.split('-').map(Number), L = S.D.movs.filter(m => m._k.ym === ym); let ing = 0, gas = 0, hor = 0; const cats = {}, cos = {};
  for (const m of L) { ing += m._k.ic; gas += m._k.gc; hor += m._k.hormiga; if (m._k.gc) { cats[m._k.cat] = (cats[m._k.cat] || 0) + m._k.gc; cos[m._k.co] = (cos[m._k.co] || 0) + m._k.gc; } }
  const pv = ymd(new Date(y, mo - 2, 1)).slice(0, 7); let pg = 0; for (const m of S.D.movs) if (m._k.ym === pv) pg += m._k.gc;
  const sob = ing - gas, p = ing ? sob / ing : null, meta = C().plan?.meta || .75, C3 = Object.entries(cats).sort((a, b) => b[1] - a[1]).slice(0, 4), mxc = C3[0]?.[1] || 1, co = Object.entries(cos).sort((a, b) => b[1] - a[1])[0];
  const pres = presMonth(ym), M = C().metas || [];
  return [
    `<p class="sm">Así te fue en</p><h2 style="font-size:52px">${cap(MESL[mo - 1])} ${y}</h2><p class="sm">Entró</p>${big(ing)}<p class="sm">Gastaste ${esc(fmt0(gas))} de un presupuesto de ${esc(fmt0(pres))} ${gas <= pres ? '🟢' : '🔴'}</p>`,
    `<h2>Te sobró</h2>${big(sob)}<div style="color:#fff">${ring(Math.max(0, p || 0), p >= meta ? '#4cc38a' : '#ffd84a', pct(p))}</div><p>${p >= meta ? `🎉 ¡Cumpliste tu meta del ${pct(meta)}!` : p > 0 ? `Ahorraste, pero tu meta es ${pct(meta)}.` : 'Este mes gastaste más de lo que entró.'}</p>`,
    `<h2>En qué se fue</h2>${C3.map(([k, v], i) => `<div><div class="row sp"><b>${esc(k)}</b><span>${esc(fmt0(v))}</span></div><div style="height:10px;background:rgba(255,255,255,.15);border-radius:5px;overflow:hidden;margin-top:4px"><i style="display:block;height:100%;width:${v / mxc * 100}%;background:${COLS[i]};animation:grow 1s ease both"></i></div></div>`).join('')}<p class="sm">🐜 Gasto hormiga: ${esc(fmt0(hor))}</p>`,
    `<h2>Tu lugar favorito</h2>${co ? `<div class="big" style="font-size:40px">${esc(co[0])}</div><p>${esc(fmt0(co[1]))} en el mes</p>` : '<p>—</p>'}<p>${pg ? (gas < pg ? `▼ Gastaste ${esc(fmt0(pg - gas))} menos que el mes anterior 👏` : `▲ Gastaste ${esc(fmt0(gas - pg))} más que el mes anterior`) : ''}</p>`,
    `<h2>¿A dónde va lo que sobró?</h2>${M.slice(0, 4).map(g => { const s = metaSaldo(g), q = g.obj ? s / g.obj : 0; return `<div class="row" style="gap:10px;align-items:center"><span style="font-size:24px">${esc(g.e || '🎯')}</span><span style="flex:1"><b>${esc(g.n)}</b><br><span class="sm">${esc(fmt0(s))}${g.obj ? ' de ' + esc(fmt0(g.obj)) : ''}</span></span><b>${g.obj ? pct(q) : ''}</b></div>`; }).join('')}<button class="pri" data-go="metas" style="background:var(--y);color:#101418;border:0;margin-top:10px">Apartar en mis metas</button>`
  ];
}
function openStory(key) { const [t, v] = key.split(':'); SL = t === 'f' ? fotoSlides(v) : t === 'w' ? weekSlides(v) : monthSlides(v); si = 0; $('story').style.display = 'flex'; document.body.style.overflow = 'hidden'; drawStory(); }
let stRem = 7000, stStart = 0, stPaused = false, stHold = 0, stHeld = false;
function drawStory() {
  clearTimeout(stT); const st = $('story'); stPaused = false; stRem = 7000;
  st.innerHTML = `<div class="prog">${SL.map((_, i) => `<i><b style="width:${i < si ? 100 : 0}%"></b></i>`).join('')}</div><button class="x" aria-label="Cerrar">✕</button><button class="pz" aria-label="Pausar" aria-pressed="false">⏸</button><span class="pzl" hidden>⏸ Pausado · toca ▶ para seguir</span><button class="tap" style="left:0" data-sv="-1" aria-label="Anterior"></button><button class="tap" style="right:0" data-sv="1" aria-label="Siguiente"></button><div class="slide">${SL[si]}</div>`;
  st.querySelectorAll('[data-to]').forEach(countUp); hydratePh(st); st.dataset.bg = st.querySelector('[data-sbg]')?.dataset.sbg || '';
  st.querySelectorAll('[data-type]').forEach(el => { const t = el.dataset.type; let k = 0; el.textContent = ''; const tick = () => { if (!el.isConnected) return; el.textContent = t.slice(0, ++k); if (k < t.length) setTimeout(tick, 38); }; setTimeout(tick, 650); });
  stRun();
}
function stBar() { return $('story').querySelectorAll('.prog b')[si]; }
function stRun() { const bar = stBar(); stStart = Date.now(); requestAnimationFrame(() => { bar.style.transition = `width ${stRem}ms linear`; bar.style.width = '100%'; }); clearTimeout(stT); stT = setTimeout(() => stNext(1), stRem); }
function stPause(on) {
  if (on === stPaused) return; stPaused = on; const st = $('story'), bar = stBar(), pz = st.querySelector('.pz'), l = st.querySelector('.pzl');
  if (on) { clearTimeout(stT); stRem = Math.max(300, stRem - (Date.now() - stStart)); const w = getComputedStyle(bar).width; bar.style.transition = 'none'; bar.style.width = w; }
  else stRun();
  if (pz) { pz.textContent = on ? '▶' : '⏸'; pz.setAttribute('aria-pressed', on); pz.setAttribute('aria-label', on ? 'Seguir' : 'Pausar'); } if (l) l.hidden = !on;
}
// mantener presionado = pausa (como Instagram); soltar = sigue
$('story').addEventListener('pointerdown', e => { if (e.target.closest('.x,.pz')) return; stHeld = false; clearTimeout(stHold); stHold = setTimeout(() => { stHeld = true; stPause(true); }, 220); });
['pointerup', 'pointercancel', 'pointerleave'].forEach(ev => $('story').addEventListener(ev, () => { clearTimeout(stHold); if (stHeld && !$('story').querySelector('.pz[aria-pressed=true].fijo')) stPause(false); }));
function stNext(d) { si += d; if (si < 0) si = 0; if (si >= SL.length) return stClose(); drawStory(); }
function stClose() { clearTimeout(stT); $('story').dataset.bg = ''; $('story').style.display = 'none'; document.body.style.overflow = ''; render(); }
$('story').addEventListener('click', e => { if (e.target.closest('.x')) return stClose(); const pz = e.target.closest('.pz'); if (pz) { const on = !stPaused; stPause(on); pz.classList.toggle('fijo', on); return; } if (stHeld) { stHeld = false; return; } const t = e.target.closest('[data-sv]'); if (t) { if (stPaused) { stPaused = false; } stNext(+t.dataset.sv); } if (e.target.closest('[data-go]')) stClose(); if (e.target.closest('[data-mood]')) clearTimeout(stT); });
addEventListener('keydown', e => { if ($('story').style.display !== 'flex') return; if (e.key === 'ArrowRight') stNext(1); if (e.key === 'ArrowLeft') stNext(-1); if (e.key === 'Escape') stClose(); });
document.addEventListener('click', e => { const s = e.target.closest('#v-hoy [data-story]'); if (s) openStory(s.dataset.story); });

/* ---------- MÁS ---------- */
function renderMas() {
  const c = C(), lb = S.D.meta?.lastBackup;
  $('x-body').innerHTML = `<div class="row sp" style="margin-bottom:14px"><h2>Más</h2><span class="xs sl">Dodo v23 · 2 ene 2027</span></div><div class="menu">
  <div class="card"><h3>☁ Respaldo</h3><p class="sm sl" style="margin:0">${lb ? 'Último: ' + esc(new Date(lb).toLocaleString('es-PE')) : 'Aún no respaldas.'} Se guarda un archivo cifrado con tu PIN. En el menú elige la app <b>OneDrive</b> → E.C.</p><button class="pri" id="x-bk">Respaldar ahora</button><button id="x-rs">Restaurar desde un respaldo</button><button class="ghost" id="x-patch">Cargar un complemento</button></div>
  <div class="card"><h3>📅 Calendario, fijos y cuotas</h3><p class="sm sl" style="margin:0">Manda a tu Calendario del iPhone las fechas importantes (pago de tarjetas, respaldo semanal, fijos, fotos, cierre del año y tu Agenda) para que tu iPhone te avise aunque no abras Dodo.${C().icsF ? ' Último envío: ' + esc(dshort(C().icsF)) + '. Si lo vuelves a enviar, borra antes el calendario anterior para no duplicar.' : ''}</p><button class="pri" data-ics>📅 Pasar fechas a mi Calendario</button><button data-fijosed>📌 Mis fijos del mes</button><button data-cuonew>🧾 Nueva compra en cuotas</button></div>
  <div class="card"><h3>📊 Excel</h3><p class="sm sl" style="margin:0">Descarga un Excel con el formato de tu Finanzas_Personales: Panel, Movimientos (mismas columnas), Gastos del mes, Resumen por año, Categorías, Comercios, Cuentas, Me deben, Diario, Presupuesto, Reglas y Config, con sus colores.</p><button class="pri" id="x-xl">Descargar Excel</button><button id="x-paste">Pegar filas desde Excel o del banco</button></div>
  <div class="card"><h3>🎉 Año nuevo</h3><p class="sm sl" style="margin:0">Cada diciembre: arma tu plan, presupuesto, Mi y Aprendizaje del año siguiente. Tu historia no se toca.</p>${(C().plan?.anio || 0) > yearNow() || ((C().plan?.anio || 0) === yearNow() && new Date().getMonth() < 11) ? `<button class="pri" disabled>Armar mi ${(C().plan?.anio || yearNow()) + 1}</button><p class="xs sl" style="margin:0">Se activa el 1 de diciembre de ${C().plan?.anio || yearNow()}.</p>` : `<button class="pri" data-newyear>Armar mi ${(C().plan?.anio || yearNow()) + 1}</button>`}</div>
  <div class="card"><h3>🔒 Seguridad</h3><p class="sm sl" style="margin:0">Tus datos viven solo en este iPhone, cifrados. Dodo se bloquea sola tras 5 minutos fuera.</p>${S.bio ? '<p class="sm" style="margin:0">🙂 Face ID activado</p><button id="x-biooff">Desactivar Face ID</button>' : '<button class="pri" id="x-bio">🙂 Activar Face ID</button>'}<button id="x-pin">Cambiar PIN</button><button id="x-lock">Bloquear ahora</button><button class="del" id="x-wipe">Borrar todo de este iPhone</button></div>
  <div class="card"><h3>📋 Reglas de clasificación <span class="sl sm">(${c.reglas.length})</span></h3><p class="sm sl" style="margin:0">Si la descripción CONTIENE la palabra clave, se asigna ese comercio y subcategoría. Gana la primera de arriba hacia abajo.</p><input id="x-rq" type="search" placeholder="Buscar regla"><div id="x-rules" class="lst" style="max-height:360px;overflow:auto"></div><button id="x-radd">Nueva regla</button></div>
  <div class="card"><h3>🏦 Cuentas</h3><p class="xs sl" style="margin:0">Si cierras una cuenta o tarjeta, toca <b>Cerrar</b>: deja de salir para anotar, pero su historia se queda.</p><div class="lst">${c.cuentas.map((x, i) => { const tc = x.t === 'Tarjeta de crédito', cfg = tc && (c.tarjetas || []).find(t => t.c === x.n), usada = S.D.movs.some(m => m.c === x.n);
    return `<div class="r" style="${x.off ? 'opacity:.55' : ''}"><span>${esc(x.n)}${x.off ? ' <span class="xs">· cerrada</span>' : ''}<br><span class="xs sl">${esc(x.t)}${tc ? (cfg?.cierre ? ` · cierra el ${cfg.cierre}, pagas el ${cfg.pago}` : ' · <span class="neg">falta su ciclo</span>') : ''}</span></span><span class="row" style="gap:4px;flex-wrap:nowrap">${tc && !x.off ? `<button class="ghost" data-tcfg="${i}" style="min-height:36px;padding:2px 10px">⚙ Ciclo</button>` : ''}${usada ? `<button class="ghost" data-coff="${i}" style="min-height:36px;padding:2px 10px">${x.off ? 'Reabrir' : 'Cerrar'}</button>` : `<button class="ghost" data-cdel="${i}" style="min-height:36px;padding:2px 10px">Quitar</button>`}</span></div>`; }).join('')}</div><div class="f2"><input id="x-cn" placeholder="Nueva cuenta" aria-label="Nombre de la cuenta"><select id="x-ct" aria-label="Tipo de cuenta">${['Cuenta', 'Tarjeta de crédito', 'Reserva pago tarjeta'].map(t => opt(t)).join('')}</select></div><button id="x-cadd">Añadir cuenta</button>
  ${usdCard()}</div>
  <div class="card"><h3>🏷️ Subcategorías</h3><p class="sm sl" style="margin:0">El presupuesto de cada mes se cambia en Análisis → 🛒 Gastos del mes (✎) o en Mi plan → 🎯 Presupuesto. <b>🧺 Sobre</b> = lo que no gastas se guarda para después · <b>📅 Del mes</b> = se reinicia cada mes (día a día). Toca <b>🐜 Hormiga</b> para decidir si los gastos chicos (≤ S/ ${esc(String(c.hormiga || 30))}) de esa subcategoría cuentan como hormiga.</p><div class="lst" style="max-height:320px;overflow:auto">${c.subs.map((s, i) => `<div class="r"><span>${esc(s.s)}<br><span class="xs sl">${esc(s.c)} · ${esc(s.t)} · ${esc(s.na)}${grupo(s.s) ? ' · ' + esc(grupo(s.s)) : ''}</span></span><span class="row" style="gap:4px;flex-wrap:wrap;justify-content:flex-end">${s.t === 'Gasto' && hasPres(s.s) ? `<button type="button" class="ghost" data-sm="${i}" aria-pressed="${isSobre(s.s)}" title="¿Lo que no gastas se guarda?" style="min-height:36px;padding:2px 10px;font-size:13px">${isSobre(s.s) ? '🧺 Sobre' : '📅 Del mes'}</button>` : ''}<button type="button" class="ghost" data-sh="${i}" aria-pressed="${!!s.h}" title="¿Cuenta como gasto hormiga?" style="min-height:36px;padding:2px 10px;font-size:13px">${s.h ? '🐜 Hormiga' : '— No hormiga'}</button></span></div>`).join('')}</div>
  <details><summary class="sm" style="cursor:pointer;font-weight:700">Nueva subcategoría</summary><div class="grid" style="margin-top:8px"><input id="x-sn" placeholder="Nombre"><div class="f2"><select id="x-sc" aria-label="Categoría">${[...new Set(c.subs.map(s => s.c))].map(x => opt(x)).join('')}</select><select id="x-st" aria-label="Tipo">${['Gasto', 'Ingreso', 'Excluir', 'Préstamo'].map(x => opt(x)).join('')}</select></div><div class="f2"><select id="x-sna" aria-label="Naturaleza">${['Necesidad', 'Deseo', 'Sin definir'].map(x => opt(x)).join('')}</select><select id="x-sg" aria-label="Grupo">${['Fijos', 'Variables', 'Gustos'].map(x => opt(x)).join('')}</select></div><label class="row" style="color:var(--ink)"><input type="checkbox" id="x-sh" style="width:22px;min-height:22px"> Puede ser hormiga</label><button id="x-sadd">Añadir subcategoría</button></div></details></div>
  <div class="card"><h3>🤝 Personas y deudas</h3><p class="sm sl" style="margin:0">«Te debía sin detalle» = lo que te debe de compras que no marcaste con @.</p>${(c.personas || []).map((p, i) => `<div class="f2"><span class="sm">${esc(p.n)}</span><input data-per="${i}" inputmode="decimal" value="${p.sd || 0}" aria-label="Sin detalle ${esc(p.n)}"></div>`).join('')}<div class="f2"><input id="x-pn" placeholder="Nueva persona" aria-label="Nombre de la persona"><button id="x-padd">Añadir</button></div>
  <h3 style="margin-top:8px">Lo que debes tú</h3>${(c.deudas || []).map((d, i) => `<div class="f2"><input data-dn="${i}" value="${esc(d.n)}" aria-label="Deuda"><input data-dm="${i}" inputmode="decimal" value="${d.m}" aria-label="Monto"></div>`).join('')}<button class="ghost" id="x-dadd">Añadir deuda</button><button class="pri" id="x-psave">Guardar</button></div>
  <div class="card"><h3>⚙️ Parámetros</h3><div class="f2"><div><label for="x-hor">Umbral hormiga (S/)</label><input id="x-hor" inputmode="decimal" value="${c.hormiga || 30}"></div><div><label for="x-aa">Ahorro anterior al 1-ene-${c.ahorroAnteriorYear || 2026} (S/)</label><input id="x-aa" inputmode="decimal" value="${c.ahorroAnterior || 0}"></div><div><label for="x-sd">Sobres: empiezan a juntar desde</label><input id="x-sd" type="month" value="${esc(sobDesde())}"></div></div><button class="pri" id="x-parsave">Guardar</button></div>
  </div><p class="xs sl" style="margin-top:18px">Dodo v2 · ${S.D.movs.length.toLocaleString('es-PE')} movimientos · ${c.reglas.length} reglas · ${c.cuentas.length} cuentas</p>`;
  drawRules();
}
function drawRules() { const q = ($('x-rq')?.value || '').toLowerCase(), R = C().reglas; $('x-rules').innerHTML = R.map((r, i) => [r, i]).filter(([r]) => !q || (r.k + ' ' + r.co + ' ' + r.s).toLowerCase().includes(q)).slice(0, 120).map(([r, i]) => `<div class="r" data-ri="${i}" style="cursor:pointer"><span><b>#${i + 1} «${esc(r.k)}»</b><br><span class="xs sl">→ ${esc(r.co)} · ${esc(r.s)}${r.cf ? ' · confirmar' : ''}</span></span><span class="xs sl">editar</span></div>`).join(''); }
function editRule(i) {
  const R = C().reglas, r = i == null ? { k: '', co: '', s: C().subs[0]?.s || '', cf: false } : R[i];
  dialog(`<h3>${i == null ? 'Nueva regla' : 'Regla #' + (i + 1)}</h3><div><label for="r-k">Si la descripción contiene…</label><input id="r-k" value="${esc(r.k)}"></div><div><label for="r-co">Comercio</label><input id="r-co" value="${esc(r.co)}"></div><div><label for="r-s">Subcategoría</label><select id="r-s">${subsList().map(s => opt(s, s, s === r.s)).join('')}</select></div><label class="row" style="color:var(--ink)"><input type="checkbox" id="r-cf" ${r.cf ? 'checked' : ''} style="width:22px;min-height:22px"> Pedirme confirmar</label>${i != null ? `<div class="f2"><button id="r-up">Subir ↑</button><button id="r-dn">Bajar ↓</button></div>` : ''}<div class="row"><button class="pri" id="r-ok" style="flex:1">Guardar</button>${i != null ? '<button class="del" id="r-del">Borrar</button>' : ''}<button data-close>Cancelar</button></div>`, d => {
    $('r-ok').onclick = () => { const n = { k: $('r-k').value, co: $('r-co').value.trim() || $('r-k').value.trim(), s: $('r-s').value, cf: $('r-cf').checked }; if (!n.k.trim()) return toast('Escribe la palabra clave'); if (i == null) R.unshift(n); else R[i] = n; d.close(); changed(true); toast('Regla guardada · reclasifiqué tus movimientos'); };
    if (i != null) { $('r-del').onclick = () => { R.splice(i, 1); d.close(); changed(true); toast('Regla borrada'); }; $('r-up').onclick = () => { if (i > 0) { [R[i - 1], R[i]] = [R[i], R[i - 1]]; d.close(); changed(true); } }; $('r-dn').onclick = () => { if (i < R.length - 1) { [R[i + 1], R[i]] = [R[i], R[i + 1]]; d.close(); changed(true); } }; }
  });
}
$('x-body').addEventListener('input', e => { if (e.target.id === 'x-rq') drawRules(); });
$('x-body').addEventListener('click', async e => {
  const sm = e.target.closest('[data-sm]'); if (sm) { const sb = C().subs[+sm.dataset.sm]; if (sb) { const v = !isSobre(sb.s); (C().sobres ??= {})[sb.s] = v; changed(false); toast(v ? `🧺 ${sb.s}: lo que no gastes se guarda` : `📅 ${sb.s}: se reinicia cada mes`); } return; }
  const sh = e.target.closest('[data-sh]'); if (sh) { const sb = C().subs[+sh.dataset.sh]; if (sb) { sb.h = !sb.h; changed(true); toast(sb.h ? `🐜 ${sb.s} cuenta como hormiga` : `${sb.s} ya no cuenta como hormiga`); } return; }
  const t = e.target, id = t.id, c = C();
  const ri = t.closest('[data-ri]'); if (ri) return editRule(+ri.dataset.ri);
  if (id === 'x-radd') return editRule(null);
  if (id === 'x-bk') return backup();
  if (id === 'x-rs') return pickFile(blob => ask('¿Reemplazar tus datos con ese respaldo?', 'Lo que tienes ahora en este iPhone se cambia por lo del respaldo.', 'Sí, restaurar', () => restoreFlow(blob)));
  if (id === 'x-patch') return pickFile(blob => restoreFlow(blob, true));
  if (id === 'x-xl') return exportFP();
  if (id === 'x-paste') return pasteDialog();
  if (id === 'x-bio') return enableBio();
  if (id === 'x-biooff') { S.bio = null; await persist(); renderMas(); return toast('Face ID desactivado'); }
  if (t.dataset.coff != null) { const x = c.cuentas[+t.dataset.coff], bal = S.bal.bal.get(x.n) || 0;
    if (x.off) { delete x.off; changed(true); return toast(`${x.n} reabierta`); }
    if (Math.abs(bal) > 0.004) return toast(`Antes de cerrarla, déjala en S/ 0 (hoy tiene ${fmt(bal)}): pasa la plata a otra cuenta o paga la deuda`);
    return ask(`¿Cerrar ${x.n}?`, 'Ya no saldrá para anotar ni en tus fijos. Sus movimientos y su historia se quedan. Puedes reabrirla cuando quieras.', 'Sí, cerrar', () => { x.off = true; changed(true); toast('Cerrada'); }); }
  if (t.dataset.tcfg != null) return tarjetaCfg(c.cuentas[+t.dataset.tcfg].n);
  if (t.dataset.cdel != null) { const i = +t.dataset.cdel, x = c.cuentas[i]; if (S.D.movs.some(m => m.c === x.n)) return toast('Esa cuenta tiene movimientos: no se puede quitar'); c.cuentas.splice(i, 1); return changed(true); }
  if (id === 'x-cadd') { const n = $('x-cn').value.trim(); if (!n) return toast('Escribe el nombre'); if (c.cuentas.some(x => x.n === n)) return toast('Ya tienes una cuenta con ese nombre'); const tp = $('x-ct').value; c.cuentas.push({ n, t: tp }); changed(true); if (tp === 'Tarjeta de crédito') setTimeout(() => tarjetaCfg(n), 300); return; }
  if (id === 'x-usave') { document.querySelectorAll('[data-usd]').forEach(i => { const v = num(i.value), u = c.usd[+i.dataset.usd]; if (isFinite(v) && v !== u.s) { u.s = v; u.f = today(); } }); save(); return toast('Guardado'); }
  if (id === 'x-sadd') { const n = $('x-sn').value.trim(); if (!n || c.subs.some(s => s.s === n)) return; c.subs.push({ s: n, c: $('x-sc').value, t: $('x-st').value, na: $('x-sna').value, h: $('x-sh').checked, p: 0 }); (c.grupos ??= {})[n] = $('x-sg').value; return changed(true); }
  if (id === 'x-padd') { const n = $('x-pn').value.trim().replace(/^@/, ''); if (!n) return; (c.personas ??= []).push({ n, sd: 0 }); save(); return renderMas(); }
  if (id === 'x-dadd') { (c.deudas ??= []).push({ n: 'Nueva deuda', m: 0 }); return renderMas(); }
  if (id === 'x-psave') { document.querySelectorAll('[data-per]').forEach(i => c.personas[+i.dataset.per].sd = num(i.value) || 0); document.querySelectorAll('[data-dn]').forEach(i => c.deudas[+i.dataset.dn].n = i.value.trim()); document.querySelectorAll('[data-dm]').forEach(i => c.deudas[+i.dataset.dm].m = num(i.value) || 0); c.deudas = c.deudas.filter(d => d.n && d.m); save(); renderMas(); return toast('Guardado'); }
  if (id === 'x-parsave') { c.hormiga = num($('x-hor').value) || 30; c.ahorroAnterior = num($('x-aa').value) || 0; if (/^\d{4}-\d{2}$/.test($('x-sd').value)) c.sobresDesde = $('x-sd').value; return changed(true); }
  if (id === 'x-lock') return lock();
  if (id === 'x-pin') return changePin();
  if (id === 'x-wipe') return ask('¿Borrar todo de este iPhone?', 'Se borran tus movimientos, reglas, ajustes y fotos de Mi día de este iPhone. Tus respaldos en OneDrive no se tocan.', 'Sí, borrar todo', async () => { await kvDel('vault'); await kvDelPre('ph:'); await kvDelPre('th:'); lock(); });
});
function changePin() {
  dialog(`<h3>Cambiar PIN</h3>${pinInput('cp1', 'PIN nuevo (6 números)')}${pinInput('cp2', 'Repítelo')}<div class="row"><button class="pri" id="cp-ok">Cambiar</button><button data-close>Cancelar</button></div><p class="xs sl">Tus respaldos anteriores siguen abriendo con el PIN de cuando se hicieron.</p>`, d => {
    $('cp-ok').onclick = async () => { const a = $('cp1').value; if (!/^\d{6}$/.test(a) || a !== $('cp2').value) return toast('Revisa el PIN'); S.pinWrap = await wrapPin(S.dek, a); await persist(); d.close(); toast('PIN cambiado'); };
  });
}
async function shareFile(file, okMsg, onDone) {
  const fs = Array.isArray(file) ? file : [file], tam = fs.reduce((t, f) => t + f.size, 0), nom = fs.length > 1 ? `${fs.length} archivos` : fs[0].name;
  // iPhone solo deja abrir «Compartir» justo después de un toque. Si preparar el archivo tomó tiempo, ese permiso ya venció
  // (y sale «Cancelado»): entonces pedimos un toque más.
  if (navigator.userActivation && !navigator.userActivation.isActive) return dialog(`<h3>✅ Listo</h3><p class="sm">${fs.length > 1 ? `Tus <b>${nom}</b> están preparados` : `Tu archivo <b>${esc(nom)}</b> está preparado`}${tam > 1e6 ? ` (${(tam / 1e6).toFixed(0)} MB)` : ''}. Tócalo para guardar${fs.length > 1 ? 'los' : 'lo'}.</p><button class="pri" id="sf-go" style="width:100%">📤 Guardar archivo</button><button data-close style="margin-top:6px;width:100%">Cancelar</button>`, d => { $('sf-go').onclick = () => { d.close(); shareFile2(file, okMsg, onDone); }; });
  return shareFile2(file, okMsg, onDone);
}
async function shareFile2(file, okMsg, onDone) {
  const fs = Array.isArray(file) ? file : [file];
  try { if (navigator.canShare && navigator.canShare({ files: fs })) { await navigator.share({ files: fs }); /* sin título: si no, el iPhone guarda además un archivo «texto» */ onDone?.(); return toast(okMsg); } } catch (e) { if (e.name === 'AbortError') return toast('Cancelado'); }
  try { for (const f of fs) { const url = URL.createObjectURL(f), a = document.createElement('a'); a.href = url; a.download = f.name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 8000); if (fs.length > 1) await new Promise(r => setTimeout(r, 600)); } onDone?.(); toast(okMsg); } catch { toast('Este navegador no deja guardar archivos. Abre Dodo desde su ícono.'); }
}
async function backup() {
  const blob = await sealData({ ...S.D, movs: S.D.movs.map(strip) });
  await shareFile(new File([JSON.stringify(blob)], 'Dodo_respaldo_' + today() + '_' + new Date().toTimeString().slice(0, 5).replace(':', 'h') + '.json', { type: 'application/json' }), 'Respaldo listo ✓', () => { S.D.meta.lastBackup = new Date().toISOString(); save(); render(); });
}
function loadScript(src) { return new Promise((ok, ko) => { const s = document.createElement('script'); s.src = src; s.onload = ok; s.onerror = ko; document.head.appendChild(s); }); }
async function loadExcelJS() { if (window.ExcelJS) return; try { await loadScript('https://cdn.jsdelivr.net/npm/exceljs@4.4.0/dist/exceljs.min.js'); } catch { await loadScript('https://cdnjs.cloudflare.com/ajax/libs/exceljs/4.4.0/exceljs.min.js'); } }
async function exportFP() {
  toast('Preparando tu Excel…');
  try { await loadExcelJS(); } catch { return toast('Necesitas internet la primera vez para preparar el Excel'); }
  const wb = new ExcelJS.Workbook(); wb.creator = 'Dodo';
  const F = { name: 'Aptos', size: 11 }, IND = 'FF1E1B4B', HDR = 'FF4F46E5', YEL = 'FFFEF9C3', BLU = 'FF1D4ED8', NUM = '#,##0.00', DT = 'dd/mm/yyyy';
  const fill = c => ({ type: 'pattern', pattern: 'solid', fgColor: { argb: c } });
  const sheet = (name, title, sub, widths) => { const ws = wb.addWorksheet(name, { views: [{ showGridLines: false }] }); ws.columns = widths.map(w => ({ width: w })); const n = widths.length;
    ws.mergeCells(1, 1, 1, n); const t = ws.getCell(1, 1); t.value = title; t.font = { ...F, size: 18, bold: true, color: { argb: 'FFFFFFFF' } }; t.fill = fill(IND); ws.getRow(1).height = 34; t.alignment = { vertical: 'middle', indent: 1 };
    ws.mergeCells(2, 1, 2, n); const s = ws.getCell(2, 1); s.value = sub; s.font = { ...F, size: 10, color: { argb: 'FFFFFFFF' } }; s.fill = fill(IND); s.alignment = { indent: 1 }; return ws; };
  const head = (ws, r, labels) => { const row = ws.getRow(r); labels.forEach((l, i) => { const c = row.getCell(i + 1); c.value = l; c.font = { ...F, bold: true, color: { argb: 'FFFFFFFF' } }; c.fill = fill(HDR); c.alignment = { wrapText: true, vertical: 'middle' }; }); row.height = 30; };
  const put = (ws, r, vals, fmts = []) => { const row = ws.getRow(r); vals.forEach((v, i) => { const c = row.getCell(i + 1); c.value = v; c.font = F; if (fmts[i]) c.numFmt = fmts[i]; else if (typeof v === 'number') c.numFmt = NUM; else if (v instanceof Date) c.numFmt = DT; }); return row; };
  const D = d => { const x = pd(d); return new Date(Date.UTC(x.getFullYear(), x.getMonth(), x.getDate())); };
  const y = yearNow(), asc = S.D.movs.slice().reverse(), up = `Exportado desde Dodo el ${new Date().toLocaleString('es-PE')} · valores (sin fórmulas)`;
  // Panel
  { const ws = sheet('Panel', `✨ Mis Finanzas · Todo ${y}`, up, [26, 18, 4, 26, 18]); const st = (() => { const sv = [S.ay, S.am]; S.ay = y; S.am = 0; const r = perStats(); [S.ay, S.am] = sv; return r; })();
    const disp = sumBy(['Cuenta', 'Reserva pago tarjeta', 'Tarjeta de crédito']), deb = deudas(), td = teDeben();
    const K = [['INGRESOS', st.ing], ['GASTOS', st.gas], [`AHORRO ${y}`, st.ah], ['AHORRO ANTERIOR', anteriorAt(y, 0)], ['LO TUYO HOY', disp - deb], ['LO QUE DEBES HOY', deb], ['DISPONIBLE', disp], ['TE DEBEN', td], ['TENDRÍAS SIN DEUDAS', disp - deb + td], ['GASTO HORMIGA', st.hor]];
    K.forEach(([l, v], i) => { const r = 4 + Math.floor(i / 2) * 2, c = (i % 2) * 3 + 1; const a = ws.getCell(r, c), b = ws.getCell(r, c + 1); a.value = l; a.font = { ...F, bold: true, color: { argb: 'FFFFFFFF' } }; a.fill = fill(HDR); b.value = v; b.numFmt = NUM; b.font = { ...F, bold: true, size: 14 }; });
    let r = 15; head(ws, r, ['Mes', 'Entró', '', 'Gastaste', 'Te quedó']); monthAgg(y).forEach((a, i) => put(ws, ++r, [cap(MESL[i]), a.ing, null, a.gas, a.ing - a.gas])); }
  // Movimientos (mismas columnas que tu hoja)
  { const ws = sheet('Movimientos', '🧾 Movimientos · aquí escribes o pegas cada movimiento', 'Pega en B–H (Fecha, Cuenta, Descripción, Cargo, Abono, Subcategoría manual, Detalle). AZUL = lo escribes tú · NEGRO = automático.', [7, 11, 20, 34, 12, 12, 24, 30, 12, 9, 8, 24, 26, 20, 10, 12, 12, 12, 12, 14, 18]);
    head(ws, 5, ['Semana', 'Fecha', 'Cuenta', 'Descripción (tal como la da el banco)', 'Cargo / Gasto', 'Abono / Ingreso', 'Subcategoría manual (opcional)', 'Detalle: ¿en qué fue? (opcional)', 'Monto neto', 'Mes', 'Regla #', 'Comercio estandarizado', 'Subcategoría', 'Categoría', 'Tipo', 'Naturaleza', 'Gasto contado', 'Ingreso contado', 'De los cuales hormiga', 'Alerta', 'Medio de pago (auto)']);
    let r = 5; for (const m of asc) { const k = m._k; const row = put(ws, ++r, [weekNum(monday(m.f)), D(m.f), m.c, m.d, m.cg || null, m.ab || null, m.sm || null, m.det || null, k.neto, +ymKey(k.ym), k.rule || null, k.co, k.sub, k.cat, k.tipo, k.nat, k.gc, k.ic, k.hormiga, k.alerta || null, k.medio || null], ['0', DT, null, null, NUM, NUM, null, null, NUM, '0', '0']);
      for (let i = 2; i <= 8; i++) { const c = row.getCell(i); c.fill = fill(YEL); c.font = { ...F, color: { argb: BLU } }; } if (k.alerta) row.getCell(20).fill = fill('FFFDE68A'); }
    ws.views = [{ state: 'frozen', ySplit: 5, showGridLines: false }]; ws.autoFilter = { from: { row: 5, column: 1 }, to: { row: 5, column: 21 } }; }
  // Gastos del mes
  { const ym = today().slice(0, 7), ws = sheet('Gastos del mes', `📊 Gastos del mes · ${cap(MESL[+ym.slice(5) - 1])} ${ym.slice(0, 4)}`, up, [28, 16, 16, 18, 12]); head(ws, 4, ['Categoría', 'Gastado (S/)', 'Presupuesto (S/)', 'Te sobra (+) / te pasaste (−)', 'Semáforo']); let r = 4;
    for (const c of presCats(ym)) put(ws, ++r, [c.c, c.g, c.p, c.p - c.g, c.p ? (c.g <= c.p ? '🟢' : '🔴') : '⚪']);
    r += 2; head(ws, r, ['Subcategoría', 'Gastado (S/)', 'Presupuesto (S/)', 'Grupo', 'Categoría']); for (const c of presCats(ym)) for (const s of c.subs) if (s.g || s.p) put(ws, ++r, [s.s, s.g, s.p, s.grp, c.c]); }
  // Resumen por año
  for (const yy of years()) { const ws = sheet(`Resumen ${yy}`, `💰 Mi ${yy} en una página`, up, [30, 16, 16, 16, 12]); const A = monthAgg(yy); head(ws, 4, ['Mes', 'Entró', 'Gastaste', 'Te quedó', '% ahorrado']); let r = 4, ti = 0, tg = 0;
    A.forEach((a, i) => { ti += a.ing; tg += a.gas; put(ws, ++r, [cap(MESL[i]), a.ing, a.gas, a.ing - a.gas, a.ing ? (a.ing - a.gas) / a.ing : null], [null, NUM, NUM, NUM, '0%']); }); const tr = put(ws, ++r, ['Todo el año', ti, tg, ti - tg, ti ? (ti - tg) / ti : null], [null, NUM, NUM, NUM, '0%']); tr.font = { ...F, bold: true };
    r += 2; head(ws, r, ['Subcategoría de ingreso', 'S/']); const inc = {}; for (const m of S.D.movs) if (m._k.y === yy && m._k.ic) inc[m._k.sub] = (inc[m._k.sub] || 0) + m._k.ic; for (const [k, v] of Object.entries(inc).sort((a, b) => b[1] - a[1])) put(ws, ++r, [k, v]); }
  // Categorías (categoría × mes, año actual)
  { const ws = sheet('Categorías', `🏷️ Categorías · ${y}`, up, [30, ...MES.map(() => 11), 13]); head(ws, 4, ['Categoría / subcategoría', ...MES, 'Total']); const T = {};
    for (const m of S.D.movs) if (m._k.y === y && m._k.gc) { const k = m._k.cat + '||' + m._k.sub; (T[k] ??= Array(12).fill(0))[+m.f.slice(5, 7) - 1] += m._k.gc; }
    let r = 4; let lastC = ''; for (const k of Object.keys(T).sort()) { const [c, s] = k.split('||'); if (c !== lastC) { lastC = c; const row = put(ws, ++r, [c]); row.font = { ...F, bold: true }; } put(ws, ++r, ['   ' + s, ...T[k], T[k].reduce((a, b) => a + b, 0)]); } }
  // Comercios
  { const ws = sheet('Comercios', `🏪 Comercios · ${y}`, up, [34, 26, 10, 14, 14]); head(ws, 4, ['Comercio', 'Subcategoría', 'Veces', 'Total (S/)', 'Promedio (S/)']); const c = {}; for (const m of S.D.movs) if (m._k.y === y && m._k.gc) { const o = c[m._k.co] ??= { v: 0, n: 0, s: m._k.sub }; o.v += m._k.gc; o.n++; } let r = 4; for (const [k, o] of Object.entries(c).sort((a, b) => b[1].v - a[1].v)) put(ws, ++r, [k, o.s, o.n, o.v, o.v / o.n], [null, null, '0']); }
  // Cuentas
  { const ws = sheet('Cuentas', `🗺️ Mis cuentas en ${y} · saldo de cada mes`, up, [24, 20, ...MES.map(() => 10), 13]); head(ws, 4, ['Cuenta', 'Tipo', ...MES, 'Saldo hoy']); const cl = Array.from({ length: 12 }, (_, i) => { const end = ymd(new Date(y, i + 1, 0)); return end <= today() || i === new Date().getMonth() ? E.balances(S.P, S.D.movs, end > today() ? today() : end).bal : null; });
    let r = 4; for (const c of C().cuentas) put(ws, ++r, [c.n, c.t, ...cl.map(b => b ? (b.get(c.n) || 0) : null), S.bal.bal.get(c.n) || 0]); }
  // Me deben
  { const ws = sheet('Me deben', '🤝 Me deben', up, [26, 18, 18, 16, 16, 14]); head(ws, 4, ['Persona', 'Te debía sin detalle', 'Le pagaste o prestaste', 'Te devolvió', 'Pendiente', 'Estado']); let r = 4; for (const o of meDeben()) put(ws, ++r, [o.n, o.sd, o.pag, o.dev, o.pend, Math.abs(o.pend) < 0.005 ? '✔ Al día' : o.pend > 0 ? 'Te debe' : 'Le debes']); }
  // Diario
  { const ws = sheet('Diario', '📝 Diario semanal', up, [8, 12, 12, 12, 12, 14, 40, 40, 12]); head(ws, 4, ['Semana', 'Del', 'Al', 'Gastos S/', 'Presupuesto S/', '¿Cómo te sentiste?', '¿Por qué gastaste así?', '¿Qué harás la próxima semana?', '¿Lo cumpliste?']); let r = 4;
    let w = monday(`${y}-01-01`); while (w <= today()) { const x = weekInfo(w), d = diaryFor(w); if (x.g || d) { const row = put(ws, ++r, ['S' + weekNum(w), D(w), D(x.we), x.g, x.pres, d?.mood || null, d?.why || null, d?.next || null, d?.ok || null], [null, DT, DT, NUM, NUM]); for (let i = 6; i <= 9; i++) { row.getCell(i).fill = fill(YEL); row.getCell(i).alignment = { wrapText: true, vertical: 'top' }; } } w = addDays(w, 7); } }
  // Presupuesto
  { const ys = [y, y + 1], ws = sheet('Presupuesto', '📊 Presupuesto mes a mes', 'Cada mes = monto directo + tus partidas (detalle en la hoja Partidas). Los comentarios 💬 están como notas en la celda.', [30, 20, 12, 12, ...ys.flatMap(() => MES.map(() => 9))]); head(ws, 4, ['Subcategoría', 'Categoría', 'Grupo', 'Base', ...ys.flatMap(yy => MES.map(m => `${m}-${String(yy).slice(2)}`))]); let r = 4;
    for (const s of C().subs) if (s.t === 'Gasto') { const row = put(ws, ++r, [s.s, s.c, grupo(s.s), C().pres?.[s.s]?.b || 0, ...ys.flatMap(yy => MES.map((_, i) => presSub(s.s, `${yy}-${pad(i + 1)}`)))]);
      ys.forEach((yy, j) => MES.forEach((_, i) => { const nt = C().presNota?.[s.s]?.[`${yy}${pad(i + 1)}`]; if (nt) row.getCell(5 + j * 12 + i).note = nt; })); } }
  { const L = PART(); if (L.length) { const yp = C().plan?.anio || y, ws = sheet('Partidas', `🧮 Partidas del presupuesto · ${yp}`, 'Lo que sabes que vas a gastar, partida por partida. ↩️ = te lo devuelven (no cuenta en tu presupuesto).', [26, 30, 34, 12, ...MES.map(() => 9), 12]); head(ws, 4, ['Subcategoría', 'Partida', 'Cuándo', '¿Qué tan seguro?', ...MES, `Total ${yp}`]); let r = 4;
    for (const p of L.slice().sort((a, b) => a.s.localeCompare(b.s))) { if (!MES.some((_, i) => ptActive(p, `${yp}-${pad(i + 1)}`))) continue; const v = MES.map((_, i) => { const k = `${yp}-${pad(i + 1)}`; return ptCuenta(p, k) ? ptMonto(p, k) : 0; }); put(ws, ++r, [p.s, p.d, ptCuando(p), p.e0 === 'v' ? '❔ Iniciativa' : '✅ Seguro', ...v, r2(v.reduce((a, b) => a + b, 0))]); } } }
  { const SB = [...sobresAll().values()]; if (SB.length) { const ws = sheet('Sobres', '🧺 Sobres', `Lo que no gastaste se guarda en su sobre · desde ${sobDesde()}`, [30, 20, 14, 14, 14, 14]); head(ws, 4, ['Subcategoría', 'Categoría', 'Pusiste (total)', 'Usaste (total)', 'Ajustes', 'Guardado hoy']); let r = 4;
    for (const x of SB) put(ws, ++r, [x.s, x.c, x.hist.reduce((t, h) => t + h.p, 0), x.hist.reduce((t, h) => t + h.g, 0), x.hist.reduce((t, h) => t + h.a, 0), x.saldo]);
    const tr = put(ws, ++r, ['TOTAL', '', null, null, null, SB.reduce((t, x) => t + Math.max(0, x.saldo), 0)]); tr.font = { ...F, bold: true }; } }
  // Reglas y Config
  { const ws = sheet('Reglas', '📋 Reglas de clasificación', 'Si la Descripción CONTIENE la palabra clave, se asigna ese Comercio y Subcategoría. Gana la primera regla que coincida.', [34, 28, 32, 12]); head(ws, 4, ['Palabra clave (contiene…)', 'Comercio estandarizado', 'Subcategoría', '¿Confirmar?']); let r = 4; for (const x of C().reglas) put(ws, ++r, [x.k, x.co, x.s, x.cf ? 'Sí' : 'No']); }
  { const ws = sheet('Config', '⚙️ Configuración', up, [24, 22, 4, 32, 22, 10, 12, 12, 12]); head(ws, 4, ['Cuenta', 'Tipo de cuenta', '', 'Subcategoría', 'Categoría (grupo)', 'Tipo', 'Naturaleza', 'Grupo', '¿Hormiga?']); const n = Math.max(C().cuentas.length, C().subs.length);
    for (let i = 0; i < n; i++) { const c = C().cuentas[i], s = C().subs[i]; put(ws, 5 + i, [c?.n ?? null, c?.t ?? null, null, s?.s ?? null, s?.c ?? null, s?.t ?? null, s?.na ?? null, s ? grupo(s.s) : null, s ? (s.h ? 'Sí' : 'No') : null]); } }

  // Plan 2027, cubetas y bolsillos
  const SP = savingsPlan(); if (SP) { const Cb = cubetas(SP), ws = sheet(`Plan ${SP.y}`, `🗓️ Plan ${SP.y} · presupuesto, proyección y real`, up, [30, 16, 16, 16, ...MES.map(() => 10)]); head(ws, 4, ['Cubeta', 'PRESUPUESTO', 'PROYECCIÓN', 'REAL']); let r = 4;
    for (const [n, k] of [['Lo que entra', 'e'], ['Tus gastos del mes', 'g'], ['🎤 Ahorro para conciertos', 'co'], ['🌱 Ahorro para el futuro', 'fu'], ['+ Lo que gana tu dinero', 'gana']]) put(ws, ++r, [n, Cb.pres[k], Cb.proj[k], Cb.real[k]]);
    r += 2; for (const [lab, src] of [['PRESUPUESTO', b => SP.pres.b[b.k]], ['PROYECCIÓN', b => SP.proj[b.k]]]) { head(ws, ++r, [`Saldo de cada bolsillo · ${lab}`, '', '', '', ...MES]); for (const b of BUCKETS) put(ws, ++r, [b.n, null, null, null, ...src(b).map(x => x?.s ?? null)]); r++; }
    head(ws, ++r, ['Saldo de cada bolsillo · REAL', '', '', '', ...MES]); for (const b of BUCKETS) put(ws, ++r, [b.n, null, null, null, ...Array.from({ length: 12 }, (_, i) => SP.real[b.k][i] ?? null)]);
    r += 2; head(ws, ++r, ['Fotos de proyección (PF)', 'Fin de año', 'vs PF0', 'Ingresos vs plan', 'Gastos vs plan', 'Cambios al plan']); put(ws, ++r, ['PF0 · tu plan', SP.presEnd, 0, null, null, null]);
    for (let k = 1; k <= 12; k++) { const f = SP.fotos[k]; if (f) put(ws, ++r, [`P${k} · proyección de ${MESL[k - 1]}`, f.end, f.end - SP.presEnd, f.ing, f.gas, f.plan]); }
    if (SP.nowI >= 1 && SP.nowI <= 12) put(ws, ++r, [`Ahora (${MESL[SP.nowI - 1]} en curso)`, SP.liveEnd, SP.liveEnd - SP.presEnd, SP.live.parts.ing, SP.live.parts.gas, SP.live.parts.plan]); }
  // Metas de ahorro
  { const ws = sheet('Metas', '🎯 Metas de ahorro', up, [30, 22, 14, 14, 10, 14]); head(ws, 4, ['Meta', 'Cuenta', 'Objetivo', 'Apartado', '%', 'Para cuándo']); let r = 4; for (const g of C().metas || []) { const v = metaSaldo(g); put(ws, ++r, [g.n, g.cta, g.obj, v, g.obj ? v / g.obj : null, g.f ? D(g.f) : null], [null, null, NUM, NUM, '0%', DT]); } }
  // Mi 2027
  { const M = MI(), st = miStats(), y2 = miYear(), ws = sheet(`Mi ${y2}`, `🧭 Mi ${y2} · mi plan y mi registro`, up, [12, 8, 40, 30, 26, 30, 24, 30, ...M.habitos.map(() => 11), 10, 9, 30]);
    head(ws, 4, ['Meta', '', '', 'Objetivo', 'Llevas', 'Avance']); let r = 4; for (const m of M.metas) { const v = metaVal(m, st); const row = put(ws, ++r, [m.n, null, null, m.obj, v, m.obj ? v / m.obj : null], [null, null, null, NUM, NUM, '0%']); ws.mergeCells(r, 1, r, 3); }
    r += 2; head(ws, r, ['Hito', '', '', 'Fecha', '✔']); for (const h of M.hitos) { put(ws, ++r, [h.n, null, null, h.f ? D(h.f) : null, h.ok ? '✔' : null], [null, null, null, DT]); ws.mergeCells(r, 1, r, 3); }
    r += 2; head(ws, r, ['Fecha', 'Día', '☀️ Mañana', '🗓️ Durante el día', '🚶 Caminata', '🌙 Noche', '📖 Libro', '📌 No olvides', ...M.habitos.map(h => '✔ ' + h), '⏱ Horas', 'Plan (h)', 'Nota']);
    for (const [f, d] of Object.entries(M.dias).sort()) { const row = put(ws, ++r, [D(f), cap(pd(f).toLocaleDateString('es-PE', { weekday: 'short' })), d.e || null, d.dia || null, d.cam || null, d.noche || null, d.libro || null, d.no || null, ...M.habitos.map((_, i) => d.ck?.[i] ? '✔' : null), d.h || null, d.ph || null, d.nota || null], [DT]); for (let i = 9; i < 9 + M.habitos.length + 1; i++) row.getCell(i).fill = fill(YEL); } }
  // Aprendizaje
  { const A = APR(), ws = sheet(`Aprendizaje ${miYear()}`, `📚 Aprendizaje ${miYear()}`, up, [12, 40, 24, 16, 18, 40, 14, 12, 34]); head(ws, 4, ['#', 'Libro', 'Autor', 'Tipo', 'Cuándo', 'Por qué en ese momento', 'Estado', 'Terminé el', 'Mi opinión']); let r = 4;
    A.libros.forEach((l, i) => put(ws, ++r, [i + 1, l.n, l.a, l.t, l.cuando, l.pq, l.st, l.fin ? D(l.fin) : null, l.op], ['0', null, null, null, null, null, null, DT]));
    r += 2; head(ws, r, ['Cuándo', 'Curso', 'De quién', 'Duración', 'Estado', 'Link']); for (const c of A.cursos) { const row = put(ws, ++r, [c.cuando, c.n, c.de, c.dur, c.st, safeUrl(c.url) ? { text: 'Entrar ↗', hyperlink: c.url } : null]); }
    r += 2; head(ws, r, ['Fecha', 'Trimestre', 'Horas', 'Actividad', '¿Qué viste?', 'Lo que aprendí', 'Link']); for (const x of A.reg.slice().sort((a, b) => a.f < b.f ? -1 : 1)) put(ws, ++r, [D(x.f), x.q, x.h || null, x.act, x.que, x.apr || null, safeUrl(x.url) ? { text: 'Entrar ↗', hyperlink: x.url } : null], [DT, null, NUM]); }
  // Agenda, tarjetas, sueldos
  { const ws = sheet('Agenda', '📌 Agenda · qué hacer y cuándo', up, [12, 44, 50, 14, 10]); head(ws, 4, ['Fecha', 'Qué hacer', 'Dónde / cómo', 'Monto (S/)', '¿Hecho?']); let r = 4; for (const x of (C().agenda || []).slice().sort((a, b) => a.f < b.f ? -1 : 1)) put(ws, ++r, [D(x.f), x.q, x.d, x.m || null, x.ok ? '✔' : null], [DT]); }
  { const ws = sheet('Tarjetas', '💳 Mis tarjetas', up, [20, 14, 16, 16, 16, 14, 14]); head(ws, 4, ['Tarjeta', 'Línea', 'Te falta pagar', 'Pagar antes del', 'Ciclo abierto', 'Deuda total', 'Uso de línea']); let r = 4; for (const t of tarjetasInfo()) put(ws, ++r, [t.n, t.linea, t.falta, D(t.limite), t.ciclo, t.deuda, t.uso], [null, NUM, NUM, DT, NUM, NUM, '0%']); }
  { const ws = sheet('Sueldos', `💼 Mis sueldos · ${y}`, up, [14, 16, 30, 40, 22, 20]); head(ws, 4, ['Fecha', 'Monto (S/)', 'Cuenta', 'Detalle', 'Empresa', 'Concepto']); let r = 4; for (const m of asc) if (m._k.y === y && m._k.sub === 'Sueldo / pagos PPA' && m._k.ic) put(ws, ++r, [D(m.f), m._k.ic, m.c, m.det || m.d, supEmp(m), supCon(m).replace(/^\S+\s/, '')], [DT]); }
  const buf = await wb.xlsx.writeBuffer();
  await shareFile(new File([buf], `Finanzas_Personales_Dodo_${today()}.xlsx`, { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' }), 'Excel listo ✓');
}
function pasteDialog() {
  dialog(`<h3>Pegar filas</h3><p class="sm sl" style="margin:0">Copia filas de Excel (columnas Fecha, Cuenta, Descripción, Cargo, Abono y, si quieres, Subcategoría manual y Detalle) y pégalas aquí. Las fechas pueden ser 15/12/2026 o 2026-12-15.</p><textarea id="pt" rows="7" placeholder="15/12/2026	BCP Presupuesto	PLAZA VEA	38.20"></textarea><div><label for="pt-c">Si una fila no trae cuenta, usar</label><select id="pt-c">${cuentas().map(c => opt(c)).join('')}</select></div><div id="pt-msg" class="sm"></div><div class="row"><button class="pri" id="pt-ok">Revisar</button><button data-close>Cancelar</button></div>`, d => {
    let rows = null;
    $('pt-ok').onclick = () => {
      if (rows) { const keys = new Set(S.D.movs.map(m => m.f + '|' + m.c + '|' + String(m.d).trim() + '|' + r2((m.ab || 0) - (m.cg || 0)))); let n = 0, dup = 0; for (const r of rows) { const k = r.f + '|' + r.c + '|' + String(r.d).trim() + '|' + r2(r.ab - r.cg); if (keys.has(k)) { dup++; continue; } S.D.movs.push(r); n++; } d.close(); changed(false); return toast(`${n} movimientos agregados${dup ? ` · ${dup} repetidos no se agregaron` : ''}`); }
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

if ('serviceWorker' in navigator && location.protocol === 'https:' && !/claude|anthropic|usercontent/.test(location.host)) navigator.serviceWorker.register('sw.js').catch(() => {});
boot();
}
