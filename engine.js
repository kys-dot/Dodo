/* Dodo · motor de clasificación (misma lógica que la hoja Movimientos de Finanzas_Personales) */
(function (root) {
  const norm = s => String(s ?? '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  const low = s => String(s ?? '').toLowerCase();
  const xtrim = s => String(s ?? '').replace(/ +/g, ' ').trim();

  // SEARCH() de Excel: sin mayúsculas, * y ? como comodines, ~ escapa
  function searchRe(k) {
    let out = '';
    const s = String(k);
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (ch === '~' && i + 1 < s.length) { out += s[++i].replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); continue; }
      if (ch === '*') out += '[\\s\\S]*';
      else if (ch === '?') out += '[\\s\\S]';
      else out += ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }
    return new RegExp(out, 'i');
  }

  function prepare(cfg) {
    const subs = new Map(cfg.subs.map(s => [s.s, s]));
    const rules = cfg.reglas.map((r, i) => ({ ...r, i: i + 1, re: searchRe(r.k) }));
    const ctaTipo = new Map(cfg.cuentas.map(c => [c.n, c.t]));
    return { cfg, subs, rules, ctaTipo };
  }

  function matchRule(P, desc) {
    for (const r of P.rules) if (r.k !== '' && r.re.test(desc)) return r;
    return null;
  }

  // «cena @Ana 60 @Luis» → [{n:'Ana',a:60},{n:'Luis',a:null}]
  function parsePersons(det, neto) {
    const t = String(det ?? '');
    if (t.indexOf('@') < 0) return [];
    const clean = ' ' + t.replace(/[:;()]/g, ' ').replace(/S\//gi, ' ').replace(/, /g, ' ') + ' @';
    const parts = clean.split('@').slice(1, -1).slice(0, 3);
    const out = parts.map(p => {
      const w = p.trim().split(/\s+/);
      const n = w[0] || '';
      let a = null;
      if (w[1] !== undefined) {
        const v = w[1].replace(/,(?=\d{1,2}$)/, '.').replace(/,/g, '');
        if (/^-?\d+(\.\d+)?$/.test(v)) a = Math.abs(parseFloat(v));
      }
      return { n, a, x: a !== null };
    }).filter(p => p.n);
    if (!out.length) return [];
    const abs = Math.abs(neto);
    const given = out.reduce((s, p) => s + (p.a ?? 0), 0);
    const free = out.filter(p => p.a === null).length;
    for (const p of out) if (p.a === null) p.a = free ? Math.max(0, abs - given) / free : 0;
    return out;
  }

  function classify(P, m) {
    const neto = Math.round(((+m.ab || 0) - (+m.cg || 0)) * 100) / 100;
    const det = m.det || '';
    const per = parsePersons(det, neto);
    let co, sub, cat, tipo, nat, rule = null, alerta = '';
    if (m.ls) {
      co = m.lc || xtrim(m.d); sub = m.ls;
      const s = P.subs.get(sub);
      cat = m.lk || (s ? s.c : 'Por detallar');
      tipo = m.lt || (s ? s.t : 'Gasto');
      nat = m.ln || (s ? s.na : 'Sin definir');
    } else {
      rule = matchRule(P, m.d || '');
      co = rule ? rule.co : xtrim(m.d);
      const perSum = per.reduce((s, p) => s + p.a, 0);
      const d = norm(det);
      if (m.sm) sub = m.sm;
      else if (per.length && perSum >= Math.abs(neto) - 0.005 && (neto > 0 || !rule))
        sub = neto > 0 ? 'Reembolsos y devoluciones a mí' : 'Transferencias y devoluciones que hago';
      else if (d.includes('mesada') || d.includes('propina')) sub = 'Mesada / propina';
      else if (neto > 0 && d.includes('apoyo')) sub = 'Apoyo familiar (para gastos)';
      else if (d.includes('prestamo') || d.includes('favor')) sub = 'Préstamo o favor (se devuelve)';
      else if (!rule) sub = 'Sin clasificar';
      else sub = rule.s;
      const s = P.subs.get(sub);
      cat = s ? s.c : 'Por detallar';
      tipo = s ? s.t : 'Gasto';
      nat = s ? s.na : 'Sin definir';
      if (!m.sm && !det && rule && rule.cf) alerta = '⚠ Confirmar';
    }
    if (sub === 'Sin clasificar') alerta = '⚠ Sin regla';
    else if (cat === 'Por detallar') alerta = '⚠ Detallar';
    const s = P.subs.get(sub);
    // gasto con parte de otra persona: «súper 200 · @Mamá 50» → 150 es gasto tuyo y 50 te deben
    const perG = neto < 0 ? per.reduce((t, p) => t + (p.x ? p.a : 0), 0) : 0;
    const gc = tipo === 'Gasto' ? Math.max(0, Math.round((-neto - perG) * 100) / 100) : 0;
    // ingreso con parte de una persona: «@Mamá 330» en una mesada de 350 → 330 es devolución (Me deben) y solo 20 cuenta como ingreso tuyo
    const perX = neto > 0 ? per.reduce((t, p) => t + (p.x ? p.a : 0), 0) : 0;
    const ic = tipo === 'Ingreso' ? Math.max(0, Math.round((neto - perX) * 100) / 100) : 0;
    const hormiga = (tipo === 'Gasto' && neto < 0 && -neto <= (P.cfg.hormiga || 30) && s && s.h) ? -neto : 0;
    let medio = '';
    if (tipo === 'Gasto') {
      const ct = P.ctaTipo.get(m.c);
      if (ct === 'Tarjeta de crédito') medio = 'Tarjeta de crédito';
      else if ((P.cfg.yape || []).some(k => k && low(m.d).includes(low(k)))) medio = 'Yape / Plin';
      else if ((P.cfg.noTarj || []).includes(sub)) medio = 'Transferencia, efectivo o cargo';
      else medio = 'Tarjeta de débito';
    }
    // 📅 interés de otro mes (ej. el de diciembre que el banco abona el 2 de enero): tu saldo va por la fecha real; tus ingresos e intereses, por el mes al que pertenece
    const ym = (m.mc && /^\d{4}-\d{2}$/.test(m.mc) && tipo === 'Ingreso') ? m.mc : m.f.slice(0, 7);
    return { neto, co, sub, cat, tipo, nat, gc, ic, hormiga, per, alerta, rule: rule ? rule.i : 0, medio, y: +ym.slice(0, 4), ym, mo: +ym.slice(5, 7), mc: ym !== m.f.slice(0, 7) };
  }

  // Saldo de cada cuenta: desde su último «SALDO ANTERIOR» (apertura) en adelante
  function balances(P, movs, untilDate) {
    const lastOpen = new Map();
    for (const m of movs) if (m._k.tipo === 'Apertura' && (!untilDate || m.f <= untilDate)) {
      const p = lastOpen.get(m.c); if (!p || m.f > p) lastOpen.set(m.c, m.f);
    }
    const bal = new Map(), last = new Map();
    for (const m of movs) {
      if (untilDate && m.f > untilDate) continue;
      const o = lastOpen.get(m.c);
      if (o && m.f < o) continue;
      if (m.nb) continue; // cuota de una compra en cuotas: cuenta como gasto del mes, pero la deuda ya entró completa el día de la compra
      bal.set(m.c, (bal.get(m.c) || 0) + m._k.neto);
      if (!last.has(m.c) || m.f > last.get(m.c)) last.set(m.c, m.f);
    }
    for (const [k, v] of bal) bal.set(k, Math.round(v * 100) / 100);
    return { bal, last };
  }

  const api = { searchRe, prepare, classify, parsePersons, balances, matchRule };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.DodoEngine = api;
})(typeof self !== 'undefined' ? self : this);
