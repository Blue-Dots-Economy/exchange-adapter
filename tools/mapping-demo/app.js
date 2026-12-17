// Schema mapping tool: load two item schemas, decide how each target field is
// filled, generate the JSONata mapping, test it, save it on the target.
'use strict';

const $ = (id) => document.getElementById(id);
const h = (tag, props = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') n.className = v; else if (k === 'style') n.setAttribute('style', v);
    else if (k.startsWith('on')) n[k] = v; else if (k === 'dataset') Object.assign(n.dataset, v); else n[k] = v;
  }
  for (const c of kids.flat(Infinity)) if (c !== null && c !== undefined && c !== false) n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return n;
};
const fill = (el, ...kids) => el.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
const api = async (path, body) => {
  const res = await fetch(path, body === undefined ? {} : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({ error: res.statusText }));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
};
const norm = (s) => String(s ?? '').toLowerCase().replace(/[^a-z0-9]/g, '');
const show = (v) => v === undefined ? '—' : typeof v === 'string' ? v : JSON.stringify(v);
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const toast = (msg) => { const t = h('div', { class: 'toast' }, msg); document.body.append(t); setTimeout(() => t.remove(), 4500); };

const STEPS = [['Schemas', 'Source and target'], ['Compare', 'Decide each difference'], ['Mapping', 'Generated JSONata'], ['Test', "Source's records"], ['Save & sync', 'On the target']];
const KIND = { ren: ['k-ren', 'Renamed'], conv: ['k-conv', 'Converted'], split: ['k-split', 'Split'], copy: ['k-copy', 'Copied'], none: ['k-copy', 'Left empty'], drop: ['k-bad', 'Not kept'] };
const COLOR = { ren: '#2563eb', conv: '#d97706', split: '#7c3aed' };
const REJECT = '__reject__';

const S = {
  cfg: null, step: 0,
  side: { source: { mode: 'link', url: '', paste: '' }, target: { mode: 'link', url: '', paste: '' } },
  records: [], seen: {}, decisions: {}, copied: [], selected: null,
  text: '', edited: false, saved: null, results: [], selRec: 0, assisting: false,
};

// ---------------------------------------------------------------- schemas
function parseSchema(text) {
  let doc;
  try { doc = JSON.parse(text); } catch { doc = jsyaml.load(text); }
  if (!doc || typeof doc !== 'object' || !doc.properties || typeof doc.properties !== 'object')
    throw new Error('not an item schema: it has no "properties"');
  return doc;
}
function metaFromUrl(url) {
  try {
    const u = new URL(url), parts = u.pathname.split('/').filter(Boolean);
    const i = parts.indexOf('attributes.yaml');
    return { exchange: u.hostname, itemType: i > 0 ? parts[i - 1] : '' };
  } catch { return { exchange: '', itemType: '' }; }
}
async function loadSide(which) {
  const side = S.side[which];
  side.error = null; side.loading = true; renderSide(which);
  try {
    let text;
    if (side.mode === 'link') {
      text = (await api('/api/fetch?url=' + encodeURIComponent(side.url))).text;
      side.meta = { ...metaFromUrl(side.url), ...(side.meta && side.metaTouched ? side.meta : {}) };
    } else {
      text = side.paste;
      side.meta = side.meta || { exchange: '', itemType: '' };
    }
    side.schema = parseSchema(text);
    if (which === 'source') await loadRecords();
    S.decisions = null; S.edited = false;
  } catch (e) { side.error = e.message; side.schema = null; }
  side.loading = false; renderSide(which); renderChrome();
}
async function loadRecords() {
  const { exchange, itemType } = S.side.source.meta || {};
  S.records = []; S.seen = {};
  if (!S.cfg.exchanges[exchange] || !itemType) return;
  try {
    const raw = (await api(`/api/records?exchange=${encodeURIComponent(exchange)}&itemType=${encodeURIComponent(itemType)}`)).records;
    S.records = raw.map((r) => ({ id: r.item_id, record: sharedForm(r, S.side.source.schema), from: 'source' }));
  } catch (e) { toast('Could not load the source records: ' + e.message); }
  for (const r of S.records) for (const [k, v] of Object.entries(r.record.item_state))
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') (S.seen[k] ||= new Set()).add(v);
}
// A record as its exchange shares it (R1.6): private fields only as first-letter
// masks (phone, email and other masks are held back), no location labels.
function sharedForm(r, schema) {
  const props = schema.properties, state = {};
  for (const [k, v] of Object.entries(r.item_state || {})) {
    if (!props[k]?.private) { state[k] = v; continue; }
    if (typeof v === 'string' && (/^[^\d\s*]\*\*\*$/.test(v) || v === '***' || v === 'XXXX-XX-XX' || v === 'https://***')) state[k] = v;
  }
  const locs = (r.item_locations || []).map(({ label, ...rest }) => rest);
  return { item_state: state, item_locations: locs };
}

function renderSide(which) {
  const side = S.side[which], el = $('side-' + which);
  const tabs = h('div', { class: 'seg' }, ['link', 'paste'].map((m) =>
    h('button', { class: side.mode === m ? 'on' : '', onclick: () => { side.mode = m; renderSide(which); } }, m === 'link' ? 'Link' : 'Paste')));
  const input = side.mode === 'link'
    ? h('div', { class: 'row' }, h('input', { class: 'input mono', value: side.url, placeholder: 'https://<exchange>/schemas/<network>/<domain>/<item type>/attributes.yaml',
        oninput: (e) => { side.url = e.target.value; }, onkeydown: (e) => e.key === 'Enter' && loadSide(which) }),
        h('button', { class: 'btn primary', onclick: () => loadSide(which), disabled: side.loading }, side.loading ? 'Loading…' : 'Load'))
    : h('div', {}, h('textarea', { class: 'paste', placeholder: 'Paste the JSON Schema (JSON or YAML)', value: side.paste, oninput: (e) => { side.paste = e.target.value; } }),
        h('div', { class: 'toolbar', style: 'margin-top:8px' }, h('button', { class: 'btn primary', onclick: () => loadSide(which) }, 'Use this schema')));
  const sc = side.schema, props = sc ? Object.entries(sc.properties) : [];
  const meta = side.meta || {};
  const metaInput = (k) => h('input', { value: meta[k] || '', oninput: (e) => { meta[k] = e.target.value.trim(); side.metaTouched = true; renderChrome(); } });
  fill(el, 
    h('h2', {}, h('span', { class: 'role ' + (which === 'source' ? 'src' : 'tgt') }, which), which === 'source' ? 'Shared by the other exchange' : 'Stored by this exchange'),
    tabs, input,
    side.error ? h('div', { class: 'banner bad', style: 'margin:0' }, side.error) : null,
    sc ? h('div', { class: 'loaded' },
      h('div', { class: 'row', style: 'justify-content:space-between' }, h('b', {}, sc.title || 'Untitled schema'), h('span', { class: 'tag k-good' }, h('i'), 'Loaded')),
      h('div', { class: 'kv' },
        h('span', {}, 'Exchange'), metaInput('exchange'), h('span', {}, 'Item type'), metaInput('itemType'),
        h('span', {}, 'Fields'), h('span', {}, `${props.length} · ${(sc.required || []).length} required · ${props.filter(([, p]) => p.private).length} private`),
        which === 'source' ? [h('span', {}, 'Records'), h('span', {}, S.records.length ? `${S.records.length} loaded from ${meta.exchange}` : 'none (not a local stack, or none stored)')] : null))
      : null);
}

// ---------------------------------------------------------------- decisions
const srcSchema = () => S.side.source.schema, tgtSchema = () => S.side.target.schema;
const sameShape = (a, b) => a && b && a.type === b.type && same(a.enum, b.enum);
function srcProp(source, sub) { const p = srcSchema().properties[source]; return sub ? p?.properties?.[sub] : p; }
function sourceValues(source, sub) {
  const p = srcProp(source, sub) || {};
  const vals = [...(p.enum || [])];
  if (!sub) for (const v of S.seen[source] || []) if (!vals.includes(v)) vals.push(v);
  return vals;
}
function needsValues(dec) {
  if (!dec.source) return false;
  const tp = tgtSchema().properties[dec.target], sp = srcProp(dec.source, dec.sub);
  if (!(tp.enum || tp.type === 'boolean')) return false;
  if (sameShape(sp, tp) && !sourceValues(dec.source, dec.sub).some((v) => !(tp.enum || []).includes(v))) return false;
  return sourceValues(dec.source, dec.sub).length > 0;
}
function autoValues(dec) {
  const tp = tgtSchema().properties[dec.target], out = {};
  for (const v of sourceValues(dec.source, dec.sub)) {
    if (tp.enum) { const m = tp.enum.find((t) => norm(t) === norm(v)); if (m !== undefined) out[v] = JSON.stringify(m); }
    else if (tp.type === 'boolean') {
      if (['yes', 'true', 'y', '1'].includes(norm(v))) out[v] = 'true';
      if (['no', 'false', 'n', '0'].includes(norm(v))) out[v] = 'false';
    }
  }
  return out;
}
function makeDecision(target, source, sub, origin, reason) {
  const dec = { target, source, sub, origin, reason, values: {} };
  if (source && needsValues(dec)) dec.values = autoValues(dec);
  return dec;
}
function analyse() {
  const sp = srcSchema().properties, tp = tgtSchema().properties, d = {}, copied = [];
  const byTitle = new Map(Object.entries(sp).map(([k, v]) => [norm(v.title), k]));
  for (const [t, p] of Object.entries(tp)) {
    if (t in sp) { if (sameShape(sp[t], p)) copied.push(t); else d[t] = makeDecision(t, t, null, 'auto'); continue; }
    const s = byTitle.get(norm(p.title));
    if (s && !(s in tp)) { d[t] = makeDecision(t, s, null, 'auto'); continue; }
    let split = null;
    for (const [k, v] of Object.entries(sp)) if (v.type === 'object' && v.properties && !(k in tp))
      for (const [sk, sv] of Object.entries(v.properties))
        if (norm(v.title) + norm(sk) === norm(p.title) || norm(v.title) + norm(sv.title) === norm(p.title)) split = [k, sk];
    d[t] = split ? makeDecision(t, split[0], split[1], 'auto') : makeDecision(t, null, null, 'auto');
  }
  S.decisions = d; S.copied = copied; S.selected = null;
}
function kindOf(dec) {
  if (!dec.source) return 'none';
  if (dec.sub) return 'split';
  if (needsValues(dec)) return 'conv';
  return sameShape(srcProp(dec.source), tgtSchema().properties[dec.target]) ? 'ren' : 'conv';
}
function openQuestions() {
  const tp = tgtSchema().properties, out = [];
  for (const dec of Object.values(S.decisions)) {
    const p = tp[dec.target];
    if (!dec.source && (tgtSchema().required || []).includes(dec.target) && !p.private)
      out.push({ target: dec.target, text: `${dec.target}: required, choose a source` });
    if (dec.source && needsValues(dec)) {
      const open = sourceValues(dec.source, dec.sub).filter((v) => !(v in dec.values));
      if (open.length) out.push({ target: dec.target, text: `${dec.target}: ${open.length} value${open.length > 1 ? 's' : ''} without a match` });
    }
  }
  return out;
}
const usedSources = () => new Set(Object.values(S.decisions).filter((d) => d.source).map((d) => d.source));
function droppedSources() {
  const tp = tgtSchema().properties, used = usedSources();
  return Object.keys(srcSchema().properties).filter((s) => !(s in tp) && !used.has(s));
}
function setDecision(dec) {
  S.decisions[dec.target] = dec;
  if (!S.edited) S.text = generate();
  renderCompare(); renderChrome();
}

// ---------------------------------------------------------------- step 2 view
function renderCompare() {
  const qs = openQuestions(), sp = srcSchema().properties, tp = tgtSchema().properties;
  const unfilledOptional = Object.values(S.decisions).filter((d) => !d.source && !((tgtSchema().required || []).includes(d.target) && !tp[d.target].private));
  fill($('questions'), h('div', { class: 'questions ' + (qs.length ? 'open' : 'done') },
    qs.length ? [h('b', { class: 'err' }, `${qs.length} decision${qs.length > 1 ? 's' : ''} needed`),
      qs.map((q) => h('button', { class: 'q', onclick: () => select('t:' + q.target) }, q.text))]
      : h('b', { style: 'color:var(--good)' }, '✓ Every required field has a source and every value a match'),
    h('span', { style: 'flex:1' }),
    h('button', { class: 'btn ai', disabled: S.assisting || (!qs.length && !unfilledOptional.length), onclick: askClaude, title: `Suggestions from ${S.cfg.model}` },
      S.assisting ? [h('span', { class: 'spinner' }), ' Asking Claude…'] : '✦ Ask Claude to suggest')));

  const decs = Object.values(S.decisions);
  const counts = { ren: 0, conv: 0, split: 0, none: 0 };
  for (const d of decs) counts[kindOf(d)]++;
  const dropped = droppedSources();
  fill($('legend'), 
    ...['ren', 'conv', 'split'].filter((k) => counts[k]).map((k) => h('span', { class: 'tag ' + KIND[k][0] }, h('i'), `${KIND[k][1]} · ${counts[k]}`)),
    counts.none ? h('span', { class: 'tag k-copy' }, h('i'), `Left empty · ${counts.none}`) : null,
    dropped.length ? h('span', { class: 'tag k-bad' }, h('i'), `Not kept · ${dropped.length}`) : null,
    h('span', { class: 'tag k-copy' }, h('i'), `Same in both · ${S.copied.length}`));

  const withSrc = decs.filter((d) => d.source), without = decs.filter((d) => !d.source);
  const order = Object.keys(sp);
  withSrc.sort((a, b) => order.indexOf(a.source) - order.indexOf(b.source));
  const srcList = [...new Set(withSrc.map((d) => d.source)), ...dropped];
  const tgtList = [...withSrc.map((d) => d.target), ...without.map((d) => d.target)];
  const qTargets = new Set(qs.map((q) => q.target));

  fill($('colS'), h('h3', {}, 'Source · ', h('span', { class: 'mono', style: 'text-transform:none' }, S.side.source.meta.itemType)),
    ...srcList.map((s) => card('s:' + s, s, sp[s], dropped.includes(s) ? 'bad' : kindOf(withSrc.find((d) => d.source === s)))));
  fill($('colT'), h('h3', {}, 'Target · ', h('span', { class: 'mono', style: 'text-transform:none' }, S.side.target.meta.itemType)),
    ...tgtList.map((t) => card('t:' + t, t, tp[t], qTargets.has(t) ? 'bad' : kindOf(S.decisions[t]), true)));
  fill($('copied'), h('summary', {}, `${S.copied.length} fields have the same name, type and values in both and are copied as they are`),
    h('div', { class: 'list' }, S.copied.map((c) => h('span', { class: 'pill' }, c))));
  requestAnimationFrame(drawLinks);
  renderPanel();
}
function card(id, name, p = {}, kind, isTarget) {
  const tgt = tgtSchema();
  return h('div', { class: `field ${kind}` + (S.selected === id ? ' sel' : ''), id: 'f-' + id, onclick: () => select(id) },
    h('div', { class: 'nm' }, name, S.decisions?.[name]?.origin === 'claude' && isTarget ? h('span', { class: 'tag k-ai', style: 'padding:0 6px' }, '✦') : null),
    h('div', { class: 'lb' }, p.title || ''),
    h('div', { class: 'meta' }, h('span', { class: 'pill' }, p.type || '?'),
      p.enum ? h('span', { class: 'pill' }, `${p.enum.length} values`) : null,
      p.type === 'object' && p.properties ? h('span', { class: 'pill' }, `{ ${Object.keys(p.properties).join(', ')} }`) : null,
      p.private ? h('span', { class: 'pill lock' }, 'private') : null,
      isTarget && (tgt.required || []).includes(name) && !p.private ? h('span', { class: 'pill req' }, 'required') : null));
}
function drawLinks() {
  const svg = $('links'), box = $('diagram').getBoundingClientRect(), ns = 'http://www.w3.org/2000/svg';
  fill(svg);
  for (const d of Object.values(S.decisions)) {
    if (!d.source) continue;
    const a = $('f-s:' + d.source), b = $('f-t:' + d.target);
    if (!a || !b) continue;
    const ra = a.getBoundingClientRect(), rb = b.getBoundingClientRect();
    const x1 = ra.right - box.left, y1 = ra.top + ra.height / 2 - box.top, x2 = rb.left - box.left, y2 = rb.top + rb.height / 2 - box.top, c = (x2 - x1) / 2;
    const p = document.createElementNS(ns, 'path'), k = kindOf(d);
    p.setAttribute('d', `M${x1},${y1} C${x1 + c},${y1} ${x2 - c},${y2} ${x2},${y2}`);
    p.setAttribute('stroke', COLOR[k] || '#94a3b8');
    if (k === 'split') p.setAttribute('stroke-dasharray', '6 4');
    p.dataset.s = d.source; p.dataset.t = d.target;
    svg.append(p);
  }
  const dg = $('diagram'), sel = S.selected;
  dg.classList.toggle('focus', !!sel);
  dg.querySelectorAll('.hot').forEach((n) => n.classList.remove('hot'));
  if (!sel) return;
  const [side, name] = [sel.slice(0, 1), sel.slice(2)];
  const decs = Object.values(S.decisions).filter((d) => side === 't' ? d.target === name : d.source === name);
  $('f-' + sel)?.classList.add('hot');
  for (const d of decs) {
    if (d.source) $('f-s:' + d.source)?.classList.add('hot');
    $('f-t:' + d.target)?.classList.add('hot');
    svg.querySelector(`path[data-s="${d.source}"][data-t="${d.target}"]`)?.classList.add('hot');
  }
}
function select(id) { S.selected = S.selected === id ? null : id; renderCompare(); }

function sourceOptions(current) {
  const sp = srcSchema().properties, opts = [h('option', { value: '' }, '— leave empty —')];
  for (const [k, v] of Object.entries(sp)) {
    if (v.type === 'object' && v.properties) for (const sk of Object.keys(v.properties))
      opts.push(h('option', { value: `${k}.${sk}`, selected: current === `${k}.${sk}` }, `${k}.${sk}  ·  ${v.properties[sk].title || ''}`));
    else opts.push(h('option', { value: k, selected: current === k }, `${k}  ·  ${v.title || ''}`));
  }
  return opts;
}
function renderPanel() {
  const box = $('panel');
  if (!S.selected) return fill(box, h('div', { class: 'hint' }, h('b', { style: 'color:var(--ink2)' }, 'Field details'), h('p', { style: 'margin:6px 0 0' }, 'Click a field in the diagram, or a decision in the red bar, to see or change how it is filled.')));
  const [side, name] = [S.selected[0], S.selected.slice(2)];
  const tp = tgtSchema().properties, sp = srcSchema().properties;
  if (side === 's') {
    const decs = Object.values(S.decisions).filter((d) => d.source === name);
    if (decs.length) return select('t:' + decs[0].target);
    const free = Object.values(S.decisions).filter((d) => !d.source);
    return fill(box, h('div', { class: 'editor-panel' },
      h('h4', {}, h('span', { class: 'mono' }, name), h('span', { class: 'tag k-bad' }, h('i'), 'Not kept')),
      h('p', { class: 'small muted', style: 'margin:0 0 8px' }, `${sp[name].title || name}: no target field takes it, so it is left out.`),
      free.length ? h('label', { class: 'small' }, 'Use it to fill ', h('select', { class: 'sel', onchange: (e) => {
        if (e.target.value) { setDecision(makeDecision(e.target.value, name, null, 'you')); select('t:' + e.target.value); } } },
        h('option', { value: '' }, 'choose a target field…'), free.map((d) => h('option', { value: d.target }, `${d.target} · ${tp[d.target].title || ''}`)))) : null));
  }
  const dec = S.decisions[name], p = tp[name], k = kindOf(dec);
  const current = dec.source ? (dec.sub ? `${dec.source}.${dec.sub}` : dec.source) : '';
  const kids = [
    h('h4', {}, h('span', { class: 'mono' }, name), h('span', { class: 'muted small' }, p.title || ''),
      h('span', { class: 'tag ' + KIND[k][0] }, h('i'), KIND[k][1]),
      dec.origin === 'claude' ? h('span', { class: 'tag k-ai' }, '✦ Suggested by Claude') : dec.origin === 'you' ? h('span', { class: 'tag k-copy' }, 'Your choice') : null),
    h('label', { class: 'small' }, 'Filled from ', h('select', { class: 'sel', onchange: (e) => {
      const [s, sub] = e.target.value ? e.target.value.split('.') : [null, null];
      setDecision(makeDecision(name, s, sub || null, 'you')); } }, sourceOptions(current))),
  ];
  if (dec.source && needsValues(dec)) {
    const tvals = p.enum ? p.enum.map((v) => JSON.stringify(v)) : ['true', 'false'];
    const rows = sourceValues(dec.source, dec.sub).map((v) => {
      const chosen = dec.values[v], inSchema = (srcProp(dec.source, dec.sub)?.enum || []).includes(v);
      return h('tr', { class: chosen === undefined ? 'open' : '' },
        h('td', { class: 'v' }, String(v), inSchema ? null : h('span', { class: 'note' }, 'in records, not in schema')),
        h('td', {}, '→'),
        h('td', {}, h('select', { class: 'sel', onchange: (e) => {
          const values = { ...dec.values };
          if (e.target.value === '') delete values[v]; else values[v] = e.target.value;
          setDecision({ ...dec, values, origin: 'you' }); } },
          h('option', { value: '', selected: chosen === undefined }, '— no match —'),
          tvals.map((t) => h('option', { value: t, selected: chosen === t }, JSON.parse(t) + '')))));
    });
    kids.push(h('table', { class: 'vtable', style: 'margin-top:12px' },
      h('colgroup', {}, h('col'), h('col', { class: 'arrow' }), h('col')),
      h('tr', {}, h('th', {}, 'Source value'), h('th', {}), h('th', {}, 'Target value')), rows));
    kids.push(h('p', { class: 'small muted', style: 'margin:8px 0 0' }, 'A value with no match leaves the field empty; if the field is required, the target rejects the record.'));
  }
  if (dec.reason) kids.push(h('div', { class: 'why' }, '✦ ', dec.reason));
  fill(box, h('div', { class: 'editor-panel' }, kids));
}

async function askClaude() {
  const tp = tgtSchema().properties, qs = [];
  for (const d of Object.values(S.decisions)) {
    if (!d.source) qs.push({ kind: 'choose_source', target: d.target, target_label: tp[d.target].title, target_type: tp[d.target].type,
      target_values: tp[d.target].enum, required: (tgtSchema().required || []).includes(d.target) });
    else if (needsValues(d)) {
      const open = sourceValues(d.source, d.sub).filter((v) => !(v in d.values));
      if (open.length) qs.push({ kind: 'map_values', target: d.target, source: d.source, sub: d.sub, unmatched_values: open,
        target_values: tp[d.target].enum || [true, false], already_mapped: d.values });
    }
  }
  if (!qs.length) return;
  S.assisting = true; renderCompare();
  try {
    const seen = Object.fromEntries(Object.entries(S.seen).map(([k, v]) => [k, [...v].slice(0, 30)]));
    const { suggestions } = await api('/api/assist', { sourceSchema: srcSchema(), targetSchema: tgtSchema(), questions: qs, valuesSeen: seen });
    let applied = 0;
    for (const sg of suggestions || []) if (applySuggestion(sg)) applied++;
    toast(`Claude suggested ${applied} change${applied === 1 ? '' : 's'}. Review them in the diagram (✦).`);
  } catch (e) { toast('Ask Claude: ' + e.message); }
  S.assisting = false;
  if (!S.edited) S.text = generate();
  renderCompare(); renderChrome();
}
function applySuggestion(sg) {
  const tp = tgtSchema().properties, sp = srcSchema().properties;
  const cur = S.decisions[sg.target];
  if (!cur || cur.origin === 'you') return false;
  if (sg.source && !(sg.source in sp)) return false;
  if (sg.sub && !sp[sg.source]?.properties?.[sg.sub]) return false;
  const dec = sg.source === (cur.source ?? null) && (sg.sub ?? null) === (cur.sub ?? null)
    ? { ...cur, values: { ...cur.values } } : makeDecision(sg.target, sg.source || null, sg.sub || null, 'claude');
  const allowed = tp[sg.target].enum ? tp[sg.target].enum.map((v) => JSON.stringify(v)) : tp[sg.target].type === 'boolean' ? ['true', 'false'] : null;
  for (const { from, to } of sg.values || []) {
    if (to === REJECT) { delete dec.values[from]; continue; }
    let t = to; try { t = JSON.stringify(JSON.parse(to)); } catch { t = JSON.stringify(to); }
    if (!allowed || allowed.includes(t)) dec.values[from] = t;
  }
  dec.origin = 'claude'; dec.reason = sg.reason;
  S.decisions[sg.target] = dec;
  return true;
}

// ---------------------------------------------------------------- generate
const path = (s) => /^[A-Za-z_]\w*$/.test(s) ? s : '`' + s + '`';
function generate() {
  const src = S.side.source, tgt = S.side.target, sp = srcSchema().properties, tp = tgtSchema().properties;
  const decs = Object.values(S.decisions).filter((d) => d.source);
  const order = Object.keys(tp);
  decs.sort((a, b) => order.indexOf(a.target) - order.indexOf(b.target));
  const renamed = Object.keys(sp).filter((s) => !(s in tp) || decs.some((d) => d.source === s));
  const wrap = (items, indent) => {
    const lines = []; let cur = '';
    for (const it of items) { if ((cur + it).length > 86) { lines.push(cur.trimEnd()); cur = ''; } cur += it + ', '; }
    if (cur) lines.push(cur.replace(/, $/, ''));
    return lines.join('\n' + indent);
  };
  const lookups = [], fields = [];
  for (const d of decs) {
    const expr = d.sub ? `$s.${path(d.source)}.${path(d.sub)}` : `$s.${path(d.source)}`;
    if (needsValues(d)) {
      const name = `$${d.target}Values`;
      const pairs = Object.entries(d.values).map(([k, v]) => `${JSON.stringify(k)}: ${v}`);
      lookups.push(`    ${name} := {${wrap(pairs, '      ')}};`);
      fields.push(`          "${d.target}": $lookup(${name}, ${expr})`);
    } else fields.push(`          "${d.target}": ${expr}`);
  }
  const date = new Date().toISOString().slice(0, 10);
  return [
    `# ${src.meta.exchange}'s ${src.meta.itemType} stored as ${tgt.meta.exchange}'s ${tgt.meta.itemType}.`,
    `# Generated by the schema mapping tool (tools/mapping-demo) on ${date}; review before use.`,
    `# Input: {"record": <the shared record>}. Output: item_state in the target's field names,`,
    `# and item_locations as received. Fields not in $renamed are copied as they are.`,
    'required:',
    '  - check: "$exists(record.item_state)"',
    '    message: "a record needs item_state"',
    'response: |',
    '  (',
    '    $s := record.item_state;',
    `    $renamed := [${wrap(renamed.map((r) => JSON.stringify(r)), '                 ')}];`,
    ...lookups,
    '    {',
    '      "item_state": $merge([',
    '        $sift($s, function($v, $k) { $not($k in $renamed) }),',
    '        {',
    fields.join(',\n'),
    '        }',
    '      ]),',
    '      "item_locations": record.item_locations',
    '    }',
    '  )',
    '',
  ].join('\n');
}

// ---------------------------------------------------------------- step 3
function parseMapping(src) {
  const lines = src.split('\n'), checks = []; let cur = null;
  for (const l of lines) {
    let m = l.match(/^\s*-\s*check:\s*(".*")\s*$/);
    if (m) { cur = { check: JSON.parse(m[1]) }; checks.push(cur); continue; }
    m = l.match(/^\s*message:\s*(".*")\s*$/); if (m && cur) cur.message = JSON.parse(m[1]);
  }
  const at = lines.findIndex((l) => /^response:\s*\|/.test(l));
  if (at < 0) throw new Error('no response section');
  const body = []; for (const l of lines.slice(at + 1)) { if (/^\S/.test(l)) break; body.push(l); }
  const indent = Math.min(...body.filter((l) => l.trim()).map((l) => l.match(/^ */)[0].length));
  return { checks, response: body.map((l) => l.slice(indent)).join('\n') };
}
function tokenize(line) {
  const out = [], re = /(#.*$)|("(?:[^"\\]|\\.)*")|(\$\w+(?=\())|(\$\w+)|(^\s*(?:required|response|check|message)(?=:))/g;
  let last = 0, m;
  while ((m = re.exec(line))) {
    if (m.index > last) out.push(line.slice(last, m.index));
    out.push(h('span', { class: m[1] ? 'tok-com' : m[2] ? 'tok-str' : m[3] ? 'tok-fn' : m[4] ? 'tok-var' : 'tok-key' }, m[0]));
    last = m.index + m[0].length; if (m[0] === '') re.lastIndex++;
  }
  if (last < line.length) out.push(line.slice(last));
  return out;
}
function renderMapping() {
  fill($('code'), ...S.text.split('\n').map((l, i) => h('div', { class: 'ln' }, h('span', { class: 'no' }, i + 1), tokenize(l))));
  let ok = true, msg = 'JSONata expression is valid';
  try { jsonata(parseMapping(S.text).response); } catch (e) { ok = false; msg = e.message; }
  fill($('parseStatus'), h('span', { class: 'tag ' + (ok ? 'k-good' : 'k-bad') }, h('i'), ok ? msg : 'Error: ' + msg),
    S.edited ? h('span', { class: 'tag k-conv', style: 'margin-left:6px' }, h('i'), 'Edited by hand') : h('span', { class: 'tag k-copy', style: 'margin-left:6px' }, h('i'), 'Generated'));
  $('regen').disabled = !S.edited;
  $('loadSaved').hidden = !S.saved?.text;
}

// ---------------------------------------------------------------- step 4
const isMask = (v) => typeof v === 'string' && (v.includes('***') || v === 'XXXX-XX-XX' || /^X{4,}\d{0,4}$/.test(v));
const typeOk = (v, t) => t === 'integer' ? Number.isInteger(v) : t === 'number' ? typeof v === 'number'
  : t === 'array' ? Array.isArray(v) : t === 'object' ? v && typeof v === 'object' && !Array.isArray(v) : t ? typeof v === t : true;
// As signals-search checks a copy (src/exchange/validate.ts, top-level fields): private fields
// are not checked, a required private field may be absent, a mask in a public field is kept.
function checkTarget(state, schema) {
  const errors = [];
  for (const k of schema.required || [])
    if (!schema.properties[k]?.private && (state[k] === undefined || state[k] === null)) errors.push(`${k} is required`);
  for (const [k, v] of Object.entries(state)) {
    const p = schema.properties[k];
    if (!p || p.private || isMask(v)) continue;
    if (!typeOk(v, p.type)) errors.push(`${k}: expected ${p.type}`);
    else if (p.enum && !p.enum.includes(v)) errors.push(`${k}: “${v}” is not an allowed value`);
  }
  return errors;
}
async function runTests() {
  let parsed;
  try { parsed = parseMapping(S.text); } catch (e) { S.results = S.records.map(() => ({ status: 'error', errors: [e.message] })); return; }
  S.results = await Promise.all(S.records.map(async ({ record }) => {
    try {
      for (const c of parsed.checks) if (!(await jsonata(c.check).evaluate({ record }))) return { status: 'skipped', errors: [c.message || c.check] };
      const state = (await jsonata(parsed.response).evaluate({ record }))?.item_state || {};
      const errors = checkTarget(state, tgtSchema());
      return { status: errors.length ? 'rejected' : 'fits', state, errors };
    } catch (e) { return { status: 'error', errors: [e.message || String(e)] }; }
  }));
}
const STATUS = { fits: ['k-good', 'Stored by the target'], rejected: ['k-bad', 'Rejected'], skipped: ['k-conv', 'Skipped'], error: ['k-bad', 'Mapping error'] };
function originOf(key, input) {
  const d = S.decisions?.[key];
  if (d?.source) return { from: d.sub ? `${d.source}.${d.sub}` : d.source, value: d.sub ? input[d.source]?.[d.sub] : input[d.source], kind: kindOf(d) };
  return { from: key in input ? key : null, value: input[key], kind: 'copy' };
}
function renderTest() {
  fill($('recs'), ...S.records.map((r, i) => {
    const s = r.record.item_state, [c, l] = STATUS[S.results[i]?.status] || ['k-copy', '…'];
    const titleKey = srcSchema().display_name_field;
    return h('button', { class: 'rec' + (i === S.selRec ? ' on' : ''), onclick: () => { S.selRec = i; renderTest(); } },
      h('b', {}, s.jobRole ?? s.title ?? s[Object.keys(s)[0]] ?? r.id), h('span', { class: 'who' }, (titleKey && s[titleKey]) || r.from),
      h('div', {}, h('span', { class: 'tag ' + c }, h('i'), l)));
  }));
  if (!S.records.length) { fill($('flow'), h('p', { class: 'muted' }, 'No records to test. Paste one below.')); fill($('verdict'), ); return; }
  const r = S.results[S.selRec], input = S.records[S.selRec].record.item_state;
  if (!r) return;
  if (r.status === 'error' || r.status === 'skipped') { fill($('flow'), ); fill($('verdict'), h('div', { class: 'banner bad' }, r.errors.join('; '))); return; }
  const showCopied = $('showCopied').checked, order = { conv: 0, split: 1, ren: 2, copy: 3, none: 4 };
  const rows = Object.entries(r.state).map(([k, v]) => ({ k, v, ...originOf(k, input) })).sort((a, b) => order[a.kind] - order[b.kind]);
  const cells = [h('div', { class: 'hd' }, `Source · ${S.side.source.meta.itemType}`), h('div', { class: 'hd' }), h('div', { class: 'hd' }, `Target · ${S.side.target.meta.itemType}`), h('div', { class: 'hd' })];
  for (const row of rows) {
    if (row.kind === 'copy' && !showCopied) continue;
    const cl = same(row.value, row.v) ? '' : 'hl';
    cells.push(h('div', { class: cl }, h('div', { class: 'f' }, row.from ?? '—'), h('div', { class: 'v' }, show(row.value))), h('div', { class: 'arr ' + cl }, '→'),
      h('div', { class: cl }, h('div', { class: 'f' }, row.k), h('div', { class: 'v' }, show(row.v))),
      h('div', { class: cl }, h('span', { class: 'tag ' + KIND[row.kind][0] }, h('i'), KIND[row.kind][1])));
  }
  for (const req of tgtSchema().required || []) {
    if (req in r.state || tgtSchema().properties[req]?.private) continue;
    const o = originOf(req, input);
    cells.push(h('div', { class: 'hl' }, h('div', { class: 'f' }, o.from ?? '—'), h('div', { class: 'v' }, show(o.value))), h('div', { class: 'arr hl' }, '→'),
      h('div', { class: 'hl' }, h('div', { class: 'f' }, req), h('div', { class: 'v missing' }, 'missing')), h('div', { class: 'hl' }, h('span', { class: 'tag k-bad' }, h('i'), 'Required')));
  }
  fill($('flow'), h('div', { class: 'flow' }, cells));
  $('showCopiedText').textContent = `Show the ${rows.filter((x) => x.kind === 'copy').length} fields copied unchanged`;
  fill($('verdict'), r.errors.length ? h('div', { class: 'banner bad' }, '✕ Rejected by the target: ' + r.errors.join('; '))
    : h('div', { class: 'banner good' }, '✓ Fits the target schema: the target stores this record'));
}

// ---------------------------------------------------------------- step 5
const saveKey = () => ({ target: S.side.target.meta.exchange, source: S.side.source.meta.exchange, itemType: S.side.source.meta.itemType });
async function refreshSaved() {
  const k = saveKey();
  try { S.saved = await api(`/api/mapping?target=${encodeURIComponent(k.target)}&source=${encodeURIComponent(k.source)}&itemType=${encodeURIComponent(k.itemType)}`); }
  catch (e) { S.saved = { error: e.message }; }
}
function renderSave() {
  const sv = S.saved || {};
  $('savePath').textContent = sv.path || sv.error || '…';
  $('saveUrl').textContent = sv.url || '—';
  $('restore').disabled = !sv.committed || sv.text === sv.committed;
  $('save').disabled = !sv.path;
}
async function doSave() {
  fill($('saveOut'), h('p', { class: 'small muted' }, h('span', { class: 'spinner' }), ' Saving…'));
  try {
    const r = await api('/api/save', { ...saveKey(), mapping: S.text });
    S.saved = r;
    fill($('saveOut'), h('div', { class: 'banner good' }, '✓ Saved', r.served === true ? ' · served by the target at the link above' : r.served === false ? '' : ''),
      r.served === false ? h('div', { class: 'banner bad' }, 'The target does not serve the saved file yet: check its mapping folder is mounted') : null,
      r.committed && r.committed !== r.text ? h('p', { class: 'small muted' }, 'This replaces the committed version in your checkout; "Restore committed version" puts it back.') : null);
  } catch (e) { fill($('saveOut'), h('div', { class: 'banner bad' }, 'Save failed: ' + e.message)); }
  renderSave();
}
async function doRestore() {
  try {
    S.saved = await api('/api/restore', saveKey());
    S.text = S.saved.text; S.edited = true; await runTests();
    fill($('saveOut'), h('div', { class: 'banner good' }, '✓ Restored the committed version, and loaded it in step 3'));
  } catch (e) { fill($('saveOut'), h('div', { class: 'banner bad' }, 'Restore failed: ' + e.message)); }
  renderSave();
}
async function doSync() {
  const out = $('syncOut'); $('sync').disabled = true;
  fill(out, h('p', { class: 'small muted' }, h('span', { class: 'spinner' }), ' Restarting the Adapter and syncing…'));
  try {
    const { lines } = await api('/api/sync', { target: saveKey().target, source: saveKey().source });
    const synced = lines.find((l) => l.startsWith('exchange synced')) || '', n = (k) => Number((synced.match(new RegExp(`${k}=(\\d+)`)) || [])[1] || 0);
    const rejected = lines.filter((l) => l.startsWith('record rejected'));
    const portal = S.cfg.exchanges[saveKey().target]?.portal;
    fill(out, 
      synced ? h('div', { class: 'stats' }, stat(n('accepted'), 'Added or changed', 'good'), stat(n('unchanged'), 'Unchanged', ''),
        stat(n('deleted'), 'Removed', n('deleted') ? 'warn' : ''), stat(n('rejected'), 'Rejected', n('rejected') ? 'bad' : '')) : null,
      ...rejected.map((l) => h('div', { class: 'banner bad', style: 'margin-top:6px' }, '✕ ', l.replace('record rejected ', ''))),
      h('p', { class: 'small muted', style: 'margin:12px 0 6px' }, "From the target Adapter's log"), h('div', { class: 'logline' }, lines.join('\n')),
      portal ? h('p', { class: 'small' }, h('a', { href: portal, target: '_blank', rel: 'noopener' }, "Open the target's portal →"), h('span', { class: 'muted' }, '  (search results can lag up to 45 seconds)')) : null);
  } catch (e) { fill(out, h('div', { class: 'banner bad' }, 'Sync failed: ' + e.message)); }
  $('sync').disabled = false;
}
const stat = (n, label, cls) => h('div', { class: 'stat ' + cls }, h('b', {}, n), h('span', {}, label));

// ---------------------------------------------------------------- chrome
const ready = () => S.side.source.schema && S.side.target.schema && S.side.source.meta?.exchange && S.side.target.meta?.exchange;
function renderChrome() {
  const qn = ready() && S.decisions ? openQuestions().length : 0;
  fill($('stepper'), ...STEPS.map(([t, s], i) => h('button', { class: 'step' + (i === S.step ? ' on' : i < S.step ? ' done' : ''), disabled: i > 0 && !ready(), onclick: () => go(i) },
    h('span', { class: 'n' }, i + 1), h('span', {}, h('b', {}, t), h('span', { class: 'sub' }, s)), i === 1 && qn ? h('span', { class: 'badge' }, qn) : null)));
  for (let i = 0; i < STEPS.length; i++) $('p' + i).hidden = i !== S.step;
  $('back').disabled = S.step === 0;
  $('next').hidden = S.step === STEPS.length - 1;
  $('next').disabled = !ready();
  $('next').textContent = S.step < STEPS.length - 1 ? `Next: ${STEPS[S.step + 1][0]} →` : '';
  const chip = (side, color) => S.side[side].schema ? h('span', { class: 'chip' }, h('span', { class: 'dot', style: `background:${color}` }), S.side[side].meta?.exchange || '?', h('small', {}, S.side[side].meta?.itemType || '')) : null;
  fill($('route'), ...[chip('source', '#0ea5e9'), S.side.source.schema && S.side.target.schema ? '→' : null, chip('target', '#4f46e5')].filter(Boolean));
}
async function go(i) {
  if (i > 0 && !ready()) return;
  if (i > 0 && !S.decisions) { analyse(); if (!S.edited) S.text = generate(); }
  S.step = i; renderChrome(); window.scrollTo({ top: 0 });
  if (i === 1) renderCompare();
  if (i === 2) { await refreshSaved(); renderMapping(); }
  if (i === 3) { await runTests(); renderTest(); }
  if (i === 4) { await refreshSaved(); renderSave(); }
}

$('back').onclick = () => go(Math.max(0, S.step - 1));
$('next').onclick = () => go(Math.min(STEPS.length - 1, S.step + 1));
$('edit').onclick = () => {
  const editing = $('editor').hidden;
  $('editor').hidden = !editing; $('code').hidden = editing; $('edit').textContent = editing ? 'Done editing' : 'Edit';
  if (editing) { $('editor').value = S.text; $('editor').focus(); } else renderMapping();
};
$('editor').oninput = (e) => { S.text = e.target.value; S.edited = true; };
$('regen').onclick = () => { S.text = generate(); S.edited = false; $('editor').value = S.text; renderMapping(); };
$('loadSaved').onclick = () => { S.text = S.saved.text; S.edited = true; $('editor').value = S.text; renderMapping(); toast('Loaded ' + S.saved.path); };
$('showCopied').onchange = renderTest;
$('save').onclick = doSave; $('restore').onclick = doRestore; $('sync').onclick = doSync;
$('addRec').onclick = () => {
  try {
    const rec = JSON.parse($('pasteRec').value);
    if (!rec.item_state) throw new Error('needs "item_state"');
    S.records.push({ id: 'pasted ' + (S.records.length + 1), record: { item_state: rec.item_state, item_locations: rec.item_locations || [] }, from: 'pasted' });
    $('pasteErr').textContent = ''; $('pasteRec').value = ''; S.selRec = S.records.length - 1;
    runTests().then(renderTest);
  } catch (e) { $('pasteErr').textContent = e.message; }
};
window.addEventListener('resize', () => S.step === 1 && drawLinks());

(async () => {
  S.cfg = await api('/api/config');
  S.side.source.url = S.cfg.defaults.source; S.side.target.url = S.cfg.defaults.target;
  renderSide('source'); renderSide('target'); renderChrome();
  await Promise.all([loadSide('source'), loadSide('target')]);
})();
