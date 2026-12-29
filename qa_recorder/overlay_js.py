# the javascript that actually runs inside the browser tab. kept out of
# recorder.py since it's really a different language doing a different job.
#
# TRACKER_JS_TEMPLATE - injected once per page: click tracker + floating panel
# DOM_CHECK_JS        - run on demand to check the current page for ui problems

TRACKER_JS_TEMPLATE = r"""
window.__QA_PRIVACY__ = __PRIVACY__;

(function(){
  function qaLabelFor(el) {
    try {
      const testid = el.getAttribute && el.getAttribute('data-testid');
      if (testid) return 'testid:' + testid;
      const aria = el.getAttribute && el.getAttribute('aria-label');
      if (aria) return 'aria:' + aria.slice(0,40);
      const role = el.getAttribute && el.getAttribute('role');
      const tag = el.tagName ? el.tagName.toLowerCase() : 'node';
      if (!window.__QA_PRIVACY__) {
        const inTable = el.closest && el.closest('table, tr, td, th');
        if (!inTable) {
          const txt = (el.innerText || el.textContent || '').trim();
          if (txt && txt.length <= 40) return 'text:' + txt;
        }
      }
      return role ? ('role:' + role + ':' + tag) : ('tag:' + tag);
    } catch (e) { return 'unknown'; }
  }
  document.addEventListener('click', function(ev){
    try {
      const el = ev.target;
      window.qa_click({ t: Date.now(), url: location.href, label: qaLabelFor(el) });
    } catch(e) {}
  }, true);
})();

(function(){
  try {
    window.__qa_perf__ = {lcp:null, cls:0};
    try {
      new PerformanceObserver(function(list){
        const entries = list.getEntries();
        const last = entries[entries.length-1];
        if (last) window.__qa_perf__.lcp = last.renderTime || last.loadTime || last.startTime;
      }).observe({type:'largest-contentful-paint', buffered:true});
      new PerformanceObserver(function(list){
        for (const entry of list.getEntries()){
          if (!entry.hadRecentInput) window.__qa_perf__.cls += entry.value;
        }
      }).observe({type:'layout-shift', buffered:true});
    } catch(e) {}
  } catch(e) {}
})();

// floating panel lives in a shadow root so the app's CSS can't touch it,
// and so it never shows up in bug screenshots (see __qa_hide_overlay__)
(function(){
  try {
    const host = document.createElement('div');
    host.id = '__qa_overlay_host__';
    const shadow = host.attachShadow({mode:'open'});
    shadow.innerHTML = `
      <style>
        .panel{position:fixed;bottom:10px;right:10px;z-index:2147483647;font-family:sans-serif;font-size:11px;background:#222;color:#fff;padding:6px;border-radius:6px;opacity:0.88;display:flex;gap:4px;}
        .panel button{font-size:10px;padding:4px 6px;cursor:pointer;background:#444;color:#fff;border:1px solid #666;border-radius:4px;}
        .modal{position:fixed;inset:0;background:rgba(0,0,0,0.5);z-index:2147483647;display:none;align-items:center;justify-content:center;font-family:sans-serif;}
        .modal.open{display:flex;}
        .box{background:#fff;color:#111;padding:14px;border-radius:8px;width:320px;display:flex;flex-direction:column;gap:8px;}
        .box h3{margin:0;font-size:13px;}
        .box input, .box textarea{font-size:12px;padding:6px;border:1px solid #ccc;border-radius:4px;width:100%;box-sizing:border-box;}
        .box .row{display:flex;gap:6px;justify-content:flex-end;}
        .box button{font-size:12px;padding:5px 10px;cursor:pointer;border-radius:4px;border:1px solid #888;}
      </style>
      <div class="panel">
        <button data-a="bug">Bug (^+Shift+B)</button>
        <button data-a="mark">Mark (^+Shift+M)</button>
        <button data-a="note">Note (^+Shift+N)</button>
        <button data-a="check">Check UI (^+Shift+S)</button>
      </div>
      <div class="modal" id="modal">
        <div class="box">
          <h3 id="m-title">Title</h3>
          <input id="m-f1" />
          <textarea id="m-f2" rows="2" style="display:none"></textarea>
          <div class="row"><button id="m-cancel">Cancel</button><button id="m-save">Save</button></div>
        </div>
      </div>`;
    let currentKind = null;
    function openModal(kind){
      currentKind = kind;
      const modal = shadow.getElementById('modal');
      const title = shadow.getElementById('m-title');
      const f1 = shadow.getElementById('m-f1');
      const f2 = shadow.getElementById('m-f2');
      f1.value=''; f2.value=''; f2.style.display='none'; f1.placeholder='';
      if (kind==='bug'){ title.textContent='Report bug: title'; f1.placeholder='short title'; f2.style.display='block'; f2.placeholder='notes (optional)'; }
      else if (kind==='mark'){ title.textContent='Context marker'; f1.placeholder='e.g. switched to branch McLaren'; }
      else if (kind==='note'){ title.textContent='What are you doing?'; f1.placeholder='what you are doing'; f2.style.display='block'; f2.placeholder='what you expect'; }
      modal.classList.add('open');
      setTimeout(function(){ f1.focus(); }, 30);
    }
    function closeModal(){ shadow.getElementById('modal').classList.remove('open'); currentKind=null; }
    function save(){
      const f1 = shadow.getElementById('m-f1').value;
      const f2 = shadow.getElementById('m-f2').value;
      const base = {t: Date.now(), url: location.href};
      if (currentKind==='bug') window.qa_report_bug(Object.assign({}, base, {title:f1, notes:f2}));
      else if (currentKind==='mark') window.qa_context_marker(Object.assign({}, base, {note:f1}));
      else if (currentKind==='note') window.qa_note(Object.assign({}, base, {doing:f1, expect:f2}));
      closeModal();
    }
    function ready(){
      document.documentElement.appendChild(host);
      shadow.querySelectorAll('.panel button').forEach(function(b){
        b.addEventListener('click', function(){
          const a = b.getAttribute('data-a');
          if (a==='check') window.qa_run_ui_checks({t:Date.now(), url: location.href});
          else openModal(a);
        });
      });
      shadow.getElementById('m-save').addEventListener('click', save);
      shadow.getElementById('m-cancel').addEventListener('click', closeModal);
      shadow.addEventListener('keydown', function(ev){ ev.stopPropagation(); if (ev.key==='Enter' && ev.ctrlKey) save(); if (ev.key==='Escape') closeModal(); });
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', ready); else ready();
    window.__qa_hide_overlay__ = function(hide){ host.style.setProperty('display', hide ? 'none' : '', 'important'); };
    document.addEventListener('keydown', function(ev){
      if (!ev.ctrlKey || !ev.shiftKey) return;
      const k = (ev.key||'').toLowerCase();
      if (k==='b'){ ev.preventDefault(); openModal('bug'); }
      else if (k==='m'){ ev.preventDefault(); openModal('mark'); }
      else if (k==='n'){ ev.preventDefault(); openModal('note'); }
      else if (k==='s'){ ev.preventDefault(); window.qa_run_ui_checks({t:Date.now(), url: location.href}); }
    }, true);
  } catch(e) { try { console.error('QA overlay failed', e); } catch(e2) {} }
})();
"""

DOM_CHECK_JS = r"""
() => {
  const issues = [];
  function addIssue(type, detail, meta) { issues.push({type: type, detail: String(detail).slice(0,200), meta: meta || {}}); }

  const imgs = Array.from(document.images || []);
  let brokenCount = 0, noAltCount = 0;
  imgs.forEach(img => { if (img.complete && img.naturalWidth === 0) brokenCount++; if (!img.alt || img.alt.trim()==='') noAltCount++; });
  if (brokenCount>0) addIssue('broken_image', brokenCount + ' image(s) failed to load', {count:brokenCount});
  if (noAltCount>0) addIssue('missing_alt', noAltCount + ' image(s) missing alt text', {count:noAltCount});

  const clickable = Array.from(document.querySelectorAll('button, a[href], [role="button"]'));
  let noName = 0;
  clickable.forEach(el => { const txt=(el.innerText||'').trim(); const aria=el.getAttribute('aria-label'); const title=el.getAttribute('title'); if (!txt && !aria && !title) noName++; });
  if (noName>0) addIssue('no_accessible_name', noName + ' clickable element(s) with no accessible name', {count:noName});

  const fields = Array.from(document.querySelectorAll('input, select, textarea'));
  let noLabel = 0;
  fields.forEach(f => {
    if (f.type === 'hidden') return;
    const id = f.id;
    const hasLabel = id && document.querySelector('label[for="'+CSS.escape(id)+'"]');
    const aria = f.getAttribute('aria-label') || f.getAttribute('aria-labelledby');
    if (!hasLabel && !aria) noLabel++;
  });
  if (noLabel>0) addIssue('field_no_label', noLabel + ' form field(s) without a label', {count:noLabel});

  const ids = {};
  document.querySelectorAll('[id]').forEach(el => { ids[el.id] = (ids[el.id]||0)+1; });
  const dupes = Object.keys(ids).filter(k => ids[k]>1);
  if (dupes.length>0) addIssue('duplicate_id', dupes.length + ' duplicate id(s)', {sample: dupes.slice(0,5)});

  const BAD = ['undefined','null','NaN','[object Object]','Invalid Date'];
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null);
  let node, suspHits = 0, suspSample = null;
  while ((node = walker.nextNode())) { const t=(node.nodeValue||'').trim(); if (BAD.includes(t)) { suspHits++; if (!suspSample) suspSample=t; } }
  if (suspHits>0) addIssue('suspicious_text', suspHits + ' element(s) show raw placeholder text', {sample: suspSample});

  const dw = document.documentElement.scrollWidth, cw = document.documentElement.clientWidth;
  if (dw > cw + 5) addIssue('horizontal_overflow', 'page scrolls horizontally ('+dw+'px content vs '+cw+'px viewport)', {});

  let beyond = 0;
  const all = document.body.querySelectorAll('*');
  for (let i=0; i<all.length && i<800; i++) { const r = all[i].getBoundingClientRect(); if (r.width>0 && r.right > window.innerWidth + 5) beyond++; }
  if (beyond>0) addIssue('beyond_viewport', beyond + ' element(s) extend past the viewport (sampled first 800)', {count:beyond});

  const spinners = Array.from(document.querySelectorAll('[class*="spin" i], [class*="loading" i], [role="status"]'));
  let visibleSpinners = 0;
  spinners.forEach(s => { const r = s.getBoundingClientRect(); if (r.width>0 && r.height>0) visibleSpinners++; });
  if (visibleSpinners>0) addIssue('spinner_visible', visibleSpinners + ' loading/spinner element(s) still visible', {count:visibleSpinners});

  const bodyText = document.body.innerText || '';
  const m = bodyText.match(/Showing\s+(\d+)\s+of\s+(\d+)/i);
  const showing = m ? {shown:m[1], total:m[2]} : null;

  const perf = window.__qa_perf__ || {};
  let loadTime = null;
  try { const nav = performance.getEntriesByType('navigation')[0]; if (nav) loadTime = Math.round(nav.loadEventEnd - nav.startTime); } catch(e) {}

  return {issues: issues, showing: showing, perf: {lcp: perf.lcp, cls: perf.cls, loadTimeMs: loadTime}};
}
"""
