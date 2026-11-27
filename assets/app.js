document.addEventListener('DOMContentLoaded', () => {
  /* ---------- Mobile menu ---------- */
  const menuToggle = document.querySelector('.menu-toggle');
  const nav = document.querySelector('.nav');
  if (menuToggle && nav) {
    menuToggle.addEventListener('click', () => {
      const open = nav.classList.toggle('open');
      menuToggle.setAttribute('aria-expanded', String(open));
    });
  }

  /* ---------- Certificate: print button ---------- */
  document.querySelectorAll('[data-print]').forEach(b => b.addEventListener('click', () => window.print()));

  /* ---------- Phishing simulator ---------- */
  const inboxList = document.getElementById('inbox-list');
  if (!inboxList) return; // not on the simulator page

  // The messages come from the server. The answer key does NOT: grading happens on the server,
  // and each answer is only revealed after you submit it.
  const data = JSON.parse(document.getElementById('sim-data').textContent);
  const samples = data.samples;

  const GROUPS = ['All', 'Email', 'SMS', 'Voice', 'Social & chat', 'QR & web'];
  const CHANNEL_LABELS = { email: 'SAMPLE EMAIL', sms: 'SAMPLE TEXT MESSAGE', voice: 'SAMPLE PHONE CALL', social: 'SAMPLE SOCIAL MEDIA MESSAGE', chat: 'SAMPLE CHAT MESSAGE', qr: 'SAMPLE QR CODE', web: 'SAMPLE WEB PAGE' };

  const content = document.getElementById('message-content');
  const feedback = document.getElementById('feedback');
  const nextButton = document.getElementById('next-message');
  const channelLabel = document.getElementById('channel-label');
  const countLabel = document.getElementById('inbox-count');
  const filterRow = document.getElementById('sim-filters');
  const statsText = document.getElementById('sim-stats-text');
  const resetButton = document.getElementById('sim-reset');
  const toolbar = document.querySelector('.sim-toolbar');
  const actButton = document.querySelector('[data-decision="act"]');
  const refuseButton = document.querySelector('[data-decision="refuse"]');

  let filter = 'All';
  let currentId = samples[0].id;
  const answered = new Map(); // id -> result returned by the server

  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  };
  const visible = () => samples.filter(s => filter === 'All' || s.group === filter);
  const byId = id => samples.find(s => s.id === id);

  /* ----- renderers for each channel ----- */
  function renderEmail(s) {
    const wrap = el('div', 'sim-view');
    wrap.append(el('div', 'email-subject', s.subject));
    const meta = el('div', 'email-meta');
    meta.append(el('div', 'sender-avatar ' + s.av, s.avatar));
    const who = el('div');
    who.append(el('strong', '', s.sender), el('small', '', s.address), el('small', '', 'To: Training participant'));
    meta.append(who);
    wrap.append(meta);
    const body = el('div', 'email-body');
    s.lines.forEach(l => body.append(el('p', '', l)));
    if (s.link) { const p = el('p'); p.append(el('span', 'fake-link', s.link)); body.append(p); }
    if (s.closing) body.append(el('p', '', s.closing));
    wrap.append(body);
    return wrap;
  }

  function renderChat(s) {
    const wrap = el('div', 'chat');
    const head = el('div', 'chat-head');
    head.append(el('div', 'sender-avatar ' + s.av, s.avatar));
    const who = el('div');
    who.append(el('strong', '', s.contact), el('small', '', s.contactSub));
    head.append(who);
    const body = el('div', 'chat-body');
    body.append(el('div', 'chat-time', s.time || 'Today'));
    s.lines.forEach(l => body.append(el('div', 'bubble', l)));
    if (s.link) { const b = el('div', 'bubble'); b.append(el('span', 'fake-link', s.link)); body.append(b); }
    wrap.append(head, body);
    return wrap;
  }

  function renderVoice(s) {
    const wrap = el('div', 'call');
    wrap.append(el('div', 'call-tag', '📞 Incoming call'), el('strong', 'call-name', s.contact), el('small', 'call-sub', s.contactSub));
    const tr = el('div', 'transcript');
    tr.append(el('div', 'transcript-title', 'What the caller says'));
    s.lines.forEach(l => tr.append(el('p', '', l)));
    wrap.append(tr);
    return wrap;
  }

  function renderQr(s) {
    const wrap = el('div', 'poster');
    wrap.append(el('div', 'poster-title', s.title));
    const box = el('div', 'qr-box');
    for (let i = 0; i < 81; i++) {
      const r = Math.floor(i / 9), c = i % 9;
      const finder = (r < 3 && c < 3) || (r < 3 && c > 5) || (r > 5 && c < 3);
      const on = finder ? !(r % 3 === 1 && c % 3 === 1) || (r === 1 && c === 1) || (r === 1 && c === 7) || (r === 7 && c === 1) : ((i * 7 + r * 3) % 5) < 2;
      box.append(el('span', on ? 'on' : ''));
    }
    wrap.append(box, el('p', 'poster-caption', s.caption), el('small', 'poster-note', 'Demo only: this is not a scannable QR code.'));
    return wrap;
  }

  function renderWeb(s) {
    const wrap = el('div', 'browser');
    const bar = el('div', 'browser-bar');
    bar.append(el('span', 'dot'), el('span', 'dot'), el('span', 'dot'), el('div', 'address', '🔒 ' + s.url));
    const page = el('div', s.popup ? 'scare' : 'fake-form');
    page.append(el('h3', '', s.pageTitle), el('p', '', s.pageText));
    if (s.popup) {
      const btn = el('button', 'btn btn-danger-outline', '☎ +1 555-0142 (demo only)');
      btn.type = 'button'; btn.disabled = true;
      page.append(btn);
    } else {
      s.fields.forEach((label, i) => {
        const f = el('div', 'field');
        const lab = el('label', '', label);
        const input = el('input');
        input.type = i === s.fields.length - 1 ? 'password' : 'text';
        input.disabled = true;
        input.id = 'demo-field-' + i;
        lab.htmlFor = input.id;
        f.append(lab, input);
        page.append(f);
      });
      const btn = el('button', 'btn btn-primary', 'Sign in (demo disabled)');
      btn.type = 'button'; btn.disabled = true;
      page.append(btn);
    }
    wrap.append(bar, page);
    return wrap;
  }

  function renderSample(s) {
    content.replaceChildren();
    if (s.scenario) {
      const sc = el('div', 'scenario');
      sc.append(el('strong', '', 'Scenario: '), document.createTextNode(s.scenario));
      content.append(sc);
    }
    const map = { email: renderEmail, sms: renderChat, social: renderChat, chat: renderChat, voice: renderVoice, qr: renderQr, web: renderWeb };
    content.append(map[s.channel](s));
    channelLabel.textContent = CHANNEL_LABELS[s.channel];
    actButton.textContent = s.act || '↗ Click the link';
    refuseButton.textContent = s.refuse || '✓ Ignore / delete';
  }

  /* ----- feedback (details come back from the server) ----- */
  function showFeedback(r) {
    feedback.hidden = false;
    feedback.className = 'feedback-box ' + (r.correct ? 'correct' : 'incorrect');
    feedback.replaceChildren();

    let heading;
    if (r.legit) heading = r.correct ? 'Nice judgment: this one is legitimate.' : 'Careful: this one was legitimate in context.';
    else heading = r.correct ? 'We got eagle eyes over here! 🦅' : 'You’ve been hit by a smooth criminal! 🕶️';

    feedback.append(el('strong', '', heading));
    feedback.append(el('span', 'attack-type', (r.legit ? 'Message type: ' : 'Attack type: ') + r.type));
    feedback.append(el('span', '', r.explanation));
    feedback.append(el('span', 'flag-title', r.legit ? 'Why this looks safe' : 'Warning signs'));
    const ul = el('ul', 'flag-list');
    r.flags.forEach(f => ul.append(el('li', '', f)));
    feedback.append(ul);
  }

  /* ----- talking to the server ----- */
  function post(action, fields) {
    const fd = new FormData();
    fd.append('action', action);
    fd.append('csrf_token', toolbar ? toolbar.dataset.csrf : '');
    Object.keys(fields || {}).forEach(k => fd.append(k, fields[k]));
    return fetch('index.php?page=simulator', { method: 'POST', body: fd, credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(r => { if (!r.ok) throw new Error('request failed'); return r.json(); });
  }

  /* ----- inbox, filters, stats ----- */
  let serverSaved = !!data.progress.saved;

  function updateStats() {
    const total = samples.length;
    let correct = 0;
    answered.forEach(v => { if (v.correct) correct++; });
    if (answered.size >= total) {
      statsText.textContent = 'Simulation complete: ' + correct + ' of ' + total + ' correct.' + (serverSaved ? ' Result saved.' : '');
    } else {
      statsText.textContent = 'Reviewed ' + answered.size + ' of ' + total + ' · Correct: ' + correct;
    }
  }

  function renderInbox() {
    const list = visible();
    countLabel.textContent = list.length + ' SAMPLE MESSAGE' + (list.length === 1 ? '' : 'S');
    inboxList.replaceChildren();
    list.forEach(s => {
      const btn = el('button', 'inbox-item' + (s.id === currentId ? ' selected' : ''));
      btn.type = 'button';
      btn.dataset.id = s.id;
      btn.append(el('span', 'sender-avatar ' + s.av, s.avatar));
      const txt = el('span', 'inbox-text');
      txt.append(el('strong', '', s.label), el('small', '', s.preview));
      btn.append(txt);
      const res = answered.get(s.id);
      if (!res) btn.append(el('span', 'unread-dot'));
      else btn.append(el('span', 'result-mark ' + (res.correct ? 'ok' : 'miss'), res.correct ? '✓' : '✗'));
      btn.addEventListener('click', () => showSample(s.id));
      inboxList.append(btn);
    });
  }

  function renderFilters() {
    filterRow.replaceChildren();
    GROUPS.forEach(g => {
      const b = el('button', 'chip' + (g === filter ? ' active' : ''), g);
      b.type = 'button';
      b.setAttribute('aria-pressed', String(g === filter));
      b.addEventListener('click', () => {
        filter = g;
        const list = visible();
        if (!list.some(s => s.id === currentId)) currentId = list[0].id;
        renderFilters();
        showSample(currentId);
      });
      filterRow.append(b);
    });
  }

  function showSample(id) {
    currentId = id;
    const s = byId(id);
    renderSample(s);
    renderInbox();
    const res = answered.get(id);
    nextButton.hidden = true;
    feedback.hidden = true;
    actButton.disabled = false;
    refuseButton.disabled = false;
    if (res) {
      showFeedback(res);
      actButton.disabled = true;
      refuseButton.disabled = true;
      nextButton.hidden = false;
    }
    const list = visible();
    nextButton.textContent = list[list.length - 1].id === id ? 'Back to first sample ↻' : 'Next sample →';
  }

  [actButton, refuseButton].forEach(button => {
    button.addEventListener('click', () => {
      if (answered.has(currentId)) return;
      const id = currentId;
      actButton.disabled = true;
      refuseButton.disabled = true;
      post('sim_answer', { id: id, choice: button.dataset.decision })
        .then(d => {
          if (!d || !d.ok) throw new Error('bad response');
          answered.set(id, d.result);
          serverSaved = !!d.saved;
          showSample(currentId);
          updateStats();
        })
        .catch(() => {
          actButton.disabled = false;
          refuseButton.disabled = false;
          statsText.textContent = 'Could not reach the server. Please try again.';
        });
    });
  });

  nextButton.addEventListener('click', () => {
    const list = visible();
    const i = list.findIndex(s => s.id === currentId);
    showSample(list[(i + 1) % list.length].id);
  });

  resetButton.addEventListener('click', () => {
    post('sim_reset')
      .then(() => {
        answered.clear();
        serverSaved = false;
        updateStats();
        showSample(visible()[0].id);
      })
      .catch(() => { statsText.textContent = 'Could not restart. Please try again.'; });
  });

  // Resume a run that was already in progress
  Object.keys(data.progress.results).forEach(id => answered.set(id, data.progress.results[id]));

  renderFilters();
  updateStats();
  showSample(currentId);
});
