/* Secure Remote Desk - browser client
 * Security model:
 *  - Passphrase + Device ID -> PBKDF2 (600k) -> AES-256-GCM key + secret topic name.
 *  - All signalling (WebRTC offer/answer, incl. DTLS fingerprints) is AES-GCM encrypted,
 *    so the public broker sees only random bytes and nobody can impersonate either side.
 *  - The agent additionally requires a fresh TOTP code and rejects replays.
 *  - Media/input then flows peer-to-peer over DTLS-SRTP (encrypted by WebRTC).
 */
'use strict';

(() => {
  if (window.top !== window.self) { document.body.textContent = 'Blocked: this page cannot be framed.'; throw new Error('framed'); }

  const DEFAULT_BROKER = 'wss://broker.hivemq.com:8884/mqtt';
  const PBKDF2_ITER = 600000;
  const enc = new TextEncoder(), dec = new TextDecoder();
  const $ = (id) => document.getElementById(id);

  const ui = {
    login: $('login'), session: $('session'), deviceId: $('deviceId'), pass: $('pass'),
    totp: $('totp'), broker: $('broker'), turn: $('turn'), turnUser: $('turnUser'),
    turnPass: $('turnPass'), btn: $('connectBtn'), status: $('status'), video: $('screen'),
    info: $('sessInfo'), disc: $('discBtn'), fs: $('fsBtn'),
  };

  // Non-secret conveniences only (never the passphrase).
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch {} },
  };
  ui.deviceId.value = store.get('rd.deviceId') || '';
  ui.broker.value = store.get('rd.broker') || DEFAULT_BROKER;
  ui.turn.value = store.get('rd.turn') || '';
  ui.turnUser.value = store.get('rd.turnUser') || '';

  function setStatus(msg, cls = '') { ui.status.textContent = msg; ui.status.className = 'status ' + cls; }

  const b64 = {
    enc(buf) { let s = ''; const b = new Uint8Array(buf); for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s); },
    dec(str) { const s = atob(str); const b = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i); return b; },
  };
  const hex = (buf) => Array.from(new Uint8Array(buf), (x) => x.toString(16).padStart(2, '0')).join('');
  const normId = (s) => s.toLowerCase().replace(/[^a-z0-9]/g, '');

  async function deriveKeys(passphrase, deviceId) {
    const base = await crypto.subtle.importKey('raw', enc.encode(passphrase.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode('rdesk-v1:' + normId(deviceId)), iterations: PBKDF2_ITER }, base, 512);
    const raw = new Uint8Array(bits);
    const key = await crypto.subtle.importKey('raw', raw.slice(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']);
    const topicId = hex(await crypto.subtle.digest('SHA-256', raw.slice(32))).slice(0, 40);
    raw.fill(0);
    return { key, topicId };
  }

  async function seal(key, obj, dir) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('rdesk-v1:' + dir) }, key, enc.encode(JSON.stringify(obj)));
    const out = new Uint8Array(12 + ct.byteLength); out.set(iv); out.set(new Uint8Array(ct), 12);
    return b64.enc(out);
  }
  async function open(key, text, dir) {
    const data = b64.dec(text);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.slice(0, 12), additionalData: enc.encode('rdesk-v1:' + dir) }, key, data.slice(12));
    return JSON.parse(dec.decode(pt));
  }
  const randHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));

  let pc = null, dc = null, client = null, idleTimer = null;

  function waitIce(pc) {
    if (pc.iceGatheringState === 'complete') return Promise.resolve();
    return new Promise((res) => {
      const t = setTimeout(res, 4000);
      pc.addEventListener('icegatheringstatechange', () => { if (pc.iceGatheringState === 'complete') { clearTimeout(t); res(); } });
    });
  }

  async function connect() {
    const deviceId = ui.deviceId.value.trim(), pass = ui.pass.value, code = ui.totp.value.trim();
    const brokerUrl = ui.broker.value.trim() || DEFAULT_BROKER;
    if (!deviceId || !pass) return setStatus('Enter Device ID and passphrase.', 'err');
    if (!/^\d{6}$/.test(code)) return setStatus('Enter the 6-digit code from your authenticator app.', 'err');
    if (!/^wss:\/\//i.test(brokerUrl)) return setStatus('Broker must use wss:// (encrypted).', 'err');
    store.set('rd.deviceId', deviceId); store.set('rd.broker', brokerUrl);
    store.set('rd.turn', ui.turn.value.trim()); store.set('rd.turnUser', ui.turnUser.value.trim());

    ui.btn.disabled = true;
    try {
      setStatus('Deriving encryption key…');
      const { key, topicId } = await deriveKeys(pass, deviceId);
      ui.pass.value = ''; ui.totp.value = '';

      const iceServers = [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302'] }];
      if (ui.turn.value.trim()) iceServers.push({ urls: ui.turn.value.trim(), username: ui.turnUser.value.trim(), credential: ui.turnPass.value });

      pc = new RTCPeerConnection({ iceServers });
      pc.addTransceiver('video', { direction: 'recvonly' });
      dc = pc.createDataChannel('input', { ordered: true });
      pc.ontrack = (ev) => { ui.video.srcObject = ev.streams[0] || new MediaStream([ev.track]); };
      pc.onconnectionstatechange = () => {
        const s = pc && pc.connectionState;
        if (s === 'connected') onConnected();
        if (s === 'failed') { teardown(); setStatus('Connection failed (firewall?). Try adding a TURN server under Advanced.', 'err'); }
        if (s === 'disconnected' || s === 'closed') { teardown(); setStatus('Disconnected.', ''); }
      };

      await pc.setLocalDescription(await pc.createOffer());
      setStatus('Gathering network routes…');
      await waitIce(pc);

      setStatus('Contacting your PC…');
      const session = randHex(16);
      const replyTopic = `rdesk/${topicId}/c/${session}`;
      client = mqtt.connect(brokerUrl, { clientId: 'rdc_' + randHex(8), clean: true, reconnectPeriod: 0, connectTimeout: 10000, timerVariant: 'native' });

      const answer = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('No reply from your PC. Is the agent running and online?')), 25000);
        client.on('error', (e) => { clearTimeout(timer); reject(new Error('Broker error: ' + e.message)); });
        client.on('connect', () => {
          client.subscribe(replyTopic, { qos: 1 }, async (err) => {
            if (err) { clearTimeout(timer); return reject(err); }
            const msg = { type: 'offer', sdp: pc.localDescription.sdp, totp: code, ts: Date.now(), nonce: randHex(16), session };
            client.publish(`rdesk/${topicId}/agent`, await seal(key, msg, 'c2a'), { qos: 1 });
          });
        });
        client.on('message', async (_t, payload) => {
          try {
            const m = await open(key, payload.toString(), 'a2c');
            if (m.session !== session) return;
            clearTimeout(timer);
            if (m.type === 'answer') resolve(m);
            else reject(new Error(m.error || 'Rejected by your PC.'));
          } catch { /* not for us / forged - ignore */ }
        });
      });
      client.end(true); client = null;

      setStatus('Establishing encrypted link…');
      await pc.setRemoteDescription({ type: 'answer', sdp: answer.sdp });
    } catch (e) {
      teardown();
      setStatus(e.message || String(e), 'err');
    } finally {
      ui.btn.disabled = false;
    }
  }

  function onConnected() {
    ui.login.classList.add('hidden');
    ui.session.classList.remove('hidden');
    ui.video.focus();
    setStatus('');
    resetIdle();
  }

  function teardown() {
    clearTimeout(idleTimer);
    releaseAll();
    try { dc && dc.close(); } catch {}
    try { pc && pc.close(); } catch {}
    try { client && client.end(true); } catch {}
    dc = pc = client = null;
    ui.video.srcObject = null;
    if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
    ui.session.classList.add('hidden');
    ui.login.classList.remove('hidden');
  }

  // Auto-disconnect after 30 min without input (in case you forget an open tab at the office).
  function resetIdle() {
    clearTimeout(idleTimer);
    idleTimer = setTimeout(() => { teardown(); setStatus('Disconnected after 30 minutes of inactivity.'); }, 30 * 60 * 1000);
  }

  // ---------- input ----------
  const send = (o) => { if (dc && dc.readyState === 'open') { dc.send(JSON.stringify(o)); resetIdle(); } };
  const down = new Set();

  function videoPos(e) {
    const v = ui.video, r = v.getBoundingClientRect();
    const vw = v.videoWidth, vh = v.videoHeight;
    if (!vw || !vh) return null;
    const scale = Math.min(r.width / vw, r.height / vh);
    const w = vw * scale, h = vh * scale;
    const x = (e.clientX - r.left - (r.width - w) / 2) / w;
    const y = (e.clientY - r.top - (r.height - h) / 2) / h;
    if (x < 0 || x > 1 || y < 0 || y > 1) return null;
    return { x: +x.toFixed(5), y: +y.toFixed(5) };
  }

  let lastMove = 0;
  ui.video.addEventListener('mousemove', (e) => {
    const now = performance.now(); if (now - lastMove < 16) return; lastMove = now;
    const p = videoPos(e); if (p) send({ t: 'mm', ...p });
  });
  ui.video.addEventListener('mousedown', (e) => { e.preventDefault(); ui.video.focus(); const p = videoPos(e); if (p) send({ t: 'md', b: e.button, ...p }); });
  ui.video.addEventListener('mouseup', (e) => { e.preventDefault(); const p = videoPos(e) || {}; send({ t: 'mu', b: e.button, ...p }); });
  ui.video.addEventListener('contextmenu', (e) => e.preventDefault());
  ui.video.addEventListener('wheel', (e) => {
    e.preventDefault();
    const unit = e.deltaMode === 1 ? 1 : 40;
    send({ t: 'wh', dx: Math.round(-e.deltaX / unit), dy: Math.round(-e.deltaY / unit) });
  }, { passive: false });

  ui.video.addEventListener('keydown', (e) => {
    e.preventDefault();
    if (e.repeat && !down.has(e.code)) return;
    down.add(e.code);
    send({ t: 'kd', c: e.code, k: e.key });
  });
  ui.video.addEventListener('keyup', (e) => { e.preventDefault(); down.delete(e.code); send({ t: 'ku', c: e.code, k: e.key }); });
  function releaseAll() { for (const c of down) send({ t: 'ku', c, k: '' }); down.clear(); }
  ui.video.addEventListener('blur', releaseAll);
  window.addEventListener('blur', releaseAll);

  const COMBO_CODES = { Meta: 'MetaLeft', Alt: 'AltLeft', Control: 'ControlLeft', Shift: 'ShiftLeft', Tab: 'Tab', Escape: 'Escape' };
  document.querySelectorAll('#toolbar [data-combo]').forEach((b) => b.addEventListener('click', () => {
    const codes = b.dataset.combo.split('+').map((k) => COMBO_CODES[k] || k);
    codes.forEach((c) => send({ t: 'kd', c, k: '' }));
    codes.slice().reverse().forEach((c) => send({ t: 'ku', c, k: '' }));
    ui.video.focus();
  }));

  ui.fs.addEventListener('click', async () => {
    try {
      await ui.session.requestFullscreen();
      if (navigator.keyboard && navigator.keyboard.lock) await navigator.keyboard.lock(); // lets Alt+Tab, Win etc. pass through (Chrome/Edge)
      ui.video.focus();
    } catch {}
  });

  ui.disc.addEventListener('click', () => { teardown(); setStatus('Disconnected.'); });
  ui.btn.addEventListener('click', connect);
  [ui.deviceId, ui.pass, ui.totp].forEach((el) => el.addEventListener('keydown', (e) => { if (e.key === 'Enter') connect(); }));
  window.addEventListener('beforeunload', teardown);
})();
