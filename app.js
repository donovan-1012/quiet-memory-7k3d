/* ================= 美好 · 回忆录 ================= */
(function () {
  'use strict';

  let DATA = window.MEMOIR_DATA || { photos: [], yearMin: 2023, yearMax: 2026, total: 0 };
  let BUILTIN_IDS = new Set(DATA.photos.map(function (p) { return p.id; }));
  const SECURE = window.MEMOIR_SECURE === true;

  const K_ACCOUNTS = 'memoir.accounts.v1';
  const K_SESSION = 'memoir.session.v1';
  const K_HIDDEN = 'memoir.hidden.v1';
  const K_CUSTOM = 'memoir.custom.v1';
  const DB_NAME = 'memoir-db';
  const DB_STORE = 'photos';

  const state = {
    custom: [],
    hidden: new Set(),
    manage: false,
    items: [],
    lbIndex: -1,
    heroTimer: null,
    observer: null,
    storeMode: 'idb',
  };

  const $ = function (sel, root) { return (root || document).querySelector(sel); };
  const $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  /* ---------- 加密模式：口令解密 ---------- */
  const secure = { key: null, unlocked: false, cache: new Map(), cfg: null };

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }
  async function getSecureConfig() {
    if (!secure.cfg) {
      secure.cfg = await fetch('secure.json', { cache: 'no-store' }).then(function (r) { return r.json(); });
    }
    return secure.cfg;
  }
  async function deriveSecureKey(passphrase) {
    const cfg = await getSecureConfig();
    const base = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: b64ToBytes(cfg.salt), iterations: cfg.iterations, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['decrypt', 'encrypt']
    );
  }
  async function decryptBytes(buffer, key) {
    const iv = new Uint8Array(buffer, 0, 12);
    const payload = new Uint8Array(buffer, 12);
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, payload);
  }
  async function loadEncryptedData(passphrase) {
    const key = await deriveSecureKey(passphrase);
    const buf = await fetch('data.bin', { cache: 'no-store' }).then(function (r) {
      if (!r.ok) throw new Error('data ' + r.status);
      return r.arrayBuffer();
    });
    const plain = await decryptBytes(buf, key);   // 口令错误时这里会抛错
    const text = new TextDecoder().decode(plain);
    const parsed = JSON.parse(text);
    secure.key = key;
    return parsed;
  }
  function secureMime(path) {
    if (path.indexOf('/video/') !== -1) return 'video/mp4';
    return 'image/jpeg';
  }
  function ensureSecureUrl(path) {
    if (!SECURE || /^data:/.test(String(path || ''))) return Promise.resolve(path);
    if (secure.cache.has(path)) return secure.cache.get(path);
    const p = (async function () {
      if (!secure.key) throw new Error('locked');
      const res = await fetch(path);
      if (!res.ok) throw new Error('asset ' + res.status);
      const buf = await res.arrayBuffer();
      const plain = await decryptBytes(buf, secure.key);
      const blob = new Blob([plain], { type: secureMime(path) });
      return URL.createObjectURL(blob);
    })();
    secure.cache.set(path, p);
    p.catch(function () { secure.cache.delete(path); });
    return p;
  }
  function lockSecure() {
    secure.unlocked = false;
    secure.key = null;
    secure.cache.forEach(function (p) {
      p.then(function (u) { try { URL.revokeObjectURL(u); } catch (e) { /* ignore */ } }).catch(function () {});
    });
    secure.cache.clear();
    online.enabled = false;
    online.token = ''; online.owner = ''; online.repo = ''; online.branch = 'main';
  }
  function observeSecure(el, cb) {
    if (!('IntersectionObserver' in window)) { cb(); return; }
    const io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (en.isIntersecting) { io.disconnect(); cb(); }
      });
    }, { rootMargin: '500px 0px' });
    io.observe(el);
  }

  /* ---------- 在线共享编辑：把增删写回 GitHub 仓库 ---------- */
  const online = { enabled: false, token: '', owner: '', repo: '', branch: 'main', busy: false };

  function bytesToBase64(u8) {
    let s = '';
    const chunk = 0x8000;
    for (let i = 0; i < u8.length; i += chunk) {
      s += String.fromCharCode.apply(null, u8.subarray(i, i + chunk));
    }
    return btoa(s);
  }
  function base64ToBytes(b64) {
    const bin = atob(String(b64).replace(/\s+/g, ''));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function dataUrlToBytes(url) {
    return base64ToBytes(String(url).slice(String(url).indexOf(',') + 1));
  }
  async function encryptBytes(plain, key) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, plain);
    const out = new Uint8Array(12 + cipher.byteLength);
    out.set(iv, 0);
    out.set(new Uint8Array(cipher), 12);
    return out;
  }
  async function ghApi(method, path, body) {
    const res = await fetch('https://api.github.com' + path, {
      method: method,
      headers: {
        'Authorization': 'Bearer ' + online.token,
        'Accept': 'application/vnd.github+json',
        'Content-Type': 'application/json',
        'X-GitHub-Api-Version': '2022-11-28'
      },
      body: body ? JSON.stringify(body) : undefined
    });
    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch (e) { data = {}; }
    if (!res.ok) {
      const err = new Error((data && data.message) || ('GitHub API ' + res.status));
      err.status = res.status;
      throw err;
    }
    return data;
  }
  async function loadEditConfig() {
    online.enabled = false;
    online.token = ''; online.owner = ''; online.repo = ''; online.branch = 'main';
    try {
      const res = await fetch('edit.bin', { cache: 'no-store' });
      if (!res.ok) return;
      const buf = await res.arrayBuffer();
      const plain = await decryptBytes(buf, secure.key);
      const cfg = JSON.parse(new TextDecoder().decode(plain));
      if (cfg && cfg.token && cfg.owner && cfg.repo) {
        online.token = cfg.token;
        online.owner = cfg.owner;
        online.repo = cfg.repo;
        online.branch = cfg.branch || 'main';
        online.enabled = true;
      }
    } catch (e) { online.enabled = false; }
  }
  async function fetchLatestManifest(ref) {
    const cur = await ghApi('GET', '/repos/' + online.owner + '/' + online.repo +
      '/contents/data.bin?ref=' + encodeURIComponent(ref));
    const bytes = base64ToBytes(cur.content);
    const plain = await decryptBytes(bytes.buffer, secure.key);
    return JSON.parse(new TextDecoder().decode(plain));
  }
  async function commitShared(changeFn, newFiles, removePaths) {
    const o = online.owner, r = online.repo, br = online.branch || 'main';
    for (let attempt = 0; attempt < 4; attempt++) {
      const ref = await ghApi('GET', '/repos/' + o + '/' + r + '/git/ref/heads/' + br);
      const headSha = ref.object.sha;
      const commit = await ghApi('GET', '/repos/' + o + '/' + r + '/git/commits/' + headSha);
      const treeSha = commit.tree.sha;
      const latest = await fetchLatestManifest(headSha);
      const manifest = changeFn(latest);
      manifest.total = manifest.photos.length;
      const years = manifest.photos.map(function (p) { return Number(p.year) || 0; }).filter(Boolean);
      if (years.length) {
        manifest.yearMin = Math.min.apply(null, years);
        manifest.yearMax = Math.max.apply(null, years);
      }
      const mBytes = await encryptBytes(new TextEncoder().encode(JSON.stringify(manifest)), secure.key);
      const tree = [];
      const dblob = await ghApi('POST', '/repos/' + o + '/' + r + '/git/blobs', {
        content: bytesToBase64(mBytes), encoding: 'base64'
      });
      tree.push({ path: 'data.bin', mode: '100644', type: 'blob', sha: dblob.sha });
      for (let k = 0; k < newFiles.length; k++) {
        const f = newFiles[k];
        const blob = await ghApi('POST', '/repos/' + o + '/' + r + '/git/blobs', {
          content: bytesToBase64(f.bytes), encoding: 'base64'
        });
        tree.push({ path: f.path, mode: '100644', type: 'blob', sha: blob.sha });
      }
      for (let k = 0; k < removePaths.length; k++) {
        tree.push({ path: removePaths[k], mode: '100644', type: 'blob', sha: null });
      }
      const nt = await ghApi('POST', '/repos/' + o + '/' + r + '/git/trees', { base_tree: treeSha, tree: tree });
      const nc = await ghApi('POST', '/repos/' + o + '/' + r + '/git/commits', {
        message: 'Update memory album ' + new Date().toISOString(),
        tree: nt.sha, parents: [headSha]
      });
      try {
        await ghApi('PATCH', '/repos/' + o + '/' + r + '/git/refs/heads/' + br, { sha: nc.sha, force: false });
        return manifest;
      } catch (e) {
        if (e.status === 422 || e.status === 409) {
          await new Promise(function (res) { setTimeout(res, 700 + attempt * 800); });
          continue;
        }
        throw e;
      }
    }
    throw new Error('多人同时修改导致冲突，请稍后再试');
  }
  function updateOnlineNote() {
    const note = $('#manageNote');
    if (note) note.textContent = online.enabled ? '在线共享 · 修改对所有人生效' : '仅本机保存';
  }

  /* ---------- 本地存储：账户 ---------- */
  function readJSON(key, fallback) {
    try { return JSON.parse(localStorage.getItem(key)) || fallback; } catch (e) { return fallback; }
  }
  function writeJSON(key, val) {
    try { localStorage.setItem(key, JSON.stringify(val)); } catch (e) { /* ignore */ }
  }
  function getAccounts() { return readJSON(K_ACCOUNTS, []); }
  function setAccounts(list) { writeJSON(K_ACCOUNTS, list); }
  function getHidden() { return readJSON(K_HIDDEN, []); }
  function setHidden(list) { writeJSON(K_HIDDEN, list); }
  function persistLocalCustom() {
    try { localStorage.setItem(K_CUSTOM, JSON.stringify(state.custom)); return true; }
    catch (e) { return false; }
  }

  async function hashPassword(salt, pwd) {
    const text = salt + ':' + pwd;
    try {
      if (window.crypto && window.crypto.subtle) {
        const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
        return Array.from(new Uint8Array(buf)).map(function (b) { return b.toString(16).padStart(2, '0'); }).join('');
      }
    } catch (e) { /* fall through */ }
    // 兜底（非安全上下文）
    let h1 = 0xdeadbeef, h2 = 0x41c6ce57;
    for (let i = 0; i < text.length; i++) {
      const ch = text.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return (h2 >>> 0).toString(16).padStart(8, '0') + (h1 >>> 0).toString(16).padStart(8, '0');
  }

  function randomSalt() {
    try {
      const a = new Uint8Array(12);
      crypto.getRandomValues(a);
      return Array.from(a).map(function (b) { return b.toString(16).padStart(2, '0'); }).join('');
    } catch (e) {
      return (Date.now().toString(36) + Math.random().toString(36).slice(2));
    }
  }

  /* ---------- IndexedDB：自定义照片 ---------- */
  let dbPromise = null;
  function openDB() {
    if (dbPromise) return dbPromise;
    dbPromise = new Promise(function (resolve, reject) {
      if (!('indexedDB' in window)) { reject(new Error('IndexedDB unavailable')); return; }
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = function (e) {
        const db = e.target.result;
        if (!db.objectStoreNames.contains(DB_STORE)) db.createObjectStore(DB_STORE, { keyPath: 'id' });
      };
      req.onsuccess = function () { resolve(req.result); };
      req.onerror = function () { reject(req.error); };
    });
    return dbPromise;
  }
  function idbAll() {
    return openDB().then(function (db) {
      return new Promise(function (resolve, reject) {
        const tx = db.transaction(DB_STORE, 'readonly');
        const req = tx.objectStore(DB_STORE).getAll();
        req.onsuccess = function () { resolve(req.result || []); };
        req.onerror = function () { reject(req.error); };
      });
    });
  }
  function idbPut(obj) {
    return openDB().then(function (db) {
      return new Promise(function (resolve, reject) {
        const tx = db.transaction(DB_STORE, 'readwrite');
        tx.objectStore(DB_STORE).put(obj);
        tx.oncomplete = function () { resolve(); };
        tx.onerror = function () { reject(tx.error); };
      });
    });
  }
  function idbDelete(id) {
    return openDB().then(function (db) {
      return new Promise(function (resolve, reject) {
        const tx = db.transaction(DB_STORE, 'readwrite');
        tx.objectStore(DB_STORE).delete(id);
        tx.oncomplete = function () { resolve(); };
        tx.onerror = function () { reject(tx.error); };
      });
    });
  }

  /* ---------- 工具 ---------- */
  function fmtDate(d) {
    const p = function (n) { return String(n).padStart(2, '0'); };
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
  }
  function shortDate(s) { return String(s || '').slice(0, 10).replace(/-/g, '.'); }

  let toastTimer = null;
  function toast(msg) {
    const el = $('#toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.classList.remove('show'); }, 2400);
  }

  /* ---------- 数据合并 ---------- */
  function mergedItems() {
    const base = online.enabled
      ? DATA.photos.slice()
      : DATA.photos.filter(function (p) { return !state.hidden.has(p.id); });
    const all = base.concat(state.custom);
    all.sort(function (a, b) {
      const da = a.date || '', db2 = b.date || '';
      if (da === db2) return String(a.id).localeCompare(String(b.id));
      return db2.localeCompare(da);
    });
    return all;
  }

  function groupByYear(items) {
    const map = new Map();
    items.forEach(function (it) {
      const y = Number(it.year) || 0;
      if (!map.has(y)) map.set(y, []);
      map.get(y).push(it);
    });
    return Array.from(map.keys()).sort(function (a, b) { return b - a; })
      .map(function (y) { return { year: y, items: map.get(y) }; });
  }

  /* ---------- Hero ---------- */
  function pickCovers(items) {
    // 优先使用 data.js 中人工挑选的封面（删掉的照片会自动跳过）
    if (DATA.covers && DATA.covers.length) {
      const byId = new Map(items.map(function (i) { return [i.id, i]; }));
      const preferred = DATA.covers.map(function (id) { return byId.get(id); })
        .filter(function (x) { return x && x.type === 'image'; });
      if (preferred.length >= 2) return preferred.slice(0, 6);
    }
    const landscape = items.filter(function (i) { return i.type === 'image' && i.ratio >= 1.2; });
    const pool = landscape.length >= 4 ? landscape : items.filter(function (i) { return i.type === 'image'; });
    const sorted = pool.slice().sort(function (a, b) { return (b.w * b.h) - (a.w * a.h); }).slice(0, 14);
    // 尽量跨越不同年份
    const picked = [], seenYear = {};
    sorted.forEach(function (it) {
      if (picked.length >= 6) return;
      if (seenYear[it.year] && picked.length < 4) return;
      picked.push(it); seenYear[it.year] = true;
    });
    sorted.forEach(function (it) {
      if (picked.length < 6 && picked.indexOf(it) === -1) picked.push(it);
    });
    return picked;
  }

  function renderHero() {
    const slidesEl = $('#heroSlides');
    clearInterval(state.heroTimer);
    slidesEl.innerHTML = '';
    const covers = pickCovers(state.items);

    const gateImg = $('#gateImg');
    const gateItem = (DATA.gateCover ? state.items.find(function (i) { return i.id === DATA.gateCover; }) : null);
    const gatePreview = gateItem ? gateItem.preview : (covers[0] ? covers[0].preview : '');
    if (gatePreview) {
      if (SECURE) {
        ensureSecureUrl(gatePreview).then(function (u) {
          gateImg.style.backgroundImage = 'url("' + u + '")';
        }).catch(function () { /* ignore */ });
      } else {
        gateImg.style.backgroundImage = 'url("' + gatePreview + '")';
      }
    }

    if (!covers.length) {
      slidesEl.style.background = '#1b1611';
      $('#heroMeta').innerHTML = '';
      return;
    }
    covers.forEach(function (c, i) {
      const d = document.createElement('div');
      d.className = 'hero-slide' + (i === 0 ? ' active' : '');
      if (SECURE) {
        ensureSecureUrl(c.preview).then(function (u) {
          d.style.backgroundImage = 'url("' + u + '")';
        }).catch(function () { /* ignore */ });
      } else {
        d.style.backgroundImage = 'url("' + c.preview + '")';
      }
      slidesEl.appendChild(d);
    });
    let cur = 0;
    const nodes = Array.prototype.slice.call(slidesEl.children);
    state.heroTimer = setInterval(function () {
      if (document.hidden) return;
      nodes[cur].classList.remove('active');
      cur = (cur + 1) % nodes.length;
      nodes[cur].classList.add('active');
    }, 6500);

    const years = state.items.map(function (i) { return Number(i.year) || 0; }).filter(Boolean);
    const yMin = Math.min.apply(null, years), yMax = Math.max.apply(null, years);
    const count = state.items.length;
    $('#heroMeta').innerHTML = '<span>' + yMin + ' — ' + yMax + '</span><i></i><span>' + count + ' 张照片</span>';
  }

  /* ---------- 卷首 ---------- */
  function renderIntro() {
    const years = new Set(), months = new Set();
    state.items.forEach(function (i) {
      const y = Number(i.year) || 0;
      if (y) { years.add(y); months.add(y + '-' + (Number(i.month) || 0)); }
    });
    const yList = Array.from(years).sort(function (a, b) { return a - b; });
    const range = yList.length ? (yList[0] + ' — ' + yList[yList.length - 1]) : '—';
    $('#introStats').innerHTML =
      '<div class="stat"><span class="stat-num">' + state.items.length + '</span><span class="stat-label">张照片</span></div>' +
      '<div class="stat"><span class="stat-num">' + years.size + '</span><span class="stat-label">个年份</span></div>' +
      '<div class="stat"><span class="stat-num">' + months.size + '</span><span class="stat-label">个月份</span></div>';
    const fm = $('#footerMeta');
    if (fm) fm.textContent = state.items.length + ' 张照片 · ' + range;
  }

  /* ---------- 年份导航 ---------- */
  function renderYearNav(groups) {
    const topYears = $('#navYears');
    const yearNav = $('#yearNav');
    if (topYears) {
      topYears.innerHTML = groups.map(function (g) {
        return '<a href="#year-' + g.year + '" data-year="' + g.year + '">' + g.year + '</a>';
      }).join('');
    }
    yearNav.innerHTML = groups.map(function (g) {
      return '<a href="#year-' + g.year + '" data-year="' + g.year + '">' + g.year + '</a>';
    }).join('');
    yearNav.classList.toggle('hidden', groups.length === 0);
  }

  /* ---------- 卡片 ---------- */
  function makeCard(it) {
    const card = document.createElement('figure');
    card.className = 'card reveal' + (it.type === 'video' ? ' video-card' : '');
    card.dataset.id = it.id;

    const media = document.createElement('div');
    media.className = 'card-media';
    media.style.aspectRatio = (it.w || 1) + ' / ' + (it.h || 1);
    media.style.backgroundColor = it.color || '#e9e2d5';

    if (it.type === 'video') {
      const v = document.createElement('video');
      v.muted = true; v.loop = true; v.autoplay = true; v.playsInline = true;
      v.preload = 'metadata';
      v.setAttribute('playsinline', '');
      media.appendChild(v);
      if (SECURE) {
        observeSecure(card, function () {
          ensureSecureUrl(it.preview).then(function (url) {
            v.src = url;
            v.play().catch(function () { /* autoplay 可能被拦截 */ });
          }).catch(function () { /* ignore */ });
        });
      } else {
        v.src = it.preview;
      }
      const play = document.createElement('div');
      play.className = 'play';
      media.appendChild(play);
    } else {
      const img = document.createElement('img');
      img.alt = it.name || '回忆照片';
      img.loading = 'lazy';
      img.decoding = 'async';
      img.draggable = false;
      const encrypted = SECURE && !it.custom && !/^data:/.test(String(it.thumb || ''));
      if (encrypted) {
        img.style.opacity = '0';
        observeSecure(card, function () {
          ensureSecureUrl(it.thumb).then(function (url) {
            img.src = url;
            img.style.opacity = '1';
          }).catch(function () { /* ignore */ });
        });
      } else {
        img.src = it.thumb;
      }
      media.appendChild(img);
    }

    const del = document.createElement('button');
    del.className = 'del';
    del.type = 'button';
    del.title = '删除这张照片';
    del.setAttribute('aria-label', '删除这张照片');
    del.innerHTML = '&times;';
    del.addEventListener('click', function (ev) {
      ev.stopPropagation();
      askDelete(it);
    });
    media.appendChild(del);

    const cap = document.createElement('figcaption');
    cap.className = 'card-cap';
    const date = document.createElement('span');
    date.className = 'card-date';
    date.textContent = shortDate(it.date) + (it.custom ? ' · 新' : '');
    cap.appendChild(date);
    if (it.type === 'video') {
      const badge = document.createElement('span');
      badge.className = 'card-badge';
      badge.textContent = 'VIDEO';
      cap.appendChild(badge);
    }

    card.appendChild(media);
    card.appendChild(cap);
    card.addEventListener('click', function () {
      openLightbox(it.id);
    });
    return card;
  }

  function renderTimeline() {
    const wrap = $('#timeline');
    wrap.innerHTML = '';
    if (state.observer) state.observer.disconnect();

    const groups = groupByYear(state.items);
    if (!groups.length) {
      const empty = document.createElement('div');
      empty.className = 'empty';
      empty.textContent = '相册空空如也，点击「管理照片」添加一些回忆吧。';
      wrap.appendChild(empty);
      return;
    }

    groups.forEach(function (g) {
      const section = document.createElement('section');
      section.className = 'year-block';
      section.id = 'year-' + g.year;
      section.dataset.year = g.year;

      const head = document.createElement('header');
      head.className = 'year-head reveal';
      head.innerHTML =
        '<div class="year-num">' + g.year + '</div>' +
        '<div class="year-meta">' + g.items.length + ' 张 · ' + g.year + '</div>' +
        '<div class="year-line"></div>';
      section.appendChild(head);

      const grid = document.createElement('div');
      grid.className = 'grid';
      g.items.forEach(function (it, idx) {
        const card = makeCard(it);
        card.style.transitionDelay = Math.min(idx, 12) * 22 + 'ms';
        grid.appendChild(card);
      });
      section.appendChild(grid);
      wrap.appendChild(section);
    });

    observeReveals();
  }

  function observeReveals() {
    const els = $$('.reveal');
    if (!('IntersectionObserver' in window)) {
      els.forEach(function (el) { el.classList.add('in'); });
      return;
    }
    state.observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (en.isIntersecting) {
          en.target.classList.add('in');
          state.observer.unobserve(en.target);
        }
      });
    }, { rootMargin: '0px 0px -8% 0px', threshold: 0.05 });
    els.forEach(function (el) { state.observer.observe(el); });
  }

  /* ---------- 灯箱 ---------- */
  function openLightbox(id) {
    const idx = state.items.findIndex(function (it) { return it.id === id; });
    if (idx < 0) return;
    state.lbIndex = idx;
    const lb = $('#lightbox');
    lb.hidden = false;
    requestAnimationFrame(function () { lb.classList.add('open'); });
    document.body.classList.add('locked');
    renderLightbox();
  }

  function renderLightbox() {
    const it = state.items[state.lbIndex];
    if (!it) return;
    const stage = $('#lbStage');
    stage.innerHTML = '';
    stage.classList.remove('loading');
    const idx = state.lbIndex;
    const encrypted = SECURE && !/^data:/.test(String(it.preview || ''));

    if (it.type === 'video') {
      const v = document.createElement('video');
      v.controls = true; v.autoplay = true; v.playsInline = true;
      stage.appendChild(v);
      if (encrypted) {
        ensureSecureUrl(it.preview).then(function (url) {
          if (state.lbIndex !== idx) return;
          v.src = url;
        }).catch(function () { /* ignore */ });
      } else {
        v.src = it.preview;
      }
    } else {
      const img = document.createElement('img');
      img.alt = it.name || '';
      img.onload = function () { stage.classList.remove('loading'); };
      img.onerror = function () { stage.classList.remove('loading'); };
      stage.appendChild(img);
      stage.classList.add('loading');
      if (encrypted) {
        ensureSecureUrl(it.preview).then(function (url) {
          if (state.lbIndex !== idx) return;
          img.src = url;
        }).catch(function () { stage.classList.remove('loading'); });
      } else {
        img.src = it.preview;
      }
    }
    $('#lbDate').textContent = it.date || '';
    $('#lbIndex').textContent = (state.lbIndex + 1) + ' / ' + state.items.length;
  }

  function closeLightbox() {
    const lb = $('#lightbox');
    lb.classList.remove('open');
    document.body.classList.remove('locked');
    setTimeout(function () {
      lb.hidden = true;
      $('#lbStage').innerHTML = '';
    }, 220);
    state.lbIndex = -1;
  }

  function stepLightbox(delta) {
    if (state.lbIndex < 0 || !state.items.length) return;
    const n = state.items.length;
    state.lbIndex = (state.lbIndex + delta + n) % n;
    renderLightbox();
  }

  /* ---------- 确认框 ---------- */
  let confirmCallback = null;
  function askConfirm(opts) {
    $('#confirmTitle').textContent = opts.title || '确认操作';
    $('#confirmDesc').textContent = opts.desc || '';
    $('#confirmOk').textContent = opts.okText || '确定';
    $('#confirmModal').hidden = false;
    confirmCallback = opts.onOk || null;
  }
  function closeConfirm() {
    $('#confirmModal').hidden = true;
    confirmCallback = null;
  }

  function askDelete(it) {
    askConfirm({
      title: '删除这张照片？',
      desc: '「' + shortDate(it.date) + '」的照片将从相册中移除，删除后不可恢复。',
      okText: '删除',
      onOk: function () { doDelete(it); },
    });
  }

  async function doDelete(it) {
    if (online.enabled && !it.custom) {
      if (online.busy) { toast('正在同步，请稍候'); return; }
      online.busy = true;
      const wasOpen = state.lbIndex >= 0;
      try {
        toast('正在同步到云端…');
        const removePaths = [];
        if (it.thumb) removePaths.push(it.thumb);
        if (it.preview && it.preview !== it.thumb) removePaths.push(it.preview);
        const manifest = await commitShared(function (latest) {
          latest.photos = latest.photos.filter(function (p) { return p.id !== it.id; });
          return latest;
        }, [], removePaths);
        DATA = manifest;
        BUILTIN_IDS = new Set(DATA.photos.map(function (p) { return p.id; }));
        [it.thumb, it.preview].forEach(function (p) {
          if (p && secure.cache.has(p)) {
            secure.cache.get(p).then(function (u) { try { URL.revokeObjectURL(u); } catch (e) { /* ignore */ } }).catch(function () {});
            secure.cache.delete(p);
          }
        });
        if (wasOpen) closeLightbox();
        renderAll();
        toast('已从云端删除，约 1 分钟后对所有人生效');
      } catch (e) {
        console.error(e);
        toast('删除失败：' + (e.message || '请稍后再试'));
      } finally {
        online.busy = false;
      }
      return;
    }
    if (it.custom) {
      if (state.storeMode === 'idb') {
        try { await idbDelete(it.id); } catch (e) { /* ignore */ }
      }
      state.custom = state.custom.filter(function (x) { return x.id !== it.id; });
      if (state.storeMode === 'local') persistLocalCustom();
    } else if (BUILTIN_IDS.has(it.id)) {
      state.hidden.add(it.id);
      setHidden(Array.from(state.hidden));
    }
    const wasOpen = state.lbIndex >= 0;
    if (wasOpen) closeLightbox();
    renderAll();
    toast('已删除');
  }

  /* ---------- 添加照片 ---------- */
  function loadImage(file) {
    return new Promise(function (resolve, reject) {
      const url = URL.createObjectURL(file);
      const img = new Image();
      img.onload = function () { resolve({ img: img, url: url }); };
      img.onerror = function () { URL.revokeObjectURL(url); reject(new Error('图片读取失败')); };
      img.src = url;
    });
  }

  function canvasToDataURL(srcImg, maxSide, quality) {
    const w = srcImg.naturalWidth || srcImg.width;
    const h = srcImg.naturalHeight || srcImg.height;
    const scale = Math.min(1, maxSide / Math.max(w, h));
    const cw = Math.max(1, Math.round(w * scale));
    const ch = Math.max(1, Math.round(h * scale));
    const canvas = document.createElement('canvas');
    canvas.width = cw; canvas.height = ch;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, cw, ch);
    ctx.drawImage(srcImg, 0, 0, cw, ch);
    return canvas.toDataURL('image/jpeg', quality);
  }

  async function addFiles(fileList) {
    const files = Array.prototype.slice.call(fileList).filter(function (f) { return /^image\//.test(f.type); });
    if (!files.length) { toast('没有可添加的图片'); return; }
    if (online.enabled) { return addFilesShared(files); }
    let added = 0;
    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      try {
        const loaded = await loadImage(f);
        const img = loaded.img;
        const w = img.naturalWidth || img.width;
        const h = img.naturalHeight || img.height;
        const thumb = canvasToDataURL(img, 640, 0.78);
        const preview = state.storeMode === 'idb'
          ? canvasToDataURL(img, 1600, 0.85)
          : canvasToDataURL(img, 1100, 0.78);
        URL.revokeObjectURL(loaded.url);
        const dt = new Date(f.lastModified || Date.now());
        const item = {
          id: 'u_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7),
          type: 'image', name: f.name, custom: true,
          thumb: thumb, preview: preview,
          w: w, h: h, ratio: w / h,
          date: fmtDate(dt), year: dt.getFullYear(), month: dt.getMonth() + 1,
          color: '#e9e2d5',
        };
        if (state.storeMode === 'idb') {
          try { await idbPut(item); } catch (e) { state.storeMode = 'local'; }
        }
        state.custom.push(item);
        if (state.storeMode === 'local' && !persistLocalCustom()) {
          state.custom.pop();
          toast('浏览器本地保存空间不足，这张照片未能添加');
          break;
        }
        added++;
      } catch (e) { console.error(e); }
    }
    renderAll();
    if (added) toast('已添加 ' + added + ' 张照片');
    else toast('添加失败，请重试');
  }

  async function addFilesShared(files) {
    if (online.busy) { toast('正在同步，请稍候'); return; }
    online.busy = true;
    const createdUrls = [];
    try {
      const newFiles = [];
      const newItems = [];
      for (let i = 0; i < files.length; i++) {
        const f = files[i];
        const loaded = await loadImage(f);
        const img = loaded.img;
        const w = img.naturalWidth || img.width;
        const h = img.naturalHeight || img.height;
        const thumbUrl = canvasToDataURL(img, 640, 0.78);
        const previewUrl = canvasToDataURL(img, 1600, 0.85);
        URL.revokeObjectURL(loaded.url);
        const id = 'u_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7) + i;
        const dt = new Date(f.lastModified || Date.now());
        const item = {
          id: id, type: 'image', name: f.name, shared: true,
          thumb: 'assets/thumbs/' + id + '.bin',
          preview: 'assets/previews/' + id + '.bin',
          w: w, h: h, ratio: w / h,
          date: fmtDate(dt), year: dt.getFullYear(), month: dt.getMonth() + 1,
          color: '#e9e2d5'
        };
        const thumbBytes = dataUrlToBytes(thumbUrl);
        const previewBytes = dataUrlToBytes(previewUrl);
        newFiles.push({ path: item.thumb, bytes: await encryptBytes(thumbBytes, secure.key) });
        newFiles.push({ path: item.preview, bytes: await encryptBytes(previewBytes, secure.key) });
        const tUrl = URL.createObjectURL(new Blob([thumbBytes], { type: 'image/jpeg' }));
        const pUrl = URL.createObjectURL(new Blob([previewBytes], { type: 'image/jpeg' }));
        createdUrls.push(tUrl, pUrl);
        newItems.push({ item: item, thumbUrl: tUrl, previewUrl: pUrl });
      }
      if (!newItems.length) { toast('没有可添加的图片'); return; }
      toast('正在保存到云端…');
      const manifest = await commitShared(function (latest) {
        latest.photos = latest.photos.concat(newItems.map(function (x) { return x.item; }));
        return latest;
      }, newFiles, []);
      DATA = manifest;
      BUILTIN_IDS = new Set(DATA.photos.map(function (p) { return p.id; }));
      newItems.forEach(function (x) {
        secure.cache.set(x.item.thumb, Promise.resolve(x.thumbUrl));
        secure.cache.set(x.item.preview, Promise.resolve(x.previewUrl));
      });
      renderAll();
      toast('已保存 ' + newItems.length + ' 张，约 1 分钟后对所有人生效');
    } catch (e) {
      console.error(e);
      createdUrls.forEach(function (u) { try { URL.revokeObjectURL(u); } catch (err) { /* ignore */ } });
      toast('保存失败：' + (e.message || '请稍后再试'));
    } finally {
      online.busy = false;
    }
  }

  /* ---------- 渲染全部 ---------- */
  function renderAll() {
    state.items = mergedItems();
    renderHero();
    renderIntro();
    renderYearNav(groupByYear(state.items));
    renderTimeline();
    updateActiveYearNav();
  }

  /* ---------- 年份导航高亮 ---------- */
  function updateActiveYearNav() {
    const blocks = $$('.year-block');
    if (!blocks.length) return;
    let current = blocks[0].dataset.year;
    const offset = 160;
    blocks.forEach(function (b) {
      if (b.getBoundingClientRect().top <= offset) current = b.dataset.year;
    });
    $$('.year-nav a, .nav-years a').forEach(function (a) {
      a.classList.toggle('on', a.dataset.year === current);
    });
  }

  /* ---------- 管理模式 ---------- */
  function setManage(on) {
    state.manage = on;
    document.body.classList.toggle('manage', on);
    const btn = $('#btnManage');
    if (btn) btn.textContent = on ? '完成管理' : '管理照片';
    updateOnlineNote();
    if (on) {
      toast(online.enabled
        ? '管理模式：增删会同步到云端，对所有人生效'
        : '管理模式：点击照片右上角 × 删除，底部可添加照片');
    }
  }

  /* ---------- 登录 ---------- */
  let gateShown = null;

  /* 本机登录过的账号：点击即可一键登录 */
  function renderSavedAccounts() {
    const box = $('#gateSaved');
    const list = $('#savedAccounts');
    if (!box || !list) return;
    const accounts = getAccounts();
    list.innerHTML = '';
    if (!accounts.length) { box.classList.add('hidden'); return; }
    box.classList.remove('hidden');
    accounts.forEach(function (acc) {
      const email = acc.email;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'saved-account';
      btn.title = '一键登录 ' + email;

      const av = document.createElement('span');
      av.className = 'saved-avatar';
      av.textContent = (email[0] || '·').toUpperCase();

      const em = document.createElement('span');
      em.className = 'saved-email';
      em.textContent = email;

      const go = document.createElement('span');
      go.className = 'saved-go';
      go.textContent = '一键登录';

      btn.appendChild(av);
      btn.appendChild(em);
      btn.appendChild(go);
      btn.addEventListener('click', function () {
        try { localStorage.setItem(K_SESSION, email); } catch (e) { /* ignore */ }
        enterApp(email);
      });
      list.appendChild(btn);
    });
  }

  function showGate() {
    const gate = $('#gate');
    gate.classList.remove('hide');
    gate.setAttribute('aria-hidden', 'false');
    $('#app').classList.remove('show');
    $('#app').setAttribute('aria-hidden', 'true');
    const emailInput = $('#email');
    if (gateShown !== 'init') { emailInput.value = ''; $('#password').value = ''; $('#formMsg').textContent = ''; }
    gateShown = 'gate';
    document.body.classList.add('locked');
    renderSavedAccounts();
    const hasSaved = getAccounts().length > 0;
    setTimeout(function () { if (!hasSaved) emailInput.focus(); }, 60);
  }

  function showUnlock() {
    const u = $('#unlock');
    if (!u) return;
    u.hidden = false;
    $('#unlockPass').value = '';
    $('#unlockMsg').textContent = '';
    document.body.classList.add('locked');
    setTimeout(function () { $('#unlockPass').focus(); }, 80);
  }
  function hideUnlock() {
    const u = $('#unlock');
    if (u) u.hidden = true;
    const p = $('#unlockPass');
    if (p) p.value = '';
    document.body.classList.remove('locked');
  }
  function resetSecureData() {
    DATA = { photos: [], yearMin: 2023, yearMax: 2026, total: 0 };
    window.MEMOIR_DATA = undefined;
    BUILTIN_IDS = new Set();
    state.items = [];
  }

  function enterApp(email) {
    const gate = $('#gate');
    gate.classList.add('hide');
    const app = $('#app');
    app.classList.add('show');
    app.setAttribute('aria-hidden', 'false');
    document.body.classList.remove('locked');
    $('#accountEmail').textContent = email;
    $('#accountMenuEmail').textContent = email;
    $('#accountAvatar').textContent = (email[0] || '·').toUpperCase();
    if (SECURE && !secure.unlocked) {
      showUnlock();
    } else {
      renderAll();
    }
    setTimeout(function () { gate.setAttribute('aria-hidden', 'true'); }, 700);
  }

  /* ---------- 事件绑定 ---------- */
  function bindEvents() {
    // 登录
    const form = $('#loginForm');
    const emailInput = $('#email');
    const passInput = $('#password');
    const pass2Input = $('#password2');
    const confirmField = $('#confirmField');
    const msg = $('#formMsg');

    function emailExists(email) {
      return getAccounts().some(function (a) { return a.email === email; });
    }
    function refreshConfirmField() {
      const email = emailInput.value.trim().toLowerCase();
      const need = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && !emailExists(email);
      confirmField.classList.toggle('hidden', !need);
      if (!need) pass2Input.value = '';
    }
    emailInput.addEventListener('input', function () { refreshConfirmField(); msg.textContent = ''; });
    refreshConfirmField();

    form.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const email = emailInput.value.trim().toLowerCase();
      const pwd = passInput.value;
      msg.textContent = '';
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { msg.textContent = '请输入有效的邮箱地址。'; return; }
      if (!pwd || pwd.length < 6) { msg.textContent = '密码至少 6 位字符。'; return; }

      const accounts = getAccounts();
      const existing = accounts.find(function (a) { return a.email === email; });
      const btn = $('#loginBtn');
      btn.disabled = true;
      try {
        if (existing) {
          const h = await hashPassword(existing.salt, pwd);
          if (h !== existing.hash) { msg.textContent = '邮箱或密码不正确。'; btn.disabled = false; return; }
        } else {
          if (pwd !== pass2Input.value) { msg.textContent = '两次输入的密码不一致。'; btn.disabled = false; return; }
          const salt = randomSalt();
          const h = await hashPassword(salt, pwd);
          accounts.push({ email: email, salt: salt, hash: h });
          setAccounts(accounts);
        }
        localStorage.setItem(K_SESSION, email);
        enterApp(email);
      } catch (e) {
        msg.textContent = '登录失败，请重试。';
      } finally {
        btn.disabled = false;
      }
    });

    $('#resetLocal').addEventListener('click', function (ev) {
      ev.preventDefault();
      askConfirm({
        title: '重置本地账户？',
        desc: '将清除本机保存的邮箱账户与登录状态；相册内容不受影响。',
        okText: '重置',
        onOk: function () {
          try { localStorage.removeItem(K_ACCOUNTS); localStorage.removeItem(K_SESSION); } catch (e) { /* ignore */ }
          gateShown = null;
          if (SECURE) { hideUnlock(); lockSecure(); resetSecureData(); }
          showGate();
          toast('已重置本地账户');
        },
      });
    });

    // 访问口令解锁（在线加密版）
    const unlockForm = $('#unlockForm');
    if (unlockForm) {
      unlockForm.addEventListener('submit', async function (ev) {
        ev.preventDefault();
        const passInput = $('#unlockPass');
        const msgEl = $('#unlockMsg');
        const btn = $('#unlockBtn');
        const pass = passInput.value;
        msgEl.textContent = '';
        if (!pass) { msgEl.textContent = '请输入访问口令。'; return; }
        btn.disabled = true;
        const oldText = btn.textContent;
        btn.textContent = '解锁中…';
        try {
          const data = await loadEncryptedData(pass);
          DATA = data;
          window.MEMOIR_DATA = data;
          BUILTIN_IDS = new Set(DATA.photos.map(function (p) { return p.id; }));
          secure.unlocked = true;
          await loadEditConfig();
          if (online.enabled) { state.hidden.clear(); state.custom = []; }
          hideUnlock();
          renderAll();
          updateOnlineNote();
          window.scrollTo(0, 0);
        } catch (e) {
          msgEl.textContent = '访问口令不正确，请重试。';
        } finally {
          btn.disabled = false;
          btn.textContent = oldText;
        }
      });
      $('#unlockBack').addEventListener('click', function () {
        try { localStorage.removeItem(K_SESSION); } catch (e) { /* ignore */ }
        hideUnlock();
        if (SECURE) { lockSecure(); resetSecureData(); }
        setManage(false);
        gateShown = null;
        showGate();
      });
    }

    // 账户菜单
    const account = $('#account');
    $('#accountChip').addEventListener('click', function (ev) {
      ev.stopPropagation();
      account.classList.toggle('open');
    });
    document.addEventListener('click', function () { account.classList.remove('open'); });
    $('#btnLogout').addEventListener('click', function () {
      try { localStorage.removeItem(K_SESSION); } catch (e) { /* ignore */ }
      account.classList.remove('open');
      setManage(false);
      gateShown = null;
      if (SECURE) { hideUnlock(); lockSecure(); resetSecureData(); }
      showGate();
    });

    // 管理
    $('#btnManage').addEventListener('click', function () { setManage(!state.manage); });
    $('#btnDone').addEventListener('click', function () { setManage(false); });
    $('#btnAdd').addEventListener('click', function () { $('#fileInput').click(); });
    $('#fileInput').addEventListener('change', function (ev) {
      const files = ev.target.files;
      if (files && files.length) addFiles(files);
      ev.target.value = '';
    });

    // 灯箱
    $('#lbClose').addEventListener('click', closeLightbox);
    $('#lbPrev').addEventListener('click', function () { stepLightbox(-1); });
    $('#lbNext').addEventListener('click', function () { stepLightbox(1); });
    $('#lightbox').addEventListener('click', function (ev) {
      if (ev.target === $('#lightbox')) closeLightbox();
    });
    document.addEventListener('keydown', function (ev) {
      const lbOpen = !$('#lightbox').hidden;
      if (lbOpen) {
        if (ev.key === 'Escape') closeLightbox();
        if (ev.key === 'ArrowLeft') stepLightbox(-1);
        if (ev.key === 'ArrowRight') stepLightbox(1);
      } else if (ev.key === 'Escape') {
        if (!$('#confirmModal').hidden) closeConfirm();
      }
    });

    // 确认框
    $('#confirmCancel').addEventListener('click', closeConfirm);
    $('#confirmOk').addEventListener('click', function () {
      const cb = confirmCallback;
      closeConfirm();
      if (cb) cb();
    });
    $('#confirmModal').addEventListener('click', function (ev) {
      if (ev.target === $('#confirmModal')) closeConfirm();
    });

    // 顶栏变色 & 年份高亮
    const topbar = $('#topbar');
    window.addEventListener('scroll', function () {
      const y = window.scrollY || window.pageYOffset;
      topbar.classList.toggle('solid', y > 60);
      updateActiveYearNav();
    }, { passive: true });
  }

  /* ---------- 启动 ---------- */
  function withTimeout(promise, ms) {
    return new Promise(function (resolve, reject) {
      const t = setTimeout(function () { reject(new Error('timeout')); }, ms);
      promise.then(function (v) { clearTimeout(t); resolve(v); }, function (e) { clearTimeout(t); reject(e); });
    });
  }

  async function init() {
    state.hidden = new Set(getHidden());
    bindEvents();

    const session = localStorage.getItem(K_SESSION);
    const accounts = getAccounts();
    let entered = false;
    if (session && accounts.some(function (a) { return a.email === session; })) {
      gateShown = 'auto';
      $('#gate').classList.add('hide');
      enterApp(session);
      entered = true;
    } else {
      if (session) { try { localStorage.removeItem(K_SESSION); } catch (e) { /* ignore */ } }
      showGate();
      state.items = mergedItems();
      renderHero();
      renderIntro();
    }

    // 自定义照片异步加载，不阻塞首屏
    const applyCustom = function (list) {
      if (list && list.length) {
        state.custom = list;
        if (entered) {
          if (!SECURE || secure.unlocked) renderAll();
        } else { state.items = mergedItems(); renderHero(); }
      }
    };
    try {
      const custom = await withTimeout(idbAll(), 2500);
      state.storeMode = 'idb';
      applyCustom(custom);
    } catch (e) {
      // file:// 下 IndexedDB 不可用时，退到 localStorage
      state.storeMode = 'local';
      applyCustom(readJSON(K_CUSTOM, []));
      if (entered && location.protocol === 'file:') {
        setTimeout(function () {
          toast('提示：直接双击打开时，新增照片只能少量保存；建议双击「启动.bat」打开');
        }, 1600);
      }
    }
  }

  init();
})();
