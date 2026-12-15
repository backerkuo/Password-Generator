/* ==========================================================================
   密碼產生器
   --------------------------------------------------------------------------
   密碼不儲存。所有密碼都由「主密碼 + 服務 + 帳號 + 設定 + 版本」即時推導：

     masterKey = PBKDF2-SHA256(主密碼, salt, 300000)     （輸入主密碼時算一次）
     password  = HMAC-SHA256(masterKey, 描述字串) 展開後對字元集取樣

   只有帳號設定（服務、帳號、規則）會存進 localStorage。
   ========================================================================== */

(() => {
  'use strict';

  const STORAGE_KEY = 'pwgen.accounts.v1';
  const THEME_KEY = 'pwgen.theme.v1';
  const KDF_ITERATIONS = 300000;
  const MASTER_SALT = 'pwgen|master|v1';
  const DERIVE_VERSION = 'v1';
  const AUTO_LOCK_MS = 10 * 60 * 1000;
  const REVEAL_MS = 30 * 1000;

  const CHAR_SETS = {
    lower: 'abcdefghijklmnopqrstuvwxyz',
    upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    digits: '0123456789',
    symbols: '!@#$%^&*()-_=+[]{};:,.?/'
  };
  const AMBIGUOUS = '0O1lI|';
  const SET_KEYS = ['lower', 'upper', 'digits', 'symbols'];

  const $ = (selector) => document.querySelector(selector);

  const els = {
    masterInput: $('#masterInput'),
    toggleMasterBtn: $('#toggleMasterBtn'),
    lockBtn: $('#lockBtn'),
    masterStatus: $('#masterStatus'),
    themeBtn: $('#themeBtn'),
    cryptoWarning: $('#cryptoWarning'),
    searchInput: $('#searchInput'),
    addBtn: $('#addBtn'),
    exportBtn: $('#exportBtn'),
    importBtn: $('#importBtn'),
    importFile: $('#importFile'),
    listHeader: $('#listHeader'),
    accountList: $('#accountList'),
    emptyState: $('#emptyState'),
    emptyTitle: $('#emptyTitle'),
    emptyText: $('#emptyText'),
    countLabel: $('#countLabel'),
    editorDialog: $('#editorDialog'),
    editorForm: $('#editorForm'),
    editorTitle: $('#editorTitle'),
    closeEditorBtn: $('#closeEditorBtn'),
    cancelEditBtn: $('#cancelEditBtn'),
    fName: $('#fName'),
    fAccount: $('#fAccount'),
    fLength: $('#fLength'),
    fLengthValue: $('#fLengthValue'),
    fLower: $('#fLower'),
    fUpper: $('#fUpper'),
    fDigits: $('#fDigits'),
    fSymbols: $('#fSymbols'),
    fAmbiguous: $('#fAmbiguous'),
    fCounter: $('#fCounter'),
    fNote: $('#fNote'),
    fPreview: $('#fPreview'),
    fStrength: $('#fStrength'),
    toast: $('#toast')
  };

  const state = {
    accounts: [],
    filter: '',
    hmacKey: null,
    cache: new Map(),
    revealed: new Set(),
    revealTimers: new Map(),
    editingId: null,
    unlockToken: 0,
    previewToken: 0,
    masterTimer: null,
    previewTimer: null,
    autoLockTimer: null,
    toastTimer: null,
    cryptoReady: typeof window.crypto !== 'undefined' && typeof window.crypto.subtle !== 'undefined'
  };

  /* ------------------------------------------------------------------ *
   * 工具函式
   * ------------------------------------------------------------------ */

  function normalizeText(value) {
    return String(value || '').normalize('NFKC').replace(/\s+/g, ' ').trim();
  }

  function serviceKey(value) {
    return normalizeText(value).toLowerCase();
  }

  function clampInt(value, min, max, fallback) {
    const n = Number.parseInt(value, 10);
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, n));
  }

  function newId() {
    if (window.crypto && typeof window.crypto.randomUUID === 'function') {
      return window.crypto.randomUUID();
    }
    return 'id-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 10);
  }

  function effectiveSets(cfg) {
    const sets = [];
    for (const key of SET_KEYS) {
      if (!cfg[key]) continue;
      let chars = CHAR_SETS[key];
      if (cfg.ambiguous) {
        chars = Array.from(chars).filter((ch) => !AMBIGUOUS.includes(ch)).join('');
      }
      if (chars) sets.push(chars);
    }
    return sets;
  }

  function cacheKey(account) {
    return [
      account.id,
      serviceKey(account.name),
      normalizeText(account.account),
      clampInt(account.counter, 1, 9999, 1),
      clampInt(account.length, 8, 64, 16),
      account.lower ? 1 : 0,
      account.upper ? 1 : 0,
      account.digits ? 1 : 0,
      account.symbols ? 1 : 0,
      account.ambiguous ? 1 : 0
    ].join('|');
  }

  function strengthInfo(bits) {
    if (bits < 60) return { label: '偏弱', cls: 'weak' };
    if (bits < 80) return { label: '中等', cls: 'fair' };
    if (bits < 100) return { label: '強', cls: 'good' };
    return { label: '很強', cls: 'strong' };
  }

  /* ------------------------------------------------------------------ *
   * 密碼推導（Web Crypto）
   * ------------------------------------------------------------------ */

  async function deriveMasterKey(master) {
    const encoder = new TextEncoder();
    const baseKey = await window.crypto.subtle.importKey(
      'raw',
      encoder.encode(master),
      'PBKDF2',
      false,
      ['deriveBits']
    );
    const bits = await window.crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: encoder.encode(MASTER_SALT),
        iterations: KDF_ITERATIONS,
        hash: 'SHA-256'
      },
      baseKey,
      256
    );
    return window.crypto.subtle.importKey(
      'raw',
      bits,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
  }

  async function expandBytes(key, label, count) {
    const encoder = new TextEncoder();
    const out = new Uint8Array(count);
    let offset = 0;
    let block = 0;

    while (offset < count) {
      const signature = await window.crypto.subtle.sign(
        'HMAC',
        key,
        encoder.encode(label + '|b' + block)
      );
      const bytes = new Uint8Array(signature);
      const take = Math.min(bytes.length, count - offset);
      out.set(bytes.subarray(0, take), offset);
      offset += take;
      block += 1;
    }

    return out;
  }

  /** 以位元組流做無偏取樣（rejection sampling），回傳 pick(n) -> [0, n)。 */
  function makePicker(bytes) {
    let cursor = 0;
    return function pick(n) {
      if (!Number.isInteger(n) || n <= 0 || n > 256) {
        throw new Error('字元集大小無效');
      }
      const limit = 256 - (256 % n);
      for (;;) {
        if (cursor >= bytes.length) throw new Error('亂數池不足');
        const value = bytes[cursor];
        cursor += 1;
        if (value < limit) return value % n;
      }
    };
  }

  async function derivePassword(cfg) {
    if (!state.hmacKey) throw new Error('尚未解鎖');

    const sets = effectiveSets(cfg);
    if (!sets.length) throw new Error('至少要選一種字元');

    const all = sets.join('');
    const length = clampInt(cfg.length, 8, 64, 16);
    const label = [
      DERIVE_VERSION,
      serviceKey(cfg.name),
      normalizeText(cfg.account),
      clampInt(cfg.counter, 1, 9999, 1),
      length,
      cfg.lower ? 1 : 0,
      cfg.upper ? 1 : 0,
      cfg.digits ? 1 : 0,
      cfg.symbols ? 1 : 0,
      cfg.ambiguous ? 1 : 0
    ].join('|');

    // 每位元最多需要 2 bytes（含拒絕取樣）＋ 每個字元集各 1 位，取寬鬆上限。
    const poolSize = (length + sets.length + 8) * 4;
    const bytes = await expandBytes(state.hmacKey, label, poolSize);
    const pick = makePicker(bytes);

    const chars = sets.map((set) => set[pick(set.length)]);
    while (chars.length < length) chars.push(all[pick(all.length)]);

    for (let i = chars.length - 1; i > 0; i -= 1) {
      const j = pick(i + 1);
      const swap = chars[i];
      chars[i] = chars[j];
      chars[j] = swap;
    }

    return chars.join('');
  }

  /* ------------------------------------------------------------------ *
   * 帳號資料
   * ------------------------------------------------------------------ */

  function sanitizeAccount(raw) {
    if (!raw || typeof raw !== 'object') return null;

    const name = typeof raw.name === 'string' ? raw.name.trim().slice(0, 60) : '';
    const account = typeof raw.account === 'string' ? raw.account.trim().slice(0, 120) : '';
    if (!name || !account) return null;

    const now = new Date().toISOString();
    return {
      id: typeof raw.id === 'string' && raw.id ? raw.id : newId(),
      name,
      account,
      length: clampInt(raw.length, 8, 64, 16),
      lower: raw.lower !== false,
      upper: raw.upper !== false,
      digits: raw.digits !== false,
      symbols: raw.symbols !== false,
      ambiguous: raw.ambiguous !== false,
      counter: clampInt(raw.counter, 1, 9999, 1),
      note: typeof raw.note === 'string' ? raw.note.slice(0, 200) : '',
      createdAt: typeof raw.createdAt === 'string' ? raw.createdAt : now,
      updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : now
    };
  }

  function loadAccounts() {
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      return parsed.map(sanitizeAccount).filter(Boolean);
    } catch (error) {
      console.warn('無法讀取帳號清單', error);
      return [];
    }
  }

  function saveAccounts() {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(state.accounts));
      return true;
    } catch (error) {
      console.warn('無法寫入帳號清單', error);
      toast('瀏覽器拒絕寫入儲存空間，這次變更不會保留');
      return false;
    }
  }

  function sortAccounts() {
    state.accounts.sort((a, b) => a.name.localeCompare(b.name, 'zh-Hant'));
  }

  /* ------------------------------------------------------------------ *
   * 介面：狀態與提示
   * ------------------------------------------------------------------ */

  function setStatus(text, tone) {
    els.masterStatus.textContent = text;
    els.masterStatus.className = 'status' + (tone ? ' ' + tone : '');
  }

  function toast(message) {
    els.toast.textContent = message;
    els.toast.hidden = false;
    requestAnimationFrame(() => els.toast.classList.add('show'));
    window.clearTimeout(state.toastTimer);
    state.toastTimer = window.setTimeout(() => {
      els.toast.classList.remove('show');
      window.setTimeout(() => {
        els.toast.hidden = true;
      }, 220);
    }, 2400);
  }

  function clearRevealTimers() {
    state.revealTimers.forEach((timer) => window.clearTimeout(timer));
    state.revealTimers.clear();
  }

  /* ------------------------------------------------------------------ *
   * 介面：主題
   * ------------------------------------------------------------------ */

  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    els.themeBtn.textContent = theme === 'dark' ? '☀️' : '🌙';
    els.themeBtn.title = theme === 'dark' ? '切換淺色模式' : '切換深色模式';
    els.themeBtn.setAttribute('aria-label', els.themeBtn.title);
    try {
      window.localStorage.setItem(THEME_KEY, theme);
    } catch (error) {
      /* 忽略：無痕模式可能禁止寫入 */
    }
  }

  function initTheme() {
    let theme = null;
    try {
      theme = window.localStorage.getItem(THEME_KEY);
    } catch (error) {
      theme = null;
    }
    if (theme !== 'light' && theme !== 'dark') {
      theme = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
        ? 'dark'
        : 'light';
    }
    applyTheme(theme);
  }

  /* ------------------------------------------------------------------ *
   * 介面：帳號清單
   * ------------------------------------------------------------------ */

  function matches(account, query) {
    if (!query) return true;
    return [account.name, account.account, account.note].some((value) =>
      String(value || '').toLowerCase().includes(query)
    );
  }

  function makeButton(action, label, className, title) {
    const button = document.createElement('button');
    button.type = 'button';
    button.dataset.action = action;
    button.className = className;
    button.textContent = label;
    if (title) {
      button.title = title;
      button.setAttribute('aria-label', title);
    }
    return button;
  }

  function renderRow(account) {
    const row = document.createElement('article');
    row.className = 'account-row';
    row.dataset.id = account.id;

    const main = document.createElement('div');
    main.className = 'account-main';

    const avatar = document.createElement('div');
    avatar.className = 'avatar';
    avatar.setAttribute('aria-hidden', 'true');
    const initial = account.name.match(/[\p{L}\p{N}]/u);
    avatar.textContent = initial ? initial[0].toUpperCase() : '🔐';

    const text = document.createElement('div');
    text.className = 'account-text';

    const name = document.createElement('div');
    name.className = 'account-name';
    name.textContent = account.name;

    const login = document.createElement('div');
    login.className = 'account-meta';
    login.textContent = account.account;

    const meta = document.createElement('div');
    meta.className = 'account-meta small';
    const parts = [
      `${account.length} 字元`,
      `版本 ${account.counter}`,
      `${SET_KEYS.filter((key) => account[key]).length} 種字元`
    ];
    if (account.note) parts.push(account.note);
    meta.textContent = parts.join(' · ');

    text.append(name, login, meta);
    main.append(avatar, text);

    const cell = document.createElement('div');
    cell.className = 'password-cell';
    const code = document.createElement('code');
    code.className = 'password-text';
    code.textContent = '•'.repeat(Math.min(account.length, 40));
    code.setAttribute('aria-label', '密碼已隱藏');
    cell.append(code);

    const actions = document.createElement('div');
    actions.className = 'row-actions';
    actions.append(
      makeButton('copy', '複製', 'btn small primary'),
      makeButton('reveal', '顯示', 'btn small'),
      makeButton('edit', '✎', 'btn small icon', '編輯 ' + account.name),
      makeButton('delete', '🗑', 'btn small icon danger', '刪除 ' + account.name)
    );

    row.append(main, cell, actions);
    return row;
  }

  function render() {
    clearRevealTimers();
    state.revealed.clear();

    const query = state.filter.trim().toLowerCase();
    const items = state.accounts.filter((account) => matches(account, query));

    els.accountList.replaceChildren(...items.map(renderRow));
    els.emptyState.hidden = items.length > 0;
    els.listHeader.hidden = items.length === 0;

    if (items.length === 0) {
      const hasAccounts = state.accounts.length > 0;
      els.emptyTitle.textContent = hasAccounts ? '找不到符合的帳號' : '還沒有任何帳號';
      els.emptyText.textContent = hasAccounts
        ? '換個關鍵字，或清空搜尋條件。'
        : '輸入主密碼後，按「新增帳號」建立第一個項目。';
    }

    const total = state.accounts.length;
    const summary = query
      ? `顯示 ${items.length} / ${total} 筆`
      : `共 ${total} 個帳號`;
    els.countLabel.textContent = summary + ' · 密碼不儲存，只用主密碼即時推導';
  }

  /* ------------------------------------------------------------------ *
   * 介面：解鎖 / 鎖定
   * ------------------------------------------------------------------ */

  function resetUnlock() {
    state.unlockToken += 1;
    state.hmacKey = null;
    state.cache.clear();
    window.clearTimeout(state.autoLockTimer);
    render();
  }

  function lock(explicit) {
    const hadKey = Boolean(state.hmacKey);
    if (els.editorDialog.open) closeEditor();
    resetUnlock();
    els.masterInput.value = '';
    els.fPreview.textContent = '請先在上方輸入主密碼';
    els.fStrength.textContent = '';
    els.fStrength.className = 'badge';
    setStatus('已鎖定 · 主密碼只存在記憶體，關閉頁面即清除。');
    els.masterInput.focus();
    if (explicit) toast('已鎖定');
    else if (hadKey) toast('已自動鎖定');
  }

  function armAutoLock() {
    window.clearTimeout(state.autoLockTimer);
    if (!state.hmacKey) return;
    state.autoLockTimer = window.setTimeout(() => {
      if (state.hmacKey) lock(false);
    }, AUTO_LOCK_MS);
  }

  function handleMasterInput() {
    window.clearTimeout(state.masterTimer);

    const value = els.masterInput.value;
    if (!value) {
      resetUnlock();
      setStatus('主密碼只存在記憶體，關閉頁面即清除。');
      return;
    }

    if (!state.cryptoReady) {
      setStatus('此環境不支援 Web Crypto，請用 run.bat 開啟。', 'busy');
      return;
    }

    const token = ++state.unlockToken;
    setStatus('正在計算金鑰…（PBKDF2 ' + KDF_ITERATIONS.toLocaleString('en-US') + ' 次）', 'busy');

    state.masterTimer = window.setTimeout(async () => {
      try {
        const key = await deriveMasterKey(value);
        if (token !== state.unlockToken) return;

        state.hmacKey = key;
        state.cache.clear();
        render();
        setStatus('已解鎖 · 金鑰僅存在記憶體 · 閒置 10 分鐘自動鎖定', 'ok');
        armAutoLock();

        if (els.editorDialog.open) updatePreview();
      } catch (error) {
        if (token !== state.unlockToken) return;
        console.error(error);
        state.hmacKey = null;
        setStatus('金鑰計算失敗：' + (error && error.message ? error.message : '未知錯誤'), 'busy');
      }
    }, 320);
  }

  /* ------------------------------------------------------------------ *
   * 密碼取得 / 複製 / 顯示
   * ------------------------------------------------------------------ */

  async function getPassword(account) {
    if (!state.hmacKey) {
      toast('請先在右上角輸入主密碼');
      els.masterInput.focus();
      return null;
    }
    if (!effectiveSets(account).length) {
      toast('這個帳號沒有啟用任何字元，請先編輯設定');
      return null;
    }

    const key = cacheKey(account);
    if (state.cache.has(key)) return state.cache.get(key);

    try {
      const password = await derivePassword(account);
      state.cache.set(key, password);
      return password;
    } catch (error) {
      console.error(error);
      toast('密碼推導失敗：' + (error && error.message ? error.message : '未知錯誤'));
      return null;
    }
  }

  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (error) {
      console.warn('Clipboard API 失敗，改用備援方式', error);
    }

    try {
      const textarea = document.createElement('textarea');
      textarea.value = text;
      textarea.setAttribute('readonly', '');
      textarea.style.position = 'fixed';
      textarea.style.top = '-1000px';
      textarea.style.opacity = '0';
      document.body.appendChild(textarea);
      textarea.select();
      const ok = document.execCommand('copy');
      textarea.remove();
      return ok;
    } catch (error) {
      console.error(error);
      return false;
    }
  }

  async function handleCopy(account, button) {
    const password = await getPassword(account);
    if (password === null) return;

    const ok = await copyText(password);
    if (!ok) {
      toast('瀏覽器拒絕複製，請按「顯示」後手動複製');
      return;
    }

    toast('已複製「' + account.name + '」的密碼');
    const original = button.textContent;
    button.textContent = '✓ 已複製';
    button.disabled = true;
    window.setTimeout(() => {
      button.textContent = original;
      button.disabled = false;
    }, 1200);
  }

  function maskAccount(account, row) {
    const timer = state.revealTimers.get(account.id);
    if (timer) window.clearTimeout(timer);
    state.revealTimers.delete(account.id);
    state.revealed.delete(account.id);

    const code = row.querySelector('.password-text');
    if (code) {
      code.textContent = '•'.repeat(Math.min(account.length, 40));
      code.classList.remove('revealed');
      code.setAttribute('aria-label', '密碼已隱藏');
    }

    const button = row.querySelector('[data-action="reveal"]');
    if (button) button.textContent = '顯示';
  }

  async function toggleReveal(account, button) {
    const row = button.closest('.account-row');
    if (!row) return;

    if (state.revealed.has(account.id)) {
      maskAccount(account, row);
      return;
    }

    button.disabled = true;
    const password = await getPassword(account);
    button.disabled = false;
    if (password === null) return;

    const code = row.querySelector('.password-text');
    if (!code) return;

    state.revealed.add(account.id);
    code.textContent = password;
    code.classList.add('revealed');
    code.setAttribute('aria-label', '密碼已顯示');
    button.textContent = '隱藏';

    const timer = window.setTimeout(() => maskAccount(account, row), REVEAL_MS);
    state.revealTimers.set(account.id, timer);
  }

  /* ------------------------------------------------------------------ *
   * 編輯對話框
   * ------------------------------------------------------------------ */

  function readForm() {
    return {
      name: els.fName.value,
      account: els.fAccount.value,
      length: clampInt(els.fLength.value, 8, 64, 16),
      lower: els.fLower.checked,
      upper: els.fUpper.checked,
      digits: els.fDigits.checked,
      symbols: els.fSymbols.checked,
      ambiguous: els.fAmbiguous.checked,
      counter: clampInt(els.fCounter.value, 1, 9999, 1),
      note: els.fNote.value
    };
  }

  function openEditor(account) {
    if (!state.cryptoReady) {
      toast('此環境不支援 Web Crypto，請用 run.bat 開啟');
      return;
    }
    if (!state.hmacKey) {
      toast('請先在右上角輸入主密碼');
      els.masterInput.focus();
      return;
    }

    state.editingId = account ? account.id : null;
    els.editorTitle.textContent = account ? '編輯帳號' : '新增帳號';

    els.fName.value = account ? account.name : '';
    els.fAccount.value = account ? account.account : '';
    els.fLength.value = String(account ? account.length : 16);
    els.fLengthValue.textContent = els.fLength.value;
    els.fLower.checked = account ? Boolean(account.lower) : true;
    els.fUpper.checked = account ? Boolean(account.upper) : true;
    els.fDigits.checked = account ? Boolean(account.digits) : true;
    els.fSymbols.checked = account ? Boolean(account.symbols) : true;
    els.fAmbiguous.checked = account ? Boolean(account.ambiguous) : true;
    els.fCounter.value = String(account ? account.counter : 1);
    els.fNote.value = account ? account.note : '';

    els.editorDialog.showModal();
    updatePreview();

    if (account) {
      els.fAccount.focus();
    } else {
      els.fName.focus();
    }
  }

  function closeEditor() {
    if (els.editorDialog.open) els.editorDialog.close();
  }

  function schedulePreview() {
    window.clearTimeout(state.previewTimer);
    state.previewTimer = window.setTimeout(updatePreview, 120);
  }

  async function updatePreview() {
    const token = ++state.previewToken;
    const draft = readForm();
    els.fLengthValue.textContent = String(draft.length);

    const resetStrength = () => {
      els.fStrength.textContent = '';
      els.fStrength.className = 'badge';
    };

    if (!state.hmacKey) {
      els.fPreview.textContent = '請先在上方輸入主密碼';
      resetStrength();
      return;
    }

    if (!draft.name.trim() || !draft.account.trim()) {
      els.fPreview.textContent = '填寫服務與帳號後顯示預覽';
      resetStrength();
      return;
    }

    const sets = effectiveSets(draft);
    if (!sets.length) {
      els.fPreview.textContent = '請至少勾選一種字元';
      resetStrength();
      return;
    }

    try {
      const password = await derivePassword(draft);
      if (token !== state.previewToken) return;

      els.fPreview.textContent = password;
      const bits = Math.round(draft.length * Math.log2(sets.join('').length));
      const info = strengthInfo(bits);
      els.fStrength.textContent = info.label + ' · ' + bits + ' bits';
      els.fStrength.className = 'badge ' + info.cls;
    } catch (error) {
      console.error(error);
      if (token !== state.previewToken) return;
      els.fPreview.textContent = '無法推導密碼';
      resetStrength();
    }
  }

  function handleSubmit(event) {
    event.preventDefault();

    const draft = readForm();
    const name = draft.name.trim();
    const account = draft.account.trim();

    if (!name) {
      toast('請填寫服務名稱');
      els.fName.focus();
      return;
    }
    if (!account) {
      toast('請填寫帳號');
      els.fAccount.focus();
      return;
    }
    if (!effectiveSets(draft).length) {
      toast('請至少勾選一種字元');
      return;
    }

    const now = new Date().toISOString();

    if (state.editingId) {
      const index = state.accounts.findIndex((item) => item.id === state.editingId);
      if (index >= 0) {
        state.accounts[index] = {
          ...state.accounts[index],
          name,
          account,
          length: draft.length,
          lower: draft.lower,
          upper: draft.upper,
          digits: draft.digits,
          symbols: draft.symbols,
          ambiguous: draft.ambiguous,
          counter: draft.counter,
          note: draft.note.trim(),
          updatedAt: now
        };
      }
      toast('已更新「' + name + '」');
    } else {
      state.accounts.push({
        id: newId(),
        name,
        account,
        length: draft.length,
        lower: draft.lower,
        upper: draft.upper,
        digits: draft.digits,
        symbols: draft.symbols,
        ambiguous: draft.ambiguous,
        counter: draft.counter,
        note: draft.note.trim(),
        createdAt: now,
        updatedAt: now
      });
      toast('已新增「' + name + '」');
    }

    sortAccounts();
    saveAccounts();
    state.cache.clear();
    state.editingId = null;
    closeEditor();
    render();
  }

  function deleteAccount(account) {
    const confirmed = window.confirm(
      '確定刪除「' + account.name + '」？\n\n' +
      '這只會移除這裡的帳號記錄。密碼可由主密碼重新推導，但設定（長度、版本等）也會一起消失。'
    );
    if (!confirmed) return;

    state.accounts = state.accounts.filter((item) => item.id !== account.id);
    state.revealed.delete(account.id);
    state.cache.clear();
    saveAccounts();
    render();
    toast('已刪除「' + account.name + '」');
  }

  /* ------------------------------------------------------------------ *
   * 備份匯出 / 匯入
   * ------------------------------------------------------------------ */

  function exportBackup() {
    if (!state.accounts.length) {
      toast('目前沒有帳號可匯出');
      return;
    }

    const payload = {
      app: 'Password-Generator',
      version: 1,
      exportedAt: new Date().toISOString(),
      accounts: state.accounts
    };

    try {
      const blob = new Blob([JSON.stringify(payload, null, 2)], {
        type: 'application/json;charset=utf-8'
      });
      const url = URL.createObjectURL(blob);
      const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, '');
      const link = document.createElement('a');
      link.href = url;
      link.download = 'pwgen-backup-' + stamp + '.json';
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1500);
      toast('已匯出 ' + state.accounts.length + ' 筆帳號設定');
    } catch (error) {
      console.error(error);
      toast('匯出失敗：' + (error && error.message ? error.message : '未知錯誤'));
    }
  }

  function handleImportFile() {
    const file = els.importFile.files && els.importFile.files[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = () => {
      try {
        applyImport(String(reader.result || ''));
      } catch (error) {
        console.error(error);
        toast('匯入失敗：' + (error && error.message ? error.message : '未知錯誤'));
      } finally {
        els.importFile.value = '';
      }
    };
    reader.onerror = () => {
      toast('無法讀取檔案');
      els.importFile.value = '';
    };
    reader.readAsText(file, 'utf-8');
  }

  function applyImport(text) {
    let data;
    try {
      data = JSON.parse(text);
    } catch (error) {
      toast('檔案不是有效的 JSON');
      return;
    }

    const list = Array.isArray(data) ? data : data && data.accounts;
    if (!Array.isArray(list)) {
      toast('JSON 裡找不到 accounts 陣列');
      return;
    }

    const incoming = list.map(sanitizeAccount).filter(Boolean);
    if (!incoming.length) {
      toast('沒有可匯入的帳號');
      return;
    }

    let added = 0;
    let updated = 0;

    for (const item of incoming) {
      const key = serviceKey(item.name) + '|' + normalizeText(item.account).toLowerCase();
      const index = state.accounts.findIndex(
        (account) => serviceKey(account.name) + '|' + normalizeText(account.account).toLowerCase() === key
      );

      if (index >= 0) {
        state.accounts[index] = { ...state.accounts[index], ...item, id: state.accounts[index].id };
        updated += 1;
      } else {
        state.accounts.push(item);
        added += 1;
      }
    }

    sortAccounts();
    state.cache.clear();
    saveAccounts();
    render();
    toast(`已匯入：新增 ${added} 筆、更新 ${updated} 筆`);
  }

  /* ------------------------------------------------------------------ *
   * 事件綁定
   * ------------------------------------------------------------------ */

  function bindEvents() {
    els.themeBtn.addEventListener('click', () => {
      applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
    });

    els.toggleMasterBtn.addEventListener('click', () => {
      const hidden = els.masterInput.type === 'password';
      els.masterInput.type = hidden ? 'text' : 'password';
      els.toggleMasterBtn.textContent = hidden ? '隱藏' : '顯示';
      els.toggleMasterBtn.setAttribute('aria-label', hidden ? '隱藏主密碼' : '顯示主密碼');
      els.masterInput.focus();
    });

    els.lockBtn.addEventListener('click', () => lock(true));
    els.masterInput.addEventListener('input', handleMasterInput);

    els.searchInput.addEventListener('input', () => {
      state.filter = els.searchInput.value;
      render();
    });

    els.searchInput.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') {
        els.searchInput.value = '';
        state.filter = '';
        render();
      }
    });

    els.addBtn.addEventListener('click', () => openEditor(null));
    els.exportBtn.addEventListener('click', exportBackup);
    els.importBtn.addEventListener('click', () => els.importFile.click());
    els.importFile.addEventListener('change', handleImportFile);

    els.accountList.addEventListener('click', (event) => {
      const button = event.target.closest('button[data-action]');
      if (!button) return;

      const row = button.closest('.account-row');
      if (!row) return;

      const account = state.accounts.find((item) => item.id === row.dataset.id);
      if (!account) return;

      switch (button.dataset.action) {
        case 'copy':
          handleCopy(account, button);
          break;
        case 'reveal':
          toggleReveal(account, button);
          break;
        case 'edit':
          openEditor(account);
          break;
        case 'delete':
          deleteAccount(account);
          break;
        default:
          break;
      }
    });

    els.editorForm.addEventListener('submit', handleSubmit);
    els.closeEditorBtn.addEventListener('click', closeEditor);
    els.cancelEditBtn.addEventListener('click', closeEditor);

    els.editorDialog.addEventListener('close', () => {
      state.editingId = null;
      window.clearTimeout(state.previewTimer);
    });

    els.editorDialog.addEventListener('click', (event) => {
      if (event.target === els.editorDialog) closeEditor();
    });

    els.fLength.addEventListener('input', () => {
      els.fLengthValue.textContent = els.fLength.value;
    });

    [els.fName, els.fAccount, els.fLength, els.fCounter, els.fNote].forEach((input) => {
      input.addEventListener('input', schedulePreview);
    });

    [els.fLower, els.fUpper, els.fDigits, els.fSymbols, els.fAmbiguous].forEach((checkbox) => {
      checkbox.addEventListener('change', schedulePreview);
    });

    const wake = () => armAutoLock();
    document.addEventListener('pointerdown', wake, { passive: true });
    document.addEventListener('keydown', wake);
  }

  /* ------------------------------------------------------------------ *
   * 啟動
   * ------------------------------------------------------------------ */

  function init() {
    state.accounts = loadAccounts();
    sortAccounts();
    initTheme();
    bindEvents();
    render();

    if (!state.cryptoReady) {
      els.cryptoWarning.hidden = false;
      els.masterInput.disabled = true;
      els.masterInput.placeholder = '需要 localhost 才能使用';
      els.addBtn.disabled = true;
      setStatus('此瀏覽器環境不支援 Web Crypto。', 'busy');
    }
  }

  init();
})();
