(() => {
  "use strict";

  const el = (id) => document.getElementById(id);
  const MONTHS = [
    "января", "февраля", "марта", "апреля", "мая", "июня",
    "июля", "августа", "сентября", "октября", "ноября", "декабря",
  ];

  const state = {
    authMode: "login", // login | setup
    setupStage: "new", // new | confirm
    pendingPin: "",
    pin: "",
    profile: { name: "Вы", username: "@junq" },
    settings: { theme: "light" },
    chats: [],
    activeChatId: null,
    activeChat: null,
    messages: [],
    search: "",
    settingsOriginalTheme: "light",
    newChatOpen: false,
    toastTimer: null,
    compose: { powBits: 1, hops: 3, cover: true, instant: false },
    eventSource: null,
    detailsMessageId: null,
    tokens: [],
    junqProfile: { exists: false, unlocked: false, passphrase_ready: false },
    network: { configured: false, peer: "", relay_hop: "" },
    storage: null,
  };

  // ---------- helpers ----------
  async function api(path, options = {}) {
    const opts = {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      ...options,
    };
    if (opts.body && typeof opts.body !== "string") {
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(path, opts);
    let data = {};
    try {
      data = await res.json();
    } catch (_) {
      data = {};
    }
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = data.error;
      err.payload = data;
      throw err;
    }
    return data;
  }

  function toast(text) {
    const node = el("toast");
    node.textContent = text;
    node.classList.remove("hidden");
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => node.classList.add("hidden"), 2200);
  }

  function applyTheme(theme) {
    const value = theme === "dark" ? "dark" : "light";
    document.documentElement.dataset.theme = value;
    try {
      localStorage.setItem("junq_theme", value);
    } catch (_) {}
    const btn = el("theme-toggle");
    if (btn) {
      const use = btn.querySelector("use");
      if (use) use.setAttribute("href", value === "dark" ? "#i-sun" : "#i-moon");
      btn.title = value === "dark" ? "Светлая тема" : "Тёмная тема";
      btn.setAttribute("aria-label", btn.title);
    }
  }

  async function toggleTheme() {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    applyTheme(next);
    state.settings.theme = next;
    document.querySelectorAll(".theme-option").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.theme === next);
    });
    if (!el("settings-modal").classList.contains("hidden")) {
      state.settingsOriginalTheme = next;
    }
    try {
      await api("/api/settings", { method: "POST", body: { theme: next } });
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
      }
    }
  }

  function pad2(n) {
    return String(n).padStart(2, "0");
  }

  function formatClock(ts) {
    const d = new Date(ts);
    return `${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  }

  function dayKey(ts) {
    const d = new Date(ts);
    return `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;
  }

  function formatChatTime(ts) {
    if (!ts) return "";
    const d = new Date(ts);
    const now = new Date();
    const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const that = new Date(d.getFullYear(), d.getMonth(), d.getDate());
    const diffDays = Math.round((today - that) / 86400000);
    if (diffDays === 0) return formatClock(ts);
    if (diffDays === 1) return "вчера";
    if (d.getFullYear() === now.getFullYear()) {
      return `${pad2(d.getDate())}.${pad2(d.getMonth() + 1)}`;
    }
    return `${pad2(d.getDate())}.${pad2(d.getMonth() + 1)}.${String(d.getFullYear()).slice(-2)}`;
  }

  function formatClockSeconds(ts) {
    const d = new Date(ts);
    return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
  }

  function formatDateTime(ts) {
    const d = new Date(ts);
    return `${pad2(d.getDate())}.${pad2(d.getMonth() + 1)}.${d.getFullYear()} ${formatClockSeconds(ts)}`;
  }

  function durationLabel(ms) {
    const value = Number(ms) || 0;
    if (value >= 60000) {
      const mins = value / 60000;
      return Number.isInteger(mins) ? `${mins} мин` : `${mins.toFixed(1)} мин`;
    }
    if (value >= 1000) {
      const secs = value / 1000;
      return Number.isInteger(secs) ? `${secs} с` : `${secs.toFixed(1)} с`;
    }
    return `${Math.round(value)} мс`;
  }

  function powInfo(bits) {
    const b = Math.max(0, Math.min(4, Number(bits) || 0));
    const costMs = 1500 * (1 << b);
    const weight = b === 0 ? 1 : (1 << b) * b;
    return { bits: b, costMs, weight, params: "Argon2id V0" };
  }

  function routeInfo(hops, cover) {
    const h = Math.max(1, Math.min(3, Number(hops) || 3));
    return { hops: h, budgetMs: h * 1000, cover: !!cover };
  }

  function statusLabel(status) {
    switch (status) {
      case "queued": return "В очереди";
      case "pow": return "Идёт PoW";
      case "sent": return "Отправлено";
      case "queued_bs": return "Ждёт в офлайн-хранилище";
      case "delivered": return "Доставлено";
      case "read": return "Прочитано";
      case "received": return "Получено";
      case "failed": return "Ошибка доставки";
      default: return "Отправлено";
    }
  }

  function ensureMeta(msg) {
    const pow = msg.pow && typeof msg.pow === "object"
      ? {
          bits: Number(msg.pow.bits) || 0,
          params: msg.pow.params || "Argon2id V0",
          cost_ms: Number(msg.pow.cost_ms) || powInfo(msg.pow.bits).costMs,
          weight: Number(msg.pow.weight) || powInfo(msg.pow.bits).weight,
        }
      : powInfo(0);
    const route = msg.route && typeof msg.route === "object"
      ? {
          hops: Number(msg.route.hops) || 3,
          delay_budget_ms: Number(msg.route.delay_budget_ms) || (Number(msg.route.hops) || 3) * 1000,
          cover: msg.route.cover !== undefined ? !!msg.route.cover : !!msg.cover,
          peer: msg.route.peer ? String(msg.route.peer) : "",
          from: msg.route.from ? String(msg.route.from) : "",
          path: Array.isArray(msg.route.path)
            ? msg.route.path.map((hop) => ({
                node_id: String((hop && hop.node_id) || ""),
                role: String((hop && hop.role) || ""),
              }))
            : [],
        }
      : { ...routeInfo(3, msg.cover), peer: "", from: "", path: [] };
    let stages = Array.isArray(msg.stages) ? msg.stages : null;
    if (!stages) {
      const ts = msg.ts || Date.now();
      if (msg.out) {
        stages = [
          { key: "created", label: "Создано", detail: "Локальная сессия", ts },
          { key: "pow", label: "PoW оплачен", detail: `${pow.bits} бит · ${durationLabel(pow.cost_ms)} · ${pow.params}`, ts: ts + 1 },
          { key: "routed", label: "Передано в onion-маршрут", detail: `${route.hops} хоп(а) · бюджет ${durationLabel(route.delay_budget_ms)}`, ts: ts + 2 },
          { key: "delivered", label: "Доставлено", detail: "BS-local / федерация (прототип)", ts: ts + 3 },
        ];
      } else {
        stages = [
          { key: "created", label: "Создано отправителем", detail: "удалённая сторона", ts },
          { key: "pow", label: "PoW проверен", detail: `${pow.bits} бит · ${pow.params}`, ts: ts + 1 },
          { key: "received", label: "Получено", detail: "локальная федерация (прототип)", ts: ts + 2 },
        ];
      }
    }
    return { pow, route, cover: route.cover, stages };
  }

  function updateComposeUi() {
    const p = powInfo(state.compose.powBits);
    const r = routeInfo(state.compose.hops, state.compose.cover);
    el("opt-pow-label").textContent = `PoW · ${p.bits} бит`;
    el("opt-pow").title =
      `PoW: ${p.bits} бит · ~${durationLabel(p.costMs)} · вес ×${p.weight}`;
    el("opt-hops-label").textContent = `Маршрут · ${r.hops}`;
    el("opt-hops").title =
      `Маршрут: ${r.hops} ${r.hops === 1 ? "хоп" : "хопа"} · бюджет ${durationLabel(r.budgetMs)}`;
    el("opt-cover-label").textContent = "Cover";
    el("opt-cover").classList.toggle("active", r.cover);
    el("opt-cover").setAttribute("aria-pressed", r.cover ? "true" : "false");
    el("opt-instant-label").textContent = "Мгновенно";
    el("opt-instant").classList.toggle("active", !!state.compose.instant);
    el("opt-instant").setAttribute("aria-pressed",
      state.compose.instant ? "true" : "false");
  }

  function formatDivider(ts) {
    const d = new Date(ts);
    const now = new Date();
    const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const that = new Date(d.getFullYear(), d.getMonth(), d.getDate());
    const diffDays = Math.round((today - that) / 86400000);
    if (diffDays === 0) return "Сегодня";
    if (diffDays === 1) return "Вчера";
    let out = `${d.getDate()} ${MONTHS[d.getMonth()]}`;
    if (d.getFullYear() !== now.getFullYear()) out += ` ${d.getFullYear()}`;
    return out;
  }

  function initialOf(name) {
    const text = (name || "?").trim();
    return text ? text[0].toUpperCase() : "?";
  }

  function avatarNode(chat, extraClass = "") {
    const node = document.createElement("div");
    node.className = `avatar ${chat.type || "user"}${extraClass ? " " + extraClass : ""}`;
    node.style.setProperty("--avatar-color", chat.avatar_color || "#3390ec");
    node.textContent = initialOf(chat.name);
    return node;
  }

  function h(tag, cls = "", text = undefined) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function svgIcon(id, cls = "") {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    if (cls) svg.setAttribute("class", cls);
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", `#${id}`);
    svg.appendChild(use);
    return svg;
  }

  function showAuthError(text) {
    el("auth-error").textContent = text || "";
  }

  function renderPinDots() {
    const dots = el("pin-dots");
    const length = state.pin.length;
    const total = Math.max(4, Math.min(8, length || 4), length);
    dots.innerHTML = "";
    for (let i = 0; i < total; i += 1) {
      const dot = document.createElement("span");
      dot.className = "pin-dot" + (i < length ? " filled" : "");
      dots.appendChild(dot);
    }
    el("auth-submit").disabled = length < 4;
  }

  function clearPinInput() {
    state.pin = "";
    el("pin-input").value = "";
    renderPinDots();
  }

  function updateAuthUi() {
    const isSetup = state.authMode === "setup";
    el("auth-screen").classList.remove("hidden");
    el("app").classList.add("hidden");
    el("auth-card").style.display = "";
    showAuthError("");
    if (!isSetup) {
      el("auth-title").textContent = "Введите PIN-код";
      el("auth-subtitle").textContent = "Введите PIN, чтобы разблокировать junq";
      el("auth-submit").textContent = "Войти";
      el("auth-hint").textContent = "PIN-код хранится только на этом устройстве.";
      state.setupStage = "new";
    } else if (state.setupStage === "new") {
      el("auth-title").textContent = "Создайте PIN-код";
      el("auth-subtitle").textContent = "Придумайте код из 4–8 цифр для входа";
      el("auth-submit").textContent = "Далее";
      el("auth-hint").textContent = "В первый раз PIN не нужен — просто задайте его, и он сохранится.";
    } else {
      el("auth-title").textContent = "Повторите PIN-код";
      el("auth-subtitle").textContent = "Введите тот же код ещё раз";
      el("auth-submit").textContent = "Создать PIN";
      el("auth-hint").textContent = "Так мы убедимся, что вы не ошиблись при вводе.";
    }
    clearPinInput();
    setTimeout(() => el("pin-input").focus(), 30);
  }

  function showAuth() {
    clearIdleTimer();
    disconnectEvents();
    el("profile-menu").classList.add("hidden");
    el("menu-btn").setAttribute("aria-expanded", "false");
    el("app").classList.remove("chat-open");
    updateAuthUi();
  }

  function setPinValue(raw) {
    state.pin = String(raw || "").replace(/\D/g, "").slice(0, 8);
    el("pin-input").value = state.pin;
    renderPinDots();
    if (state.pin) showAuthError("");
  }

  async function submitAuth() {
    const pin = state.pin;
    if (pin.length < 4) {
      showAuthError("PIN-код должен содержать 4–8 цифр");
      return;
    }
    if (state.authMode === "setup" && state.setupStage === "new") {
      state.pendingPin = pin;
      state.setupStage = "confirm";
      updateAuthUi();
      return;
    }
    const button = el("auth-submit");
    button.disabled = true;
    try {
      if (state.authMode === "setup") {
        if (pin !== state.pendingPin) {
          showAuthError("PIN-коды не совпадают. Попробуйте ещё раз.");
          clearPinInput();
          button.disabled = false;
          return;
        }
        const data = await api("/api/pin/setup", {
          method: "POST",
          body: { pin },
        });
        if (data.profile) state.profile = data.profile;
        await enterApp();
      } else {
        const data = await api("/api/login", {
          method: "POST",
          body: { pin },
        });
        if (data.profile) state.profile = data.profile;
        await enterApp();
      }
    } catch (err) {
      if (err.code === "login_locked") {
        const ms = Number((err.payload && err.payload.retry_after_ms) || 0);
        const secs = Math.max(1, Math.ceil(ms / 1000));
        showAuthError(`Слишком много попыток входа. Повторите через ${secs} с.`);
      } else if (err.code === "bad_pin") {
        const left = err.payload ? Number(err.payload.attempts_left) : null;
        showAuthError(left !== null && Number.isFinite(left)
          ? `Неверный PIN-код. Осталось попыток: ${left}`
          : "Неверный PIN-код");
      } else {
        showAuthError("Не удалось войти. Попробуйте ещё раз.");
      }
      clearPinInput();
      button.disabled = false;
      setTimeout(() => el("pin-input").focus(), 20);
    }
  }

  // ---------- idle auto-lock ----------
  let idleTimer = null;

  function autolockDelayMs() {
    const minutes = Number(
      (state.settings && state.settings.autolock_minutes) ?? 15
    );
    return minutes > 0 ? minutes * 60000 : 0;
  }

  function clearIdleTimer() {
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = null;
  }

  function resetIdleTimer() {
    clearIdleTimer();
    const delay = autolockDelayMs();
    if (!delay) return;
    if (el("app").classList.contains("hidden")) return;
    idleTimer = setTimeout(() => {
      logout({ reason: "Сессия заблокирована по бездействию. Введите PIN." });
    }, delay);
  }

  // ---------- app state ----------
  function updateProfileUi() {
    const name = state.profile.name || "Вы";
    el("menu-name").textContent = name;
    const username = state.profile.username || "@junq";
    if (state.junqProfile && state.junqProfile.exists && state.junqProfile.node_id) {
      el("menu-username").textContent =
        `${username} · ${state.junqProfile.node_id.slice(0, 6)}…`;
    } else {
      el("menu-username").textContent = username;
    }
    const avatar = el("menu-avatar");
    avatar.textContent = initialOf(name);
  }

  async function loadState() {
    const data = await api("/api/state");
    state.profile = data.profile || state.profile;
    state.settings = data.settings || state.settings;
    state.chats = data.chats || [];
    if (data.junq) state.junqProfile = data.junq;
    applyTheme(state.settings.theme);
    updateProfileUi();
    renderChatList();
  }

  function renderJunqProfile(info) {
    const box = el("junq-profile-info");
    const button = el("junq-profile-create");
    const backup = el("junq-profile-backup");
    box.innerHTML = "";
    if (info && info.exists) {
      const ok = h("div", "junq-profile-ok",
        `Профиль создан${info.passphrase_ready ? " · passphrase под PIN" : ""}`);
      box.appendChild(ok);
      box.appendChild(h("div", "", `Имя: ${info.name || "—"}`));
      box.appendChild(h("code", "junq-node-id", info.node_id || "—"));
      if (info.fingerprint) {
        const fp = h("code", "junq-node-id", info.fingerprint);
        fp.title = "Отпечаток профиля для сверки с контактом";
        box.appendChild(fp);
      }
      const sub = h("div", "");
      sub.textContent = `pub: ${info.pub_path || "—"}`;
      box.appendChild(sub);
      button.style.display = "none";
      backup.classList.remove("hidden");
      backup.disabled = false;
    } else {
      button.style.display = "";
      backup.classList.add("hidden");
      button.disabled = false;
      button.textContent = "Создать профиль junq";
      if (info && !info.binary) {
        box.appendChild(h("div", "",
          "Бинарник junq-client не найден. Соберите проект или укажите --junq-client."));
        button.disabled = true;
      } else {
        box.appendChild(h("div", "",
          "Профиль ещё не создан. Будут сгенерированы ключи Ed25519+ML-DSA-65 и X25519+ML-KEM-768; passphrase сохранится в зашифрованном виде под вашим PIN."));
      }
    }
  }

  async function backupJunqProfile() {
    const button = el("junq-profile-backup");
    button.disabled = true;
    button.textContent = "Создаём копию…";
    try {
      const data = await api("/api/junq/profile/backup", {
        method: "POST",
        body: {},
      });
      const box = el("junq-profile-info");
      const line = h("div", "", `Резервная копия: ${data.path || "—"}`);
      line.title = data.path || "";
      box.appendChild(line);
      toast("Резервная копия профиля создана");
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
        return;
      }
      toast("Не удалось создать копию: " + (err.code || "ошибка"));
    } finally {
      button.disabled = false;
      button.textContent = "Создать резервную копию";
    }
  }

  async function loadJunqProfile() {
    try {
      const data = await api("/api/junq/profile");
      state.junqProfile = data.junq || state.junqProfile;
      renderJunqProfile(state.junqProfile);
      updateProfileUi();
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
        return;
      }
      el("junq-profile-info").textContent = "Не удалось получить статус профиля";
    }
  }

  async function loadNetwork() {
    try {
      const data = await api("/api/junq/network");
      state.network = data.network || state.network;
      el("net-peer").value = state.network.peer || "";
      el("net-relay-hop").value = state.network.relay_hop || "";
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
      }
    }
  }

  async function saveNetwork() {
    const peer = el("net-peer").value.trim();
    const relayHop = el("net-relay-hop").value.trim();
    try {
      const data = await api("/api/junq/network", {
        method: "POST",
        body: { peer, relay_hop: relayHop },
      });
      state.network = data.network || state.network;
      toast(state.network.configured ? "Сеть junq сохранена" : "Параметры сети очищены");
      loadStorage();
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
        return;
      }
      toast("Не удалось сохранить сеть: " + (err.code || "ошибка"));
    }
  }

  async function loadStorage() {
    try {
      const data = await api("/api/junq/storage");
      state.storage = data.storage || null;
      const s = state.storage;
      if (!s) return;
      el("bs-mode").value = s.mode === "local" ? "local" : "global";
      el("bs-peer").value = s.peer || "";
      el("bs-target").value = s.target_hop || "";
      el("bs-columns").value = String(s.columns || 8);
      el("bs-hours").value = String(s.hours || 6);
      const sel = el("bs-recipient");
      const prev = sel.value;
      sel.innerHTML = "";
      for (const r of s.recipients || []) {
        const opt = document.createElement("option");
        opt.value = r.pub_file || "";
        opt.textContent = r.label || r.pub_file || "получатель";
        sel.appendChild(opt);
      }
      if (prev && Array.from(sel.options).some((o) => o.value === prev)) {
        sel.value = prev;
      }
      const bits = [];
      bits.push(s.profile_exists ? "профиль готов" : "профиль не создан");
      bits.push(s.binary ? "junq-client найден" : "junq-client не найден");
      bits.push(s.worker_running ? "worker активен" : "worker остановлен");
      if (s.effective_peer) {
        bits.push(`peer ${s.effective_peer}`);
      }
      if (s.effective_target_hop) {
        bits.push(`target ${String(s.effective_target_hop).split(":")[0].slice(0, 8)}…`);
      }
      if (!s.configured) bits.push("сеть не настроена");
      if (!s.passphrase_ready) bits.push("vault заблокирован");
      el("bs-status").textContent = bits.join(" · ");
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
        return;
      }
      el("bs-status").textContent = "Не удалось получить статус хранилища";
    }
  }

  function storageFields() {
    const payload = {
      mode: el("bs-mode").value === "local" ? "local" : "global",
      peer: el("bs-peer").value.trim(),
      target_hop: el("bs-target").value.trim(),
      columns: Number(el("bs-columns").value || 8),
      hours: Number(el("bs-hours").value || 6),
      salt: el("bs-salt").value.trim(),
      to_pub: el("bs-recipient").value || "",
      message: el("bs-message").value.trim(),
    };
    const colText = el("bs-column").value.trim();
    if (colText !== "") payload.column = Number(colText);
    return payload;
  }

  async function saveStorageConfig() {
    const mode = el("bs-mode").value === "local" ? "local" : "global";
    const peer = el("bs-peer").value.trim();
    const target_hop = el("bs-target").value.trim();
    const columns = Number(el("bs-columns").value || 8);
    const hours = Number(el("bs-hours").value || 6);
    try {
      const data = await api("/api/junq/storage/config", {
        method: "POST",
        body: { mode, peer, target_hop, columns, hours },
      });
      state.storage = data.storage || state.storage;
      toast("Настройки BS сохранены");
      loadStorage();
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
        return;
      }
      toast("Не удалось сохранить BS: " + (err.code || "ошибка"));
    }
  }

  function formatStorageResult(path, data) {
    if (path === "put") {
      let text = `BS put: ${data.ok ? "OK" : "ошибка"} · mode=${data.mode} · column=${data.column ?? "—"} · result=${data.result ?? "—"}`;
      if (data.error) text += `\n${data.error}`;
      return text;
    }
    if (path === "get") {
      const columns = (data.columns || []).map((c) => c.column);
      const colsLabel = columns.length > 1
        ? columns.join(",")
        : (data.column ?? "—");
      const lines = [`BS get: ${data.ok ? "OK" : "ошибка"} · column=${colsLabel} · bytes=${data.bytes ?? 0} · records=${data.records ?? 0}`];
      for (const m of data.messages || []) lines.push(`record ${m.index}: ${m.text}`);
      if (data.error) lines.push(data.error);
      return lines.join("\n");
    }
    if (path === "first-contact") {
      let text = `First-contact: ${data.ok ? "OK" : "ошибка"} · service_result=${data.service_result ?? "—"} · content_result=${data.content_result ?? "—"} · columns ${data.service_column ?? "—"}/${data.content_column ?? "—"}`;
      if (data.salt) text += ` · salt=${data.salt}`;
      if (data.error) text += `\n${data.error}`;
      return text;
    }
    if (path === "first-contact/get") {
      const lines = [`First-contact get: ${data.ok ? "OK" : "ошибка"} · salt=${data.salt || "—"} · messages=${(data.messages || []).length}`];
      for (const m of data.messages || []) lines.push(`record ${m.index}: ${m.text}`);
      if (data.error) lines.push(data.error);
      return lines.join("\n");
    }
    if (path === "history") {
      let text = `History: ${data.ok ? "OK" : "ошибка"} · entries=${data.entries_count ?? 0} · head_epoch=${data.head_epoch ?? "—"} · verified=${data.verified ?? 0}`;
      if (data.error) text += `\n${data.error}`;
      return text;
    }
    if (path === "offline-check") {
      const lines = [`Офлайн-проверка: доставлено=${data.delivered ?? 0} · ACK=${data.acks ?? 0}`];
      for (const c of data.chats || []) {
        lines.push(c.ok
          ? `${c.name || c.chat_id}: records=${c.records ?? 0} · delivered=${c.delivered ?? 0}`
          : `${c.name || c.chat_id}: ${c.error || "ошибка"}`);
      }
      return lines.join("\n");
    }
    return JSON.stringify(data, null, 2);
  }

  async function runStorageOp(path) {
    const buttons = document.querySelectorAll("#settings-modal .bs-actions button");
    buttons.forEach((b) => { b.disabled = true; });
    const out = el("bs-result");
    out.textContent = "Выполняется офлайн-операция…";
    try {
      const data = await api(`/api/junq/storage/${path}`, {
        method: "POST",
        body: storageFields(),
      });
      out.textContent = formatStorageResult(path, data);
      toast(data.ok ? "Операция выполнена" : "Операция не удалась");
      if (path === "offline-check") {
        await loadState();
      }
      loadStorage();
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
        return;
      }
      out.textContent = `Ошибка: ${err.code || "unknown"}`;
    } finally {
      buttons.forEach((b) => { b.disabled = false; });
    }
  }

  async function createJunqProfile() {
    const button = el("junq-profile-create");
    button.disabled = true;
    button.textContent = "Создаём ключи…";
    try {
      const data = await api("/api/junq/profile/create", {
        method: "POST",
        body: { name: state.profile.name || "Вы" },
      });
      state.junqProfile = data.junq || state.junqProfile;
      renderJunqProfile(state.junqProfile);
      updateProfileUi();
      toast("Профиль junq создан");
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
        return;
      }
      button.disabled = false;
      button.textContent = "Создать профиль junq";
      renderJunqProfile({
        exists: false,
        binary: true,
      });
      const msg = err.code || "не удалось создать профиль";
      el("junq-profile-info").appendChild(h("div", "", `Ошибка: ${msg}`));
    }
  }

  async function enterApp() {
    el("auth-screen").classList.add("hidden");
    el("app").classList.remove("hidden");
    el("profile-menu").classList.add("hidden");
    connectEvents();
    try {
      await loadState();
      if (state.activeChatId && state.chats.some((c) => c.id === state.activeChatId)) {
        await openChat(state.activeChatId);
      } else if (window.innerWidth > 820 && state.chats.length) {
        await openChat(state.chats[0].id);
      } else {
        state.activeChatId = null;
        state.activeChat = null;
        state.messages = [];
        el("chat-view").classList.add("hidden");
        el("empty-state").classList.remove("hidden");
        el("app").classList.remove("chat-open");
      }
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
      } else {
        toast("Не удалось загрузить данные");
      }
    }
    resetIdleTimer();
  }

  // ---------- chat list ----------
  function renderChatList() {
    const list = el("chat-list");
    list.innerHTML = "";
    const query = state.search.trim().toLowerCase();
    const chats = state.chats.filter((chat) => {
      if (!query) return true;
      return (
        chat.name.toLowerCase().includes(query) ||
        (chat.last_message || "").toLowerCase().includes(query) ||
        (chat.last_sender || "").toLowerCase().includes(query)
      );
    });
    if (!chats.length) {
      const empty = document.createElement("div");
      empty.className = "chat-empty";
      empty.textContent = query ? "Ничего не найдено" : "Пока нет чатов";
      list.appendChild(empty);
      return;
    }
    for (const chat of chats) {
      const item = document.createElement("div");
      item.className = "chat-item" + (chat.id === state.activeChatId ? " active" : "");
      item.setAttribute("role", "listitem");
      item.dataset.chatId = chat.id;
      item.appendChild(avatarNode(chat));

      const main = document.createElement("div");
      main.className = "chat-item-main";

      const top = document.createElement("div");
      top.className = "chat-item-top";
      const name = document.createElement("div");
      name.className = "chat-name";
      name.textContent = chat.name;
      const time = document.createElement("div");
      time.className = "chat-time";
      time.textContent = formatChatTime(chat.last_ts);
      top.appendChild(name);
      top.appendChild(time);

      const bottom = document.createElement("div");
      bottom.className = "chat-item-bottom";
      const preview = document.createElement("div");
      preview.className = "chat-preview";
      if (chat.last_out) {
        const out = document.createElement("span");
        out.className = "preview-out";
        out.textContent = "Вы: ";
        preview.appendChild(out);
      } else if (chat.type === "group" && chat.last_sender) {
        const sender = document.createElement("span");
        sender.className = "preview-out";
        sender.textContent = `${chat.last_sender}: `;
        preview.appendChild(sender);
      }
      const previewText = document.createElement("span");
      previewText.textContent = (chat.last_message || "Нет сообщений").replace(/\s+/g, " ");
      preview.appendChild(previewText);
      bottom.appendChild(preview);

      if (chat.unread > 0) {
        const badge = document.createElement("span");
        badge.className = "badge";
        badge.textContent = String(chat.unread);
        bottom.appendChild(badge);
      }
      main.appendChild(top);
      main.appendChild(bottom);
      item.appendChild(main);
      item.addEventListener("click", () => openChat(chat.id));
      list.appendChild(item);
    }
  }

  function updateChatSummary(summary, keepUnread = false) {
    if (!summary) return;
    const idx = state.chats.findIndex((c) => c.id === summary.id);
    if (idx >= 0) {
      const merged = { ...state.chats[idx], ...summary };
      if (keepUnread) merged.unread = state.chats[idx].unread;
      state.chats[idx] = merged;
    } else {
      state.chats.unshift(summary);
    }
    sortChats();
    renderChatList();
  }

  function localChatSummary(chatId) {
    return state.chats.find((c) => c.id === chatId) || null;
  }

  function upsertMessage(msg) {
    if (!msg || !msg.id) return;
    const rank = { queued: 0, pow: 1, sent: 2, queued_bs: 2, delivered: 3, read: 4, received: 3 };
    const idx = state.messages.findIndex((m) => m.id === msg.id);
    if (idx >= 0) {
      const prev = state.messages[idx];
      const merged = { ...prev, ...msg };
      if ((rank[prev.status] || 0) > (rank[msg.status] || 0)) {
        merged.status = prev.status;
        if (prev.stages) merged.stages = prev.stages;
      }
      state.messages[idx] = merged;
    } else {
      state.messages.push(msg);
    }
    state.messages.sort((a, b) => (Number(a.ts) || 0) - (Number(b.ts) || 0));
  }

  function handleLiveEvent(event, ev) {
    let data;
    try {
      data = JSON.parse(ev.data);
    } catch (_) {
      return;
    }
    if (event === "chat_message" && Array.isArray(data.messages)) {
      const isActive = data.chat_id === state.activeChatId;
      if (isActive) {
        let hasNew = false;
        for (const msg of data.messages) {
          const existed = state.messages.some((m) => m.id === msg.id);
          upsertMessage(msg);
          if (!existed) hasNew = true;
        }
        renderMessages();
        const summary = data.chat ? { ...data.chat, unread: 0 } : null;
        if (summary) {
          state.activeChat = { ...state.activeChat, ...summary };
          updateChatSummary(summary);
          renderChatHeader();
        } else {
          renderChatList();
        }
        if (hasNew && data.messages.some((m) => !m.out)) {
          autoResizeInput();
        }
      } else if (data.chat) {
        const summary = { ...data.chat };
        const incoming = data.messages.some((m) => !m.out);
        if (incoming) {
          const existing = localChatSummary(summary.id);
          summary.unread = (existing ? existing.unread : 0) +
            data.messages.filter((m) => !m.out).length;
        }
        updateChatSummary(summary);
      }
      return;
    }
    if (event === "message_update" && data.message) {
      if (data.chat_id === state.activeChatId) {
        const existed = state.messages.some((m) => m.id === data.message.id);
        if (existed) upsertMessage(data.message);
        renderMessages();
        if (state.activeChat && data.chat) {
          state.activeChat = { ...state.activeChat, ...data.chat, unread: 0 };
          updateChatSummary({ ...data.chat, unread: 0 });
          renderChatHeader();
        }
        if (state.detailsMessageId === data.message.id &&
            !el("message-modal").classList.contains("hidden")) {
          const current = state.messages.find((m) => m.id === data.message.id);
          if (current) openMessageDetails(current, true);
        }
      } else if (data.chat) {
        updateChatSummary(data.chat, true);
      }
    }
  }

  function disconnectEvents() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
  }

  function connectEvents() {
    disconnectEvents();
    if (typeof EventSource === "undefined") return;
    try {
      const es = new EventSource("/api/events");
      es.addEventListener("chat_message", (ev) => handleLiveEvent("chat_message", ev));
      es.addEventListener("message_update", (ev) => handleLiveEvent("message_update", ev));
      state.eventSource = es;
    } catch (_) {}
  }

  async function loadTokens() {
    try {
      const data = await api("/api/tokens");
      renderTokens(data.tokens || []);
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
      }
    }
  }

  function renderTokens(tokens) {
    state.tokens = tokens;
    const list = el("token-list");
    list.innerHTML = "";
    if (!tokens.length) {
      list.appendChild(h("div", "detail-sub", "Токены ещё не созданы."));
      return;
    }
    for (const token of tokens) {
      const item = h("div", "token-item");
      const main = h("div", "token-item-main");
      main.appendChild(h("div", "token-item-label", token.label || "Без названия"));
      const scopeLabel = token.scope === "read" ? "только чтение" : "полный доступ";
      const metaParts = [scopeLabel];
      const methods = token.methods || ["GET", "POST"];
      if (methods.length < 2) metaParts.push(methods.join("/"));
      if (token.chats && token.chats.length) {
        metaParts.push(`чаты: ${token.chats.join(", ")}`);
      }
      if (token.expires_at) {
        metaParts.push(token.expired
          ? "срок истёк"
          : `до ${formatDateTime(token.expires_at)}`);
      } else {
        metaParts.push("бессрочный");
      }
      metaParts.push(formatDateTime(token.created_at));
      main.appendChild(h("div", "token-item-meta", `${token.prefix}… · ${metaParts.join(" · ")}`));
      item.appendChild(main);
      const revoke = h("button", "token-revoke", "Отозвать");
      revoke.type = "button";
      revoke.addEventListener("click", async () => {
        try {
          await api(`/api/tokens/${encodeURIComponent(token.id)}/revoke`, {
            method: "POST",
            body: {},
          });
          await loadTokens();
          toast("Токен отозван");
        } catch (err) {
          if (err.status === 401) {
            state.authMode = "login";
            showAuth();
            return;
          }
          toast("Не удалось отозвать токен");
        }
      });
      item.appendChild(revoke);
      list.appendChild(item);
    }
  }

  async function createToken() {
    const input = el("token-label");
    const label = input.value.trim();
    if (!label) {
      toast("Введите название токена");
      return;
    }
    const scope = el("token-scope").value === "read" ? "read" : "full";
    const ttlDays = Number(el("token-ttl").value || "0");
    const methodsValue = el("token-methods").value;
    const methods = methodsValue === "both" ? ["GET", "POST"] : [methodsValue];
    const chatId = el("token-chat").value;
    const chats = chatId ? [chatId] : [];
    try {
      const data = await api("/api/tokens", {
        method: "POST",
        body: { label, scope, ttl_days: ttlDays, chats, methods },
      });
      input.value = "";
      const box = el("token-new");
      box.innerHTML = "";
      box.appendChild(h("div", "", "Токен создан — сохраните его, повторно он не показывается:"));
      box.appendChild(h("code", "", data.token));
      box.appendChild(h("span", "api-example",
        `curl -H "Authorization: Bearer ${data.token}" \\\n  http://${location.host}/api/state`));
      box.classList.remove("hidden");
      await loadTokens();
      toast("API-токен создан");
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
        return;
      }
      toast("Не удалось создать токен");
    }
  }

  function sortChats() {
    state.chats.sort((a, b) => {
      if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
      return (b.last_ts || 0) - (a.last_ts || 0);
    });
  }

  // ---------- chat view ----------
  function setMobileChat(open) {
    el("app").classList.toggle("chat-open", open);
  }

  async function openChat(chatId) {
    state.activeChatId = chatId;
    el("profile-menu").classList.add("hidden");
    el("menu-btn").setAttribute("aria-expanded", "false");
    renderChatList();
    try {
      const data = await api(`/api/chats/${encodeURIComponent(chatId)}/messages`);
      state.activeChat = data.chat;
      state.messages = data.messages || [];
      updateChatSummary({ ...data.chat, unread: 0 });
      renderChatHeader();
      renderMessages();
      el("empty-state").classList.add("hidden");
      el("chat-view").classList.remove("hidden");
      setMobileChat(true);
      if (window.innerWidth > 820) {
        setTimeout(() => el("message-input").focus(), 20);
      }
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
        return;
      }
      toast("Не удалось открыть чат");
    }
  }

  function renderChatHeader() {
    const chat = state.activeChat;
    if (!chat) return;
    const avatarHost = el("chat-avatar");
    const fresh = avatarNode(chat);
    avatarHost.className = fresh.className;
    avatarHost.style.setProperty("--avatar-color", chat.avatar_color || "#3390ec");
    avatarHost.textContent = fresh.textContent;
    el("chat-title").textContent = chat.name;
    const status = el("chat-status");
    let statusText = chat.online ? "в сети" : chat.status || "";
    if (chat.transport === "junq") {
      statusText = `сеть junq${statusText ? " · " + statusText : ""}`;
    }
    if (chat.contact_fingerprint) {
      statusText += ` · FP ${chat.contact_fingerprint.slice(0, 9)}…`;
      status.title = `Отпечаток контакта: ${chat.contact_fingerprint}`;
    } else {
      status.removeAttribute("title");
    }
    status.textContent = statusText;
    status.classList.toggle("online", !!chat.online);
  }

  function renderMessages() {
    const container = el("messages");
    container.innerHTML = "";
    let lastDay = null;
    for (const msg of state.messages) {
      const key = dayKey(msg.ts);
      if (key !== lastDay) {
        lastDay = key;
        const divider = document.createElement("div");
        divider.className = "date-divider";
        divider.textContent = formatDivider(msg.ts);
        container.appendChild(divider);
      }
      const row = document.createElement("div");
      row.className = "message-row " + (msg.out ? "out" : "in");

      const metaData = ensureMeta(msg);
      const bubble = document.createElement("div");
      bubble.className = "bubble" +
        (msg.out && msg.status === "failed" ? " failed" : "");
      bubble.tabIndex = 0;
      bubble.title = "Нажмите, чтобы открыть детали доставки";
      bubble.addEventListener("click", () => openMessageDetails(msg));
      bubble.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          openMessageDetails(msg);
        }
      });
      if (!msg.out && state.activeChat && state.activeChat.type === "group" && msg.sender) {
        const sender = document.createElement("div");
        sender.className = "sender";
        sender.textContent = msg.sender;
        bubble.appendChild(sender);
      }
      const text = document.createElement("div");
      text.className = "bubble-text";
      text.textContent = msg.text;
      bubble.appendChild(text);

      const meta = document.createElement("div");
      meta.className = "bubble-meta";
      if (msg.out) {
        const powTag = document.createElement("span");
        powTag.className = "msg-pow";
        powTag.title = `Стоимость PoW: ${durationLabel(metaData.pow.cost_ms)} (${metaData.pow.bits} бит)`;
        powTag.textContent = `PoW ${metaData.pow.bits}б`;
        meta.appendChild(powTag);
      }
      const time = document.createElement("span");
      time.textContent = formatClock(msg.ts);
      meta.appendChild(time);
      if (msg.out) {
        const iconId = msg.status === "failed" ? "i-close"
          : (msg.status === "sent" || msg.status === "queued_bs")
            ? "i-check" : "i-double-check";
        const check = svgIcon(iconId);
        check.setAttribute("aria-label", statusLabel(msg.status));
        meta.appendChild(check);
      }
      bubble.appendChild(meta);
      row.appendChild(bubble);
      container.appendChild(row);
    }
    requestAnimationFrame(() => {
      container.scrollTop = container.scrollHeight;
    });
  }

  function autoResizeInput() {
    const input = el("message-input");
    input.style.height = "auto";
    input.style.height = Math.min(120, input.scrollHeight) + "px";
    const empty = input.value.trim().length === 0;
    el("send-btn").classList.toggle("empty", empty);
  }

  async function sendMessage() {
    const input = el("message-input");
    const text = input.value.trim();
    if (!text || !state.activeChatId) return;
    if (text.length > 4096) {
      toast("Сообщение слишком длинное");
      return;
    }
    input.value = "";
    autoResizeInput();
    try {
      const data = await api(
        `/api/chats/${encodeURIComponent(state.activeChatId)}/messages`,
        {
          method: "POST",
          body: {
            text,
            options: {
              pow_bits: state.compose.powBits,
              hops: state.compose.hops,
              cover: state.compose.cover,
              instant: state.compose.instant,
            },
          },
        }
      );
      const added = data.messages || [];
      for (const msg of added) upsertMessage(msg);
      renderMessages();
      if (data.chat) {
        state.activeChat = { ...state.activeChat, ...data.chat, unread: 0 };
        updateChatSummary({ ...data.chat, unread: 0 });
        renderChatHeader();
      }
      input.focus();
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
        return;
      }
      toast("Не удалось отправить сообщение");
    }
  }

  function openMessageDetails(msg, preserveScroll = false) {
    const meta = ensureMeta(msg);
    const prevScroll = preserveScroll ? el("message-details").scrollTop : 0;
    state.detailsMessageId = msg.id || null;
    const status = msg.out ? (msg.status || "delivered") : (msg.status || "received");
    const body = el("message-details");
    body.innerHTML = "";
    el("message-modal-title").textContent =
      msg.out ? "Детали доставки" : "Детали сообщения";

    const banner = h("div", "delivery-banner" +
      (status === "failed" ? " failed" : ""));
    const icon = h("div", "delivery-icon");
    icon.appendChild(svgIcon(msg.out
      ? (status === "failed" ? "i-close"
        : (status === "sent" || status === "queued_bs")
          ? "i-check" : "i-double-check")
      : "i-info"));
    banner.appendChild(icon);
    const bannerText = h("div");
    bannerText.appendChild(h("div", "delivery-status", statusLabel(status)));
    const sub = msg.out
      ? `${state.activeChat ? state.activeChat.name : "чат"} · ${msg.transport === "junq" ? "сеть junq" : "локальный веб-прототип"}`
      : `входящее сообщение · ${state.activeChat ? state.activeChat.name : "чат"}`;
    bannerText.appendChild(h("div", "delivery-sub", sub));
    banner.appendChild(bannerText);
    body.appendChild(banner);

    body.appendChild(h("div", "details-section-title", "Ход доставки"));
    const timeline = h("ol", "timeline");
    for (const stage of meta.stages) {
      const step = h("li", "timeline-step");
      step.appendChild(h("span", "timeline-dot"));
      const content = h("div", "timeline-content");
      content.appendChild(h("div", "timeline-label", stage.label || "Этап"));
      if (stage.detail) content.appendChild(h("div", "timeline-detail", stage.detail));
      step.appendChild(content);
      step.appendChild(h("div", "timeline-time",
        formatClockSeconds(stage.ts !== undefined ? stage.ts : msg.ts)));
      timeline.appendChild(step);
    }
    body.appendChild(timeline);

    body.appendChild(h("div", "details-section-title", "Параметры"));
    const grid = h("div", "details-grid");

    const powCard = h("div", "detail-card");
    const powTitle = h("div", "detail-card-title");
    powTitle.appendChild(svgIcon("i-bolt"));
    powTitle.appendChild(h("span", "", "Стоимость PoW"));
    powCard.appendChild(powTitle);
    powCard.appendChild(h("div", "detail-value",
      `${meta.pow.bits} бит · ${durationLabel(meta.pow.cost_ms)}`));
    powCard.appendChild(h("div", "detail-sub",
      `${meta.pow.params} · ценность ×${meta.pow.weight}`));
    grid.appendChild(powCard);

    const routeCard = h("div", "detail-card");
    const routeTitle = h("div", "detail-card-title");
    routeTitle.appendChild(svgIcon("i-route"));
    routeTitle.appendChild(h("span", "", "Маршрут"));
    routeCard.appendChild(routeTitle);
    routeCard.appendChild(h("div", "detail-value",
      `${meta.route.hops} ${meta.route.hops === 1 ? "хоп" : "хопа"}`));
    let routeSub = `бюджет задержки ${durationLabel(meta.route.delay_budget_ms)}`;
    if (meta.route.peer) routeSub += ` · peer ${meta.route.peer}`;
    routeCard.appendChild(h("div", "detail-sub", routeSub));
    const chain = h("div", "hop-chain");
    const roleLabels = {
      relay: "relay",
      exit: "exit",
      sender: "sender",
      self: "you",
    };
    if (meta.route.path.length) {
      meta.route.path.forEach((hop, idx) => {
        if (idx > 0) chain.appendChild(h("span", "hop-arrow", "→"));
        const id = hop.node_id || "";
        const shortId = id.length > 10 ? `${id.slice(0, 8)}…` : id;
        const role = roleLabels[hop.role] || hop.role || "";
        const label = [role, shortId].filter(Boolean).join(" ") ||
          `hop ${idx + 1}`;
        const node = h("span",
          `hop-node${hop.role === "exit" ? " exit" : ""}`, label);
        if (id) node.title = id;
        chain.appendChild(node);
      });
    } else {
      for (let i = 1; i <= meta.route.hops; i += 1) {
        if (i > 1) chain.appendChild(h("span", "hop-arrow", "→"));
        const isExit = i === meta.route.hops;
        chain.appendChild(h("span", `hop-node${isExit ? " exit" : ""}`,
          isExit ? "exit" : `hop ${i}`));
      }
    }
    routeCard.appendChild(chain);
    if (meta.route.from) {
      const fromId = meta.route.from;
      const fromShort = fromId.length > 10
        ? `${fromId.slice(0, 8)}…` : fromId;
      const fromRow = h("div", "detail-sub", `от: ${fromShort}`);
      fromRow.title = fromId;
      routeCard.appendChild(fromRow);
    }
    grid.appendChild(routeCard);

    const coverCard = h("div", "detail-card");
    const coverTitle = h("div", "detail-card-title");
    coverTitle.appendChild(svgIcon("i-cover"));
    coverTitle.appendChild(h("span", "", "Маскировка"));
    coverCard.appendChild(coverTitle);
    coverCard.appendChild(h("div", "detail-value",
      meta.cover ? "Cover включён" : "Cover выключен"));
    coverCard.appendChild(h("div", "detail-sub",
      meta.cover
        ? "прокси-кадры + фоновый шум сети"
        : "без дополнительного маскировочного трафика"));
    grid.appendChild(coverCard);

    const infoCard = h("div", "detail-card");
    const infoTitle = h("div", "detail-card-title");
    infoTitle.appendChild(svgIcon("i-info"));
    infoTitle.appendChild(h("span", "", "Сообщение"));
    infoCard.appendChild(infoTitle);
    const addRow = (label, value) => {
      const row = h("div", "detail-row");
      row.appendChild(h("span", "", label));
      row.appendChild(h("b", "", value));
      infoCard.appendChild(row);
    };
    addRow("ID", msg.id || "—");
    addRow("Время", formatDateTime(msg.ts));
    addRow("Статус", statusLabel(status));
    addRow("Тип", msg.out ? "исходящее" : "входящее");
    addRow("Транспорт", msg.transport === "junq"
      ? "junq network (onion)" : "локальный прототип");
    addRow("Задержка relay", msg.instant
      ? "мгновенно (без задержек)" : "обычная (решает relay)");
    grid.appendChild(infoCard);

    body.appendChild(grid);
    if (preserveScroll || !el("message-modal").classList.contains("hidden")) {
      body.scrollTop = prevScroll;
    } else {
      openModal("message-modal");
      body.scrollTop = 0;
    }
  }

  // ---------- modals ----------
  function openModal(id) {
    el(id).classList.remove("hidden");
  }

  function closeModal(id) {
    el(id).classList.add("hidden");
  }

  function selectSettingsTab(tab) {
    document.querySelectorAll(".settings-nav-btn").forEach((btn) => {
      const active = btn.dataset.settingsTab === tab;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".settings-panel").forEach((panel) => {
      panel.classList.toggle("hidden", panel.dataset.settingsPanel !== tab);
    });
  }

  function openSettings() {
    el("profile-menu").classList.add("hidden");
    el("menu-btn").setAttribute("aria-expanded", "false");
    el("settings-name").value = state.profile.name || "";
    const autolock = String(state.settings.autolock_minutes ?? 15);
    el("settings-autolock").value = autolock;
    if (el("settings-autolock").value !== autolock) {
      el("settings-autolock").value = "15";
    }
    el("pin-old").value = "";
    el("pin-new").value = "";
    el("pin-change-note").textContent = "";
    el("doctor-result").textContent =
      "Нажмите «Проверить систему» для отчёта.";
    el("token-label").value = "";
    el("token-scope").value = "full";
    el("token-ttl").value = "0";
    el("token-methods").value = "both";
    const chatSelect = el("token-chat");
    chatSelect.innerHTML = "";
    const allChats = document.createElement("option");
    allChats.value = "";
    allChats.textContent = "Все чаты";
    chatSelect.appendChild(allChats);
    for (const chat of state.chats || []) {
      const option = document.createElement("option");
      option.value = chat.id;
      option.textContent = chat.name || chat.id;
      chatSelect.appendChild(option);
    }
    chatSelect.value = "";
    el("token-new").classList.add("hidden");
    el("token-new").innerHTML = "";
    state.settingsOriginalTheme = state.settings.theme || "light";
    document.querySelectorAll(".theme-option").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.theme === state.settingsOriginalTheme);
    });
    selectSettingsTab("profile");
    openModal("settings-modal");
    loadTokens();
    loadJunqProfile();
    loadNetwork();
    loadStorage();
    loadAudit();
    setTimeout(() => el("settings-name").focus(), 30);
  }

  async function saveSettings() {
    const name = el("settings-name").value.trim();
    if (!name) {
      toast("Введите имя");
      return;
    }
    const active = document.querySelector(".theme-option.active");
    const theme = active ? active.dataset.theme : "light";
    const autolock = Number(el("settings-autolock").value || "0");
    try {
      const data = await api("/api/settings", {
        method: "POST",
        body: { name, theme, autolock_minutes: autolock },
      });
      state.profile = data.profile || state.profile;
      state.settings = data.settings || state.settings;
      applyTheme(state.settings.theme);
      updateProfileUi();
      closeModal("settings-modal");
      resetIdleTimer();
      toast("Настройки сохранены");
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
        return;
      }
      toast("Не удалось сохранить настройки");
    }
  }

  async function changePin() {
    const oldPin = el("pin-old").value.trim();
    const newPin = el("pin-new").value.trim();
    const note = el("pin-change-note");
    note.textContent = "";
    if (!/^\d{4,8}$/.test(oldPin) || !/^\d{4,8}$/.test(newPin)) {
      note.textContent = "PIN должен содержать 4–8 цифр";
      return;
    }
    if (oldPin === newPin) {
      note.textContent = "Новый PIN совпадает с текущим";
      return;
    }
    try {
      await api("/api/pin/change", {
        method: "POST",
        body: { old_pin: oldPin, new_pin: newPin },
      });
      el("pin-old").value = "";
      el("pin-new").value = "";
      note.textContent = "PIN изменён. Другие сессии завершены.";
      toast("PIN изменён");
      loadAudit();
    } catch (err) {
      if (err.status === 401 && err.code === "unauthorized") {
        state.authMode = "login";
        showAuth();
        return;
      }
      if (err.code === "login_locked") {
        const ms = Number((err.payload && err.payload.retry_after_ms) || 0);
        note.textContent =
          `Слишком много попыток. Повторите через ${Math.max(1, Math.ceil(ms / 1000))} с.`;
      } else if (err.code === "bad_old_pin") {
        const left = err.payload ? Number(err.payload.attempts_left) : null;
        note.textContent = left !== null && Number.isFinite(left)
          ? `Неверный текущий PIN. Осталось попыток: ${left}`
          : "Неверный текущий PIN";
      } else if (err.code === "bad_new_pin") {
        note.textContent = "Новый PIN должен содержать 4–8 цифр";
      } else {
        note.textContent = "Не удалось сменить PIN";
      }
      loadAudit();
    }
  }

  const AUDIT_LABELS = {
    pin_setup: "PIN создан",
    login_ok: "Вход по PIN",
    login_fail: "Неудачный вход",
    logout: "Выход",
    pin_changed: "PIN изменён",
    pin_change_fail: "Ошибка смены PIN",
    settings_updated: "Настройки изменены",
    token_created: "API-токен создан",
    token_revoked: "API-токен отозван",
    profile_created: "Профиль junq создан",
    network_updated: "Сеть junq обновлена",
    chat_created: "Чат создан",
    message_sent: "Сообщение отправлено",
    session_autolocked: "Автоблокировка сессии",
  };

  async function runDoctor() {
    const out = el("doctor-result");
    out.textContent = "Проверка…";
    try {
      const data = await api("/api/doctor");
      const lines = (data.checks || []).map((c) => {
        const mark = c.status === "ok" ? "OK"
          : c.status === "warn" ? "WARN" : "ERR";
        return `[${mark}] ${c.title}: ${c.detail}`;
      });
      const s = data.summary || {};
      lines.push(`Итог: ok=${s.ok || 0} warn=${s.warn || 0} error=${s.error || 0}`);
      out.textContent = lines.join("\n");
      toast(data.ok ? "Проверка пройдена" : "Найдены проблемы");
      loadAudit();
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
        return;
      }
      out.textContent = `Ошибка диагностики: ${err.code || "unknown"}`;
    }
  }

  async function loadAudit() {
    const list = el("audit-list");
    try {
      const data = await api("/api/audit");
      const entries = data.entries || [];
      list.innerHTML = "";
      if (!entries.length) {
        list.appendChild(h("div", "detail-sub", "Событий пока нет."));
        return;
      }
      for (const entry of entries.slice(0, 20)) {
        const item = h("div", "audit-item");
        const label = AUDIT_LABELS[entry.action] || entry.action || "событие";
        const text = entry.detail ? `${label} · ${entry.detail}` : label;
        item.appendChild(h("div", "audit-item-main", text));
        item.appendChild(h("div", "audit-item-time",
          formatDateTime(entry.ts || Date.now())));
        list.appendChild(item);
      }
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
      }
    }
  }

  function openNewChat() {
    el("new-chat-name").value = "";
    el("new-chat-node").value = "";
    el("new-chat-pub").value = "";
    el("new-chat-error").textContent = "";
    openModal("new-chat-modal");
    setTimeout(() => el("new-chat-name").focus(), 30);
  }

  async function createChat() {
    const name = el("new-chat-name").value.trim();
    const nodeId = el("new-chat-node").value.trim().toLowerCase();
    const pubFile = el("new-chat-pub").value.trim();
    if (!name) {
      el("new-chat-error").textContent = "Введите имя чата";
      return;
    }
    if ((nodeId || pubFile) && (!nodeId || !pubFile)) {
      el("new-chat-error").textContent =
        "Для сетевого контакта укажите и Node ID, и путь к junq.pub";
      return;
    }
    const body = { name };
    if (nodeId || pubFile) {
      body.contact = { node_id: nodeId, pub_file: pubFile };
    }
    try {
      const data = await api("/api/chats", {
        method: "POST",
        body,
      });
      closeModal("new-chat-modal");
      state.chats.push(data.chat);
      sortChats();
      renderChatList();
      await openChat(data.chat.id);
      toast(data.chat.transport === "junq" ? "Сетевой чат создан" : "Чат создан");
    } catch (err) {
      if (err.status === 401) {
        state.authMode = "login";
        showAuth();
        return;
      }
      if (err.code === "bad_contact") {
        el("new-chat-error").textContent = "Node ID должен быть 64 hex-символа";
      } else if (err.code === "bad_pub_file") {
        el("new-chat-error").textContent = "Файл junq.pub не найден или повреждён";
      } else {
        el("new-chat-error").textContent = "Не удалось создать чат";
      }
    }
  }

  async function logout(options = {}) {
    clearIdleTimer();
    try {
      await api("/api/logout", { method: "POST", body: {} });
    } catch (_) {}
    state.activeChatId = null;
    state.activeChat = null;
    state.messages = [];
    state.chats = [];
    state.authMode = "login";
    state.setupStage = "new";
    state.pendingPin = "";
    el("app").classList.add("hidden");
    setMobileChat(false);
    showAuth();
    if (options && options.reason) {
      showAuthError(options.reason);
    }
  }

  // ---------- events ----------
  function bindEvents() {
    const pinField = el("pin-field");
    const pinInput = el("pin-input");
    pinField.addEventListener("click", () => pinInput.focus());
    pinInput.addEventListener("input", () => {
      setPinValue(pinInput.value);
    });
    pinInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        submitAuth();
      }
    });
    el("auth-submit").addEventListener("click", submitAuth);

    el("menu-btn").addEventListener("click", (ev) => {
      ev.stopPropagation();
      const menu = el("profile-menu");
      const hidden = menu.classList.toggle("hidden");
      el("menu-btn").setAttribute("aria-expanded", String(!hidden));
    });
    document.addEventListener("click", (ev) => {
      if (!ev.target.closest(".menu-wrap")) {
        el("profile-menu").classList.add("hidden");
        el("menu-btn").setAttribute("aria-expanded", "false");
      }
    });
    el("open-settings").addEventListener("click", openSettings);
    el("menu-logout").addEventListener("click", logout);
    document.querySelectorAll(".settings-nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => selectSettingsTab(btn.dataset.settingsTab));
    });

    el("search-input").addEventListener("input", (ev) => {
      state.search = ev.target.value;
      renderChatList();
    });
    el("theme-toggle").addEventListener("click", toggleTheme);

    el("new-chat-btn").addEventListener("click", openNewChat);
    el("back-btn").addEventListener("click", () => setMobileChat(false));

    el("message-input").addEventListener("input", autoResizeInput);
    el("message-input").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !ev.shiftKey) {
        ev.preventDefault();
        sendMessage();
      }
    });
    el("send-btn").addEventListener("click", sendMessage);

    el("opt-pow").addEventListener("click", () => {
      state.compose.powBits = (state.compose.powBits + 1) % 5;
      updateComposeUi();
      const p = powInfo(state.compose.powBits);
      toast(`PoW: ${p.bits} бит · ~${durationLabel(p.costMs)} · вес ×${p.weight}`);
    });
    el("opt-hops").addEventListener("click", () => {
      state.compose.hops = state.compose.hops >= 3 ? 1 : state.compose.hops + 1;
      updateComposeUi();
      const r = routeInfo(state.compose.hops, state.compose.cover);
      toast(`Маршрут: ${r.hops} ${r.hops === 1 ? "хоп" : "хопа"} · бюджет ${durationLabel(r.budgetMs)}`);
    });
    el("opt-cover").addEventListener("click", () => {
      state.compose.cover = !state.compose.cover;
      updateComposeUi();
      toast(state.compose.cover ? "Cover-маскировка включена" : "Cover-маскировка выключена");
    });
    el("opt-instant").addEventListener("click", () => {
      state.compose.instant = !state.compose.instant;
      updateComposeUi();
      toast(state.compose.instant
        ? "Мгновенный режим: relay не будут задерживать сообщение"
        : "Обычный режим: задержки relay включены");
    });

    document.querySelectorAll("[data-close]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const modalId = btn.dataset.close;
        if (modalId === "settings-modal" &&
            state.settingsOriginalTheme) {
          applyTheme(state.settingsOriginalTheme);
        }
        closeModal(modalId);
      });
    });
    ["settings-modal", "new-chat-modal", "message-modal"].forEach((id) => {
      el(id).addEventListener("click", (ev) => {
        if (ev.target === el(id)) {
          if (id === "settings-modal" && state.settingsOriginalTheme) {
            applyTheme(state.settingsOriginalTheme);
          }
          closeModal(id);
        }
      });
    });
    document.querySelectorAll(".theme-option").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".theme-option").forEach((b) =>
          b.classList.toggle("active", b === btn)
        );
        applyTheme(btn.dataset.theme);
      });
    });
    el("settings-save").addEventListener("click", saveSettings);
    el("junq-profile-create").addEventListener("click", createJunqProfile);
    el("junq-profile-backup").addEventListener("click", backupJunqProfile);
    el("net-save").addEventListener("click", saveNetwork);
    el("pin-change").addEventListener("click", changePin);
    el("bs-save-config").addEventListener("click", saveStorageConfig);
    el("bs-offline-check").addEventListener("click", () => runStorageOp("offline-check"));
    el("bs-put").addEventListener("click", () => runStorageOp("put"));
    el("bs-get").addEventListener("click", () => runStorageOp("get"));
    el("bs-fc-put").addEventListener("click", () => runStorageOp("first-contact"));
    el("bs-fc-get").addEventListener("click", () => runStorageOp("first-contact/get"));
    el("bs-history").addEventListener("click", () => runStorageOp("history"));
    el("doctor-run").addEventListener("click", runDoctor);
    el("token-create").addEventListener("click", createToken);
    el("token-label").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        createToken();
      }
    });
    el("new-chat-create").addEventListener("click", createChat);
    el("new-chat-name").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        createChat();
      }
    });
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        el("profile-menu").classList.add("hidden");
        if (!el("settings-modal").classList.contains("hidden")) {
          applyTheme(state.settingsOriginalTheme);
          closeModal("settings-modal");
        }
        if (!el("new-chat-modal").classList.contains("hidden")) {
          closeModal("new-chat-modal");
        }
        if (!el("message-modal").classList.contains("hidden")) {
          closeModal("message-modal");
        }
      }
    });
    ["pointerdown", "keydown", "focusin"].forEach((name) => {
      document.addEventListener(name, () => resetIdleTimer(), {
        passive: true,
      });
    });
    updateComposeUi();
  }

  async function boot() {
    try {
      const savedTheme = localStorage.getItem("junq_theme");
      if (savedTheme) applyTheme(savedTheme);
    } catch (_) {}
    bindEvents();
    try {
      const status = await api("/api/status");
      if (!status.pin_set) {
        state.authMode = "setup";
        state.setupStage = "new";
        updateAuthUi();
      } else if (status.authenticated) {
        if (status.profile) state.profile = status.profile;
        if (status.settings) state.settings = status.settings;
        await enterApp();
      } else {
        state.authMode = "login";
        updateAuthUi();
      }
    } catch (err) {
      state.authMode = "login";
      updateAuthUi();
      showAuthError("Сервер недоступен");
    }
  }

  boot();
})();
