// ============================================================
// main.js — Логика фронтенда vlessok
// ============================================================
// Обрабатывает нажатия кнопок, вызывает Rust-команды,
// обновляет UI (статус, лог, правила маршрутизации).
// ============================================================

// Получаем функции из Tauri
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const dialog = window.__TAURI__.plugin?.dialog || window.__TAURI__.dialog;
const currentWindow = window.__TAURI__.window?.getCurrentWindow?.();

// ============================================================
// Ссылки на DOM-элементы
// ============================================================
let profileSelect;
let btnAddProfile;
let btnEditProfile;
let btnDeleteProfile;
let profileModal;
let profileNameInput;
let profileUrlInput;
let btnSaveProfile;
let btnCancelProfile;

let btnConnect;
let btnDisconnect;
let statusPill;
let statusDot;
let statusText;
let connectionStateSpan;
let logOutput;
let btnClearLog;

let uacModal;
let btnRelaunchAdmin;
let btnCancelModal;
let connectionInfo;
let connectionModeSpan;
let serverNameSpan;
let serverPingSpan;
let btnRefreshPing;
let btnResetNetwork;
let btnOpenConnections;

// Элементы маршрутизации
let routingGlobalRadio;
let routingRuleRadio;
let rulesSection;
let rulesEmptyWarning;
let tabBtns;
let tabContents;
let countDomains;
let countGeo;
let countProcesses;
let inputDomain;
let btnAddDomain;
let listDomains;
let presetGeoCheckboxes;
let inputGeo;
let btnAddGeo;
let listGeo;
let inputProcess;
let btnAddProcess;
let btnPickProcess;
let listProcesses;
let checkboxDebug;

let lastStatus = { revision: -1, phase: 'disconnected' };
let activeUrl = null;
const sessionStages = {
  configuration: 'Подготовка конфигурации',
  optional_rule_sets: 'Списки правил',
  xray_tun: 'Настройка TUN (Xray)',
  singbox_tun: 'Настройка TUN (sing-box)',
  dns_apply: 'Применение настроек DNS',
  dns_restore: 'Восстановление DNS',
  dns_probe: 'Проверка DNS',
  route_lost: 'Сетевой маршрут',
  core_exit: 'Работа ядра',
  cleanup: 'Очистка сессии'
};

// Глобальный стейт правил (синхронизируется с Rust)
let currentRules = {
  routing_mode: 'global',
  domains: [],
  geo_rules: [],
  processes: []
};

// Снимки приходят из Rust и заменяются целиком. Записи выполняются по очереди,
// чтобы быстрые правки и отмена всегда видели результат предыдущей команды.
const undoStack = [];
const redoStack = [];
let rulesLoaded = false;
let ruleQueue = Promise.resolve();

function changeRules(save, history = null) {
  ruleQueue = ruleQueue.then(async () => {
    if (!rulesLoaded && !await loadRoutingRules()) return;
    const before = currentRules;
    if (history && !history.length) return;
    try {
      if (await save() === false) return;
    } catch (error) {
      renderRoutingUI();
      const duplicate = String(error).includes('уже в списке');
      addLog(duplicate ? String(error) : `Ошибка сохранения правил · ${error}`, duplicate ? 'warn' : 'error');
      return;
    }

    // Меняем историю только после подтверждённой записи routing.json.
    if (history) history.pop();
    else redoStack.length = 0;
    const destination = history === undoStack ? redoStack : undoStack;
    destination.push(before);
    if (destination.length > 50) destination.shift();
    await loadRoutingRules();
    await autoReconnect();
  });
  return ruleQueue;
}

function restoreRules(stack, message) {
  return changeRules(async () => {
    await invoke('set_all_routing_rules', { newRules: stack[stack.length - 1] });
    addLog(message, 'info');
  }, stack);
}

function handleUndo() {
  return restoreRules(undoStack, 'Изменение отменено');
}

function handleRedo() {
  return restoreRules(redoStack, 'Изменение повторено');
}

window.addEventListener('keydown', (e) => {
  const active = document.activeElement;
  const isInput = active.isContentEditable || active.tagName === 'TEXTAREA' ||
    (active.tagName === 'INPUT' && !['checkbox', 'radio', 'button'].includes(active.type));

  if (e.key === 'Escape') {
    ['mass-import-modal', 'process-picker-modal', 'uac-modal'].forEach(id => {
      const m = document.getElementById(id);
      if (m) m.classList.add('hidden');
    });
    closeProfileModal();
    return;
  }

  const key = e.key.toLowerCase();
  if (e.ctrlKey && (key === 'z' || key === 'я')) {
    if (isInput) return; // Пусть работает браузерный Ctrl-Z для текста
    e.preventDefault();
    if (e.shiftKey) handleRedo();
    else handleUndo();
  } else if (e.ctrlKey && (key === 'y' || key === 'н')) {
    if (isInput) return;
    e.preventDefault();
    handleRedo();
  }
});

// ============================================================
// Управление профилями VLESS
// ============================================================
let profiles = [];
let editingProfileId = null;

function loadProfiles() {
  try {
    const data = localStorage.getItem('vlessok_profiles');
    if (data) profiles = JSON.parse(data);
  } catch(e) {}
  if (!Array.isArray(profiles)) profiles = [];
  renderProfiles();
}

function saveProfiles() {
  localStorage.setItem('vlessok_profiles', JSON.stringify(profiles));
}

function renderProfiles() {
  if (!profileSelect) return;
  const currentVal = profileSelect.value;
  profileSelect.innerHTML = '';
  
  if (profiles.length === 0) {
    const opt = document.createElement('option');
    opt.value = "";
    opt.textContent = "Нет профилей";
    profileSelect.appendChild(opt);
    if(btnConnect) btnConnect.disabled = true;
    if(btnEditProfile) btnEditProfile.disabled = true;
    if(btnDeleteProfile) btnDeleteProfile.disabled = true;
  } else {
    profiles.forEach(p => {
      const opt = document.createElement('option');
      opt.value = p.id;
      opt.textContent = p.name || 'Без имени';
      profileSelect.appendChild(opt);
    });
    // Восстанавливаем выбор
    let lastId = currentVal || localStorage.getItem('vlessok_last_profile_id');
    if (profiles.find(p => p.id === lastId)) {
      profileSelect.value = lastId;
    } else {
      profileSelect.value = profiles[0].id;
    }
    localStorage.setItem('vlessok_last_profile_id', profileSelect.value);
    
    if(btnConnect && ['disconnected', 'failed'].includes(lastStatus.phase)) btnConnect.disabled = false;
    if(btnEditProfile) btnEditProfile.disabled = false;
    if(btnDeleteProfile) btnDeleteProfile.disabled = false;
  }
}

function openProfileModal(editId = null) {
  if (editId === null && profiles.length >= 5) {
    addLog('❌ Можно создать максимум 5 профилей', 'error');
    return;
  }
  editingProfileId = editId;
  const title = getEl('profile-modal-title');
  if (title) title.textContent = editId ? 'Редактировать профиль' : 'Новый профиль';
  
  if (editId) {
    const p = profiles.find(x => x.id === editId);
    if (p) {
      profileNameInput.value = p.name;
      profileUrlInput.value = p.url;
    }
  } else {
    profileNameInput.value = '';
    profileUrlInput.value = '';
  }
  getEl('profile-error').textContent = '';
  if (profileModal) profileModal.classList.remove('hidden');
}

function closeProfileModal() {
  if (profileModal) profileModal.classList.add('hidden');
  editingProfileId = null;
}

function isValidProxyUrl(url) {
  if (!url || typeof url !== 'string') return false;
  const u = url.trim().toLowerCase();
  return u.startsWith('vless://') || u.startsWith('hysteria2://') || u.startsWith('hy2://') || u.startsWith('hysteria://');
}

async function saveProfile() {
  const name = profileNameInput.value.trim();
  const url = profileUrlInput.value.trim();
  if (!isValidProxyUrl(url)) {
    getEl('profile-error').textContent = 'Поддерживаются ссылки VLESS и Hysteria 1/2';
    return;
  }
  const editId = editingProfileId;
  try {
    await invoke('validate_profile', { url });
  } catch (error) {
    getEl('profile-error').textContent = String(error);
    return;
  }
  if (profileModal.classList.contains('hidden') || editingProfileId !== editId ||
      profileUrlInput.value.trim() !== url || profileNameInput.value.trim() !== name) return;

  if (editId) {
    const p = profiles.find(x => x.id === editId);
    if (p) {
      p.name = name || 'Без имени';
      p.url = url;
    }
  } else {
    const id = Date.now().toString();
    profiles.push({ id, name: name || 'Без имени', url });
    localStorage.setItem('vlessok_last_profile_id', id);
  }
  saveProfiles();
  renderProfiles();
  closeProfileModal();
}

function deleteProfile() {
  const id = profileSelect.value;
  if (!id) return;
  profiles = profiles.filter(p => p.id !== id);
  saveProfiles();
  renderProfiles();
}

function getSelectedVlessUrl() {
  const id = profileSelect.value;
  const p = profiles.find(x => x.id === id);
  return p ? p.url : null;
}

// ============================================================
// Вспомогательные функции
// ============================================================
function getEl(id) {
  const el = document.getElementById(id);
  if (!el) console.warn(`Элемент #${id} не найден в DOM!`);
  return el;
}

function bindEvent(el, event, handler) {
  if (el) el.addEventListener(event, handler);
}

// ============================================================
// Лог
// ============================================================
function addLog(message, type = 'info') {
  if (!logOutput) return;
  const now = new Date();
  const time = now.toTimeString().slice(0, 8);
  const entry = document.createElement('div');
  entry.className = `log-entry log-${type}`;
  entry.textContent = `[${time}] ${message}`;
  logOutput.appendChild(entry);
  if (logOutput.childElementCount > 250) logOutput.firstElementChild.remove();
  logOutput.scrollTop = logOutput.scrollHeight;
}

// ============================================================
// Статус подключения
// ============================================================
const sessionPresentation = {
  disconnected: ['ОТКЛЮЧЕНО', 'disconnected', 'var(--disconnected-color)'],
  starting: ['ПОДКЛЮЧЕНИЕ…', 'connecting', 'var(--warning)'],
  ready: ['ПОДКЛЮЧЕНО', 'connected', 'var(--connected-color)'],
  degraded: ['НЕСТАБИЛЬНО', 'connecting', 'var(--warning)'],
  stopping: ['ОТКЛЮЧЕНИЕ…', 'connecting', 'var(--warning)'],
  failed: ['СБОЙ', 'disconnected', 'var(--disconnected-color)']
};

function renderSession(status) {
  if (status.revision <= lastStatus.revision) return;
  const previous = lastStatus;
  lastStatus = status;
  const { phase, stage, detail, session_id: sessionId } = status;
  const [label, dot, color] = sessionPresentation[phase];
  if (statusPill) statusPill.dataset.phase = phase;
  statusDot.className = 'status-dot ' + dot;
  statusText.textContent = label;
  statusText.style.color = color;
  if (connectionStateSpan) {
    if (phase === 'degraded') {
      connectionStateSpan.textContent = 'Нестабильно';
      connectionStateSpan.className = 'info-value status-degraded';
    } else {
      connectionStateSpan.textContent = 'Защищён';
      connectionStateSpan.className = 'info-value status-protected';
    }
  }
  btnConnect.disabled = !profiles.length || !['disconnected', 'failed'].includes(phase);
  btnDisconnect.disabled = ['disconnected', 'stopping'].includes(phase);
  profileSelect.disabled = ['starting', 'stopping'].includes(phase);
  connectionInfo.classList.toggle('hidden', !['ready', 'degraded'].includes(phase));
  if (detail) {
    addLog((sessionStages[stage] || label) + ' · ' + detail, phase === 'failed' ? 'error' : 'warn');
  } else if (phase === 'ready') {
    addLog('Туннель готов. DNS через прокси отвечает.', 'success');
  } else if (phase === 'starting' && previous.session_id !== sessionId) {
    addLog('Начато подключение');
  } else if (phase === 'disconnected' && previous.phase === 'stopping') {
    addLog('Сессия закрыта', 'success');
  }
  if (phase === 'ready' && activeUrl && (previous.session_id !== sessionId || previous.phase !== 'ready')) {
    showConnectionInfo(activeUrl, sessionId);
  }
}

async function showConnectionInfo(url, _sessionId) {
  try {
    const host = extractHostname(url);
    serverNameSpan.textContent = host;
    serverNameSpan.title = host;
  } catch {
    serverNameSpan.textContent = 'Неизвестно';
    serverNameSpan.title = '';
  }
  if (connectionModeSpan) {
    connectionModeSpan.textContent = currentRules.routing_mode === 'global' ? 'Глобально' : 'Правила';
  }
  doCheckPing(url);
}

// ============================================================
// Обработчики подключения
// ============================================================
async function doCheckPing(url) {
  if (!serverPingSpan) return;
  serverPingSpan.textContent = '...';
  try {
    const ping = await invoke('check_ping', { url });
    serverPingSpan.textContent = `${ping} мс`;
  } catch (err) {
    serverPingSpan.textContent = `Ошибка`;
  }
}

function extractHostname(rawUrl) {
  const normalized = (rawUrl || '').trim().replace(
    /^([a-z0-9+.-]+:\/\/(?:[^/?#@]*@)?(?:\[[^\]]+\]|[^/:?#]+)):(\d+[-,][^/?#]+)/i,
    '$1:443'
  );
  return new URL(normalized).hostname;
}

async function handleConnect(replace = false) {
  const url = getSelectedVlessUrl();
  if (!url) {
    addLog('Выберите или добавьте профиль подключения', 'error');
    return;
  }
  try {
    if (!await invoke('is_admin')) {
      uacModal.classList.remove('hidden');
      return;
    }
    activeUrl = url;
    await invoke('connect_vless', { url, replace });
  } catch (error) {
    addLog('Ошибка подключения · ' + error, 'error');
  }
}

async function handleDisconnect() {
  try {
    await invoke('disconnect');
  } catch (error) {
    if (lastStatus.phase !== 'failed') addLog('Ошибка отключения · ' + error, 'error');
  }
}

async function exportDiagnostics() {
  try {
    const data = await invoke('export_diagnostics');
    const url = URL.createObjectURL(new Blob([data], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'vlessok-diagnostics.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) {
    addLog('Ошибка экспорта диагностики · ' + error, 'error');
  }
}

// ============================================================
// Маршрутизация (UI Логика)
// ============================================================
async function loadRoutingRules() {
  try {
    currentRules = await invoke('get_routing_rules');
    renderRoutingUI();
    rulesLoaded = true;
  } catch (err) {
    rulesLoaded = false;
    addLog(`❌ Ошибка загрузки правил: ${err}`, 'error');
  }
  return rulesLoaded;
}

function renderRoutingUI() {
  if (!routingGlobalRadio || !routingRuleRadio || !rulesSection) return;

  const isRuleMode = currentRules.routing_mode === 'rule';
  if (connectionModeSpan) {
    connectionModeSpan.textContent = isRuleMode ? 'Правила' : 'Глобально';
  }
  if (isRuleMode) {
    routingRuleRadio.checked = true;
    rulesSection.classList.remove('hidden');
  } else {
    routingGlobalRadio.checked = true;
    rulesSection.classList.add('hidden');
  }

  // Обновляем каунтеры
  if (countDomains) countDomains.textContent = currentRules.domains.length;
  if (countGeo) countGeo.textContent = currentRules.geo_rules.length;
  if (countProcesses) countProcesses.textContent = currentRules.processes.length;

  // Если режим "Правило", но правил нет
  if (rulesEmptyWarning) {
    const totalRules = currentRules.domains.length + currentRules.geo_rules.length + currentRules.processes.length;
    if (isRuleMode && totalRules === 0) {
      rulesEmptyWarning.classList.remove('hidden');
    } else {
      rulesEmptyWarning.classList.add('hidden');
    }
  }

  // Рендер списков
  renderList(listDomains, 'domains', 'remove_domain_rule', 'domain');
  renderList(listGeo, 'geo_rules', 'remove_geo_rule', 'rule');
  renderList(listProcesses, 'processes', 'remove_process_rule', 'process');

  // Обновление чекбоксов пресетов Geo
  if (presetGeoCheckboxes) {
    presetGeoCheckboxes.forEach(cb => {
      cb.checked = currentRules.geo_rules.includes(cb.value);
    });
  }
}

function renderList(container, field, removeCmd, argName) {
  if (!container) return;
  container.innerHTML = '';
  currentRules[field].forEach(item => {
    const div = document.createElement('div');
    div.className = 'rule-item';
    
    const span = document.createElement('span');
    span.className = 'rule-item-name';
    span.textContent = item;
    
    const btn = document.createElement('button');
    btn.className = 'rule-item-del';
    btn.innerHTML = '×';
    btn.onclick = () => changeRules(async () => {
      if (!currentRules[field].includes(item)) return false;
      await invoke(removeCmd, { [argName]: item });
    });

    div.appendChild(span);
    div.appendChild(btn);
    container.appendChild(div);
  });
}

function handleRoutingModeChange(e) {
  const mode = e.target.value;
  return changeRules(async () => {
    if (currentRules.routing_mode === mode) return false;
    await invoke('set_routing_mode', { mode });
    addLog(`Режим маршрутизации изменён на ${mode === 'rule' ? 'ПРАВИЛО' : 'ГЛОБАЛЬНО'}`, 'info');
  });
}

function switchTab(tabId) {
  if (tabBtns) {
    tabBtns.forEach(b => {
      if (b.dataset.tab === tabId) b.classList.add('active');
      else b.classList.remove('active');
    });
  }
  if (tabContents) {
    tabContents.forEach(c => {
      if (c.id === `tab-${tabId}`) c.classList.remove('hidden');
      else c.classList.add('hidden');
    });
  }
}

async function autoReconnect() {
  try {
    await invoke('refresh_session');
  } catch (error) {
    addLog('Не удалось передать новые правила · ' + error, 'error');
  }
}

function addMultipleRules(text, kind) {
  const entries = text.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
  if (!entries.length) return;
  return changeRules(async () => {
    const { added, duplicates, invalid, first_error } = await invoke('import_routing_rules', { kind, entries });
    if (duplicates) addLog(`Пропущено повторов · ${duplicates}`, 'warn');
    if (invalid) addLog(`Ошибок импорта · ${invalid}. ${first_error}`, 'error');
    if (!added) return false;
    addLog(`Добавлено правил · ${added}`, 'success');
  });
}

function bindPasteEvent(inputEl, kind) {
  if (!inputEl) return;
  inputEl.addEventListener('paste', (e) => {
    e.preventDefault();
    const text = (e.clipboardData || window.clipboardData).getData('text');
    inputEl.value = '';
    addMultipleRules(text, kind);
  });
}

function addRule(inputEl, addCmd, argName) {
  const val = inputEl?.value.trim();
  if (!val) return;
  return changeRules(async () => {
    const added = await invoke(addCmd, { [argName]: val });
    if (inputEl.value.trim() === val) inputEl.value = '';
    addLog(`Добавлено правило · ${added}`, 'success');
  });
}

function handleGeoPresetChange(e) {
  const { value: rule, checked } = e.target;
  return changeRules(async () => {
    if (currentRules.geo_rules.includes(rule) === checked) return false;
    await invoke(checked ? 'add_geo_rule' : 'remove_geo_rule', { rule });
  });
}

async function pickProcessFile() {
  const modal = getEl('process-picker-modal');
  const list = getEl('process-list');
  if (!modal || !list) return;

  modal.classList.remove('hidden');
  list.innerHTML = '<div style="padding: 10px; color: var(--text-muted);">Загрузка процессов...</div>';
  
  try {
    const processes = await invoke('get_running_processes');
    list.innerHTML = '';
    
    // Группируем
    const apps = processes.filter(p => p.is_app && !currentRules.processes.some(cp => cp.toLowerCase() === p.name.toLowerCase()));
    const bg = processes.filter(p => !p.is_app && !currentRules.processes.some(cp => cp.toLowerCase() === p.name.toLowerCase()));

    const renderGroup = (title, items, isApp) => {
      if (items.length === 0) return;
      const h = document.createElement('h4');
      h.textContent = title;
      h.style.margin = '10px 0 5px 0';
      h.style.color = 'var(--text-muted)';
      list.appendChild(h);

      items.forEach(p => {
        const div = document.createElement('div');
        div.className = 'rule-item';
        div.style.cursor = 'pointer';
        
        const iconImg = document.createElement('img');
        iconImg.style.width = '16px';
        iconImg.style.height = '16px';
        iconImg.style.marginRight = '8px';
        // Пока ставим прозрачную заглушку, либо дефолтную иконку
        iconImg.src = isApp ? 'data:image/svg+xml;utf8,<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><rect width="16" height="16" fill="transparent"/></svg>' : '';
        if (!isApp) {
          iconImg.style.display = 'none'; // для фоновых не показываем img, ставим emoji
        }
        iconImg.id = `icon-${p.name}`;

        const span = document.createElement('span');
        span.className = 'rule-item-name';
        if (isApp) {
          span.appendChild(iconImg);
          span.appendChild(document.createTextNode(p.name));
        } else {
          span.textContent = `⚙️ ${p.name}`;
        }
        
        div.appendChild(span);
        div.onclick = async () => {
          modal.classList.add('hidden');
          if (inputProcess) {
            inputProcess.value = p.name;
            await addRule(inputProcess, 'add_process_rule', 'process');
          }
        };
        list.appendChild(div);
      });
    };

    renderGroup('Приложения', apps, true);
    renderGroup('Фоновые процессы', bg, false);

    // Подгружаем иконки пакетом
    if (apps.length > 0) {
      const appNames = apps.map(p => p.name);
      invoke('get_process_icons_batched', { processNames: appNames })
        .then(iconMap => {
          for (const [name, b64] of Object.entries(iconMap)) {
            if (b64) {
              const img = document.getElementById(`icon-${name}`);
              if (img) img.src = b64;
            }
          }
        })
        .catch(console.error);
    }

    if (apps.length === 0 && bg.length === 0) {
      list.innerHTML = '<div style="padding: 10px; color: var(--text-muted);">Все активные процессы уже в правилах.</div>';
    }

    const searchInput = getEl('process-search');
    if (searchInput) {
      searchInput.value = '';
      searchInput.oninput = (e) => {
        const query = e.target.value.toLowerCase();
        Array.from(list.children).forEach(child => {
          if (child.tagName === 'H4') return;
          const txt = child.textContent.toLowerCase();
          child.style.display = txt.includes(query) ? 'flex' : 'none';
        });
      };
    }
  } catch (err) {
    list.textContent = 'Ошибка загрузки процессов · ' + err;
  }
}

async function clearAllRules(type) {
  const yes = await dialog.ask('Точно очистить все кастомные правила этой категории?', { title: 'Подтверждение очистки', type: 'warning' });
  if (!yes) return;
  const field = { domain: 'domains', geo: 'geo_rules', process: 'processes' }[type];
  return changeRules(async () => {
    if (!currentRules[field].length) return false;
    const newRules = { ...currentRules, [field]: [] };
    await invoke('set_all_routing_rules', { newRules });
    addLog('Список очищен', 'success');
  });
}

let massImportType = '';

function openMassImport(type) {
  massImportType = type;
  const modal = getEl('mass-import-modal');
  const txt = getEl('mass-import-text');
  if (modal && txt) {
    txt.value = '';
    modal.classList.remove('hidden');
  }
}

async function setupUpdates(button) {
  const label = button.querySelector('.version-text');
  const installed = await window.__TAURI__.app.getVersion();
  let available = null;
  let busy = false;

  function render(status) {
    button.disabled = busy;
    button.dataset.available = String(Boolean(available));
    label.textContent = status || (available ? `Обновить до ${available}` : `v${installed}`);
    button.title = available
      ? `Установлена v${installed}. Скачать и установить v${available}`
      : 'Проверить обновления на GitHub';
    button.setAttribute('aria-label', status || button.title);
  }

  async function check(manual) {
    if (busy) return;
    busy = true;
    if (manual) render('Проверка…');
    try {
      const version = await invoke('check_update');
      if (version && version !== available) addLog(`Доступно обновление v${version}. Нажмите «Обновить» внизу окна.`, 'info');
      if (!version && manual) addLog(`Установлена последняя версия v${installed}.`, 'info');
      available = version;
    } catch (error) {
      if (manual) addLog(`Проверка обновлений · ${error}`, 'error');
    } finally {
      busy = false;
      render();
    }
  }

  await listen('update-progress', ({ payload }) => {
    if (busy && available) render(payload < 100 ? `Загрузка ${payload}%` : 'Проверка файла…');
  });
  render();
  button.addEventListener('click', async () => {
    if (busy) return;
    if (!available) return check(true);
    busy = true;
    try {
      const accepted = await dialog.ask(
        `Скачать и установить vlessok ${available}? После проверки файла VPN отключится, а приложение перезапустится. Профили и правила сохранятся.`,
        { title: 'Обновление vlessok', type: 'info', okLabel: 'Обновить', cancelLabel: 'Позже' }
      );
      if (!accepted) return;
      render('Загрузка…');
      await invoke('install_update', { version: available });
    } catch (error) {
      available = null;
      addLog(`Обновление · ${error}`, 'error');
    } finally {
      busy = false;
      render();
    }
  });
  setTimeout(() => check(false), 15000);
  setInterval(() => check(false), 6 * 60 * 60 * 1000);
}

// ============================================================
// Инициализация при загрузке страницы
// ============================================================
window.addEventListener('DOMContentLoaded', async () => {
  try {
    // Находим элементы (оригинальные)
    profileSelect    = getEl('profile-select');
    btnAddProfile    = getEl('btn-add-profile');
    btnEditProfile   = getEl('btn-edit-profile');
    btnDeleteProfile = getEl('btn-delete-profile');
    profileModal     = getEl('profile-modal');
    profileNameInput = getEl('profile-name');
    profileUrlInput  = getEl('profile-url');
    btnSaveProfile   = getEl('btn-save-profile');
    btnCancelProfile = getEl('btn-cancel-profile');

    btnConnect       = getEl('btn-connect');
    btnDisconnect    = getEl('btn-disconnect');
    statusPill       = getEl('status-pill');
    statusDot        = getEl('status-dot');
    statusText       = getEl('status-text');
    connectionStateSpan = getEl('connection-state');
    logOutput        = getEl('log-output');
    setupUpdates(getEl('btn-update')).catch(error => addLog(`Обновления · ${error}`, 'error'));
    btnClearLog      = getEl('btn-clear-log');
    
    uacModal         = getEl('uac-modal');
    btnRelaunchAdmin = getEl('btn-relaunch-admin');
    btnCancelModal   = getEl('btn-cancel-modal');
    btnResetNetwork  = getEl('btn-reset-network');
    btnOpenConnections = getEl('btn-open-connections');
    connectionInfo   = getEl('connection-info');
    connectionModeSpan = getEl('connection-mode');
    serverNameSpan   = getEl('server-name');
    serverPingSpan   = getEl('server-ping');
    btnRefreshPing   = getEl('btn-refresh-ping');

    bindEvent(getEl('btn-win-minimize'), 'click', () => currentWindow?.minimize());
    bindEvent(getEl('btn-win-close'), 'click', () => currentWindow?.close());

    // Находим элементы маршрутизации
    routingGlobalRadio = getEl('routing-global');
    routingRuleRadio   = getEl('routing-rule');
    rulesSection       = getEl('rules-section');
    rulesEmptyWarning  = getEl('rules-empty-warning');
    
    tabBtns      = document.querySelectorAll('.tab-btn');
    tabContents  = document.querySelectorAll('.tab-content');
    
    countDomains   = getEl('count-domains');
    countGeo       = getEl('count-geo');
    countProcesses = getEl('count-processes');
    
    inputDomain    = getEl('input-domain');
    btnAddDomain   = getEl('btn-add-domain');
    listDomains    = getEl('list-domains');
    
    presetGeoCheckboxes = document.querySelectorAll('.preset-geo');
    inputGeo            = getEl('input-geo');
    btnAddGeo           = getEl('btn-add-geo');
    listGeo             = getEl('list-geo');
    
    inputProcess   = getEl('input-process');
    btnAddProcess  = getEl('btn-add-process');
    btnPickProcess = getEl('btn-pick-process');
    listProcesses  = getEl('list-processes');

    checkboxDebug    = getEl('checkbox-debug');

    if (checkboxDebug) {
      checkboxDebug.checked = localStorage.getItem('vlessok_debug_mode') === 'true';
      invoke('set_debug_logging', { enabled: checkboxDebug.checked }).catch(console.error);

      checkboxDebug.addEventListener('change', async (e) => {
        const isChecked = e.target.checked;
        localStorage.setItem('vlessok_debug_mode', isChecked);
        try {
          await invoke('set_debug_logging', { enabled: isChecked });
          addLog(isChecked ? 'ℹ Файловые дебаг-логи включены (потребуется перезапуск приложения для применения).' : 'ℹ Файловые дебаг-логи выключены (потребуется перезапуск приложения для применения).', 'info');
        } catch(err) {
          console.error(err);
        }
      });
    }

    // Профили
    loadProfiles();
    bindEvent(profileSelect, 'change', async () => {
      localStorage.setItem('vlessok_last_profile_id', profileSelect.value);
      if (['ready', 'degraded'].includes(lastStatus.phase)) await handleConnect(true);
    });
    bindEvent(btnAddProfile, 'click', () => openProfileModal(null));
    bindEvent(btnEditProfile, 'click', () => openProfileModal(profileSelect.value));
    bindEvent(btnDeleteProfile, 'click', async () => {
      const yes = await dialog.ask('Точно удалить этот профиль?', { title: 'Удаление', type: 'warning' });
      if (yes) deleteProfile();
    });
    bindEvent(btnCancelProfile, 'click', closeProfileModal);
    bindEvent(btnSaveProfile, 'click', saveProfile);
    if (btnRefreshPing) {
      bindEvent(btnRefreshPing, 'click', () => {
        if (activeUrl) doCheckPing(activeUrl);
      });
    }

    // Автоматическое заполнение имени профиля при вставке ссылки
    if (profileUrlInput) {
      bindEvent(profileUrlInput, 'input', () => {
        const val = profileUrlInput.value.trim();
        if (isValidProxyUrl(val) && !profileNameInput.value.trim()) {
          const idx = val.indexOf('#');
          if (idx !== -1) {
            let name = val.substring(idx + 1).trim();
            try { name = decodeURIComponent(name); } catch(e) {}
            if (name) profileNameInput.value = name;
          }
        }
      });
    }

    // Режим TUN теперь включен всегда, восстанавливать нечего

    // Привязка кнопок (оригинальные)
    bindEvent(btnConnect, 'click', () => handleConnect());
    bindEvent(btnDisconnect, 'click', handleDisconnect);
    bindEvent(btnCancelModal, 'click', () => {
      if (uacModal) uacModal.classList.add('hidden');
      addLog('⚠ Запуск отменён пользователем', 'warn');
    });
    bindEvent(btnRelaunchAdmin, 'click', async () => {
      if (uacModal) uacModal.classList.add('hidden');
      addLog('🔐 Запрашиваем права администратора...', 'info');
      try { await invoke('relaunch_as_admin'); } 
      catch (e) { addLog(`❌ Ошибка: ${e}`, 'error'); }
    });
    bindEvent(btnResetNetwork, 'click', async () => {
      const yes = await dialog.ask('Вы уверены, что хотите сбросить настройки сети? Это может временно прервать соединения.', { title: 'Сброс сети', type: 'warning' });
      if (!yes) return;
      addLog('🔄 Сбрасываем сетевые настройки...', 'info');
      try {
        const res = await invoke('reset_network');
        addLog(`✅ ${res}`, 'success');
      } catch (e) {
        if (lastStatus.phase !== 'failed') addLog('Ошибка сброса сети · ' + e, 'error');
      }
    });

    bindEvent(btnOpenConnections, 'click', async () => {
      try {
        await invoke('open_connections_window');
      } catch (err) {
        addLog(`❌ Ошибка открытия окна соединений: ${err}`, 'error');
      }
    });
    bindEvent(getEl('btn-export-diagnostics'), 'click', exportDiagnostics);
    bindEvent(btnClearLog, 'click', () => {
      if (logOutput) logOutput.innerHTML = '';
      addLog('Лог очищен', 'info');
    });

    // Привязка событий маршрутизации
    bindEvent(routingGlobalRadio, 'change', handleRoutingModeChange);
    bindEvent(routingRuleRadio, 'change', handleRoutingModeChange);

    if (tabBtns) {
      tabBtns.forEach(btn => {
        bindEvent(btn, 'click', () => switchTab(btn.dataset.tab));
      });
    }

    bindEvent(btnAddDomain, 'click', () => addRule(inputDomain, 'add_domain_rule', 'domain'));
    if (inputDomain) bindEvent(inputDomain, 'keypress', (e) => { if (e.key === 'Enter') btnAddDomain.click(); });
    bindPasteEvent(inputDomain, 'domain');

    bindEvent(btnAddGeo, 'click', () => addRule(inputGeo, 'add_geo_rule', 'rule'));
    if (inputGeo) bindEvent(inputGeo, 'keypress', (e) => { if (e.key === 'Enter') btnAddGeo.click(); });
    bindPasteEvent(inputGeo, 'geo');

    if (presetGeoCheckboxes) {
      presetGeoCheckboxes.forEach(cb => bindEvent(cb, 'change', handleGeoPresetChange));
    }

    bindEvent(btnAddProcess, 'click', () => addRule(inputProcess, 'add_process_rule', 'process'));
    if (inputProcess) bindEvent(inputProcess, 'keypress', (e) => { if (e.key === 'Enter') btnAddProcess.click(); });
    bindPasteEvent(inputProcess, 'process');
    bindEvent(btnPickProcess, 'click', pickProcessFile);

    bindEvent(getEl('btn-clear-domains'), 'click', () => clearAllRules('domain'));
    bindEvent(getEl('btn-clear-geo'), 'click', () => clearAllRules('geo'));
    bindEvent(getEl('btn-clear-processes'), 'click', () => clearAllRules('process'));

    bindEvent(getEl('btn-mass-domain'), 'click', () => openMassImport('domain'));
    bindEvent(getEl('btn-mass-geo'), 'click', () => openMassImport('geo'));
    bindEvent(getEl('btn-mass-process'), 'click', () => openMassImport('process'));

    bindEvent(getEl('btn-mass-import-cancel'), 'click', () => { getEl('mass-import-modal').classList.add('hidden'); });
    bindEvent(getEl('btn-process-picker-cancel'), 'click', () => { getEl('process-picker-modal').classList.add('hidden'); });

    bindEvent(getEl('btn-mass-import-apply'), 'click', async () => {
      const txt = getEl('mass-import-text').value;
      getEl('mass-import-modal').classList.add('hidden');
      if (txt) {
        await addMultipleRules(txt, massImportType);
      }
    });

    await listen('session-status', event => renderSession(event.payload));
    await listen('session-message', event => addLog(event.payload, 'warn'));
    renderSession(await invoke('session_status'));
    await loadRoutingRules();
  } catch (err) {
    console.error('Критическая ошибка при инициализации UI:', err);
    if (logOutput) addLog(`❌ Ошибка UI: ${err.message}`, 'error');
  }
});

