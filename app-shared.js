/* Shared CareFamily Health client helpers across dashboard hub & dedicated views */
(function (global) {
  const STORAGE_KEY = 'carefamily_health_state_v3';
  const isFileProtocol = window.location.protocol === 'file:';

  const state = {
    backendOnline: false,
    activeMemberId: 'all',
    editingMemberId: null,
    familyMembers: [],
    schedules: [],
    checkups: [],
    logs: [],
    supportTickets: [],
    appReviews: [],
    reviewSummary: { total: 0, average: 0, breakdown: { 5: 0, 4: 0, 3: 0, 2: 0, 1: 0 } },
    myProfile: {
      username: '',
      displayName: '',
      maskedEmail: '',
      maskedPhone: '',
      hasEmail: false,
      hasPhone: false,
      emergencyNote: '',
      updatedAt: null,
    },
    config: {
      webPushEnabled: false,
      pushSubscriptionCount: 0,
      storageMode: 'json',
      isAdmin: false,
      currentUser: '',
      supportEmailConfigured: false,
    },
    pendingPhotoDataUrl: null,
  };

  function getDefaultLocalState() {
    return {
      familyMembers: [],
      schedules: [],
      checkups: [],
      logs: [],
      supportTickets: [],
      appReviews: [],
    };
  }

  function saveLocalFallback() {
    try {
      localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          familyMembers: state.familyMembers,
          schedules: state.schedules,
          checkups: state.checkups,
          logs: state.logs,
          supportTickets: state.supportTickets,
          appReviews: state.appReviews,
        })
      );
    } catch (err) {
      console.warn('localStorage save warning:', err);
    }
  }

  function loadLocalFallback() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        state.familyMembers = parsed.familyMembers || [];
        state.schedules = parsed.schedules || [];
        state.checkups = parsed.checkups || [];
        state.logs = parsed.logs || [];
        state.supportTickets = parsed.supportTickets || [];
        state.appReviews = parsed.appReviews || [];
        return;
      }
    } catch (err) {
      console.warn('localStorage parse warning:', err);
    }
    const seed = getDefaultLocalState();
    state.familyMembers = seed.familyMembers;
    state.schedules = seed.schedules;
    state.checkups = seed.checkups;
    state.logs = seed.logs;
    state.supportTickets = seed.supportTickets || [];
    state.appReviews = seed.appReviews || [];
    saveLocalFallback();
  }

  async function apiFetch(url, options = {}) {
    if (isFileProtocol) {
      throw new Error('Static file:// mode');
    }
    const res = await fetch(url, {
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
      ...options,
    });
    if (res.status === 401) {
      window.location.href = '/login.html';
      throw new Error('Unauthorized');
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function computeLocalReviewSummary(reviews = []) {
    let sum = 0;
    let total = 0;
    for (const r of reviews) {
      const val = Number(r && r.rating);
      if (val >= 1 && val <= 5) {
        sum += val;
        total += 1;
      }
    }
    return { total, average: total > 0 ? Number((sum / total).toFixed(1)) : 0 };
  }

  async function loadBackendState(renderCallback) {
    try {
      const data = await apiFetch('/api/schedules');
      state.backendOnline = true;
      state.familyMembers = data.familyMembers || [];
      state.schedules = data.schedules || [];
      state.checkups = data.checkups || [];
      state.logs = data.logs || [];
      state.supportTickets = data.supportTickets || [];
      state.appReviews = data.appReviews || [];
      state.reviewSummary = data.reviewSummary || computeLocalReviewSummary(state.appReviews);
      state.myProfile = data.myProfile || state.myProfile;
      state.config = data.config || { webPushEnabled: false, pushSubscriptionCount: 0 };
      saveLocalFallback();
    } catch (err) {
      if (err && err.message === 'Unauthorized') return;
      state.backendOnline = false;
      loadLocalFallback();
    }
    if (typeof renderCallback === 'function') renderCallback();
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function getMemberById(id) {
    return state.familyMembers.find((m) => m.id === id) || null;
  }

  function filteredSchedules() {
    const list =
      state.activeMemberId === 'all'
        ? state.schedules
        : state.schedules.filter((s) => s.memberId === state.activeMemberId);
    return [...list].sort((a, b) => String(a.reminderTime).localeCompare(String(b.reminderTime)));
  }

  function filteredCheckups() {
    const list =
      state.activeMemberId === 'all'
        ? state.checkups
        : state.checkups.filter((c) => c.memberId === state.activeMemberId);
    return [...list].sort((a, b) => `${a.date} ${a.time}`.localeCompare(`${b.date} ${b.time}`));
  }

  const TELUGU_MEAL_MAP = {
    'Before Breakfast': 'టిఫిన్ ముందు',
    'After Breakfast': 'టిఫిన్ తర్వాత',
    'Before Lunch': 'మధ్యాహ్న భోజనం ముందు',
    'After Lunch': 'మధ్యాహ్న భోజనం తర్వాత',
    'Before Dinner': 'రాత్రి భోజనం ముందు',
    'After Dinner': 'రాత్రి భోజనం తర్వాత',
    Bedtime: 'నిద్రవేళలో',
    Anytime: 'ఏ సమయంలోనైనా',
  };

  function formatTimeInTelugu(hhmm) {
    const match = /^(\d{1,2}):(\d{2})$/.exec(String(hhmm || '').trim());
    if (!match) return String(hhmm || '');
    const hour = Number(match[1]);
    const minute = match[2];
    let period = 'రాత్రి';
    if (hour >= 4 && hour < 12) period = 'ఉదయం';
    else if (hour >= 12 && hour < 16) period = 'మధ్యాహ్నం';
    else if (hour >= 16 && hour < 20) period = 'సాయంత్రం';
    const hour12 = hour % 12 === 0 ? 12 : hour % 12;
    return `${period} ${hour12}:${minute} గంటలకు`;
  }

  function buildReminderText(med) {
    const member = getMemberById(med.memberId);
    const who = member ? member.name : 'కుటుంబ సభ్యుడు';
    const details = [];
    if (med.dosage) details.push(med.dosage);
    if (med.mealInstruction) {
      details.push(TELUGU_MEAL_MAP[med.mealInstruction] || med.mealInstruction);
    }
    const medLine = details.length > 0 ? `${med.medicineName} (${details.join(' - ')})` : med.medicineName;
    const teluguTime = formatTimeInTelugu(med.reminderTime);
    return `🏥 CareFamily Health రిమైండర్: ${who} గారు ${medLine} మందు వేసుకోవాల్సిన సమయం (${teluguTime}) అయింది.`;
  }

  function renderHeaderStatus() {
    const notice = document.getElementById('pushModeNotice');

    if (state.backendOnline) {
      if (notice) {
        if (state.config.webPushEnabled) {
          const count = Number(state.config.pushSubscriptionCount || 0);
          notice.className = 'api-response-box visible ok';
          notice.textContent =
            count > 0
              ? `Free Web Push Active (${count} subscribed device${count === 1 ? '' : 's'}). Scheduled medication reminders fire automatically every minute.`
              : 'Web Push Ready (VAPID enabled). Allow notifications in your browser to receive free automated reminders.';
        } else {
          notice.className = 'api-response-box visible err';
          notice.textContent =
            'Web Push is disabled on the server. Add VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY in .env and restart node server.js.';
        }
      }
    } else {
      updatePushUi('🔔 Web Push: Offline', false);
      if (notice) {
        notice.className = 'api-response-box visible err';
        notice.textContent =
          'Server is offline (Static Mode). Start "node server.js" to receive automated Web Push reminders.';
      }
    }
  }

  function wireLogout() {
    const btn = document.getElementById('logoutBtn');
    if (!btn) return;
    btn.addEventListener('click', async () => {
      try {
        localStorage.removeItem(STORAGE_KEY);
      } catch (err) {}
      try {
        if (!isFileProtocol) {
          await fetch('/api/logout', { method: 'POST' });
        }
      } catch (err) {
        // Ignore network errors
      }
      window.location.href = '/login.html';
    });
  }

  function openModal(id) {
    const el = document.getElementById(id);
    if (el) el.classList.add('open');
  }

  function closeModal(id) {
    const el = document.getElementById(id);
    if (el) el.classList.remove('open');
  }

  function populateMemberSelect(selectId, selectedId) {
    const el = document.getElementById(selectId);
    if (!el) return;
    el.innerHTML = state.familyMembers
      .map(
        (m) =>
          `<option value="${escapeHtml(m.id)}">${escapeHtml(m.name)}${
            m.relation ? ` (${escapeHtml(m.relation)})` : ''
          }</option>`
      )
      .join('');
    if (selectedId && state.familyMembers.some((m) => m.id === selectedId)) {
      el.value = selectedId;
    }
  }

  async function createFamilyMember(payload, onRender) {
    try {
      if (state.backendOnline) {
        const created = await apiFetch('/api/members', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        state.familyMembers.push(created);
        state.activeMemberId = created.id;
      } else {
        const localMember = { id: `mem-${Date.now()}`, ...payload };
        state.familyMembers.push(localMember);
        state.activeMemberId = localMember.id;
      }
    } catch (err) {
      const localMember = { id: `mem-${Date.now()}`, ...payload };
      state.familyMembers.push(localMember);
      state.activeMemberId = localMember.id;
    }
    saveLocalFallback();
    if (typeof onRender === 'function') onRender();
  }

  async function saveInlineMemberRename(id, rawName, onRender) {
    const cleanName = String(rawName || '').trim();
    if (!cleanName) {
      alert('Please enter a family member name.');
      return;
    }
    const member = getMemberById(id);
    if (!member) return;

    try {
      if (state.backendOnline) {
        const updated = await apiFetch(`/api/members/${encodeURIComponent(id)}`, {
          method: 'PUT',
          body: JSON.stringify({ name: cleanName }),
        });
        Object.assign(member, updated);
      } else {
        member.name = cleanName;
      }
    } catch (err) {
      member.name = cleanName;
    }

    state.editingMemberId = null;
    saveLocalFallback();
    if (typeof onRender === 'function') onRender();
  }

  async function deleteMember(id, onRender) {
    const member = getMemberById(id);
    if (!member) return;
    if (!confirm(`Remove "${member.name}" and their scheduled medicines/checkups?`)) return;

    try {
      if (state.backendOnline) {
        await apiFetch(`/api/members/${encodeURIComponent(id)}`, { method: 'DELETE' });
      }
    } catch (err) {
      console.warn(err.message);
    }
    state.familyMembers = state.familyMembers.filter((m) => m.id !== id);
    state.schedules = state.schedules.filter((s) => s.memberId !== id);
    state.checkups = state.checkups.filter((c) => c.memberId !== id);
    if (state.activeMemberId === id) {
      state.activeMemberId = 'all';
    }
    saveLocalFallback();
    if (typeof onRender === 'function') onRender();
  }

  function renderFamilyTabs(onRender) {
    const container = document.getElementById('familyTabs');
    if (!container) return;
    const allPending = state.schedules.filter((s) => !s.takenToday).length;

    let html = `
      <button class="tab-btn ${state.activeMemberId === 'all' ? 'active' : ''}" data-member-id="all">
        👨‍👩‍👧 All Family <span class="tab-count">${allPending} due</span>
      </button>
    `;

    for (const member of state.familyMembers) {
      const pendingCount = state.schedules.filter((s) => s.memberId === member.id && !s.takenToday).length;
      const isActive = state.activeMemberId === member.id;
      if (state.editingMemberId === member.id) {
        html += `
          <div class="member-tab-chip ${isActive ? 'active' : ''}">
            <input
              type="text"
              class="inline-rename-input"
              id="inlineRenameInput"
              value="${escapeHtml(member.name)}"
              aria-label="Rename family member"
            />
            <button type="button" class="tab-icon-btn js-save-rename" data-id="${escapeHtml(member.id)}" title="Save name">✓</button>
            <button type="button" class="tab-icon-btn js-cancel-rename" title="Cancel">✕</button>
          </div>
        `;
      } else {
        html += `
          <div class="member-tab-chip ${isActive ? 'active' : ''}">
            <button type="button" class="member-tab-select" data-member-id="${escapeHtml(member.id)}">
              <span>${escapeHtml(member.name)}</span>
              <span class="tab-count">${pendingCount}</span>
            </button>
            <button type="button" class="tab-icon-btn js-edit-member" data-id="${escapeHtml(member.id)}" title="Rename member">✏️</button>
            <button type="button" class="tab-icon-btn js-delete-member" data-id="${escapeHtml(member.id)}" title="Delete member">✕</button>
          </div>
        `;
      }
    }

    container.innerHTML = html;

    container.querySelectorAll('[data-member-id]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.activeMemberId = btn.dataset.memberId;
        state.editingMemberId = null;
        if (typeof onRender === 'function') onRender();
      });
    });

    container.querySelectorAll('.js-edit-member').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        state.editingMemberId = btn.dataset.id;
        renderFamilyTabs(onRender);
        const input = document.getElementById('inlineRenameInput');
        if (input) {
          input.focus();
          input.select();
          input.addEventListener('keydown', (ev) => {
            if (ev.key === 'Enter') {
              ev.preventDefault();
              saveInlineMemberRename(btn.dataset.id, input.value, onRender);
            } else if (ev.key === 'Escape') {
              state.editingMemberId = null;
              renderFamilyTabs(onRender);
            }
          });
        }
      });
    });

    container.querySelectorAll('.js-save-rename').forEach((btn) => {
      btn.addEventListener('click', () => {
        const input = document.getElementById('inlineRenameInput');
        saveInlineMemberRename(btn.dataset.id, input ? input.value : '', onRender);
      });
    });

    container.querySelectorAll('.js-cancel-rename').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.editingMemberId = null;
        renderFamilyTabs(onRender);
      });
    });

    container.querySelectorAll('.js-delete-member').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        deleteMember(btn.dataset.id, onRender);
      });
    });
  }

  function wireInlineAddFamily(onRender) {
    const toggleBtn = document.getElementById('toggleAddFamilyBtn');
    const cancelBtn = document.getElementById('cancelInlineFamilyBtn');
    const form = document.getElementById('inlineAddFamilyForm');
    if (toggleBtn && form) {
      toggleBtn.addEventListener('click', () => {
        if (form.classList.contains('open')) {
          form.classList.remove('open');
        } else {
          form.classList.add('open');
          const inp = document.getElementById('inlineMemberNameInput');
          if (inp) inp.focus();
        }
      });
    }
    if (cancelBtn && form) {
      cancelBtn.addEventListener('click', () => {
        form.reset();
        form.classList.remove('open');
      });
    }
    if (form) {
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const name = document.getElementById('inlineMemberNameInput').value.trim();
        const relation = document.getElementById('inlineMemberRelationInput').value.trim();
        if (!name) return;
        await createFamilyMember({ name, relation, age: null }, onRender);
        e.target.reset();
        e.target.classList.remove('open');
      });
    }
  }

  // --- Web Push ---
  let swRegistration = null;

  function urlBase64ToUint8Array(base64String) {
    const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
    const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
    const rawData = window.atob(base64);
    const outputArray = new Uint8Array(rawData.length);
    for (let i = 0; i < rawData.length; ++i) {
      outputArray[i] = rawData.charCodeAt(i);
    }
    return outputArray;
  }

  function updatePushUi(statusText, showBanner, title, desc, buttonText) {
    const banner = document.getElementById('pushBanner');
    if (banner) {
      if (showBanner) {
        banner.style.display = 'flex';
        if (title && document.getElementById('pushBannerTitle')) {
          document.getElementById('pushBannerTitle').textContent = title;
        }
        if (desc && document.getElementById('pushBannerDesc')) {
          document.getElementById('pushBannerDesc').textContent = desc;
        }
        if (buttonText && document.getElementById('enablePushBtn')) {
          document.getElementById('enablePushBtn').textContent = buttonText;
        }
      } else {
        banner.style.display = 'none';
      }
    }
  }

  async function subscribePushWithServiceWorker(options = {}) {
    if (!swRegistration || !state.backendOnline) return false;
    const keyData = await apiFetch('/api/push/vapid-public-key');
    if (!keyData.enabled || !keyData.publicKey) {
      updatePushUi('🔔 Web Push: Unconfigured', false);
      return false;
    }

    let sub = await swRegistration.pushManager.getSubscription();
    if (!sub) {
      sub = await swRegistration.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(keyData.publicKey),
      });
    }

    const subJson = sub.toJSON();
    const payload = { subscription: subJson, deviceToken: subJson.endpoint };
    if (options && options.role === 'caregiver') {
      payload.role = 'caregiver';
      if (options.caregiverPhone) {
        payload.caregiverPhone = String(options.caregiverPhone).trim();
      }
    }

    const subRes = await apiFetch('/api/push/subscribe', {
      method: 'POST',
      body: JSON.stringify(payload),
    });

    state.config.pushSubscriptionCount = subRes.subscriptionCount || 1;
    updatePushUi(`🔔 Web Push: Active (${state.config.pushSubscriptionCount})`, false);
    renderHeaderStatus();
    return subRes;
  }

  async function requestAndSubscribePush(isManualClick = false, options = {}) {
    if (!('Notification' in window) || !('serviceWorker' in navigator) || !('PushManager' in window)) {
      updatePushUi('🔔 Web Push: Unsupported', false);
      return;
    }

    if (!state.backendOnline) {
      updatePushUi('🔔 Web Push: Offline', false);
      return;
    }

    try {
      if (!swRegistration) {
        swRegistration = await navigator.serviceWorker.register('/sw.js');
      }

      let perm = Notification.permission;
      if (perm === 'default') {
        perm = await Notification.requestPermission();
      }

      if (perm === 'granted') {
        return await subscribePushWithServiceWorker(options);
      } else if (perm === 'denied') {
        updatePushUi(
          '🔔 Web Push: Blocked',
          true,
          '🔕 Browser Notifications Are Blocked',
          'Enable notifications for this site in your browser address bar settings to receive medicine alerts.',
          '↻ Retry Check'
        );
      } else {
        updatePushUi(
          '🔔 Enable Web Push',
          true,
          '🔔 Enable Instant Medicine Reminders',
          'Click Enable Notifications to receive automated background alerts on this browser and mobile device.',
          '🔔 Enable Notifications'
        );
        if (isManualClick) {
          alert('Please allow notifications when prompted by your browser.');
        }
      }
    } catch (err) {
      console.warn('Web Push init error:', err);
      const reason = err && err.message ? ` (${err.message})` : '';
      updatePushUi(
        '🔔 Enable Web Push',
        true,
        '🔔 Enable Instant Medicine Reminders',
        isManualClick
          ? `Could not subscribe this browser${reason}. Use Chrome, Edge, or a mobile browser (HTTPS or localhost) to receive Web Push alerts.`
          : 'Tap Enable Notifications to activate browser and mobile push alerts.',
        '🔔 Enable Notifications'
      );
    }
  }

  // --- HTML5 Audio Siren / Alarm with Autoplay Gesture Handling ---
  let alarmAudioEl = null;
  let alarmUnlocked = false;
  let alarmAutoStopTimer = null;
  let pendingAlarmMeta = null;

  function buildSirenWavDataUrl() {
    const sampleRate = 22050;
    const durationSec = 1.6;
    const numSamples = Math.floor(sampleRate * durationSec);
    const buffer = new ArrayBuffer(44 + numSamples * 2);
    const view = new DataView(buffer);

    const writeStr = (offset, str) => {
      for (let i = 0; i < str.length; i += 1) {
        view.setUint8(offset + i, str.charCodeAt(i));
      }
    };

    writeStr(0, 'RIFF');
    view.setUint32(4, 36 + numSamples * 2, true);
    writeStr(8, 'WAVE');
    writeStr(12, 'fmt ');
    view.setUint32(16, 16, true);
    view.setUint16(20, 1, true); // PCM
    view.setUint16(22, 1, true); // Mono
    view.setUint32(24, sampleRate, true);
    view.setUint32(28, sampleRate * 2, true);
    view.setUint16(32, 2, true);
    view.setUint16(34, 16, true);
    writeStr(36, 'data');
    view.setUint32(40, numSamples * 2, true);

    for (let i = 0; i < numSamples; i += 1) {
      const t = i / sampleRate;
      const cyclePos = t % 0.8;
      // Two-tone clinical chime/siren pattern with brief pause between pulses
      let sample = 0;
      if (cyclePos < 0.34) {
        const freq = t < 0.8 ? 880 : 784;
        const env = Math.min(1, cyclePos / 0.02, (0.34 - cyclePos) / 0.03);
        sample = Math.sin(2 * Math.PI * freq * t) * 0.42 * env;
      } else if (cyclePos >= 0.4 && cyclePos < 0.72) {
        const freq = t < 0.8 ? 660 : 988;
        const local = cyclePos - 0.4;
        const env = Math.min(1, local / 0.02, (0.32 - local) / 0.03);
        sample = Math.sin(2 * Math.PI * freq * t) * 0.42 * env;
      }
      view.setInt16(44 + i * 2, Math.max(-1, Math.min(1, sample)) * 0x7fff, true);
    }

    const bytes = new Uint8Array(buffer);
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
    }
    return `data:audio/wav;base64,${window.btoa(binary)}`;
  }

  function ensureAlarmAudioElement() {
    if (alarmAudioEl) return alarmAudioEl;
    const audio = document.createElement('audio');
    audio.id = 'cfReminderAlarmAudio';
    audio.preload = 'auto';
    audio.loop = true;
    audio.src = buildSirenWavDataUrl();
    if (document.body) {
      document.body.appendChild(audio);
    }
    alarmAudioEl = audio;
    return audio;
  }

  async function unlockAlarmAudio() {
    if (alarmUnlocked) return true;
    try {
      const audio = ensureAlarmAudioElement();
      const prevMuted = audio.muted;
      audio.muted = true;
      const playPromise = audio.play();
      if (playPromise && typeof playPromise.then === 'function') {
        await playPromise;
      }
      audio.pause();
      audio.currentTime = 0;
      audio.muted = prevMuted;
      alarmUnlocked = true;
      return true;
    } catch (err) {
      return false;
    }
  }

  function ensureAlarmToastEl() {
    let toast = document.getElementById('cfAlarmToast');
    if (toast) return toast;
    toast = document.createElement('div');
    toast.id = 'cfAlarmToast';
    toast.setAttribute('role', 'alert');
    toast.style.cssText = [
      'position:fixed',
      'right:16px',
      'bottom:84px',
      'z-index:1200',
      'max-width:360px',
      'width:calc(100% - 32px)',
      'background:#FFFFFF',
      'border:2px solid #F59E0B',
      'border-radius:16px',
      'padding:14px 16px',
      'box-shadow:0 16px 36px rgba(15, 23, 42, 0.22)',
      'display:none',
      'color:#0F172A',
      'font-family:inherit',
    ].join(';');
    document.body.appendChild(toast);
    return toast;
  }

  function stopReminderAlarm() {
    if (alarmAutoStopTimer) {
      clearTimeout(alarmAutoStopTimer);
      alarmAutoStopTimer = null;
    }
    pendingAlarmMeta = null;
    if (alarmAudioEl) {
      try {
        alarmAudioEl.pause();
        alarmAudioEl.currentTime = 0;
      } catch (err) {}
    }
    const toast = document.getElementById('cfAlarmToast');
    if (toast) {
      toast.style.display = 'none';
      toast.innerHTML = '';
    }
  }

  function renderAlarmToast({ title, body, blockedByAutoplay }) {
    const toast = ensureAlarmToastEl();
    toast.innerHTML = `
      <div style="display:flex; align-items:flex-start; justify-content:space-between; gap:10px; margin-bottom:6px;">
        <strong style="font-size:0.96rem; color:#B45309;">🚨 ${escapeHtml(title || 'CareFamily Health Reminder')}</strong>
        <button type="button" id="cfAlarmCloseBtn" aria-label="Dismiss alarm" style="border:none; background:#F1F5F9; color:#475569; border-radius:8px; padding:3px 8px; cursor:pointer; font-weight:700;">✕</button>
      </div>
      <div style="font-size:0.86rem; color:#334155; margin-bottom:10px;">${escapeHtml(body || 'Time to check your scheduled reminder.')}</div>
      ${
        blockedByAutoplay
          ? `<div style="font-size:0.78rem; color:#92400E; background:#FFFBEB; border:1px solid #FDE68A; border-radius:8px; padding:6px 9px; margin-bottom:10px;">Browser paused automatic sound until you interact with this tab.</div>`
          : ''
      }
      <div style="display:flex; flex-wrap:wrap; gap:8px; justify-content:flex-end;">
        ${
          blockedByAutoplay
            ? `<button type="button" id="cfAlarmPlayNowBtn" style="border:none; background:#D97706; color:#FFFFFF; border-radius:9px; padding:8px 12px; font-weight:700; cursor:pointer; font-size:0.84rem;">🔊 Tap to Play Alarm</button>`
            : ''
        }
        <button type="button" id="cfAlarmStopBtn" style="border:1px solid #CBD5E1; background:#FFFFFF; color:#0F172A; border-radius:9px; padding:8px 12px; font-weight:600; cursor:pointer; font-size:0.84rem;">🔇 Stop Alarm</button>
      </div>
    `;
    toast.style.display = 'block';

    const closeBtn = document.getElementById('cfAlarmCloseBtn');
    const stopBtn = document.getElementById('cfAlarmStopBtn');
    const playNowBtn = document.getElementById('cfAlarmPlayNowBtn');
    if (closeBtn) closeBtn.addEventListener('click', stopReminderAlarm);
    if (stopBtn) stopBtn.addEventListener('click', stopReminderAlarm);
    if (playNowBtn) {
      playNowBtn.addEventListener('click', async () => {
        alarmUnlocked = true;
        await playReminderAlarm(pendingAlarmMeta || { title, body });
      });
    }
  }

  async function playReminderAlarm(meta = {}) {
    pendingAlarmMeta = meta;
    if (alarmAutoStopTimer) {
      clearTimeout(alarmAutoStopTimer);
    }

    const audio = ensureAlarmAudioElement();
    audio.muted = false;
    audio.volume = 1;
    try {
      audio.currentTime = 0;
    } catch (err) {}

    let blockedByAutoplay = false;
    try {
      const playPromise = audio.play();
      if (playPromise && typeof playPromise.then === 'function') {
        await playPromise;
      }
      alarmUnlocked = true;
      alarmAutoStopTimer = setTimeout(() => {
        audio.pause();
        try {
          audio.currentTime = 0;
        } catch (e) {}
        stopReminderAlarm();
      }, 5000);
    } catch (err) {
      blockedByAutoplay = true;
    }

    renderAlarmToast({
      title: meta.title,
      body: meta.body,
      blockedByAutoplay,
    });

    return { playing: !blockedByAutoplay, blockedByAutoplay };
  }

  function setupAlarmInteractionAndSwListener() {
    const onFirstGesture = async () => {
      const unlocked = await unlockAlarmAudio();
      if (unlocked) {
        ['pointerdown', 'keydown', 'touchstart', 'click'].forEach((evt) => {
          window.removeEventListener(evt, onFirstGesture, true);
        });
      }
    };

    ['pointerdown', 'keydown', 'touchstart', 'click'].forEach((evt) => {
      window.addEventListener(evt, onFirstGesture, { capture: true, passive: true });
    });

    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.addEventListener('message', (event) => {
        const msg = event.data || {};
        if (msg.type === 'PLAY_REMINDER_ALARM') {
          playReminderAlarm({
            title: msg.title || 'CareFamily Health Reminder',
            body: msg.body || 'Time to take your scheduled medication.',
            scheduleId: msg.scheduleId || null,
          });
        } else if (msg.type === 'STOP_REMINDER_ALARM' || msg.type === 'MEDICATION_MARKED_TAKEN') {
          stopReminderAlarm();
        }
      });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', setupAlarmInteractionAndSwListener);
  } else {
    setupAlarmInteractionAndSwListener();
  }

  // --- Shared Firebase App, Auth & Analytics Initialization ---
  let firebaseScriptQueue = {};
  let firebaseInitPromise = null;

  function loadExternalScript(src) {
    if (firebaseScriptQueue[src]) return firebaseScriptQueue[src];
    firebaseScriptQueue[src] = new Promise((resolve, reject) => {
      const existing = document.querySelector(`script[src="${src}"]`);
      if (existing) {
        if (existing.dataset.loaded === 'true') return resolve();
        existing.addEventListener('load', resolve, { once: true });
        existing.addEventListener('error', () => reject(new Error(`Failed to load ${src}`)), { once: true });
        return;
      }
      const script = document.createElement('script');
      script.src = src;
      script.async = true;
      script.addEventListener('load', () => {
        script.dataset.loaded = 'true';
        resolve();
      });
      script.addEventListener('error', () => reject(new Error(`Failed to load ${src}`)));
      document.head.appendChild(script);
    });
    return firebaseScriptQueue[src];
  }

  async function initFirebase({ firebaseConfig = null, includeAuth = false } = {}) {
    if (isFileProtocol) return null;
    let config = firebaseConfig;
    if (!config) {
      if (!firebaseInitPromise) {
        firebaseInitPromise = fetch('/api/auth-status')
          .then((r) => (r.ok ? r.json() : null))
          .catch(() => null);
      }
      const statusData = await firebaseInitPromise;
      if (!statusData || !statusData.firebaseEnabled || !statusData.firebaseConfig) {
        return null;
      }
      config = statusData.firebaseConfig;
    }

    if (!config || !config.apiKey || !config.projectId) return null;

    await loadExternalScript('https://www.gstatic.com/firebasejs/10.14.1/firebase-app-compat.js');
    if (includeAuth) {
      await loadExternalScript('https://www.gstatic.com/firebasejs/10.14.1/firebase-auth-compat.js');
    }
    if (config.measurementId) {
      await loadExternalScript('https://www.gstatic.com/firebasejs/10.14.1/firebase-analytics-compat.js');
    }

    const fb = window.firebase;
    if (!fb) return null;

    if (!fb.apps.length) {
      fb.initializeApp(config);
    }

    if (config.measurementId && typeof fb.analytics === 'function' && !window.firebaseAnalytics) {
      try {
        const supported =
          typeof fb.analytics.isSupported === 'function' ? await fb.analytics.isSupported() : true;
        if (supported) {
          window.firebaseAnalytics = fb.analytics();
        }
      } catch (err) {
        console.warn('Firebase Analytics init skipped:', err && err.message ? err.message : err);
      }
    }

    return {
      firebase: fb,
      auth: includeAuth && typeof fb.auth === 'function' ? fb.auth() : null,
      analytics: window.firebaseAnalytics || null,
    };
  }

  function bootstrapFirebaseAnalytics() {
    if (isFileProtocol) return;
    // Skip auto-boot on login.html (login.html initializes with includeAuth: true)
    if (window.location.pathname === '/login.html' || window.location.pathname === '/login') return;
    initFirebase({ includeAuth: false }).catch(() => {});
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootstrapFirebaseAnalytics);
  } else {
    bootstrapFirebaseAnalytics();
  }

  function wirePushButtons() {
    const enableBtn = document.getElementById('enablePushBtn');
    const simEnableBtn = document.getElementById('simEnablePushBtn');
    if (enableBtn) enableBtn.addEventListener('click', () => requestAndSubscribePush(true));
    if (simEnableBtn) simEnableBtn.addEventListener('click', () => requestAndSubscribePush(true));
  }

  global.CF = {
    isFileProtocol,
    state,
    saveLocalFallback,
    loadLocalFallback,
    apiFetch,
    computeLocalReviewSummary,
    loadBackendState,
    escapeHtml,
    getMemberById,
    filteredSchedules,
    filteredCheckups,
    buildReminderText,
    renderHeaderStatus,
    wireLogout,
    openModal,
    closeModal,
    populateMemberSelect,
    createFamilyMember,
    renderFamilyTabs,
    wireInlineAddFamily,
    requestAndSubscribePush,
    wirePushButtons,
    playReminderAlarm,
    stopReminderAlarm,
    unlockAlarmAudio,
    initFirebase,
  };
  global.openModal = openModal;
  global.closeModal = closeModal;
})(window);
