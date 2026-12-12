(() => {
  "use strict";
  const POLL_INTERVAL_MS = 2000;
  const HIGH_SOUND_URL = "/static/audio/Red%20Alert%20Sound%20Effect%20-%20Free%20Download%20%26%20No%20Copyright.mp3";
  const MEDIUM_SOUND_URL = "/static/audio/ALARM%20ALERT%20Message%20Ringtone%F0%9F%92%A4%20Notification%20Ringtone%20Msg%20Tone%20Sound%20Effect%20for%20Video%20%26%20Vlogs.mp3";
  let lastSeenId = 0, pollTimer = null, polling = false, soundReady = false, baselineReady = false;
  let highAudio, mediumAudio, lastScope = null;
  const displayedIds = new Set();
  const byId = (id) => document.getElementById(id);

  function currentScope() {
    const select = byId("sessionScopeSelect");
    return select && select.value === "all" ? "all" : "latest";
  }
  function apiUrl(sinceId) {
    const params = new URLSearchParams();
    params.set("capture_id", currentScope());
    if (Number.isInteger(sinceId)) params.set("since_id", String(sinceId));
    return "/api/alerts?" + params.toString();
  }
  function createElement(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }
  function addAddressRow(container, label, value) {
    const row = createElement("div", "ng-alert-address-row");
    row.append(createElement("span", "ng-alert-label", label),
      createElement("code", "ng-alert-value", value || "Not observed"));
    container.appendChild(row);
  }
  function ensureNotificationUI() {
    if (!byId("ngNotificationStack")) {
      const stack = createElement("div", "ng-notification-stack");
      stack.id = "ngNotificationStack";
      stack.setAttribute("aria-live", "polite");
      stack.setAttribute("aria-relevant", "additions");
      document.body.appendChild(stack);
    }
    if (!byId("ngEnableAlertsBtn")) {
      const actions = document.querySelector(".topbar-actions");
      if (actions) {
        const button = createElement("button", "btn btn-quiet ng-enable-button", "Enable desktop alerts");
        button.id = "ngEnableAlertsBtn";
        button.type = "button";
        button.title = "Allow laptop notifications and unlock alert sounds";
        button.addEventListener("click", enableNotificationsAndSound);
        const refreshButton = byId("autoRefreshBtn");
        actions.insertBefore(button, refreshButton || null);
      }
    }
    if (!highAudio) {
      highAudio = new Audio(HIGH_SOUND_URL);
      mediumAudio = new Audio(MEDIUM_SOUND_URL);
      highAudio.preload = "auto";
      mediumAudio.preload = "auto";
    }
  }
  async function unlockAudio(audio) {
    const oldVolume = audio.volume, oldMuted = audio.muted;
    audio.volume = 0; audio.muted = true;
    try {
      await audio.play();
      audio.pause(); audio.currentTime = 0;
      audio.muted = oldMuted; audio.volume = oldVolume;
      return true;
    } catch (_error) {
      audio.muted = oldMuted; audio.volume = oldVolume;
      return false;
    }
  }
  async function enableNotificationsAndSound() {
    const button = byId("ngEnableAlertsBtn");
    if (button) { button.disabled = true; button.textContent = "Enabling…"; }

    // Start both audio unlock attempts synchronously from the user's click.
    // Do not await notification permission first: that can lose the browser's
    // transient user activation required by HTMLMediaElement.play().
    const highUnlockPromise = unlockAudio(highAudio);
    const mediumUnlockPromise = unlockAudio(mediumAudio);

    let permissionGranted = !("Notification" in window);
    const permissionPromise = (async () => {
      if (!("Notification" in window)) return true;
      try {
        const permission = Notification.permission === "default"
          ? await Notification.requestPermission() : Notification.permission;
        return permission === "granted";
      } catch (_error) { return false; }
    })();

    const [highUnlocked, mediumUnlocked, permissionResult] = await Promise.all([
      highUnlockPromise, mediumUnlockPromise, permissionPromise
    ]);
    permissionGranted = permissionResult;
    soundReady = highUnlocked && mediumUnlocked;

    if (button) {
      button.disabled = false;
      button.textContent = soundReady && permissionGranted ? "Desktop alerts enabled"
        : soundReady ? "Sound enabled · Allow notifications"
        : permissionGranted ? "Notifications enabled · Enable sound"
        : "Enable desktop alerts";
      button.classList.toggle("ng-enabled", soundReady && permissionGranted);
    }
    if (!permissionGranted && "Notification" in window) {
      showFallbackToast("Desktop permission needed",
        "Allow notifications for this site in your browser settings to receive laptop notifications.", "low");
    }
    if (!soundReady) {
      showFallbackToast("Sound is not enabled yet",
        "Allow audio playback, then click Enable desktop alerts again.", "medium");
    }
  }
  async function fetchAlerts(url) {
    const response = await fetch(url, { headers: { Accept: "application/json" }, cache: "no-store" });
    const payload = await response.json();
    if (!response.ok || !payload.success) throw new Error(payload.error || "Alert API request failed");
    return Array.isArray(payload.data) ? payload.data : [];
  }
  async function establishBaseline() {
    const rows = await fetchAlerts(apiUrl(null));
    lastSeenId = rows.reduce((max, alert) => Math.max(max, Number(alert.id) || 0), 0);
    lastScope = currentScope();
    baselineReady = true;
  }
  function alertSeverity(alert) {
    return String(alert.severity || "LOW").trim().toUpperCase();
  }
  function alertTitle(alert, severity) {
    if (severity === "HIGH" || severity === "CRITICAL") return "HIGH SEVERITY ALERT!";
    if (severity === "MEDIUM") return "Suspicious Network Activity Detected";
    return "Network Activity Notice";
  }
  function alertBody(alert) {
    return alert.description || alert.alert_type || "A network event has been recorded for monitoring.";
  }
  function playAlertSound(audio) {
    if (!soundReady || !audio) return;
    try {
      audio.currentTime = 0;
      const playback = audio.play();
      if (playback && typeof playback.catch === "function") playback.catch(() => {
        soundReady = false;
        const button = byId("ngEnableAlertsBtn");
        if (button) button.textContent = "Enable alert sounds";
      });
    } catch (_error) { soundReady = false; }
  }
  function formatAlertTime(value) {
    if (!value) return "Time unavailable";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
  }
  function buildAlertCard(alert, severity, persistent) {
    const card = createElement("article", "ng-alert-card ng-alert-" + severity.toLowerCase());
    card.dataset.alertId = String(alert.id || "");
    const header = createElement("div", "ng-alert-card-header");
    const heading = createElement("div", "ng-alert-card-heading");
    heading.append(createElement("span", "ng-alert-severity-label", severity + " ALERT"),
      createElement("strong", "ng-alert-title", alertTitle(alert, severity)));
    const close = createElement("button", "ng-alert-close", persistent ? "×" : "Dismiss");
    close.type = "button";
    close.setAttribute("aria-label", persistent ? "Acknowledge alert" : "Dismiss notification");
    close.addEventListener("click", () => card.remove());
    header.append(heading, close);
    const description = createElement("p", "ng-alert-description", alertBody(alert));
    const addresses = createElement("div", "ng-alert-addresses");
    addAddressRow(addresses, "Source IP", alert.source_ip);
    addAddressRow(addresses, "Destination IP", alert.destination_ip);
    addAddressRow(addresses, "Source MAC", alert.source_mac);
    addAddressRow(addresses, "Destination MAC", alert.destination_mac);
    const meta = createElement("div", "ng-alert-meta",
      (alert.alert_type || "Network alert") + " · " + (alert.detector || "Detector unavailable") +
      " · " + formatAlertTime(alert.timestamp));
    card.append(header, description, addresses, meta);
    if (persistent) {
      const acknowledge = createElement("button", "ng-alert-acknowledge", "Acknowledge alert");
      acknowledge.type = "button";
      acknowledge.addEventListener("click", () => card.remove());
      card.appendChild(acknowledge);
    }
    return card;
  }
  function showInAppAlert(alert, severity, persistent) {
    ensureNotificationUI();
    const stack = byId("ngNotificationStack");
    const card = buildAlertCard(alert, severity, persistent);
    stack.prepend(card);
    if (!persistent) {
      window.setTimeout(() => {
        if (card.isConnected) {
          card.classList.add("ng-alert-leaving");
          window.setTimeout(() => card.remove(), 250);
        }
      }, severity === "MEDIUM" ? 9000 : 5500);
    }
  }
  function showFallbackToast(title, body, severity) {
    showInAppAlert({ id: "notice-" + Date.now(), alert_type: title, description: body },
      severity === "medium" ? "MEDIUM" : "LOW", false);
  }
  function showDesktopNotification(alert) {
    const title = alertTitle(alert, "LOW");
    const body = [
      alertBody(alert),
      "Source: " + (alert.source_ip || "Not observed") + " → Destination: " + (alert.destination_ip || "Not observed"),
      "Source MAC: " + (alert.source_mac || "Not observed") + " · Destination MAC: " + (alert.destination_mac || "Not observed")
    ].join("\n");
    if ("Notification" in window && Notification.permission === "granted") {
      try {
        const notification = new Notification(title, {
          body,
          tag: "netguard-alert-" + alert.id,
          renotify: false,
          requireInteraction: false
        });
        notification.onclick = () => {
          window.focus(); window.location.hash = "#alerts"; notification.close();
        };
        return;
      } catch (_error) { /* Fall back to the dashboard notification. */ }
    }
    showFallbackToast(title, body, "low");
  }
  function deliverAlert(alert) {
    const id = Number(alert.id);
    if (Number.isFinite(id) && displayedIds.has(id)) return;
    if (Number.isFinite(id)) displayedIds.add(id);
    const severity = alertSeverity(alert);
    if (severity === "HIGH" || severity === "CRITICAL") {
      playAlertSound(highAudio);
      showInAppAlert(alert, "HIGH", true);
    } else if (severity === "MEDIUM") {
      playAlertSound(mediumAudio);
      showInAppAlert(alert, "MEDIUM", false);
    } else {
      showDesktopNotification(alert);
    }
  }
  async function pollForNewAlerts() {
    if (polling) return;
    polling = true;
    try {
      if (!baselineReady || lastScope !== currentScope()) { await establishBaseline(); return; }
      const alerts = await fetchAlerts(apiUrl(lastSeenId));
      for (const alert of alerts) {
        const id = Number(alert.id) || 0;
        if (id > lastSeenId) lastSeenId = id;
        deliverAlert(alert);
      }
    } catch (error) {
      console.warn("NetGuard notification polling failed:", error);
    } finally { polling = false; }
  }
  async function start() {
    ensureNotificationUI();
    try { await establishBaseline(); }
    catch (error) { console.warn("NetGuard notification baseline could not be loaded:", error); }
    if (pollTimer) window.clearInterval(pollTimer);
    pollTimer = window.setInterval(pollForNewAlerts, POLL_INTERVAL_MS);
    const scopeSelect = byId("sessionScopeSelect");
    if (scopeSelect) {
      scopeSelect.addEventListener("change", async () => {
        try { await establishBaseline(); }
        catch (error) { console.warn("Could not reset notification scope:", error); }
      });
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start, { once: true });
  else start();
})();