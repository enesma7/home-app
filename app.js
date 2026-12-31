/* Home — static personal home app for GitHub Pages.
   Sign-in: Google Identity Services only. No personal data ships with this site. */
(function () {
  "use strict";

  var CFG = window.HOME_APP_CONFIG || {};
  var CLIENT_ID = String(CFG.GOOGLE_CLIENT_ID || "").trim();
  var OWNER_HASH = String(CFG.OWNER_EMAIL_SHA256 || "").toLowerCase();
  var SESSION_KEY = "homeapp.session";
  var DEVICE_KEY = "homeapp.deviceSession";
  var PREFIX = "homeapp.";

  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  function esc(v) {
    return String(v == null ? "" : v).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  var MONEY = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD" });
  function money(n) { return MONEY.format(Number(n) || 0); }
  function moneyOrDash(n) { return (n === null || n === undefined || n === "" || isNaN(Number(n))) ? "\u2014" : money(n); }

  function load(key, fallback) {
    try { var raw = localStorage.getItem(PREFIX + key); return raw == null ? fallback : JSON.parse(raw); }
    catch (e) { return fallback; }
  }
  function save(key, value) {
    try { localStorage.setItem(PREFIX + key, JSON.stringify(value)); } catch (e) { toast("Could not save in this browser."); }
  }

  var toastTimer;
  function toast(text) {
    var t = $("#toast");
    t.textContent = text;
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.hidden = true; }, 3200);
  }

  /* ---------- Theme ---------- */
  var media = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  function themePref() { return load("theme", "light"); }
  function applyTheme() {
    var pref = themePref();
    var dark = pref === "dark" || (pref === "system" && media && media.matches);
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
    var meta = $('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", dark ? "#0a0a0c" : "#f5f5f7");
    renderThemeControls();
  }
  if (media && media.addEventListener) media.addEventListener("change", applyTheme);
  applyTheme();

  function themeSegHtml() {
    var pref = themePref();
    return ["light", "dark", "system"].map(function (v) {
      var label = v === "light" ? "Light" : v === "dark" ? "Dark" : "System";
      return '<button type="button" data-theme-set="' + v + '"' + (pref === v ? ' class="active"' : "") + ">" + label + "</button>";
    }).join("");
  }
  function renderThemeControls() {
    var side = $("#theme-seg");
    if (side) side.innerHTML = themeSegHtml();
    var page = $("#theme-seg-settings");
    if (page) page.innerHTML = themeSegHtml();
  }

  /* ---------- Google Sign-In ---------- */
  function b64urlDecode(str) {
    str = str.replace(/-/g, "+").replace(/_/g, "/");
    while (str.length % 4) str += "=";
    var bin = atob(str);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  }
  async function sha256Hex(text) {
    var buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
    return Array.prototype.map.call(new Uint8Array(buf), function (b) { return b.toString(16).padStart(2, "0"); }).join("");
  }
  function safeEqual(a, b) {
    if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length || !a.length) return false;
    var r = 0;
    for (var i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return r === 0;
  }

  async function verifyCredential(jwt) {
    try {
      if (!CLIENT_ID || !/^[0-9a-f]{64}$/.test(OWNER_HASH)) return null;
      var parts = String(jwt || "").split(".");
      if (parts.length !== 3) return null;
      var p = JSON.parse(b64urlDecode(parts[1]));
      var now = Math.floor(Date.now() / 1000);
      if (p.iss !== "https://accounts.google.com" && p.iss !== "accounts.google.com") return null;
      if (p.aud !== CLIENT_ID) return null;
      if (!(Number(p.exp) > now)) return null;
      if (p.email_verified !== true && p.email_verified !== "true") return null;
      var email = String(p.email || "").trim().toLowerCase();
      if (!email) return null;
      var h = await sha256Hex(email);
      if (!safeEqual(h, OWNER_HASH)) return null;
      return Number(p.exp);
    } catch (e) { return null; }
  }

  function readSession() {
    try {
      var s = JSON.parse(sessionStorage.getItem(SESSION_KEY) || localStorage.getItem(SESSION_KEY) || "null");
      if (s && s.cred && Number(s.exp) > Math.floor(Date.now() / 1000)) return s;
    } catch (e) {}
    return null;
  }
  function writeSession(cred, exp, remember) {
    var s = JSON.stringify({ cred: cred, exp: exp });
    try { sessionStorage.setItem(SESSION_KEY, s); } catch (e) {}
    try { if (remember) localStorage.setItem(SESSION_KEY, s); else localStorage.removeItem(SESSION_KEY); } catch (e) {}
  }
  function clearSession() {
    try { sessionStorage.removeItem(SESSION_KEY); } catch (e) {}
    try { localStorage.removeItem(SESSION_KEY); } catch (e) {}
  }

  /* ---------- Trusted device session (up to 1 year) ---------- */
  function readDeviceSession() {
    try {
      var d = JSON.parse(localStorage.getItem(DEVICE_KEY) || "null");
      if (d && typeof d.token === "string" && d.token.length >= 48 && d.token.length <= 256 && Number(d.expiresAt) > Date.now()) return d;
    } catch (e) {}
    return null;
  }
  function writeDeviceSession(token, expiresAt) {
    try { localStorage.setItem(DEVICE_KEY, JSON.stringify({ token: token, expiresAt: Number(expiresAt) })); } catch (e) {}
  }
  function clearDeviceSession() {
    try { localStorage.removeItem(DEVICE_KEY); } catch (e) {}
  }
  function clearAllSessions() { clearSession(); clearDeviceSession(); }

  // Credentials for a backend call: trusted device token when present, otherwise the Google ID token.
  function authFields() {
    var d = readDeviceSession();
    if (d) return { deviceToken: d.token };
    var s = readSession();
    if (s) return { idToken: s.cred };
    return null;
  }

  function deviceLabel() {
    var ua = navigator.userAgent || "";
    if (/iPhone/.test(ua)) return "iPhone";
    if (/iPad/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) return "iPad";
    if (/Android/.test(ua)) return "Android";
    if (/Macintosh|Mac OS X/.test(ua)) return "Mac";
    if (/Windows/.test(ua)) return "Windows";
    if (/CrOS/.test(ua)) return "Chromebook";
    if (/Linux/.test(ua)) return "Linux";
    return "Browser";
  }

  // Raw POST that does not depend on the stored session (used for session.issue right after Google sign-in).
  async function rawPost(body) {
    if (!apiConfiguredSafe()) return { ok: false, error: "api_not_configured" };
    try {
      var res = await fetch(String(CFG.API_URL || "").trim(), {
        method: "POST",
        headers: { "Content-Type": "text/plain;charset=utf-8" },
        body: JSON.stringify(body),
        redirect: "follow",
        credentials: "omit",
        cache: "no-store"
      });
      var data = await res.json();
      return data && typeof data === "object" ? data : { ok: false, error: "bad_response" };
    } catch (e) {
      return { ok: false, error: "network" };
    }
  }

  function apiConfiguredSafe() { return /^https:\/\/script\.google\.com\//.test(String(CFG.API_URL || "").trim()); }

  // Ask the backend for a long-lived trusted device token. Requires the fresh Google ID token.
  // If the backend does not support it yet, silently keep using the Google session.
  async function issueDeviceSession(idToken) {
    if (!load("remember", true)) { clearDeviceSession(); return; }
    var data = await rawPost({ idToken: idToken, action: "session.issue", deviceLabel: deviceLabel() });
    if (data && data.ok && typeof data.deviceToken === "string" && data.deviceToken.length >= 48 && Number(data.expiresAt) > Date.now()) {
      writeDeviceSession(data.deviceToken, data.expiresAt);
    }
  }

  var expiringSession = false;
  function expireSession() {
    if (expiringSession || $("#app").hidden) { clearAllSessions(); return; }
    expiringSession = true;
    clearAllSessions();
    resetLiveState();
    try { if (window.google && google.accounts && google.accounts.id) google.accounts.id.disableAutoSelect(); } catch (e) {}
    showGate("Session expired \u2014 please sign in again.", true);
    expiringSession = false;
  }

  function gateMessage(text, isError) {
    var m = $("#gate-msg");
    m.textContent = text || "";
    m.hidden = !text;
    m.classList.toggle("error", !!isError);
  }

  function showGate(message, isError) {
    $("#app").hidden = true;
    $("#gate").hidden = false;
    gateMessage(message || "", isError);
    renderGoogleButton();
  }
  function showApp() {
    $("#gate").hidden = true;
    $("#app").hidden = false;
    route();
    startLive();
  }

  async function onGoogleCredential(response) {
    var exp = await verifyCredential(response && response.credential);
    if (!exp) {
      clearSession();
      showGate("Access restricted to the owner's Google account.", true);
      return;
    }
    writeSession(response.credential, exp, load("remember", true));
    showApp();
    issueDeviceSession(response.credential);
  }

  var gsiReady = false;
  function renderGoogleButton() {
    var holder = $("#gsi-button");
    var fallback = $("#gsi-fallback");
    if (!CLIENT_ID) {
      holder.hidden = true;
      fallback.hidden = false;
      fallback.disabled = true;
      if ($("#gate-msg").hidden) gateMessage("Google Sign-In is not configured yet.");
      return;
    }
    if (!(window.google && google.accounts && google.accounts.id)) {
      holder.hidden = true;
      fallback.hidden = false;
      fallback.disabled = true;
      setTimeout(renderGoogleButton, 300);
      return;
    }
    fallback.hidden = true;
    holder.hidden = false;
    if (!gsiReady) {
      google.accounts.id.initialize({
        client_id: CLIENT_ID,
        callback: onGoogleCredential,
        auto_select: false,
        cancel_on_tap_outside: true,
        ux_mode: "popup"
      });
      gsiReady = true;
    }
    holder.innerHTML = "";
    var dark = document.documentElement.getAttribute("data-theme") === "dark";
    google.accounts.id.renderButton(holder, {
      type: "standard",
      theme: dark ? "filled_black" : "outline",
      size: "large",
      text: "signin_with",
      shape: "pill",
      logo_alignment: "left"
    });
  }

  function resetLiveState() {
    LIVE.started = false; LIVE.statusKnown = false; LIVE.teslaConnected = false; LIVE.nestConnected = false;
    LIVE.battery = null; LIVE.charging = false; LIVE.devices = [];
    HB.bills = []; HB.loaded = false; HB.error = ""; HB.editing = ""; HB.fetchedAt = null; HB.open = "";
    HS.list = []; HS.loaded = false; HS.error = ""; HS.open = "";
    HL.loan = null; HL.loaded = false; HL.error = ""; HL.open = false;
    camStopAll();
  }

  async function signOutAllDevices() {
    var auth = authFields();
    var res = auth ? await rawPost(Object.assign({ action: "session.revokeAll" }, auth)) : null;
    await signOut();
    if (res && res.ok && res.revoked) showGate("Signed out of all devices.");
    else if (res && res.error === "unknown_action") showGate("Signed out on this device. Sign out all devices needs the backend update.");
    else showGate("Signed out on this device. Could not reach the backend to sign out other devices.", true);
  }

  async function signOut() {
    clearAllSessions();
    resetLiveState();
    try { if (window.google && google.accounts && google.accounts.id) google.accounts.id.disableAutoSelect(); } catch (e) {}
    showGate("Signed out.");
  }

  /* ---------- Navigation ---------- */
  var ICONS = {
    home: '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 10.5 12 4l8 6.5V20a1 1 0 0 1-1 1h-5v-6H10v6H5a1 1 0 0 1-1-1z"/></svg>',
    cameras: '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="7" width="13" height="10" rx="2.5"/><path d="m16 10 5-2.5v9L16 14"/></svg>',
    climate: '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v10.2"/><circle cx="12" cy="16.5" r="3.5"/><path d="M12 7h2.5"/></svg>',
    billing: '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="6" width="18" height="13" rx="2.5"/><path d="M3 10h18"/><path d="M8 15h3"/></svg>',
    settings: '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M12 3.5v2.2M12 18.3v2.2M4.9 6.5l1.6 1.6M17.5 15.9l1.6 1.6M3.5 12h2.2M18.3 12h2.2M4.9 17.5l1.6-1.6M17.5 8.1l1.6-1.6"/></svg>',
    lock: '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4.5" y="10.5" width="15" height="10" rx="3"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/><circle cx="12" cy="15" r="1.3" fill="currentColor" stroke="none"/><path d="M12 16.2v1.8"/></svg>',
    garage: '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.5 10.5 12 4l8.5 6.5"/><path d="M5.5 9.5V20h13V9.5"/><rect x="8" y="12" width="8" height="8" rx="1"/><path d="M8 14.7h8M8 17.3h8"/></svg>',
    open: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 17 17 7"/><path d="M8.5 7H17v8.5"/></svg>',
    play: '<svg viewBox="0 0 24 24" width="15" height="15" fill="currentColor" aria-hidden="true"><path d="M8 6.5v11l9-5.5z"/></svg>',
    stop: '<svg viewBox="0 0 24 24" width="13" height="13" fill="currentColor" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="1.5"/></svg>',
    mute: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 10v4h3l4 3V7L7 10H4z"/><path d="m16 10 4 4M20 10l-4 4"/></svg>',
    unmute: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 10v4h3l4 3V7L7 10H4z"/><path d="M16 9.5a4 4 0 0 1 0 5"/><path d="M18.2 7.5a7 7 0 0 1 0 9"/></svg>',
    full: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 4H4v5M15 4h5v5M9 20H4v-5M20 15v5h-5"/></svg>'
  };

  var SECTIONS = [
    { id: "home", label: "Home" },
    { id: "cameras", label: "Cameras" },
    { id: "climate", label: "Climate" },
    { id: "billing", label: "Billing" },
    { id: "settings", label: "Settings" }
  ];
  var ALIASES = { overview: "home", security: "cameras", bills: "billing", doors: "home", lighting: "home", devices: "settings", energy: "billing", cybertruck: "home", expenses: "billing", maintenance: "home", assistant: "home" };

  function sectionById(id) { for (var i = 0; i < SECTIONS.length; i++) if (SECTIONS[i].id === id) return SECTIONS[i]; return null; }
  function currentSection() {
    var id = (location.hash || "").replace(/^#\/?/, "");
    if (ALIASES[id]) id = ALIASES[id];
    return sectionById(id) ? id : "home";
  }

  function navLink(s, cur) {
    return '<a href="#/' + s.id + '" data-id="' + s.id + '"' + (s.id === cur ? ' class="active" aria-current="page"' : "") + ">" + ICONS[s.id] + "<span>" + esc(s.label) + "</span></a>";
  }
  function renderNav() {
    var cur = currentSection();
    $("#nav").innerHTML = SECTIONS.map(function (s) { return navLink(s, cur); }).join("");
    $("#tabbar").innerHTML = SECTIONS.map(function (s) { return navLink(s, cur); }).join("");
    renderThemeControls();
  }

  function truckCard() {
    var connected = LIVE.teslaConnected;
    var has = connected && LIVE.battery !== null && !isNaN(Number(LIVE.battery));
    var n = has ? Math.max(0, Math.min(100, Math.round(Number(LIVE.battery)))) : 0;
    var tone = !has ? "empty" : n < 15 ? "low" : n < 30 ? "mid" : "ok";
    var charging = !!(connected && LIVE.charging);
    var fillH = has ? n : 0;
    var fillY = 100 - fillH;
    return '<section class="card truck-card" aria-label="Tesla Cybertruck">' +
      '<div class="truck-stage">' +
        '<div class="truck-img-wrap"><img class="truck-img" src="assets/cybertruck-gloss-black.webp" alt="Gloss-black Tesla Cybertruck" width="1020" height="352" decoding="async"></div>' +
        '<div class="energy' + (charging ? " charging" : "") + '" role="meter" aria-valuemin="0" aria-valuemax="100"' + (has ? ' aria-valuenow="' + n + '"' : "") + ' aria-label="Battery">' +
          '<div class="energy-readout">' + (has ? n + "%" : "\u2014") + "</div>" +
          '<div class="energy-scale">' +
            '<span class="energy-cap">100%</span>' +
            '<div class="energy-track tone-' + tone + '">' +
              '<svg viewBox="0 0 14 100" preserveAspectRatio="none" aria-hidden="true"><rect class="energy-fill" x="1.5" y="' + fillY + '" width="11" height="' + fillH + '" rx="5.5"/></svg>' +
              '<i class="tick t75"></i><i class="tick t50"></i><i class="tick t25"></i>' +
            "</div>" +
            '<span class="energy-cap">0%</span>' +
          "</div>" +
        "</div>" +
      "</div></section>";
  }

  var LAUNCH_ICONS = ICONS;
  function launchTile(href, icon, title, sub) {
    return '<a class="card launch-tile" href="' + href + '" aria-label="' + esc(title) + ". Opens the " + esc(sub) + ' app">' +
      '<span class="launch-top"><span class="launch-icon">' + LAUNCH_ICONS[icon] + '</span><span class="launch-open">' + LAUNCH_ICONS.open + "</span></span>" +
      '<span class="launch-text"><span class="launch-title">' + esc(title) + '</span><span class="launch-sub">' + esc(sub) + "</span></span></a>";
  }
  function launchTilesRow() {
    return '<div class="launch-row">' +
      launchTile("sifely://", "lock", "Front Door Lock", "Sifely") +
      launchTile("myliftmaster://", "garage", "Garage Door", "myQ") +
      "</div>";
  }

  /* ---------- Weather (Open-Meteo, city-level only) ---------- */
  var WX = { temp: null, code: null, isDay: null, aqi: null, loaded: false };
  var WX_LAT = "34.1064", WX_LON = "-117.3703";

  function skyLabel(code, isDay) {
    var n = Number(code);
    var night = isDay === 0;
    if (n === 0) return night ? "Clear" : "Sunny";
    if (n === 1) return night ? "Mostly Clear" : "Mostly Sunny";
    if (n === 2) return "Partly Cloudy";
    if (n === 3) return "Cloudy";
    if (n === 45 || n === 48) return "Fog";
    if (n >= 51 && n <= 57) return "Drizzle";
    if (n >= 61 && n <= 67) return "Rain";
    if (n >= 71 && n <= 77) return "Snow";
    if (n >= 80 && n <= 82) return "Showers";
    if (n >= 85 && n <= 86) return "Snow Showers";
    if (n >= 95) return "Thunderstorm";
    return "Clear";
  }
  function aqiLabel(v) {
    var n = Number(v);
    if (!isFinite(n)) return "";
    if (n <= 50) return "Good";
    if (n <= 100) return "Moderate";
    if (n <= 150) return "Unhealthy For Sensitive Groups";
    if (n <= 200) return "Unhealthy";
    if (n <= 300) return "Very Unhealthy";
    return "Hazardous";
  }
  async function loadWeather() {
    try {
      var weatherUrl = "https://api.open-meteo.com/v1/forecast?latitude=" + WX_LAT + "&longitude=" + WX_LON + "&current=temperature_2m,weather_code,is_day&temperature_unit=fahrenheit&timezone=America%2FLos_Angeles";
      var aqiUrl = "https://air-quality-api.open-meteo.com/v1/air-quality?latitude=" + WX_LAT + "&longitude=" + WX_LON + "&current=us_aqi";
      var pair = await Promise.all([
        fetch(weatherUrl, { cache: "no-store" }).then(function (r) { return r.json(); }),
        fetch(aqiUrl, { cache: "no-store" }).then(function (r) { return r.json(); })
      ]);
      var cur = pair[0] && pair[0].current ? pair[0].current : {};
      var air = pair[1] && pair[1].current ? pair[1].current : {};
      WX.temp = cur.temperature_2m == null ? null : Number(cur.temperature_2m);
      WX.code = cur.weather_code;
      WX.isDay = cur.is_day == null ? null : Number(cur.is_day);
      WX.aqi = air.us_aqi == null ? null : Number(air.us_aqi);
      WX.loaded = true;
    } catch (e) {
      WX.loaded = true;
    }
    if (currentSection() === "home") rerenderLive();
  }
  function weatherTiles() {
    var temp = WX.temp == null || isNaN(WX.temp) ? "\u2014" : Math.round(WX.temp) + "\u00b0";
    var sky = WX.code == null ? (WX.loaded ? "Unavailable" : "Updating") : skyLabel(WX.code, WX.isDay);
    var aqi = WX.aqi == null || isNaN(WX.aqi) ? "\u2014" : String(Math.round(WX.aqi));
    var aq = WX.aqi == null ? (WX.loaded ? "Unavailable" : "Updating") : aqiLabel(WX.aqi);
    return '<div class="vital-row">' +
      '<div class="vital-tile"><div class="vital-label">Rialto</div><div class="vital-value">' + esc(temp) + " \u00b7 " + esc(sky) + '</div><div class="vital-sub">Local Weather</div></div>' +
      '<div class="vital-tile"><div class="vital-label">Outdoor AQI</div><div class="vital-value">' + esc(aqi) + (aq && aqi !== "\u2014" ? " \u00b7 " + esc(aq) : "") + '</div><div class="vital-sub">Air Quality</div></div>' +
      "</div>";
  }

  /* ---------- Views ---------- */
  var VIEWS = {};

  function climateReadout(d) {
    var mode = d.mode || "";
    var big = "Off";
    if (mode && mode !== "OFF") {
      if (mode === "HEAT") big = fmtF(d.heatSetpointF);
      else if (mode === "COOL") big = fmtF(d.coolSetpointF);
      else big = fmtF(d.coolSetpointF != null ? d.coolSetpointF : d.heatSetpointF);
    }
    var indoor = d.ambientTempF == null ? "" : "Indoor " + fmtF(d.ambientTempF);
    return '<div class="climate-readout"><div><div class="climate-kicker">' + esc(deviceTitle(d) || "Hallway") + '</div><div class="climate-big">' + big + '</div>' +
      (indoor ? '<div class="climate-indoor">' + indoor + "</div>" : "") + "</div></div>";
  }

  function climateHomeCard() {
    var th = LIVE.nestConnected ? nestThermostats()[0] : null;
    if (!th) {
      if (LIVE.nestConnected) return "";
      if (!LIVE.statusKnown) return "";
      return '<section class="card climate-card"><div class="quiet-connect"><div><div class="climate-kicker">Hallway</div><div class="climate-big">Climate</div></div>' +
        (apiConfigured() ? '<button class="btn sm" type="button" data-connect="nest">Connect Nest</button>' : "") + "</div></section>";
    }
    return '<section class="card climate-card" aria-label="Hallway Climate">' + climateReadout(th) + thermostatCard(th, true) + "</section>";
  }

  VIEWS.home = function () {
    var cams = LIVE.nestConnected ? nestCameras() : [];
    var camHtml = cams.length ? camerasLiveBlock() : "";
    return '<div class="home-view">' + camHtml + launchTilesRow() +
      '<div class="home-vitals">' + climateHomeCard() +
      '<div class="home-side">' + weatherTiles() + truckCard() + "</div></div></div>";
  };

  VIEWS.cameras = function () {
    var cams = LIVE.nestConnected ? nestCameras() : [];
    var body;
    if (!LIVE.statusKnown) body = '<p class="empty">Checking Cameras\u2026</p>';
    else if (!LIVE.nestConnected) body = '<section class="card quiet-connect"><div class="climate-kicker">Cameras</div>' + (apiConfigured() ? '<button class="btn sm" type="button" data-connect="nest">Connect Nest</button>' : "") + "</section>";
    else if (!cams.length) body = '<p class="empty">No Cameras Reported.</p>';
    else body = camerasLiveBlock();
    return '<h1 class="page-title">Cameras</h1>' + body;
  };

  VIEWS.climate = function () {
    var th = LIVE.nestConnected ? nestThermostats() : [];
    var body;
    if (!LIVE.statusKnown) body = '<p class="empty">Checking Climate\u2026</p>';
    else if (!LIVE.nestConnected) body = '<section class="card quiet-connect"><div class="climate-kicker">Hallway</div>' + (apiConfigured() ? '<button class="btn sm" type="button" data-connect="nest">Connect Nest</button>' : "") + "</section>";
    else if (!th.length) body = '<p class="empty">No Thermostat Reported.</p>';
    else body = '<div class="climate-page">' + th.map(function (d) { return '<section class="card climate-card">' + climateReadout(d) + thermostatCard(d, true) + "</section>"; }).join("") + "</div>";
    return '<h1 class="page-title">Climate</h1>' + body;
  };

  /* ---------- Home utility bills (live from the private personal backend) ---------- */
  var HB = { openHistory: {}, bills: [], loaded: false, loading: false, error: "", fetchedAt: null, property: "", editing: "", saving: false, editError: "", open: "", filter: "all" };

  function hbEnsure() { if (!HB.loaded && !HB.loading && apiConfigured()) loadHomeBills(false); }

  async function loadHomeBills(manual) {
    if (!apiConfigured() || HB.loading) return;
    HB.loading = true;
    if (manual && currentSection() === "billing") rerenderLive();
    var r = await api("bills.list");
    HB.loading = false;
    if (r.ok && Array.isArray(r.bills)) {
      HB.bills = r.bills; HB.loaded = true; HB.error = ""; HB.fetchedAt = new Date();
      HB.property = String(r.property || "");
      if (manual) toast("Bills refreshed.");
    } else {
      HB.error = r.error || "network";
      if (manual) toast(hbErrorText(HB.error));
    }
    if (currentSection() === "billing") rerenderLive();
  }

  function hbErrorText(code) {
    if (code === "unknown_action") return "The backend has not been updated for bills yet.";
    if (code === "unknown_bill") return "That bill was not found.";
    if (code === "invalid_balance") return "Enter a valid balance.";
    if (code === "invalid_status") return "Choose a valid status.";
    return apiErrorText(code);
  }

  function hbSynced(v) {
    if (!v) return "";
    var d = new Date(v);
    if (isNaN(d.getTime())) return "";
    return d.toLocaleString("en-US", { timeZone: "America/Los_Angeles", month: "short", day: "numeric" });
  }

  function hbSafeUrl(u) { u = String(u || ""); return /^https:\/\/[a-z0-9.-]+(\/|$)/i.test(u) ? u : ""; }
  function hbStatusClass(st) { return st === "paid" ? " paid" : (st === "due" ? " due" : (st === "past_due" ? " overdue" : "")); }
  function isHoaBill(b) { return /hoa/i.test(String(b.category || "")) || /hoa/i.test(String(b.name || "")); }
  function isMetroBill(b) {
    return String(b.id || "").toLowerCase() === "metro" || String(b.category || "") === "Mobile" || /metro/i.test(String(b.name || ""));
  }
  function billGroup(b) {
    if (isMetroBill(b)) return "subscriptions";
    var g = String(b.group || "").toLowerCase();
    if (g === "home" || g === "car" || g === "other") return g;
    var text = (String(b.category || "") + " " + String(b.name || "")).toLowerCase();
    if (/\b(auto|car|vehicle|ev)\b/.test(text) || /insurance/.test(text) && /\b(auto|car|vehicle)\b/.test(text)) return "car";
    if (isHoaBill(b) || /electric|water|gas|internet|utility|spectrum|sce|socal/.test(text)) return "home";
    return "other";
  }
  function billDueAmount(b) {
    var n = Number(b.balanceDue);
    if (!isFinite(n) || n <= 0) return 0;
    if (b.status === "paid") return 0;
    return n;
  }
  function parseMoneyish(v) {
    if (typeof v === "number" && isFinite(v)) return v;
    var m = String(v || "").replace(/,/g, "").match(/-?\d+(?:\.\d+)?/);
    return m ? Number(m[0]) : null;
  }
  function billMonthlyAmount(b) {
    var monthly = parseMoneyish(b.monthlyAmount);
    if (monthly !== null) return monthly;
    var due = Number(b.balanceDue);
    if (isFinite(due) && due > 0) return due;
    var hist = Array.isArray(b.history) ? b.history : [];
    for (var i = hist.length - 1; i >= 0; i--) {
      var amt = hist[i] && parseMoneyish(hist[i].amount);
      if (amt !== null) return Math.abs(amt);
    }
    var last = parseMoneyish(b.lastPayment);
    if (last !== null) return Math.abs(last);
    var display = parseMoneyish(b.balanceDisplay);
    return display !== null ? Math.abs(display) : 0;
  }
  function billAmountLabel(b) {
    if (b.balanceDue !== null && b.balanceDue !== undefined && !isNaN(Number(b.balanceDue))) return money(b.balanceDue);
    var parsed = parseMoneyish(b.balanceDisplay);
    return parsed !== null ? money(parsed) : (b.balanceDisplay || "\u2014");
  }

  function hbEditForm(b) {
    var st = String(b.status || "");
    var opts = [["paid", "Paid"], ["due", "Due"], ["past_due", "Past Due"], ["portal_only", "Portal Linked"]];
    var ap = b.autoPay === true ? "on" : (b.autoPay === false ? "off" : "");
    return '<form class="hb-edit" data-form="utility-bill" data-id="' + esc(b.id) + '"><div class="form-grid">' +
      '<label class="field">Balance Due ($)<input name="balanceDue" type="number" min="0" step="0.01" inputmode="decimal" value="' + (b.balanceDue === null || b.balanceDue === undefined ? "" : esc(Number(b.balanceDue).toFixed(2))) + '"></label>' +
      '<label class="field">Status<select name="status">' + opts.map(function (o) { return '<option value="' + o[0] + '"' + (o[0] === st ? " selected" : "") + ">" + o[1] + "</option>"; }).join("") + "</select></label>" +
      '<label class="field">Due Date<input name="dueDate" maxlength="40" value="' + esc(b.dueDate || "") + '"></label>' +
      '<label class="field">Next Bill Date<input name="nextBillDate" maxlength="40" value="' + esc(b.nextBillDate || "") + '"></label>' +
      '<label class="field">AutoPay<select name="autoPay"><option value=""' + (ap === "" ? " selected" : "") + '>\u2014</option><option value="on"' + (ap === "on" ? " selected" : "") + '>On</option><option value="off"' + (ap === "off" ? " selected" : "") + ">Off</option></select></label>" +
      '<label class="field">Last Payment<input name="lastPayment" maxlength="80" value="' + esc(b.lastPayment || "") + '"></label>' +
      '</div><label class="field mt12">Note<textarea name="note" maxlength="200">' + esc(b.note || "") + "</textarea></label>" +
      (HB.editError ? '<p class="hb-error" role="alert">' + esc(HB.editError) + "</p>" : "") +
      '<div class="hb-actions mt12"><button class="btn sm" type="submit"' + (HB.saving ? " disabled" : "") + ">" + (HB.saving ? "Saving\u2026" : "Save") + '</button>' +
      '<button class="btn secondary sm" type="button" data-hb-cancel>Cancel</button></div></form>';
  }

  function hbHistory(b) {
    var h = Array.isArray(b.history) ? b.history.filter(function (e) { return e && typeof e === "object"; }) : [];
    if (!h.length) return "";
    return '<div class="hb-breakdown"><div class="hb-bd-title">Payment History</div><ul class="hb-history-list">' + h.map(function (e) {
      var amt = typeof e.amount === "number" ? money(e.amount) : String(e.amount || "");
      return '<li><span class="hb-h-date">' + esc(e.date || "") + '</span><span class="hb-h-label">' + esc(e.label || "") + '</span><span class="hb-h-amt">' + esc(amt) + "</span></li>";
    }).join("") + "</ul></div>";
  }

  function hbBreakdown(b) {
    var rows = Array.isArray(b.breakdown) ? b.breakdown.filter(function (e) { return e && typeof e === "object"; }) : [];
    if (!rows.length) return "";
    return '<div class="hb-breakdown">' +
      (b.breakdownTitle ? '<div class="hb-bd-title">' + esc(b.breakdownTitle) + "</div>" : "") +
      '<ul class="hb-bd-list">' + rows.map(function (e) {
        var amt = typeof e.amount === "number" ? money(e.amount) : String(e.amount || "");
        return '<li><span class="hb-bd-label">' + esc(e.label || "") + '</span><span class="hb-bd-right">' +
          (amt ? '<span class="hb-bd-amt">' + esc(amt) + "</span>" : "") +
          (e.sublabel ? '<span class="hb-bd-sub">' + esc(e.sublabel) + "</span>" : "") + "</span></li>";
      }).join("") + "</ul></div>";
  }

  function hbRow(b) {
    var url = hbSafeUrl(b.portalUrl);
    var open = HB.open === b.id || HB.editing === b.id;
    var synced = hbSynced(b.syncedAt);
    var meta = [];
    if (b.dueDate) meta.push(["Due Date", b.dueDate]);
    if (b.nextBillDate) meta.push(["Next Bill", b.nextBillDate]);
    if (b.autoPay === true || b.autoPay === false) meta.push(["AutoPay", b.autoPay ? "On" : "Off"]);
    if (b.lastPayment) meta.push(["Last Payment", b.lastPayment]);
    if (b.accountLast4) meta.push(["Account", "\u2022\u2022" + b.accountLast4]);
    return '<article class="bill-row' + (open ? " open" : "") + '">' +
      '<button class="bill-toggle" type="button" data-hb-toggle="' + esc(b.id) + '" aria-expanded="' + (open ? "true" : "false") + '">' +
      '<span><div class="bill-name">' + esc(b.name || "Utility") + '</div><div class="bill-updated">' + (synced ? "Updated " + esc(synced) : esc(b.category || "")) + "</div></span>" +
      '<span class="bill-amt">' + esc(billAmountLabel(b)) + "</span>" +
      '<span class="badge' + hbStatusClass(b.status) + '">' + esc(b.statusLabel || "") + "</span></button>" +
      (open ? '<div class="bill-body">' +
        (meta.length ? '<dl class="hb-meta">' + meta.map(function (m) { return "<div><dt>" + esc(m[0]) + "</dt><dd>" + esc(m[1]) + "</dd></div>"; }).join("") + "</dl>" : "") +
        (b.note ? '<p class="hb-note">' + esc(b.note) + "</p>" : "") +
        hbBreakdown(b) + hbHistory(b) +
        '<div class="hb-actions">' +
        (url ? '<a class="btn sm hb-portal" href="' + esc(url) + '" target="_blank" rel="noopener">Open Portal</a>' : "") +
        '<button class="btn secondary sm" type="button" data-hb-edit="' + esc(b.id) + '">Update</button></div>' +
        (HB.editing === b.id ? hbEditForm(b) : "") +
        "</div>" : "") +
      "</article>";
  }

  async function hbSave(form, v) {
    var id = form.getAttribute("data-id");
    var bal = v.balanceDue === "" || v.balanceDue === undefined ? null : Number(v.balanceDue);
    if (bal !== null && (!isFinite(bal) || bal < 0)) { HB.editError = "Enter a valid balance."; route(); return; }
    HB.saving = true; HB.editError = "";
    var btn = form.querySelector('button[type="submit"]'); if (btn) { btn.disabled = true; btn.textContent = "Saving\u2026"; }
    var r = await api("bills.update", {
      id: id, balanceDue: bal, dueDate: v.dueDate || "", nextBillDate: v.nextBillDate || "",
      autoPay: v.autoPay === "on" ? true : (v.autoPay === "off" ? false : null),
      lastPayment: v.lastPayment || "", note: v.note || "", status: v.status || ""
    });
    HB.saving = false;
    if (r.ok && Array.isArray(r.bills)) {
      HB.bills = r.bills; HB.loaded = true; HB.fetchedAt = new Date(); HB.editing = ""; HB.editError = "";
      toast("Bill updated.");
    } else {
      HB.editError = hbErrorText(r.error || "network");
    }
    route();
  }

  /* ---------- Subscriptions ---------- */
  var HS = { list: [], loaded: false, loading: false, error: "", open: "" };

  async function loadSubs() {
    if (!apiConfigured() || HS.loading) return;
    HS.loading = true;
    var r = await api("subs.list");
    HS.loading = false;
    if (r.ok && Array.isArray(r.subscriptions)) { HS.list = r.subscriptions; HS.loaded = true; HS.error = ""; }
    else HS.error = r.error || "network";
    if (currentSection() === "billing") rerenderLive();
  }

  function subsMoney(n) { return money(n); }
  function activeSubs() { return (HS.list || []).filter(function (x) { return x.status !== "cancelled"; }); }
  function subscriptionBills() { return (HB.bills || []).filter(function (b) { return billGroup(b) === "subscriptions"; }); }
  function streamingSubsTotal() {
    return activeSubs().filter(function (x) { return x.monthlyAmount !== null && x.monthlyAmount !== undefined && !isNaN(Number(x.monthlyAmount)); })
      .reduce(function (a, x) { return a + Number(x.monthlyAmount); }, 0);
  }
  function subsTotal() {
    return streamingSubsTotal() + subscriptionBills().reduce(function (a, b) { return a + billMonthlyAmount(b); }, 0);
  }

  function subRow(x) {
    var url = hbSafeUrl(x.manageUrl);
    var known = x.monthlyAmount !== null && x.monthlyAmount !== undefined && !isNaN(Number(x.monthlyAmount));
    var initial = { netflix: "N", disney: "D+", youtube: "\u25B6", magictv: "M", amazon: "A", prime: "A" }[x.id] || String(x.name || "?").charAt(0);
    var open = HS.open === x.id;
    var cancelled = x.status === "cancelled";
    var details = [];
    if (x.plan) details.push(["Plan", x.plan]);
    if (x.cycle) details.push(["Billing Cycle", x.cycle]);
    details.push(["Last Charge", x.lastCharge || "\u2014"]);
    details.push(["Next Charge", cancelled ? "None" : (x.nextCharge || "\u2014")]);
    if (cancelled) details.push(["Status", "Cancelled"]);
    if (x.cardLast4) details.push(["Card", "\u2022\u2022" + x.cardLast4]);
    if (x.note) details.push(["Note", x.note]);
    return '<div class="sub-item' + (open ? " open" : "") + (cancelled ? " cancelled" : "") + '">' +
      '<button class="sub-row" type="button" data-sub-toggle="' + esc(x.id) + '" aria-expanded="' + (open ? "true" : "false") + '">' +
      '<span class="sub-ico sub-' + esc(x.id) + '" aria-hidden="true">' + initial + "</span>" +
      '<span class="sub-main"><span class="sub-name">' + esc(x.name || "") + (cancelled ? ' <span class="sub-badge-cancelled">Cancelled</span>' : "") + '</span><span class="sub-next">' + (cancelled ? esc(x.note || "Cancelled") : "Next Charge: " + esc(x.nextCharge || "\u2014")) + "</span></span>" +
      '<span class="sub-amt' + (known ? "" : " unknown") + '">' + esc(known ? subsMoney(x.monthlyAmount) : (x.amountDisplay || "\u2014")) + (known ? "<small>/mo</small>" : "") + "</span>" +
      '<span class="sub-chev" aria-hidden="true"></span></button>' +
      (open ? '<div class="sub-details"><dl class="hb-meta">' + details.map(function (d) { return "<div><dt>" + esc(d[0]) + "</dt><dd>" + esc(d[1]) + "</dd></div>"; }).join("") + "</dl>" +
        (url ? '<a class="btn sm sub-manage" href="' + esc(url) + '" target="_blank" rel="noopener">Manage ' + esc(x.name || "") + "</a>" : "") + "</div>" : "") +
      "</div>";
  }

  function subsSection() {
    var list = HS.list || [];
    var metro = subscriptionBills();
    var active = list.filter(function (x) { return x.status !== "cancelled"; });
    var cancelled = list.filter(function (x) { return x.status === "cancelled"; });
    var body;
    if (!list.length && !metro.length) {
      var msg = HS.error === "unknown_action" ? "The backend has not been updated for subscriptions yet."
        : HS.error ? apiErrorText(HS.error)
        : (HS.loading || !HS.loaded) ? "Loading Subscriptions\u2026" : "No Subscriptions Returned.";
      body = '<p class="empty">' + esc(msg) + "</p>";
    } else {
      body = '<div class="sub-total-line"><span>Active Monthly Total</span><strong>' + subsMoney(subsTotal()) + "</strong></div>" +
        (active.length ? '<div class="sub-list">' + active.map(subRow).join("") + "</div>" : "") +
        (metro.length ? '<div class="bill-stack mt">' + metro.map(hbRow).join("") + "</div>" : "") +
        (cancelled.length ? '<div class="sub-list cancelled-list">' + cancelled.map(subRow).join("") + "</div>" : "");
    }
    return '<div class="section-label">Subscriptions</div>' + body;
  }

  /* ---------- Home loan ---------- */
  var HL = { loan: null, loaded: false, loading: false, error: "", open: false };

  async function loadLoan() {
    if (!apiConfigured() || HL.loading) return;
    HL.loading = true;
    var r = await api("loan.get");
    HL.loading = false;
    if (r.ok && r.loan && typeof r.loan === "object") { HL.loan = r.loan; HL.loaded = true; HL.error = ""; }
    else HL.error = r.error || "network";
    if (currentSection() === "billing") rerenderLive();
  }

  function lm(n) { return moneyOrDash(n); }

  function loanBar(pct) {
    var w = Math.max(0, Math.min(100, Number(pct) || 0));
    return '<div class="loan-progress" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="' + w.toFixed(1) + '" aria-label="Principal Paid"><svg viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true"><rect x="0" y="0" width="' + w.toFixed(2) + '" height="8" rx="4" fill="#34c759"/></svg></div>';
  }
  function loanSplit(parts, sum) {
    var x = 0;
    var rects = parts.map(function (p) {
      var w = (p[1] / sum) * 100;
      var r = '<rect x="' + x.toFixed(2) + '" y="0" width="' + w.toFixed(2) + '" height="10" fill="' + (p[2] === "p" ? "#4f9d69" : p[2] === "i" ? "#8bc34a" : "#5ac8e0") + '"/>';
      x += w;
      return r;
    }).join("");
    return '<div class="loan-split" aria-hidden="true"><svg viewBox="0 0 100 10" preserveAspectRatio="none">' + rects + "</svg></div>";
  }

  function loanSection() {
    var m = HL.loan;
    if (!m) {
      var msg = HL.error === "unknown_action" ? "The backend has not been updated for the home loan yet."
        : HL.error ? apiErrorText(HL.error)
        : (HL.loading || !HL.loaded) ? "Loading Home Loan\u2026" : "No Home Loan Returned.";
      return '<section class="card wallet-card loan-card"><div class="wallet-kicker">Home Loan</div><p class="empty">' + esc(msg) + "</p></section>";
    }
    var orig = Number(m.originalLoan) || 0, bal = Number(m.principalBalance) || 0;
    var paidPct = orig > 0 ? Math.max(0, Math.min(100, (orig - bal) / orig * 100)) : 0;
    var bd = m.breakdown || {};
    var parts = [["Principal", Number(bd.principal) || 0, "p"], ["Interest", Number(bd.interest) || 0, "i"], ["Escrow", Number(bd.escrow) || 0, "e"]];
    var sum = parts.reduce(function (a, x) { return a + x[1]; }, 0) || 1;
    var url = hbSafeUrl(m.manageUrl);
    var details = "";
    if (HL.open) {
      var rows = [
        ["Interest Rate", m.interestRate], ["Loan Term", m.loanTerm], ["Loan Type", m.loanType],
        ["Loan Start Date", m.startDate], ["Original Loan Amount", lm(m.originalLoan)],
        ["Original Payoff Date", m.originalPayoff], ["Estimated New Payoff Date", m.estimatedPayoff],
        ["Extra Payments And Savings", lm(m.extraPaymentsSavings)], ["Estimated Months Reduced", m.monthsReduced],
        ["Escrow Balance", lm(m.escrowBalance)], ["AutoPay", m.autoPayLabel], ["Next AutoPay Draft", m.nextDraft],
        ["Late Fee", m.lateFeeNote], ["Customer Service", m.customerService]
      ].filter(function (x) { return x[1]; });
      var y = m.ytd || {};
      var act = Array.isArray(m.activity) ? m.activity : [];
      details = '<div class="loan-details"><dl class="hb-meta loan-meta">' + rows.map(function (x) { return "<div><dt>" + esc(x[0]) + "</dt><dd>" + esc(x[1]) + "</dd></div>"; }).join("") + "</dl>" +
        '<div class="hb-breakdown"><div class="hb-bd-title">' + esc(y.year || "") + ' Year-To-Date Paid</div><ul class="hb-bd-list">' +
        [["Principal", y.principal], ["Interest", y.interest], ["Escrow", y.escrow], ["Total", y.total]].map(function (x) { return '<li><span class="hb-bd-label">' + x[0] + '</span><span class="hb-bd-right"><span class="hb-bd-amt">' + lm(x[1]) + "</span></span></li>"; }).join("") + "</ul></div>" +
        (act.length ? '<div class="hb-breakdown"><div class="hb-bd-title">Recent Activity</div><ul class="hb-bd-list">' + act.map(function (a) {
          return '<li><span class="hb-bd-label">' + esc(a.label || "") + '<span class="loan-act-date">' + esc(a.date || "") + (a.detail ? " \u00b7 " + esc(a.detail) : "") + '</span></span><span class="hb-bd-right"><span class="hb-bd-amt">' + lm(a.amount) + "</span></span></li>";
        }).join("") + "</ul></div>" : "") +
        '<div class="loan-actions">' + (url ? '<a class="btn sm" href="' + esc(url) + '" target="_blank" rel="noopener">Manage At ' + esc(m.lender || "Lender") + "</a>" : "") +
        (m.customerService ? '<a class="btn secondary sm" href="tel:' + esc(String(m.customerService).replace(/[^0-9+]/g, "")) + '">Call Lender</a>' : "") + "</div></div>";
    }
    var expanded = HL.open ? (
      loanBar(paidPct) +
      '<div class="loan-progress-labels"><span>' + paidPct.toFixed(1) + '% Paid</span><span>Original ' + lm(m.originalLoan) + "</span></div>" +
      loanSplit(parts, sum) +
      '<div class="loan-legend">' + parts.map(function (x) { return '<span><i class="loan-dot loan-' + x[2] + '"></i>' + x[0] + " <b>" + lm(x[1]) + "</b></span>"; }).join("") + "</div>"
    ) : "";
    return '<section class="card wallet-card loan-card" aria-label="Home Loan">' +
      '<button class="loan-toggle" type="button" data-loan-toggle aria-expanded="' + (HL.open ? "true" : "false") + '">' +
      '<div class="loan-head"><div><div class="wallet-kicker">Home Loan</div><div class="muted small">' + esc(m.lender || "") + (m.product ? " \u00b7 " + esc(m.product) : "") + "</div></div>" +
      '<span class="loan-head-right">' + (m.autoPay ? '<span class="badge paid">AutoPay On</span>' : "") + '<span class="sub-chev' + (HL.open ? " up" : "") + '" aria-hidden="true"></span></span></div>' +
      '<div class="loan-balance-row"><div><div class="wallet-value">' + lm(m.principalBalance) + '</div><div class="wallet-sub">Principal Balance</div></div>' +
      '<div class="loan-countdown"><div class="loan-cd-val">' + lm(m.nextPaymentAmount) + '</div><div class="muted small">Next Payment \u00b7 ' + esc(m.nextPaymentDue || "\u2014") + "</div></div></div>" +
      expanded +
      "</button>" + details + "</section>";
  }

  function billsInGroup(group) {
    return (HB.bills || []).filter(function (b) { return billGroup(b) === group; });
  }
  function groupDue(list) { return list.reduce(function (a, b) { return a + billDueAmount(b); }, 0); }
  function groupMonthly(list) { return list.reduce(function (a, b) { return a + billMonthlyAmount(b); }, 0); }

  function billSection(title, list) {
    if (!list.length) return '<div class="section-label">' + esc(title) + '</div><p class="empty">No Bills In This Category.</p>';
    return '<div class="section-label">' + esc(title) + '</div><div class="bill-stack">' + list.map(hbRow).join("") + "</div>";
  }

  VIEWS.billing = function () {
    var filter = HB.filter || "all";
    var home = billsInGroup("home");
    var car = billsInGroup("car");
    var other = billsInGroup("other");
    var metro = subscriptionBills();
    var scoped = filter === "home" ? home : filter === "car" ? car : filter === "other" ? other : filter === "subscriptions" ? metro : (HB.bills || []);
    var loanMonthly = Number(HL.loan && HL.loan.nextPaymentAmount) || 0;
    var dueNow = groupDue(scoped);
    var monthly = 0;
    if (filter === "subscriptions") monthly = subsTotal();
    else if (filter === "home") monthly = groupMonthly(home) + loanMonthly;
    else if (filter === "car") monthly = groupMonthly(car);
    else if (filter === "other") monthly = groupMonthly(other);
    else monthly = groupMonthly((HB.bills || []).filter(function (b) { return billGroup(b) !== "subscriptions"; })) + loanMonthly + subsTotal();
    var filters = [["all", "All"], ["home", "Home Expenses"], ["car", "Car Expenses"], ["subscriptions", "Subscriptions"], ["other", "Other Expenses"]];
    var bar = '<div class="bill-filters" role="tablist" aria-label="Billing Categories">' + filters.map(function (f) {
      return '<button class="bill-filter' + (filter === f[0] ? " active" : "") + '" type="button" role="tab" aria-selected="' + (filter === f[0] ? "true" : "false") + '" data-bill-filter="' + f[0] + '">' + f[1] + "</button>";
    }).join("") + "</div>";
    var summary = '<div class="bill-summary">' +
      '<section class="card wallet-card"><div class="wallet-kicker">Due Now</div><div class="wallet-value">' + money(dueNow) + "</div></section>" +
      '<section class="card wallet-card"><div class="wallet-kicker">Monthly Total</div><div class="wallet-value">' + money(monthly) + "</div></section>" +
      "</div>";
    var body = "";
    if (!HB.bills.length && filter !== "subscriptions") {
      var msg = !apiConfigured() ? "The live backend is not deployed yet."
        : HB.error ? hbErrorText(HB.error)
        : (HB.loading || !HB.loaded) ? "Loading Bills\u2026" : "";
      if (msg && filter === "all") body += '<p class="empty">' + esc(msg) + "</p>";
    }
    if (filter === "all" || filter === "home") {
      body += '<div class="section-label">Home Expenses</div>' + loanSection() +
        (home.length ? '<div class="bill-stack mt">' + home.map(hbRow).join("") + "</div>" : "");
    }
    if (filter === "all" || filter === "car") body += billSection("Car Expenses", car);
    if (filter === "all" || filter === "subscriptions") body += subsSection();
    if (filter === "other" || (filter === "all" && other.length)) body += billSection("Other Expenses", other);
    return '<h1 class="page-title">Billing</h1>' + bar + summary + body;
  };

  function deviceKindLabel(d) {
    if (d.kind === "thermostat") return "Thermostat";
    if (d.type === "DOORBELL") return "Doorbell";
    if (d.type === "DISPLAY") return "Display";
    return "Camera";
  }

  VIEWS.settings = function () {
    var devices = [];
    (LIVE.devices || []).forEach(function (d) {
      devices.push({ name: deviceTitle(d), kind: deviceKindLabel(d), on: d.online !== false });
    });
    if (LIVE.teslaConnected) devices.push({ name: "Cybertruck", kind: "Vehicle", on: true });
    var deviceHtml = devices.length ? '<div class="list">' + devices.map(function (d) {
      return '<div class="row"><span class="device-ico">' + (d.kind === "Vehicle" ? ICONS.home : d.kind === "Thermostat" ? ICONS.climate : ICONS.cameras) + '</span><span class="grow">' + esc(d.name) + '<div class="muted small">' + esc(d.kind) + '</div></span><span class="right"><span class="status-dot' + (d.on ? " on" : "") + '"></span></span></div>';
    }).join("") + "</div>" : '<p class="empty">' + (LIVE.statusKnown ? "No Devices Reported." : "Checking Devices\u2026") + "</p>";

    function integ(name, connected, extra) {
      return '<div class="integ-row"><span class="status-dot' + (connected ? " on" : "") + '"></span><span class="grow">' + esc(name) + '</span><span class="right muted small">' + (connected ? "Connected" : "Not Linked") + (extra || "") + "</span></div>";
    }
    var nestExtra = "";
    if (apiConfigured() && LIVE.statusKnown) {
      nestExtra = LIVE.nestConnected
        ? ' <button class="btn secondary sm" type="button" data-disconnect="nest">Disconnect</button>'
        : ' <button class="btn sm" type="button" data-connect="nest">Connect</button>';
    }
    var teslaExtra = "";
    if (apiConfigured() && LIVE.statusKnown) {
      teslaExtra = LIVE.teslaConnected
        ? ' <button class="btn secondary sm" type="button" data-disconnect="tesla">Disconnect</button>'
        : ' <button class="btn sm" type="button" data-connect="tesla">Connect</button>';
    }

    return '<h1 class="page-title">Settings</h1><div class="settings-grid">' +
      '<section class="card"><h2>Connected Devices</h2>' + deviceHtml + "</section>" +
      '<section class="card"><h2>Integrations</h2>' +
      integ("Google Nest", LIVE.nestConnected, nestExtra) +
      integ("Tesla", LIVE.teslaConnected, teslaExtra) +
      integ("Sifely", true) +
      integ("myQ", true) +
      integ("Ring", false) +
      integ("LG ThinQ", false) +
      integ("Samsung SmartThings", false) +
      integ("Google Home Hubs", false) +
      "</section>" +
      '<section class="card"><h2>Theme</h2><div id="theme-seg-settings" class="theme-seg" role="group" aria-label="Theme"></div>' +
      '<label class="check mt12"><input type="checkbox" id="remember"' + (load("remember", true) ? " checked" : "") + "> Keep Me Signed In</label></section>" +
      '<section class="card"><h2>Account</h2><div class="account-actions"><button class="btn danger auto" type="button" id="signout">Sign Out</button><button class="btn secondary auto" type="button" id="signout-all">Sign Out All Devices</button></div><p class="fine">Sign Out ends this device only. Sign Out All Devices ends every trusted device.</p></section>' +
      "</div>";
  };

  function route() {
    if ($("#app").hidden) return;
    applyTheme();
    var id = currentSection();
    renderNav();
    $("#view").innerHTML = VIEWS[id]();
    document.title = id === "home" ? "Home" : sectionById(id).label + " \u00b7 Home";
    window.scrollTo(0, 0);
    camSyncAfterRender();
    if (id === "billing") { hbEnsure(); if (!HS.loaded && !HS.loading) loadSubs(); if (!HL.loaded && !HL.loading) loadLoan(); }
    if (id === "settings") renderThemeControls();
  }

  function fd(form) { var o = {}; new FormData(form).forEach(function (v, k) { if (typeof v === "string") o[k] = v.trim(); }); return o; }

  document.addEventListener("submit", async function (ev) {
    var form = ev.target.closest("form[data-form]");
    if (!form) return;
    ev.preventDefault();
    if (form.getAttribute("data-form") === "utility-bill") await hbSave(form, fd(form));
  });

  document.addEventListener("change", function (ev) {
    var t = ev.target;
    if (t.id === "remember") { save("remember", t.checked); if (!t.checked) { try { localStorage.removeItem(SESSION_KEY); } catch (e) {} clearDeviceSession(); } }
  });

  document.addEventListener("click", function (ev) {
    var t = ev.target.closest("button, a, [data-go]");
    if (!t) return;
    if (t.hasAttribute("data-theme-set")) { save("theme", t.getAttribute("data-theme-set")); applyTheme(); return; }
    if (t.id === "signout") { signOut(); return; }
    if (t.id === "signout-all") { signOutAllDevices(); return; }
    if (t.hasAttribute("data-connect")) { startConnect(t.getAttribute("data-connect")); return; }
    if (t.hasAttribute("data-bill-filter")) { HB.filter = t.getAttribute("data-bill-filter") || "all"; rerenderLive(); return; }
    if (t.hasAttribute("data-loan-toggle")) { HL.open = !HL.open; rerenderLive(); return; }
    if (t.hasAttribute("data-sub-toggle")) { var sid = t.getAttribute("data-sub-toggle"); HS.open = HS.open === sid ? "" : sid; rerenderLive(); return; }
    if (t.hasAttribute("data-hb-toggle")) { var bid = t.getAttribute("data-hb-toggle"); HB.open = HB.open === bid ? "" : bid; if (HB.editing && HB.editing !== HB.open) HB.editing = ""; rerenderLive(); return; }
    if (t.hasAttribute("data-hb-edit")) { HB.editing = t.getAttribute("data-hb-edit"); HB.open = HB.editing; HB.editError = ""; route(); var f = $('[data-form="utility-bill"] input[name="balanceDue"]'); if (f) f.focus(); return; }
    if (t.hasAttribute("data-hb-cancel")) { HB.editing = ""; HB.editError = ""; route(); return; }
    if (t.hasAttribute("data-disconnect")) { disconnect(t.getAttribute("data-disconnect")); return; }
    if (t.hasAttribute("data-nest-step")) { nestStep(t.getAttribute("data-id"), t.getAttribute("data-nest-step"), Number(t.getAttribute("data-dir"))); return; }
    if (t.hasAttribute("data-nest-mode")) { nestMode(t.getAttribute("data-id"), t.getAttribute("data-nest-mode")); return; }
    if (t.hasAttribute("data-cam-toggle")) { camToggle(t.getAttribute("data-cam-toggle")); return; }
    if (t.hasAttribute("data-cam-mute")) { camMute(t.getAttribute("data-cam-mute")); return; }
    if (t.hasAttribute("data-cam-full")) { camFull(t.getAttribute("data-cam-full")); return; }
    if (t.hasAttribute("data-cam-tap")) { camTap(t.getAttribute("data-cam-tap")); return; }
  });

  window.addEventListener("hashchange", route);

  /* ---------- Live integrations (Tesla battery + Google Nest via personal backend) ---------- */
  var API_URL = String(CFG.API_URL || "").trim();
  var TESLA_CLIENT_ID = String(CFG.TESLA_CLIENT_ID || "").trim();
  var NEST_PROJECT_ID = String(CFG.NEST_PROJECT_ID || "").trim();
  var SITE_ORIGIN = "https://home.enriqueesparza.com";
  var PENDING_KEY = "homeapp_pending_oauth";

  var LIVE = {
    started: false, loading: false, apiError: "",
    statusKnown: false, teslaConnected: false, nestConnected: false,
    battery: null, charging: false, asleep: false, batteryAt: null, batteryError: "",
    nestLoaded: false, nestError: "", devices: [], busy: false
  };

  function apiConfigured() { return /^https:\/\/script\.google\.com\//.test(API_URL); }

  async function api(action, extra) {
    if (!apiConfigured()) return { ok: false, error: "api_not_configured" };
    var auth = authFields();
    if (!auth) return { ok: false, error: "signed_out" };
    var body = Object.assign({}, extra || {}, auth, { action: action });
    try {
      var res = await fetch(API_URL, {
        method: "POST",
        headers: { "Content-Type": "text/plain;charset=utf-8" },
        body: JSON.stringify(body),
        redirect: "follow",
        credentials: "omit",
        cache: "no-store"
      });
      var data = await res.json();
      if (!data || typeof data !== "object") return { ok: false, error: "bad_response" };
      if (data.ok === false && data.error === "unauthorized") expireSession();
      return data;
    } catch (e) {
      return { ok: false, error: "network" };
    }
  }

  function apiErrorText(code) {
    return {
      api_not_configured: "The live backend is not deployed yet.",
      signed_out: "Please sign in again.",
      unauthorized: "The backend rejected this sign-in. Please sign in again.",
      network: "Could not reach the live backend.",
      tesla_reauth_required: "Tesla needs to be reconnected.",
      nest_reauth_required: "Google Nest needs to be reconnected.",
      tesla_exchange_failed: "Tesla authorization could not be completed. Please try Connect Tesla again.",
      nest_exchange_failed: "Google Nest authorization could not be completed. Please try Connect Google Nest again.",
      tesla_no_refresh_token: "Tesla did not grant offline access. Please try Connect Tesla again.",
      nest_no_refresh_token: "Google did not grant offline access. Please try Connect Google Nest again.",
      state_mismatch: "The connection could not be verified. Please start again.",
      cancelled: "Connection cancelled.",
      provider_error: "The provider returned an error. Please try again.",
      missing_code: "No authorization code was returned. Please try again.",
      nest_command_failed: "Nest did not accept that change."
    }[code] || "Something went wrong. Please try again.";
  }

  function rerenderLive() {
    if ($("#app").hidden) return;
    if (DIAL_DRAG) return;
    var a = document.activeElement;
    if (a && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName) && $("#view").contains(a)) return;
    if (HB.editing && $("#view").querySelector('[data-form="utility-bill"]')) return;
    var y = window.scrollY;
    var id = currentSection();
    renderNav();
    $("#view").innerHTML = VIEWS[id]();
    window.scrollTo(0, y);
    camSyncAfterRender();
    if (id === "settings") renderThemeControls();
  }

  async function refreshLive() {
    if (!apiConfigured() || LIVE.loading) return;
    LIVE.loading = true;
    var st = await api("status");
    if (!st.ok) {
      LIVE.apiError = st.error || "network";
      LIVE.loading = false; rerenderLive(); return;
    }
    LIVE.apiError = "";
    LIVE.statusKnown = true;
    LIVE.teslaConnected = !!st.teslaConnected;
    LIVE.nestConnected = !!st.nestConnected;
    var jobs = [];
    if (LIVE.teslaConnected) jobs.push(loadBattery(false));
    else { LIVE.battery = null; LIVE.charging = false; LIVE.batteryAt = null; }
    if (LIVE.nestConnected) jobs.push(loadNest());
    else { LIVE.devices = []; LIVE.nestLoaded = false; }
    await Promise.all(jobs);
    LIVE.loading = false;
    rerenderLive();
  }

  async function loadBattery(wake) {
    var r = await api("teslaBattery", wake ? { wake: true } : {});
    if (r.ok && r.connected === false) { LIVE.teslaConnected = false; LIVE.battery = null; LIVE.charging = false; return; }
    if (r.ok) {
      LIVE.teslaConnected = true;
      LIVE.battery = (r.battery_level === null || r.battery_level === undefined) ? null : Number(r.battery_level);
      LIVE.charging = r.charging_state === "Charging";
      LIVE.asleep = !!r.asleep;
      LIVE.batteryAt = r.updated_at || null;
      LIVE.batteryError = "";
    } else {
      LIVE.batteryError = r.error || "network";
      if (r.battery_level !== undefined && r.battery_level !== null) LIVE.battery = Number(r.battery_level);
      if (r.charging_state) LIVE.charging = r.charging_state === "Charging";
    }
  }

  async function loadNest() {
    var r = await api("nestDevices");
    if (r.ok && r.connected === false) { LIVE.nestConnected = false; LIVE.devices = []; return; }
    if (r.ok) {
      LIVE.nestConnected = true;
      LIVE.devices = Array.isArray(r.devices) ? r.devices : [];
      LIVE.nestLoaded = true;
      LIVE.nestError = "";
    } else {
      LIVE.nestError = r.error || "network";
    }
  }

  function randomState() {
    var a = new Uint8Array(24);
    crypto.getRandomValues(a);
    return Array.prototype.map.call(a, function (b) { return b.toString(16).padStart(2, "0"); }).join("");
  }
  function startConnect(provider) {
    if (!apiConfigured()) { toast(apiErrorText("api_not_configured")); return; }
    var state = randomState();
    try { sessionStorage.setItem("homeapp_oauth_state_" + provider, state); } catch (e) {}
    var url;
    if (provider === "tesla") {
      url = "https://auth.tesla.com/oauth2/v3/authorize?" + new URLSearchParams({
        response_type: "code",
        client_id: TESLA_CLIENT_ID,
        redirect_uri: SITE_ORIGIN + "/oauth/tesla/callback",
        scope: "openid offline_access vehicle_device_data",
        state: state
      }).toString();
    } else {
      url = "https://nestservices.google.com/partnerconnections/" + encodeURIComponent(NEST_PROJECT_ID) + "/auth?" + new URLSearchParams({
        redirect_uri: SITE_ORIGIN + "/oauth/nest/callback",
        access_type: "offline",
        prompt: "consent",
        client_id: CLIENT_ID,
        response_type: "code",
        scope: "https://www.googleapis.com/auth/sdm.service",
        state: state
      }).toString();
    }
    location.assign(url);
  }

  async function handlePendingOauth() {
    var raw = null;
    try { raw = sessionStorage.getItem(PENDING_KEY); } catch (e) {}
    if (!raw) return;
    try { sessionStorage.removeItem(PENDING_KEY); } catch (e) {}
    var p;
    try { p = JSON.parse(raw); } catch (e) { return; }
    if (!p || (p.provider !== "tesla" && p.provider !== "nest")) return;
    var label = p.provider === "tesla" ? "Tesla" : "Google Nest";
    if (p.error || !p.code) { toast(label + ": " + apiErrorText(p.error || "missing_code")); return; }
    if (p.at && Date.now() - Number(p.at) > 10 * 60 * 1000) { toast(label + ": the authorization expired. Please connect again."); return; }
    if (!apiConfigured()) { toast(apiErrorText("api_not_configured")); return; }
    toast("Connecting " + label + "\u2026");
    var r = await api(p.provider === "tesla" ? "exchangeTesla" : "exchangeNest", { code: p.code });
    toast(r.ok ? label + " connected." : label + ": " + apiErrorText(r.error));
  }

  async function startLive() {
    await handlePendingOauth();
    LIVE.started = true;
    loadWeather();
    loadHomeBills(false);
    loadSubs();
    loadLoan();
    await refreshLive();
  }

  async function disconnect(provider) {
    var label = provider === "tesla" ? "Tesla" : "Google Nest";
    if (!window.confirm("Disconnect " + label + "?")) return;
    var r = await api(provider === "tesla" ? "disconnectTesla" : "disconnectNest");
    if (r.ok) {
      if (provider === "tesla") { LIVE.teslaConnected = false; LIVE.battery = null; LIVE.charging = false; }
      else { LIVE.nestConnected = false; LIVE.devices = []; camStopAll(); }
      toast(label + " disconnected.");
    } else toast(apiErrorText(r.error));
    rerenderLive();
  }

  function nestThermostats() { return LIVE.devices.filter(function (d) { return d.kind === "thermostat"; }); }
  function nestCameras() { return LIVE.devices.filter(function (d) { return d.kind === "camera"; }); }
  function fmtF(v) { return (v === null || v === undefined || isNaN(Number(v))) ? "\u2014" : Math.round(Number(v)) + "\u00b0"; }
  function modeLabel(m) { return { HEAT: "Heat", COOL: "Cool", HEATCOOL: "Heat \u00b7 Cool", OFF: "Off" }[m] || (m ? String(m) : "\u2014"); }
  function hvacLabel(s) { return { HEATING: "Heating", COOLING: "Cooling", OFF: "Idle" }[s] || ""; }
  function deviceTitle(d) { return d.room || d.name || "Nest"; }

  function climateStatusText(d) {
    var mode = d.mode || "";
    if (!mode) return "";
    if (mode === "OFF") return "Off";
    var hv = hvacLabel(d.hvacStatus);
    return "On \u00b7 " + modeLabel(mode) + (hv && hv !== "Idle" ? " \u00b7 " + hv : "");
  }

  /* ---------- Nest-style circular thermostat dial ---------- */
  var DIAL_MIN = 50, DIAL_MAX = 90;
  var DIAL_START = 135, DIAL_SWEEP = 270;

  function dialNum(v) { return v === null || v === undefined || isNaN(Number(v)) ? null : Number(v); }
  function dialDeg(v) { var n = dialNum(v); return n === null ? "\u2014" : Math.round(n) + "\u00b0"; }
  function dialAngle(v) {
    var n = dialNum(v);
    if (n === null) return null;
    var t = (Math.max(DIAL_MIN, Math.min(DIAL_MAX, n)) - DIAL_MIN) / (DIAL_MAX - DIAL_MIN);
    return DIAL_START + t * DIAL_SWEEP;
  }
  function dialXY(cx, cy, r, deg) {
    var a = deg * Math.PI / 180;
    return [Math.round((cx + r * Math.cos(a)) * 100) / 100, Math.round((cy + r * Math.sin(a)) * 100) / 100];
  }
  function dialArc(cx, cy, r, a0, a1) {
    var p0 = dialXY(cx, cy, r, a0), p1 = dialXY(cx, cy, r, a1);
    var large = (a1 - a0) > 180 ? 1 : 0;
    return "M" + p0[0] + " " + p0[1] + " A" + r + " " + r + " 0 " + large + " 1 " + p1[0] + " " + p1[1];
  }

  function dialState(d) {
    var mode = d.mode || "";
    var hvac = d.hvacStatus || "";
    if (mode === "OFF" || !mode) return "off";
    if (hvac === "HEATING") return "heating";
    if (hvac === "COOLING") return "cooling";
    return "idle";
  }

  function dialStatusText(d) {
    var mode = d.mode || "";
    if (!mode) return "Off";
    if (mode === "OFF") return "Off";
    var hvac = d.hvacStatus || "";
    if (hvac === "HEATING") return "On \u00b7 Heating";
    if (hvac === "COOLING") return "On \u00b7 Cooling";
    return "On \u00b7 " + modeLabel(mode);
  }

  function dialTargetText(d) {
    var mode = d.mode || "";
    var h = dialNum(d.heatSetpointF), c = dialNum(d.coolSetpointF);
    if (mode === "HEAT") return h === null ? "" : "Set To Heat " + dialDeg(h);
    if (mode === "COOL") return c === null ? "" : "Set To Cool " + dialDeg(c);
    if (mode === "HEATCOOL") {
      if (h !== null && c !== null) return "Heat " + dialDeg(h) + " \u00b7 Cool " + dialDeg(c);
      if (h !== null) return "Set To Heat " + dialDeg(h);
      if (c !== null) return "Set To Cool " + dialDeg(c);
      return "";
    }
    var saved = [];
    if (h !== null) saved.push("Heat " + dialDeg(h));
    if (c !== null) saved.push("Cool " + dialDeg(c));
    return saved.length ? "Saved " + saved.join(" \u00b7 ") : "";
  }

  function dialSvg(d) {
    var cx = 150, cy = 150;
    var st = dialState(d);
    var mode = d.mode || "";
    var uid = "dl" + String(d.id || "").replace(/[^A-Za-z0-9]/g, "").slice(-12) + Math.random().toString(36).slice(2, 6);
    var cur = dialNum(d.ambientTempF), heat = dialNum(d.heatSetpointF), cool = dialNum(d.coolSetpointF);
    var showHeat = heat !== null && (mode === "HEAT" || mode === "HEATCOOL" || mode === "OFF");
    var showCool = cool !== null && (mode === "COOL" || mode === "HEATCOOL" || mode === "OFF");

    var ticks = "";
    for (var i = 0; i <= 40; i++) {
      var ang = DIAL_START + (i / 40) * DIAL_SWEEP;
      var major = i % 5 === 0;
      var a = dialXY(cx, cy, major ? 112 : 116, ang), b = dialXY(cx, cy, 122, ang);
      ticks += '<line class="dial-tick' + (major ? " major" : "") + '" x1="' + a[0] + '" y1="' + a[1] + '" x2="' + b[0] + '" y2="' + b[1] + '"/>';
    }

    var active = "";
    var ha = heat !== null ? dialAngle(heat) : null;
    var caSet = cool !== null ? dialAngle(cool) : null;
    var arcStroke = st === "cooling" || mode === "COOL" ? "c" : (mode === "HEAT" || mode === "HEATCOOL" || st === "heating" ? "h" : "n");
    if (mode === "HEATCOOL" && ha !== null && caSet !== null) {
      active = '<path class="dial-active" stroke="url(#' + uid + arcStroke + ')" d="' + dialArc(cx, cy, 128, Math.min(ha, caSet), Math.max(ha, caSet)) + '"/>';
    } else if (mode === "HEAT" && ha !== null) {
      active = '<path class="dial-active" stroke="url(#' + uid + arcStroke + ')" d="' + dialArc(cx, cy, 128, DIAL_START, ha) + '"/>';
    } else if (mode === "COOL" && caSet !== null) {
      active = '<path class="dial-active" stroke="url(#' + uid + arcStroke + ')" d="' + dialArc(cx, cy, 128, caSet, DIAL_START + DIAL_SWEEP) + '"/>';
    } else if (ha !== null && caSet !== null) {
      active = '<path class="dial-active saved" stroke="url(#' + uid + 'n)" d="' + dialArc(cx, cy, 128, Math.min(ha, caSet), Math.max(ha, caSet)) + '"/>';
    }

    function marker(v, cls, r) {
      var ang = dialAngle(v);
      if (ang === null) return "";
      var p = dialXY(cx, cy, 128, ang);
      return '<circle class="' + cls + '" cx="' + p[0] + '" cy="' + p[1] + '" r="' + r + '"/>';
    }
    var marks = "";
    if (showHeat) marks += marker(heat, "dial-set dial-set-heat", 10);
    if (showCool) marks += marker(cool, "dial-set dial-set-cool", 10);
    if (cur !== null) marks += marker(cur, "dial-cur", 4.5);

    var room = deviceTitle(d);
    var status = dialStatusText(d) + (d.online === false ? " \u00b7 Offline" : "");
    var target = dialTargetText(d);
    var hum = d.humidity == null ? "" : "Humidity " + d.humidity + "%";
    var glowStroke = st === "cooling" ? "c" : (st === "heating" ? "h" : "n");

    return '<svg class="dial-svg state-' + st + '" viewBox="0 0 300 300" role="img" aria-label="' +
      esc(room + ": " + status + ", currently " + dialDeg(cur) + (target ? ", " + target : "")) + '">' +
      "<defs>" +
        '<linearGradient id="' + uid + 'b" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#F3DFAC"/><stop offset="0.18" stop-color="#C69B46"/><stop offset="0.36" stop-color="#E5C57B"/><stop offset="0.52" stop-color="#9E7428"/><stop offset="0.7" stop-color="#E5C57B"/><stop offset="0.86" stop-color="#C69B46"/><stop offset="1" stop-color="#F3DFAC"/></linearGradient>' +
        '<linearGradient id="' + uid + 'g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="rgba(255,255,255,0.72)"/><stop offset="0.45" stop-color="rgba(255,255,255,0.08)"/><stop offset="1" stop-color="rgba(255,255,255,0.28)"/></linearGradient>' +
        '<radialGradient id="' + uid + 'f" cx="0.5" cy="0.38" r="0.72"><stop offset="0" stop-color="#2c2c31"/><stop offset="1" stop-color="#09090b"/></radialGradient>' +
        '<linearGradient id="' + uid + 'h" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#ffc98a"/><stop offset="1" stop-color="#ffa24a"/></linearGradient>' +
        '<linearGradient id="' + uid + 'c" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#b7ecff"/><stop offset="1" stop-color="#6ec4ff"/></linearGradient>' +
        '<linearGradient id="' + uid + 'n" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="rgba(255,255,255,0.28)"/><stop offset="1" stop-color="rgba(255,255,255,0.08)"/></linearGradient>' +
        '<radialGradient id="' + uid + 'gh" cx="50%" cy="50%" r="50%"><stop offset="0" stop-color="#ffc48a" stop-opacity="0"/><stop offset="0.84" stop-color="#ffc48a" stop-opacity="0"/><stop offset="0.9" stop-color="#ffb56a" stop-opacity="0.5"/><stop offset="1" stop-color="#ffb56a" stop-opacity="0"/></radialGradient>' +
        '<radialGradient id="' + uid + 'gc" cx="50%" cy="50%" r="50%"><stop offset="0" stop-color="#b7ecff" stop-opacity="0"/><stop offset="0.84" stop-color="#b7ecff" stop-opacity="0"/><stop offset="0.9" stop-color="#8ad8ff" stop-opacity="0.42"/><stop offset="1" stop-color="#8ad8ff" stop-opacity="0"/></radialGradient>' +
        '<radialGradient id="' + uid + 'gn" cx="50%" cy="50%" r="50%"><stop offset="0" stop-color="#ffffff" stop-opacity="0"/><stop offset="0.84" stop-color="#ffffff" stop-opacity="0"/><stop offset="0.9" stop-color="#ffffff" stop-opacity="0.16"/><stop offset="1" stop-color="#ffffff" stop-opacity="0"/></radialGradient>' +
      "</defs>" +
      '<circle class="dial-glow" cx="150" cy="150" r="168" fill="url(#' + uid + 'g' + glowStroke + ')"/>' +
      '<circle class="dial-bezel" cx="150" cy="150" r="144" fill="url(#' + uid + 'b)"/>' +
      '<circle class="dial-glass" cx="150" cy="150" r="140" fill="none" stroke="url(#' + uid + 'g)" stroke-width="3"/>' +
      '<circle class="dial-bezel-inner" cx="150" cy="150" r="136"/>' +
      '<circle class="dial-face" cx="150" cy="150" r="134" fill="url(#' + uid + 'f)"/>' +
      '<path class="dial-track" d="' + dialArc(cx, cy, 128, DIAL_START, DIAL_START + DIAL_SWEEP) + '"/>' +
      active +
      ticks + marks +
      '<text class="dial-temp" x="150" y="168" text-anchor="middle">' + esc(dialDeg(cur)) + "</text>" +
      '<text class="dial-hum" x="150" y="196" text-anchor="middle">' + esc(hum) + "</text>" +
      "</svg>";
  }

  function thermostatCard(d, embedded) {
    var mode = d.mode || "";
    if (mode && mode !== "OFF") save("nest.lastMode." + d.id, mode);
    var canHeat = mode === "HEAT" || mode === "HEATCOOL";
    var canCool = mode === "COOL" || mode === "HEATCOOL";
    var modes = (d.availableModes && d.availableModes.length ? d.availableModes : ["HEAT", "COOL", "HEATCOOL", "OFF"])
      .filter(function (m) { return ["HEAT", "COOL", "HEATCOOL", "OFF"].indexOf(m) >= 0; });
    var step = function (which, val, enabled) {
      return '<div class="tstat-set"><div class="label">' + (which === "heat" ? "Heat To" : "Cool To") + '</div><div class="tstat-ctl">' +
        '<button class="btn secondary sm" type="button" data-nest-step="' + which + '" data-id="' + esc(d.id) + '" data-dir="-1"' + (enabled && !LIVE.busy ? "" : " disabled") + ' aria-label="Lower">&minus;</button>' +
        '<span class="tstat-val">' + fmtF(val) + "</span>" +
        '<button class="btn secondary sm" type="button" data-nest-step="' + which + '" data-id="' + esc(d.id) + '" data-dir="1"' + (enabled && !LIVE.busy ? "" : " disabled") + ' aria-label="Raise">+</button>' +
        "</div></div>";
    };
    var sets = "";
    if (d.heatSetpointF != null) sets += step("heat", d.heatSetpointF, canHeat);
    if (d.coolSetpointF != null) sets += step("cool", d.coolSetpointF, canCool);
    return '<div class="dial-card' + (embedded ? "" : " card") + '" data-dial-id="' + esc(d.id) + '" data-mode="' + esc(mode) + '"' +
      ' data-heat="' + esc(d.heatSetpointF == null ? "" : d.heatSetpointF) + '" data-cool="' + esc(d.coolSetpointF == null ? "" : d.coolSetpointF) + '">' +
      '<div class="dial-wrap">' + dialSvg(d) +
        '<svg class="dial-hit" viewBox="0 0 300 300" aria-hidden="true">' +
          '<circle class="dial-ring-hit" cx="150" cy="150" r="128" data-dial-ring="' + esc(d.id) + '"/>' +
          '<circle class="dial-center-hit" cx="150" cy="150" r="98" data-dial-center="' + esc(d.id) + '" role="button" aria-label="Turn thermostat on or off"/>' +
        "</svg>" +
      "</div>" +
      (sets ? '<div class="tstat-sets">' + sets + "</div>" : "") +
      '<div class="chips dial-modes">' + modes.map(function (m) {
        return '<button class="chip' + (m === mode ? " active" : "") + '" type="button" data-nest-mode="' + m + '" data-id="' + esc(d.id) + '"' + (LIVE.busy ? " disabled" : "") + ">" + esc(modeLabel(m)) + "</button>";
      }).join("") + "</div></div>";
  }

  async function nestStep(id, which, dir) {
    var d = LIVE.devices.filter(function (x) { return x.id === id; })[0];
    if (!d || LIVE.busy) return;
    var mode = d.mode;
    var cur = which === "heat" ? d.heatSetpointF : d.coolSetpointF;
    if (cur === null || cur === undefined) return;
    var next = Math.round(Number(cur)) + dir;
    if (next < 50 || next > 90) return;
    var payload = { device: id };
    if (mode === "HEATCOOL") {
      var heat = which === "heat" ? next : Math.round(Number(d.heatSetpointF));
      var cool = which === "cool" ? next : Math.round(Number(d.coolSetpointF));
      if (cool - heat < 3) { toast("Heat and cool setpoints must stay at least 3\u00b0 apart."); return; }
      payload.command = "SetRange"; payload.heatF = heat; payload.coolF = cool;
    } else if (mode === "HEAT" && which === "heat") {
      payload.command = "SetHeat"; payload.heatF = next;
    } else if (mode === "COOL" && which === "cool") {
      payload.command = "SetCool"; payload.coolF = next;
    } else return;
    await sendNest(payload);
  }

  async function nestMode(id, mode) {
    if (LIVE.busy) return;
    await sendNest({ device: id, command: "SetMode", mode: mode });
  }

  async function sendNest(payload) {
    LIVE.busy = true; rerenderLive();
    var r = await api("nestCommand", payload);
    LIVE.busy = false;
    if (r.ok) {
      if (Array.isArray(r.devices)) LIVE.devices = r.devices; else await loadNest();
      toast("Nest updated.");
    } else {
      toast(apiErrorText(r.error));
      await loadNest();
    }
    rerenderLive();
  }

  /* ---------- Nest live cameras (WebRTC via SDM CameraLiveStream) ---------- */
  var CAM = {};
  var CAM_STOPPED = {};
  var CAM_ICE = [{ urls: "stun:stun.l.google.com:19302" }];

  function camSession(id) {
    if (!CAM[id]) CAM[id] = { state: "idle", pc: null, stream: null, sid: null, expiresAt: null, timer: null,
      muted: true, msg: "", needsTap: false, gen: 0, hasVideo: false };
    return CAM[id];
  }
  function camById(id) {
    var l = nestCameras();
    for (var i = 0; i < l.length; i++) if (l[i].id === id) return l[i];
    return null;
  }
  function camSupportsWebRtc(d) {
    if (!d) return false;
    if (d.supportsWebRtc === true) return true;
    if (Array.isArray(d.protocols)) return d.protocols.indexOf("WEB_RTC") >= 0;
    return true;
  }
  function camRtspOnly(d) {
    return Array.isArray(d && d.protocols) && d.protocols.length > 0 && d.protocols.indexOf("WEB_RTC") < 0;
  }
  function camSectionActive() {
    var id = currentSection();
    return (id === "home" || id === "cameras") && !$("#app").hidden;
  }
  function camCardsOnPage() { return $$("[data-cam-id]").length > 0; }

  function camCardHtml(d) {
    var s = camSession(d.id);
    var rtsp = camRtspOnly(d);
    var running = s.state === "live" || s.state === "connecting";
    var overlay = "";
    if (rtsp) overlay = "This camera only offers an RTSP stream, which web browsers cannot play directly.";
    else if (s.msg) overlay = s.msg;
    else if (s.state === "stopped") overlay = "Stopped";
    else if (s.state === "idle") overlay = "Tap Play To Start";
    var name = d.name || deviceTitle(d);
    return '<article class="cam-tile" data-cam-id="' + esc(d.id) + '">' +
      '<div class="cam-screen">' +
        '<video class="cam-video" data-cam-video="' + esc(d.id) + '" autoplay playsinline muted></video>' +
        '<span class="cam-overlay" data-cam-overlay' + (overlay && !(s.state === "live") ? "" : " hidden") + ">" + esc(overlay) + "</span>" +
        '<button class="cam-tap" type="button" data-cam-tap="' + esc(d.id) + '"' + (s.needsTap ? "" : " hidden") + ">Tap To Play</button>" +
        '<span class="cam-live" data-cam-dot' + (s.state === "live" ? "" : " hidden") + '><i></i>Live</span>' +
        '<span class="cam-name-pill">' + esc(name) + "</span>" +
        '<span class="cam-glass-actions">' +
          '<button class="cam-icon-btn" type="button" data-cam-toggle="' + esc(d.id) + '"' + (rtsp ? " disabled" : "") + ' aria-label="' + (running ? "Stop" : "Play") + '">' + (running ? ICONS.stop : ICONS.play) + "</button>" +
          '<button class="cam-icon-btn" type="button" data-cam-mute="' + esc(d.id) + '"' + (rtsp ? " disabled" : "") + ' aria-label="' + (s.muted ? "Unmute" : "Mute") + '">' + (s.muted ? ICONS.mute : ICONS.unmute) + "</button>" +
          '<button class="cam-icon-btn" type="button" data-cam-full="' + esc(d.id) + '" aria-label="Fullscreen">' + ICONS.full + "</button>" +
        "</span>" +
      "</div></article>";
  }

  function camerasLiveBlock() {
    var cams = nestCameras();
    return '<div class="cam-wall' + (cams.length === 1 ? " one" : "") + '">' + cams.map(camCardHtml).join("") + "</div>";
  }

  function camUpdateUi(id) {
    var d = camById(id);
    $$("[data-cam-id]").forEach(function (card) {
      if (card.getAttribute("data-cam-id") !== id) return;
      var s = camSession(id);
      var running = s.state === "live" || s.state === "connecting";
      var tg = $("[data-cam-toggle]", card);
      if (tg) { tg.innerHTML = running ? ICONS.stop : ICONS.play; tg.setAttribute("aria-label", running ? "Stop" : "Play"); }
      var mu = $("[data-cam-mute]", card);
      if (mu) { mu.innerHTML = s.muted ? ICONS.mute : ICONS.unmute; mu.setAttribute("aria-label", s.muted ? "Unmute" : "Mute"); }
      var ov = $("[data-cam-overlay]", card);
      if (ov) {
        var txt = "";
        if (camRtspOnly(d)) txt = "This camera only offers an RTSP stream, which web browsers cannot play directly.";
        else if (s.msg) txt = s.msg;
        else if (s.state === "stopped") txt = "Stopped";
        else if (s.state === "idle") txt = "Tap Play To Start";
        else if (s.state === "connecting") txt = "Connecting\u2026";
        ov.textContent = txt;
        ov.hidden = !txt || (s.state === "live" && s.hasVideo);
      }
      var tap = $("[data-cam-tap]", card); if (tap) tap.hidden = !s.needsTap;
      var dot = $("[data-cam-dot]", card); if (dot) dot.hidden = s.state !== "live";
      card.classList.toggle("is-live", s.state === "live");
    });
  }

  function camAttach(id) {
    var s = camSession(id);
    $$("video[data-cam-video]").forEach(function (v) {
      if (v.getAttribute("data-cam-video") !== id) return;
      v.muted = s.muted;
      if (s.stream && v.srcObject !== s.stream) v.srcObject = s.stream;
      if (!s.stream && v.srcObject) v.srcObject = null;
      if (s.stream) camPlayVideo(id, v);
    });
  }
  function camPlayVideo(id, v) {
    var s = camSession(id);
    var p;
    try { p = v.play(); } catch (e) { p = null; }
    if (p && p.then) p.then(function () { if (s.needsTap) { s.needsTap = false; camUpdateUi(id); } })
      .catch(function () { s.needsTap = true; camUpdateUi(id); });
  }

  function camWaitIce(pc, ms) {
    if (pc.iceGatheringState === "complete") return Promise.resolve();
    return new Promise(function (resolve) {
      var t = setTimeout(done, ms);
      function done() { clearTimeout(t); pc.removeEventListener("icegatheringstatechange", chk); resolve(); }
      function chk() { if (pc.iceGatheringState === "complete") done(); }
      pc.addEventListener("icegatheringstatechange", chk);
    });
  }

  function camErrorText(r) {
    if (r && r.error === "unknown_action") return "Live streaming needs the updated backend to be deployed.";
    if (r && r.error === "nest_reauth_required") return "Google Nest needs to be reconnected.";
    if (r && r.detail === "FAILED_PRECONDITION") return "Nest says this camera is not available for streaming right now.";
    if (r && r.detail === "PERMISSION_DENIED") return "Nest denied camera access.";
    return "Could not start the live feed" + (r && r.detail ? " (" + r.detail + ")" : "") + ".";
  }

  async function camStart(id) {
    var d = camById(id);
    if (!d || camRtspOnly(d)) { camUpdateUi(id); return; }
    var s = camSession(id);
    if (s.state === "connecting" || s.state === "live") return;
    if (!window.RTCPeerConnection) { s.state = "error"; s.msg = "This browser does not support live video."; camUpdateUi(id); return; }
    var gen = ++s.gen;
    s.state = "connecting"; s.msg = ""; s.needsTap = false; s.hasVideo = false;
    camUpdateUi(id);

    var pc = new RTCPeerConnection({ iceServers: CAM_ICE });
    s.pc = pc;
    var ms = new MediaStream();
    s.stream = ms;
    pc.ontrack = function (ev) {
      if (s.gen !== gen) return;
      var tracks = ev.streams && ev.streams[0] ? ev.streams[0].getTracks() : [ev.track];
      tracks.forEach(function (t) { if (ms.getTracks().indexOf(t) < 0) ms.addTrack(t); });
      if (ev.track && ev.track.kind === "video") {
        s.hasVideo = true;
        ev.track.onunmute = function () { if (s.gen === gen) { s.state = "live"; camUpdateUi(id); } };
      }
      camAttach(id);
    };
    pc.onconnectionstatechange = function () {
      if (s.gen !== gen) return;
      if (pc.connectionState === "connected") { s.state = "live"; camUpdateUi(id); }
      else if (pc.connectionState === "failed") {
        camStop(id, { keepState: true });
        s.state = "error"; s.msg = "The live connection to this camera failed. Tap Play to retry.";
        camUpdateUi(id);
      }
    };
    pc.addTransceiver("audio", { direction: "recvonly" });
    pc.addTransceiver("video", { direction: "recvonly" });
    pc.createDataChannel("dataSendChannel");

    try {
      var offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      await camWaitIce(pc, 3000);
      if (s.gen !== gen) return;
      var sdp = pc.localDescription && pc.localDescription.sdp;
      if (!sdp) throw new Error("no_sdp");
      var r = await api("nestWebRtcStart", { device: id, offerSdp: sdp });
      if (s.gen !== gen) {
        if (r && r.ok && r.mediaSessionId) api("nestWebRtcStop", { device: id, mediaSessionId: r.mediaSessionId });
        return;
      }
      if (!r.ok || !r.answerSdp) {
        camClosePc(s);
        s.state = "error"; s.msg = camErrorText(r);
        camUpdateUi(id);
        return;
      }
      s.sid = r.mediaSessionId;
      s.expiresAt = r.expiresAt || null;
      await pc.setRemoteDescription({ type: "answer", sdp: r.answerSdp });
      if (s.gen !== gen) return;
      camAttach(id);
      camScheduleExtend(id, gen, false);
    } catch (e) {
      if (s.gen !== gen) return;
      camStop(id, { keepState: true });
      s.state = "error"; s.msg = "Could not start the live feed.";
      camUpdateUi(id);
    }
  }

  function camScheduleExtend(id, gen, retried) {
    var s = camSession(id);
    clearTimeout(s.timer);
    var exp = s.expiresAt ? Date.parse(s.expiresAt) : NaN;
    var delay = isNaN(exp) ? 4 * 60 * 1000 : exp - Date.now() - 60 * 1000;
    delay = Math.max(15 * 1000, Math.min(delay, 4.5 * 60 * 1000));
    s.timer = setTimeout(function () { camExtend(id, gen); }, delay);
  }

  async function camExtend(id, gen) {
    var s = camSession(id);
    if (s.gen !== gen || !s.sid) return;
    var r = await api("nestWebRtcExtend", { device: id, mediaSessionId: s.sid });
    if (s.gen !== gen) return;
    if (r.ok) {
      if (r.mediaSessionId) s.sid = r.mediaSessionId;
      s.expiresAt = r.expiresAt || null;
      camScheduleExtend(id, gen, false);
      return;
    }
    var exp = s.expiresAt ? Date.parse(s.expiresAt) : NaN;
    if (!isNaN(exp) && exp - Date.now() < 20 * 1000 || r.detail === "FAILED_PRECONDITION") {
      camStop(id, { keepState: true });
      s.state = "idle";
      camStart(id);
      return;
    }
    camScheduleExtendRetry(id, gen);
  }
  function camScheduleExtendRetry(id, gen) {
    var s = camSession(id);
    clearTimeout(s.timer);
    s.timer = setTimeout(function () { camExtend(id, gen); }, 20 * 1000);
  }

  function camClosePc(s) {
    if (s.pc) {
      try { s.pc.ontrack = null; s.pc.onconnectionstatechange = null; s.pc.close(); } catch (e) {}
    }
    if (s.stream) { try { s.stream.getTracks().forEach(function (t) { t.stop(); }); } catch (e) {} }
    s.pc = null; s.stream = null;
  }

  function camStop(id, opts) {
    opts = opts || {};
    var s = camSession(id);
    s.gen++;
    clearTimeout(s.timer); s.timer = null;
    var sid = s.sid; s.sid = null;
    camClosePc(s);
    s.needsTap = false; s.hasVideo = false;
    if (!opts.keepState) { s.state = "stopped"; s.msg = ""; }
    if (sid) {
      if (opts.unload && navigator.sendBeacon) {
        try {
          var auth = authFields();
          if (auth) navigator.sendBeacon(API_URL, new Blob([JSON.stringify(Object.assign({ action: "nestWebRtcStop", device: id, mediaSessionId: sid }, auth))], { type: "text/plain;charset=utf-8" }));
        } catch (e) {}
      } else api("nestWebRtcStop", { device: id, mediaSessionId: sid });
    }
    camAttach(id);
    if (!opts.silent) camUpdateUi(id);
  }

  function camStopAll(opts) {
    Object.keys(CAM).forEach(function (id) {
      var s = CAM[id];
      if (s.pc || s.sid || s.state === "connecting" || s.state === "live") {
        camStop(id, Object.assign({ silent: true }, opts || {}));
        if (!CAM_STOPPED[id]) s.state = "idle";
      }
    });
  }

  function camSyncAfterRender() {
    if (!camSectionActive() || !camCardsOnPage()) {
      camStopAll();
      return;
    }
    if (!LIVE.nestConnected) { camStopAll(); return; }
    nestCameras().forEach(function (d) {
      var s = camSession(d.id);
      camAttach(d.id);
      camUpdateUi(d.id);
      if (camRtspOnly(d) || CAM_STOPPED[d.id]) return;
      if (s.state === "idle") camStart(d.id);
    });
  }

  function camToggle(id) {
    var s = camSession(id);
    if (s.state === "live" || s.state === "connecting") { CAM_STOPPED[id] = true; camStop(id); }
    else { delete CAM_STOPPED[id]; s.state = "idle"; s.msg = ""; camStart(id); }
  }
  function camMute(id) {
    var s = camSession(id);
    s.muted = !s.muted;
    $$("video[data-cam-video]").forEach(function (v) { if (v.getAttribute("data-cam-video") === id) { v.muted = s.muted; if (!s.muted) camPlayVideo(id, v); } });
    camUpdateUi(id);
  }
  function camTap(id) {
    var s = camSession(id);
    $$("video[data-cam-video]").forEach(function (v) { if (v.getAttribute("data-cam-video") === id) camPlayVideo(id, v); });
    s.needsTap = false; camUpdateUi(id);
  }
  function camFull(id) {
    var card = document.querySelector('[data-cam-id="' + String(id).replace(/"/g, "") + '"] .cam-screen');
    if (!card) return;
    var req = card.requestFullscreen || card.webkitRequestFullscreen;
    if (req) req.call(card);
  }

  window.addEventListener("pagehide", function () { camStopAll({ unload: true }); });
  document.addEventListener("visibilitychange", function () {
    if (document.hidden) camStopAll();
    else if (camSectionActive()) { Object.keys(CAM).forEach(function (id) { if (CAM[id].state === "stopped" && !CAM_STOPPED[id]) CAM[id].state = "idle"; }); camSyncAfterRender(); }
  });

  /* ---------- Dial interaction ---------- */
  var DIAL_DRAG = null;

  function dialCardOf(el) { return el && el.closest ? el.closest("[data-dial-id]") : null; }
  function dialPointerAngle(svg, ev) {
    var r = svg.getBoundingClientRect();
    var x = (ev.clientX - r.left) / r.width * 300 - 150;
    var y = (ev.clientY - r.top) / r.height * 300 - 150;
    var a = Math.atan2(y, x) * 180 / Math.PI;
    return { angle: a < 0 ? a + 360 : a, dist: Math.sqrt(x * x + y * y) };
  }
  function dialAngleToTemp(a) {
    var rel = a - DIAL_START;
    if (rel < 0) rel += 360;
    if (rel > DIAL_SWEEP) rel = (rel - DIAL_SWEEP) < (360 - rel) ? DIAL_SWEEP : 0;
    return Math.round(DIAL_MIN + (rel / DIAL_SWEEP) * (DIAL_MAX - DIAL_MIN));
  }
  function dialAngleDiff(a, b) { var d = Math.abs(a - b) % 360; return d > 180 ? 360 - d : d; }

  function dialPickKnob(card, angle) {
    var mode = card.getAttribute("data-mode");
    var heat = dialNum(card.getAttribute("data-heat") === "" ? null : card.getAttribute("data-heat"));
    var cool = dialNum(card.getAttribute("data-cool") === "" ? null : card.getAttribute("data-cool"));
    if (mode === "HEAT") return heat === null ? null : "heat";
    if (mode === "COOL") return cool === null ? null : "cool";
    if (mode === "HEATCOOL") {
      if (heat === null) return cool === null ? null : "cool";
      if (cool === null) return "heat";
      return dialAngleDiff(angle, dialAngle(heat)) <= dialAngleDiff(angle, dialAngle(cool)) ? "heat" : "cool";
    }
    return null;
  }

  function dialPreview(card, which, temp) {
    var svg = $(".dial-svg", card);
    if (!svg) return;
    var heat = dialNum(card.getAttribute("data-heat") === "" ? null : card.getAttribute("data-heat"));
    var cool = dialNum(card.getAttribute("data-cool") === "" ? null : card.getAttribute("data-cool"));
    if (which === "heat") heat = temp; else cool = temp;
    var cls = which === "heat" ? ".dial-set-heat" : ".dial-set-cool";
    var m = $(cls, svg);
    if (m) { var p = dialXY(150, 150, 128, dialAngle(temp)); m.setAttribute("cx", p[0]); m.setAttribute("cy", p[1]); m.classList.add("dragging"); }
    var t = $(".dial-target", svg);
    if (t) {
      var mode = card.getAttribute("data-mode");
      if (mode === "HEAT") t.textContent = "Set To Heat " + temp + "\u00b0";
      else if (mode === "COOL") t.textContent = "Set To Cool " + temp + "\u00b0";
      else if (mode === "HEATCOOL") t.textContent = "Heat " + (heat === null ? "\u2014" : Math.round(heat) + "\u00b0") + " \u00b7 Cool " + (cool === null ? "\u2014" : Math.round(cool) + "\u00b0");
    }
    var vals = $$(".tstat-set", card);
    vals.forEach(function (s) {
      var lbl = $(".label", s), v = $(".tstat-val", s);
      if (lbl && v && ((which === "heat" && lbl.textContent === "Heat To") || (which === "cool" && lbl.textContent === "Cool To"))) v.textContent = temp + "\u00b0";
    });
  }

  document.addEventListener("pointerdown", function (ev) {
    var ring = ev.target.closest && ev.target.closest("[data-dial-ring]");
    if (!ring) return;
    var card = dialCardOf(ring);
    if (!card || LIVE.busy) return;
    var svg = ring.ownerSVGElement;
    var pa = dialPointerAngle(svg, ev);
    var which = dialPickKnob(card, pa.angle);
    if (!which) return;
    ev.preventDefault();
    var startVal = dialNum(card.getAttribute(which === "heat" ? "data-heat" : "data-cool"));
    DIAL_DRAG = { id: card.getAttribute("data-dial-id"), card: card, which: which, pointerId: ev.pointerId, start: startVal === null ? null : Math.round(startVal), value: startVal === null ? null : Math.round(startVal), moved: false };
    try { ring.setPointerCapture(ev.pointerId); } catch (e) {}
    card.classList.add("dial-dragging");
  });

  document.addEventListener("pointermove", function (ev) {
    if (!DIAL_DRAG || ev.pointerId !== DIAL_DRAG.pointerId) return;
    var svg = $(".dial-hit", DIAL_DRAG.card);
    if (!svg) return;
    ev.preventDefault();
    var pa = dialPointerAngle(svg, ev);
    var temp = dialAngleToTemp(pa.angle);
    var card = DIAL_DRAG.card;
    if (card.getAttribute("data-mode") === "HEATCOOL") {
      var other = dialNum(card.getAttribute(DIAL_DRAG.which === "heat" ? "data-cool" : "data-heat"));
      if (other !== null) {
        other = Math.round(other);
        if (DIAL_DRAG.which === "heat" && temp > other - 3) temp = other - 3;
        if (DIAL_DRAG.which === "cool" && temp < other + 3) temp = other + 3;
      }
    }
    temp = Math.max(DIAL_MIN, Math.min(DIAL_MAX, temp));
    if (temp !== DIAL_DRAG.value) DIAL_DRAG.moved = true;
    DIAL_DRAG.value = temp;
    dialPreview(card, DIAL_DRAG.which, temp);
  });

  async function dialEndDrag(ev, commit) {
    if (!DIAL_DRAG || (ev && ev.pointerId !== DIAL_DRAG.pointerId)) return;
    var dg = DIAL_DRAG;
    DIAL_DRAG = null;
    dg.card.classList.remove("dial-dragging");
    if (!commit || !dg.moved || dg.value === null || dg.value === dg.start) { rerenderLive(); return; }
    await nestSetTarget(dg.id, dg.which, dg.value);
  }
  document.addEventListener("pointerup", function (ev) { dialEndDrag(ev, true); });
  document.addEventListener("pointercancel", function (ev) { dialEndDrag(ev, false); });

  var DIAL_TAP = null;
  document.addEventListener("pointerdown", function (ev) {
    var c = ev.target.closest && ev.target.closest("[data-dial-center]");
    if (!c) return;
    DIAL_TAP = { id: c.getAttribute("data-dial-center"), x: ev.clientX, y: ev.clientY, pointerId: ev.pointerId };
  });
  document.addEventListener("pointerup", function (ev) {
    if (!DIAL_TAP || ev.pointerId !== DIAL_TAP.pointerId) return;
    var tap = DIAL_TAP; DIAL_TAP = null;
    var c = ev.target.closest && ev.target.closest("[data-dial-center]");
    if (!c || c.getAttribute("data-dial-center") !== tap.id) return;
    if (Math.abs(ev.clientX - tap.x) > 10 || Math.abs(ev.clientY - tap.y) > 10) return;
    dialTogglePower(tap.id);
  });

  async function dialTogglePower(id) {
    if (LIVE.busy || DIAL_DRAG) return;
    var d = LIVE.devices.filter(function (x) { return x.id === id; })[0];
    if (!d) return;
    var avail = (d.availableModes && d.availableModes.length) ? d.availableModes : ["HEAT", "COOL", "HEATCOOL", "OFF"];
    if (d.mode && d.mode !== "OFF") {
      save("nest.lastMode." + id, d.mode);
      await nestMode(id, "OFF");
      return;
    }
    var last = load("nest.lastMode." + id, "HEATCOOL");
    if (["HEAT", "COOL", "HEATCOOL"].indexOf(last) < 0) last = "HEATCOOL";
    if (avail.indexOf(last) < 0) last = ["HEATCOOL", "HEAT", "COOL"].filter(function (m) { return avail.indexOf(m) >= 0; })[0] || last;
    await nestMode(id, last);
  }

  async function nestSetTarget(id, which, value) {
    var d = LIVE.devices.filter(function (x) { return x.id === id; })[0];
    if (!d || LIVE.busy) return;
    var mode = d.mode;
    var payload = { device: id };
    value = Math.round(Number(value));
    if (mode === "HEATCOOL") {
      var heat = which === "heat" ? value : Math.round(Number(d.heatSetpointF));
      var cool = which === "cool" ? value : Math.round(Number(d.coolSetpointF));
      if (cool - heat < 3) { toast("Heat and cool setpoints must stay at least 3\u00b0 apart."); rerenderLive(); return; }
      payload.command = "SetRange"; payload.heatF = heat; payload.coolF = cool;
    } else if (mode === "HEAT" && which === "heat") {
      payload.command = "SetHeat"; payload.heatF = value;
    } else if (mode === "COOL" && which === "cool") {
      payload.command = "SetCool"; payload.coolF = value;
    } else { rerenderLive(); return; }
    await sendNest(payload);
  }

  (async function boot() {
    if (readDeviceSession()) { showApp(); return; }
    clearDeviceSession();
    var s = readSession();
    if (s && CLIENT_ID) {
      var exp = await verifyCredential(s.cred);
      if (exp) {
        showApp();
        // Upgrade a still-valid Google session to a trusted device session.
        issueDeviceSession(s.cred);
        return;
      }
    }
    clearSession();
    showGate();
  })();
})();
