/* HOME APP — static Command Center for GitHub Pages.
   Sign-in: Google Identity Services only. No personal data ships with this site;
   everything the owner enters stays in this browser's localStorage. */
(function () {
  "use strict";

  var CFG = window.HOME_APP_CONFIG || {};
  var CLIENT_ID = String(CFG.GOOGLE_CLIENT_ID || "").trim();
  var OWNER_HASH = String(CFG.OWNER_EMAIL_SHA256 || "").toLowerCase();
  var SESSION_KEY = "homeapp.session";
  var PREFIX = "homeapp.";

  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  function esc(v) {
    return String(v == null ? "" : v).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function uid() { return Date.now().toString(36) + Math.random().toString(36).slice(2, 8); }
  function money(n) { return "$" + (Number(n) || 0).toFixed(2); }
  function todayISO() { var d = new Date(); return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0"); }

  /* ---------- Storage ---------- */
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
  function applyTheme() {
    var pref = load("theme", "light");
    var dark = pref === "dark" || (pref === "system" && media && media.matches);
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
    var meta = $('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", dark ? "#000000" : "#f5f5f7");
  }
  if (media && media.addEventListener) media.addEventListener("change", applyTheme);
  applyTheme();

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

  // Returns the token expiry (seconds) when the credential is valid for the owner, otherwise null.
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

  async function signOut() {
    clearSession();
    LIVE.started = false; LIVE.statusKnown = false; LIVE.teslaConnected = false; LIVE.nestConnected = false;
    LIVE.battery = null; LIVE.devices = [];
    HB.bills = []; HB.loaded = false; HB.error = ""; HB.editing = ""; HB.fetchedAt = null;
    HS.list = []; HS.loaded = false; HS.error = ""; HS.open = "";
    HL.loan = null; HL.loaded = false; HL.error = ""; HL.open = false;
    camStopAll();
    try { if (window.google && google.accounts && google.accounts.id) google.accounts.id.disableAutoSelect(); } catch (e) {}
    closeDrawer();
    showGate("Signed out.");
  }

  /* ---------- Sections ---------- */
  var SECTIONS = [
    { id: "overview", label: "Overview" },
    { id: "security", label: "Security & Cameras" },
    { id: "doors", label: "Doors & Locks" },
    { id: "lighting", label: "Lighting" },
    { id: "climate", label: "Climate Control" },
    { id: "devices", label: "Appliances & Devices" },
    { id: "energy", label: "Energy Management" },
    { id: "cybertruck", label: "Tesla Cybertruck" },
    { id: "bills", label: "Billing" },
    { id: "expenses", label: "Home Expenses" },
    { id: "maintenance", label: "Maintenance" },
    { id: "assistant", label: "AI Home Assistant" },
    { id: "settings", label: "Settings" }
  ];
  function sectionById(id) { for (var i = 0; i < SECTIONS.length; i++) if (SECTIONS[i].id === id) return SECTIONS[i]; return null; }

  function navOrder() {
    var saved = load("nav.order", []);
    var ids = SECTIONS.map(function (s) { return s.id; });
    var order = saved.filter(function (id) { return ids.indexOf(id) >= 0; });
    ids.forEach(function (id) { if (order.indexOf(id) < 0) order.push(id); });
    return order;
  }
  function navHidden() { return load("nav.hidden", []); }

  var INTEGRATIONS = [
    { id: "nest", vendor: "Google", name: "Google Nest", what: "Nest thermostats, cameras, doorbells, and locks", note: "Google Nest is not linked. Thermostat and camera readings stay blank until Nest reports them." },
    { id: "googlehome", vendor: "Google", name: "Google Home", what: "Google Home speakers, displays, and rooms", note: "Google Home is not linked. Speakers and displays appear only after the Google Home account reports them." },
    { id: "ring", vendor: "Amazon", name: "Amazon Ring", what: "Ring cameras, doorbells, and alarm devices", note: "Ring is not linked. No camera feed or alarm state is shown." },
    { id: "thinq", vendor: "LG", name: "LG ThinQ", what: "LG appliances", note: "LG ThinQ is not linked. Appliance status stays blank until ThinQ reports it." },
    { id: "smartthings", vendor: "Samsung", name: "Samsung SmartThings", what: "Samsung appliances, sensors, and other SmartThings devices", note: "SmartThings is not linked. Devices appear only after the Samsung account reports them." },
    { id: "myq", vendor: "Chamberlain", name: "myQ", what: "myQ garage door opener", note: "myQ is not linked. This app cannot read or control the garage door, so garage door state stays unknown." }
  ];

  function currentSection() {
    var id = (location.hash || "").replace(/^#\/?/, "");
    return sectionById(id) ? id : "overview";
  }

  function unreadCount() { return load("notifications", []).filter(function (n) { return !n.read; }).length; }

  function renderPills() {
    $("#topbar").innerHTML = '<span class="spacer"></span>';
    $("#top-pills-mobile").innerHTML = "";
  }

  function renderNav() {
    var cur = currentSection();
    var hidden = navHidden();
    $("#nav").innerHTML = navOrder().filter(function (id) { return hidden.indexOf(id) < 0 || id === cur; }).map(function (id) {
      var s = sectionById(id);
      return '<a href="#/' + id + '" data-id="' + id + '"' + (id === cur ? ' class="active" aria-current="page"' : "") + ">" + esc(s.label) + "</a>";
    }).join("");
  }

  function openDrawer() { $("#sidebar").classList.add("open"); $("#scrim").hidden = false; $("#menu-btn").setAttribute("aria-expanded", "true"); }
  function closeDrawer() { $("#sidebar").classList.remove("open"); $("#scrim").hidden = true; $("#menu-btn").setAttribute("aria-expanded", "false"); }

  function header(title, sub) {
    return '<div class="eyebrow">HOME APP</div><h1 class="page-title">' + esc(title) + "</h1>" + (sub ? '<p class="page-sub">' + esc(sub) + "</p>" : "");
  }

  function truckCard(extraClass) {
    var connected = LIVE.teslaConnected;
    var has = connected && LIVE.battery !== null && !isNaN(Number(LIVE.battery));
    var n = has ? Math.max(0, Math.min(100, Math.round(Number(LIVE.battery)))) : 0;
    var below;
    if (connected) {
      below = '<div class="battery"><div class="label">Battery</div><div class="pct">' + (has ? n + "%" : "&mdash;") + '</div>' +
        '<progress class="bar" max="100" value="' + n + '" aria-label="Battery"></progress>' +
        "</div>";
    } else {
      below = '<div class="battery"><div class="label">Battery</div><div class="pct">&mdash;</div><progress class="bar" max="100" value="0" aria-label="Battery"></progress>' +
        (apiConfigured() && LIVE.statusKnown ? '<div><button class="btn auto mt" type="button" data-connect="tesla">Connect Tesla</button></div>'
          : '<div class="desc">' + (apiConfigured() ? (LIVE.apiError ? esc(apiErrorText(LIVE.apiError)) : "Checking Tesla connection…") : "Tesla Fleet API is not linked. Battery percentage stays blank until a real reading arrives.") + "</div>") +
        "</div>";
    }
    return '<section class="card truck-card ' + (extraClass || "") + '" aria-label="Tesla Cybertruck">' +
      '<div class="truck-img-wrap"><img class="truck-img" src="cybertruck-cutout.png" alt="Gloss-black Tesla Cybertruck" width="1310" height="742" decoding="async"></div>' +
      below + "</section>";
  }

  function integrationCards() {
    return '<div class="grid g3">' + INTEGRATIONS.map(function (g) {
      var linked = g.id === "nest" && LIVE.nestConnected;
      var state = linked ? "Connected. " + nestThermostats().length + " thermostat(s), " + nestCameras().length + " camera(s)/doorbell(s) reported." : g.note;
      return '<div class="inner"><div class="vendor">' + esc(g.vendor) + '</div><h3>' + esc(g.name) + '</h3><div class="muted small">' + (linked ? "Connected" : "Not linked") + '</div><div class="what">' + esc(g.what) + '</div><div class="state">' + esc(state) + "</div></div>";
    }).join("") + "</div>";
  }

  /* ---------- Data helpers ---------- */
  function bills() { return load("bills", []); }
  function expenses() { return load("expenses", []); }
  function maint() { return load("maintenance", []); }
  function isOverdue(b) { return !b.paid && b.due && b.due < todayISO(); }
  function sumIn(list, key, prefix) { return list.filter(function (x) { return String(x[key] || "").indexOf(prefix) === 0; }).reduce(function (a, x) { return a + (Number(x.amount) || 0); }, 0); }

  /* ---------- Overview quick-launch tiles (open the maker's iPhone app; no live lock/garage state) ---------- */
  var LAUNCH_ICONS = {
    lock: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4.5" y="10.5" width="15" height="10" rx="3"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/><circle cx="12" cy="15" r="1.3" fill="currentColor" stroke="none"/><path d="M12 16.2v1.8"/></svg>',
    garage: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.5 10.5 12 4l8.5 6.5"/><path d="M5.5 9.5V20h13V9.5"/><rect x="8" y="12" width="8" height="8" rx="1"/><path d="M8 14.7h8M8 17.3h8"/></svg>',
    open: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 17 17 7"/><path d="M8.5 7H17v8.5"/></svg>'
  };
  function launchTile(href, icon, title, sub) {
    return '<a class="card launch-tile" href="' + href + '" aria-label="' + esc(title) + ". Opens the " + esc(sub) + ' app">' +
      '<span class="launch-top"><span class="launch-icon">' + LAUNCH_ICONS[icon] + '</span><span class="launch-open">' + LAUNCH_ICONS.open + "</span></span>" +
      '<span class="launch-text"><span class="launch-title">' + esc(title) + '</span><span class="launch-sub">' + esc(sub) + " \u00b7 Open app</span></span></a>";
  }
  function launchTilesRow() {
    // Front door lock: Sifely Smart Lock app (sifely://). Garage: myQ app (iOS scheme myliftmaster://).
    return '<div class="launch-row">' +
      launchTile("sifely://", "lock", "Front Door Lock", "Sifely") +
      launchTile("myliftmaster://", "garage", "Garage Door", "myQ") +
      "</div>";
  }

  /* ---------- Views ---------- */
  var VIEWS = {};

  VIEWS.overview = function () {
    var w = load("widgets", {});
    var on = function (k) { return w[k] !== false; };
    var b = bills(), m = maint();
    var stats = [];
    if (on("security")) {
      var cams0 = nestCameras();
      if (LIVE.nestConnected) stats.push(["Security", String(cams0.length), cams0.length + " Nest camera" + (cams0.length === 1 ? "" : "s") + "/doorbell" + (cams0.length === 1 ? "" : "s") + " reported."]);
      else stats.push(["Security", "Not linked", "Ring is not linked. No camera feed or alarm state is shown."]);
    }
    if (on("doors")) stats.push(["Doors &amp; locks", "Unknown", "myQ is not linked. This app cannot read the garage door, so garage door state stays unknown."]);
    if (on("lighting")) stats.push(["Lighting", "Not linked", "No lights are reporting."]);
    if (on("climate")) {
      var th0 = nestThermostats()[0];
      if (!(LIVE.nestConnected && th0)) stats.push(["Climate", "&mdash;", LIVE.nestConnected ? "Nest reported no thermostat reading." : "No Nest thermostat reading is available."]);
    }
    if (on("devices")) {
      var liveDeviceCount = LIVE.devices.length + (LIVE.teslaConnected ? 1 : 0);
      var linkedNames = [];
      if (LIVE.nestConnected) linkedNames.push("Google Nest");
      if (LIVE.teslaConnected) linkedNames.push("Tesla");
      var devDesc = linkedNames.length
        ? linkedNames.join(" & ") + " linked"
        : "0 of " + INTEGRATIONS.length + " manufacturer accounts linked.";
      stats.push(["Devices", String(liveDeviceCount), devDesc]);
    }
    if (on("automations")) stats.push(["Automations", String(load("routines", []).filter(function (r) { return r.on; }).length), "Enabled routines"]);

    var nextMaint = m.filter(function (x) { return !x.done; }).sort(function (a, c) { return String(a.due).localeCompare(String(c.due)); }).slice(0, 4);

    var statsHtml = stats.length ? '<div class="grid g4">' + stats.map(function (s) {
      return '<div class="card stat"><div class="label">' + s[0] + '</div><div class="value">' + s[1] + '</div><div class="desc">' + s[2] + "</div></div>";
    }).join("") + "</div>" : "";
    var quick = '<section class="card"><h2>Quick controls</h2><div class="chips">' +
      ["Lock all doors", "Turn off all lights", "Activate security", "Home", "Away", "Sleep"].map(function (c) { return '<button class="chip" type="button" data-quick="' + esc(c) + '">' + esc(c) + "</button>"; }).join("") +
      '</div><p class="muted small" class="mt12">Commands are sent only to a linked integration. Nothing is marked successful unless that integration confirms it.</p></section>';
    var maintCard = !on("maintenance") ? "" : '<section class="card"><h2>Maintenance</h2>' + (nextMaint.length ? '<div class="list">' + nextMaint.map(function (x) {
      return '<div class="row"><span class="grow">' + esc(x.title) + '</span><span class="right">' + esc(x.due) + "</span></div>";
    }).join("") + "</div>" : '<p class="empty">No maintenance scheduled.</p>') + "</section>";

    var camSection = LIVE.nestConnected && nestCameras().length
      ? '<section class="card cam-section"><div class="cam-section-head"><h2>Cameras</h2><button class="btn secondary sm" type="button" data-go="security">Security &amp; Cameras</button></div>' + camerasLiveBlock() + "</section>"
      : "";

    var climateSection = LIVE.nestConnected && nestThermostats().length && on("climate")
      ? '<div class="overview-climate">' + thermostatsBlock() + "</div>" : "";

    return '<div class="overview">' + launchTilesRow() + camSection + statsHtml + climateSection +
      '<div class="overview-bottom"><div class="overview-lists">' + maintCard + quick + "</div>" + truckCard() + "</div></div>";
  };

  VIEWS.security = function () {
    var cams = LIVE.nestConnected ? nestCameras() : [];
    return header("Security & Cameras", "Live views appear only when a camera integration reports them.") +
      (LIVE.nestConnected ? "" : '<div class="note">No cameras or alarm panel are linked. This page does not show simulated footage.</div>') +
      '<div class="grid g3"><div class="card stat"><div class="label">Alarm</div><div class="value">Not linked</div></div>' +
      '<div class="card stat"><div class="label">Cameras</div><div class="value">' + (LIVE.nestConnected ? cams.length : "0") + '</div></div>' +
      '<div class="card stat"><div class="label">Openings</div><div class="value">Unknown</div></div></div>' +
      '<section class="card mt"><h2>Camera views</h2>' + (LIVE.nestConnected ? camerasBlock() : nestNotice()) + "</section>" +
      '<section class="card mt"><h2>Security events</h2><p class="empty">No security events recorded.</p></section>';
  };

  VIEWS.doors = function () {
    var guests = load("guests", []), sched = load("lockschedules", []);
    return header("Doors & Locks", "Unlocking always asks for confirmation, and success is reported only after a lock confirms it.") +
      '<div class="note">No smart locks are linked. Guest access and schedules are stored here, and they are not sent to a lock until one is connected.</div>' +
      '<div class="grid g2"><section class="card"><h2>Temporary guest access</h2><form data-form="guest" class="stack g12">' +
      '<label class="field">Guest<input name="guest" required maxlength="60"></label>' +
      '<label class="field">Starts<input name="start" type="datetime-local" required></label>' +
      '<label class="field">Ends<input name="end" type="datetime-local" required></label>' +
      '<button class="btn" type="submit">Save access window</button></form></section>' +
      '<section class="card"><h2>Automatic lock schedule</h2><form data-form="schedule" class="stack g12">' +
      '<label class="field">Label<input name="label" value="Night lock" maxlength="60" required></label>' +
      '<label class="field">Time<input name="time" type="time" value="22:00" required></label>' +
      '<button class="btn" type="submit">Save schedule</button></form></section>' +
      '<section class="card"><h2>Guest access</h2>' + (guests.length ? '<div class="list">' + guests.map(function (g) {
        return '<div class="row"><span class="grow">' + esc(g.guest) + '<div class="muted small">' + esc(g.start.replace("T", " ")) + " &rarr; " + esc(g.end.replace("T", " ")) + '</div></span><span class="right"><button class="btn secondary sm" data-del="guests" data-id="' + g.id + '">Delete</button></span></div>';
      }).join("") + "</div>" : '<p class="empty">No guest windows saved.</p>') + "</section>" +
      '<section class="card"><h2>Schedules</h2>' + (sched.length ? '<div class="list">' + sched.map(function (s) {
        return '<div class="row"><span class="grow">' + esc(s.label) + '</span><span class="right">' + esc(s.time) + '<button class="btn secondary sm" data-del="lockschedules" data-id="' + s.id + '">Delete</button></span></div>';
      }).join("") + "</div>" : '<p class="empty">No schedules saved.</p>') + "</section></div>";
  };

  var SCENES = [
    ["Away", "Quiet the house when everyone leaves."], ["Dinner", "Warm light for the dining area."], ["Home", "Preferred lighting and comfort when someone is home."],
    ["Movie", "Dim the main rooms for a film."], ["Night", "Path lighting only."], ["Sleep", "Low light and a settled house."], ["Vacation", "Away settings held for a longer absence."]
  ];
  VIEWS.lighting = function () {
    var custom = load("scenes", []);
    var card = function (name, desc, id) {
      return '<div class="inner"><h3>' + esc(name) + '</h3><div class="state" class="mt0">' + esc(desc) + '</div><div class="chip-row"><button class="chip" type="button" data-scene="' + esc(name) + '">Apply scene</button>' +
        (id ? '<button class="btn secondary sm" data-del="scenes" data-id="' + id + '">Delete</button>' : "") + "</div></div>";
    };
    return header("Lighting", "Scenes are saved for this home. Applying a scene does not claim a light changed unless a linked light confirms it.") +
      '<div class="card"><div class="grid g3">' + SCENES.map(function (s) { return card(s[0], s[1]); }).join("") + custom.map(function (s) { return card(s.name, "Custom scene", s.id); }).join("") + "</div></div>" +
      '<form class="card mt" data-form="scene" class="inline-form"><input name="name" placeholder="Custom scene" maxlength="40" required aria-label="Custom scene"><button class="btn auto" type="submit">Save scene</button></form>';
  };

  VIEWS.climate = function () {
    var th = LIVE.nestConnected ? nestThermostats() : [];
    var t0 = th[0];
    return header("Climate Control", "Temperature, humidity, and air quality appear only from a connected sensor or thermostat.") +
      (LIVE.nestConnected ? "" : '<div class="note">No thermostat or environmental sensor is linked. Readings are left blank rather than estimated.</div>') +
      '<div class="grid g3"><div class="card stat"><div class="label">Indoor temperature</div><div class="value">' + (t0 ? fmtF(t0.ambientTempF) : "&mdash;") + '</div></div>' +
      '<div class="card stat"><div class="label">Humidity</div><div class="value">' + (t0 && t0.humidity != null ? esc(t0.humidity) + "%" : "&mdash;") + '</div></div>' +
      '<div class="card stat"><div class="label">Air quality</div><div class="value">&mdash;</div></div></div>' +
      '<div class="mt">' + thermostatsBlock() + "</div>";
  };

  function simpleList(key, placeholder) {
    var items = load(key, []);
    return (items.length ? '<div class="list">' + items.map(function (x) {
      return '<div class="row"><span class="grow">' + esc(x.name) + '</span><span class="right"><button class="btn secondary sm" data-del="' + key + '" data-id="' + x.id + '">Delete</button></span></div>';
    }).join("") + "</div>" : '<p class="empty">None added yet.</p>') +
      '<form data-form="named" data-key="' + key + '" class="inline-form mv"><input name="name" placeholder="' + esc(placeholder) + '" maxlength="40" required aria-label="' + esc(placeholder) + '"><button class="btn auto" type="submit">Add</button></form>';
  }

  VIEWS.devices = function () {
    return header("Appliances & Devices", "Manufacturer-independent inventory. Only capabilities reported by a linked device are shown.") +
      '<div class="note">Device discovery lists only what a linked manufacturer account reports. Unlinked accounts stay empty.</div>' +
      '<section class="card"><h2>Manufacturer integrations</h2>' + integrationCards() + "</section>" +
      '<section class="card mt"><h2>Discovered devices</h2><p class="empty">Nothing has been discovered. Link Google Nest, Google Home, Ring, LG ThinQ, SmartThings, or myQ in Settings. A device appears here only after that account reports it.</p></section>' +
      '<div class="grid g2 mt"><section class="card"><h2>Floors</h2>' + simpleList("floors", "Add floor") + '</section><section class="card"><h2>Rooms</h2>' + simpleList("rooms", "Add room") + "</section></div>";
  };

  VIEWS.energy = function () {
    var e = bills().filter(function (b) { return /electric|gas|solar|water/i.test(b.category || ""); });
    var year = String(new Date().getFullYear());
    return header("Energy Management", "Energy costs come from the utility bills saved in Billing.") +
      '<div class="note">No smart meter, solar inverter, or battery system is linked. Live usage is not shown.</div>' +
      '<div class="grid g3"><div class="card stat"><div class="label">Utility bills this year</div><div class="value">' + money(sumIn(e, "due", year)) + '</div></div>' +
      '<div class="card stat"><div class="label">Live usage</div><div class="value">&mdash;</div><div class="desc">No energy monitor is linked.</div></div>' +
      '<div class="card stat"><div class="label">Solar production</div><div class="value">&mdash;</div><div class="desc">No solar system is linked.</div></div></div>' +
      '<section class="card mt"><h2>Utility bills</h2>' + (e.length ? '<div class="list">' + e.map(function (b) {
        return '<div class="row"><span class="grow">' + esc(b.provider || b.category) + '<div class="muted small">' + esc(b.category) + '</div></span><span class="right">' + money(b.amount) + " &middot; " + esc(b.due) + "</span></div>";
      }).join("") + "</div>" : '<p class="empty">No utility bills saved yet.</p>') + "</section>";
  };

  VIEWS.cybertruck = function () {
    return header("Tesla Cybertruck", "Shows only the vehicle and its battery percentage.") + truckCard("truck-section");
  };

  /* ---------- Home utility bills (live from the private personal backend) ---------- */
  // No bill data lives in this public site; everything is fetched from the authenticated backend.
  var HB = { openHistory: {}, bills: [], loaded: false, loading: false, error: "", fetchedAt: null, property: "", editing: "", saving: false, editError: "" };

  function hbEnsure() { if (!HB.loaded && !HB.loading && apiConfigured()) loadHomeBills(false); }

  async function loadHomeBills(manual) {
    if (!apiConfigured() || HB.loading) return;
    HB.loading = true;
    if (manual && currentSection() === "bills") rerenderLive();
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
    if (currentSection() === "bills") rerenderLive();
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
    return d.toLocaleString("en-US", { timeZone: "America/Los_Angeles", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) + " PT";
  }

  function hbSafeUrl(u) { u = String(u || ""); return /^https:\/\/[a-z0-9.-]+(\/|$)/i.test(u) ? u : ""; }

  function hbStatusClass(st) { return st === "paid" ? " paid" : (st === "due" ? " due" : (st === "past_due" ? " overdue" : " linked")); }

  function hbEditForm(b) {
    var st = String(b.status || "");
    var opts = [["paid", "Paid"], ["due", "Due"], ["past_due", "Past due"], ["portal_only", "Portal linked"]];
    var ap = b.autoPay === true ? "on" : (b.autoPay === false ? "off" : "");
    return '<form class="hb-edit" data-form="utility-bill" data-id="' + esc(b.id) + '"><div class="form-grid hb-form-grid">' +
      '<label class="field">Balance due ($)<input name="balanceDue" type="number" min="0" step="0.01" inputmode="decimal" value="' + (b.balanceDue === null || b.balanceDue === undefined ? "" : esc(Number(b.balanceDue).toFixed(2))) + '" placeholder="Leave blank if unknown"></label>' +
      '<label class="field">Status<select name="status">' + opts.map(function (o) { return '<option value="' + o[0] + '"' + (o[0] === st ? " selected" : "") + ">" + o[1] + "</option>"; }).join("") + "</select></label>" +
      '<label class="field">Due date<input name="dueDate" maxlength="40" value="' + esc(b.dueDate || "") + '" placeholder="e.g. Jan 12, 2027"></label>' +
      '<label class="field">Next bill date<input name="nextBillDate" maxlength="40" value="' + esc(b.nextBillDate || "") + '" placeholder="e.g. Jan 12, 2027"></label>' +
      '<label class="field">AutoPay<select name="autoPay"><option value=""' + (ap === "" ? " selected" : "") + '>Unknown</option><option value="on"' + (ap === "on" ? " selected" : "") + '>On</option><option value="off"' + (ap === "off" ? " selected" : "") + ">Off</option></select></label>" +
      '<label class="field">Last payment<input name="lastPayment" maxlength="80" value="' + esc(b.lastPayment || "") + '" placeholder="e.g. $50.00 on Jan 5, 2027"></label>' +
      '</div><label class="field mt12">Note<textarea name="note" maxlength="200">' + esc(b.note || "") + "</textarea></label>" +
      (HB.editError ? '<p class="hb-error" role="alert">' + esc(HB.editError) + "</p>" : "") +
      '<div class="hb-actions"><button class="btn sm" type="submit"' + (HB.saving ? " disabled" : "") + ">" + (HB.saving ? "Saving…" : "Save") + '</button>' +
      '<button class="btn secondary sm" type="button" data-hb-cancel>Cancel</button></div></form>';
  }

  function hbHistory(b) {
    var h = Array.isArray(b.history) ? b.history.filter(function (e) { return e && typeof e === "object"; }) : [];
    return '<details class="hb-history" data-hb-hist="' + esc(b.id) + '"' + (HB.openHistory[b.id] ? " open" : "") + '><summary>2026 Billing History' + (h.length ? ' <span class="hb-history-count">' + h.length + "</span>" : "") + "</summary>" +
      (h.length ? '<ul class="hb-history-list">' + h.map(function (e) {
        var amt = typeof e.amount === "number" ? money(e.amount) : String(e.amount || "");
        return '<li><span class="hb-h-date">' + esc(e.date || "") + '</span><span class="hb-h-label">' + esc(e.label || "") + '</span><span class="hb-h-amt">' + esc(amt) + "</span></li>";
      }).join("") + "</ul>" : '<p class="hb-history-empty">No 2026 history added yet.</p>') + "</details>";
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

  function hbCard(b) {
    var url = hbSafeUrl(b.portalUrl);
    var meta = [];
    if (b.dueDate) meta.push(["Due date", b.dueDate]);
    if (b.nextBillDate) meta.push(["Next bill", b.nextBillDate]);
    if (b.autoPay === true || b.autoPay === false) meta.push(["AutoPay", b.autoPay ? "On" : "Off"]);
    if (b.lastPayment) meta.push(["Last payment", b.lastPayment]);
    var synced = hbSynced(b.syncedAt);
    return '<section class="card hb-card" aria-label="' + esc(b.name || "Utility") + '">' +
      '<div class="hb-head"><div class="hb-name"><h3>' + esc(b.name || "") + "</h3>" +
      (b.accountLast4 ? '<div class="muted small">Account &bull;&bull;' + esc(b.accountLast4) + "</div>" : "") + "</div>" +
      '<span class="hb-cat">' + esc(b.category || "") + "</span></div>" +
      '<div class="hb-balance-row"><div class="hb-balance">' + esc(b.balanceDisplay || "—") + '</div>' +
      '<span class="badge hb-status' + hbStatusClass(b.status) + '">' + esc(b.statusLabel || "") + "</span></div>" +
      (meta.length ? '<dl class="hb-meta">' + meta.map(function (m) { return "<div><dt>" + esc(m[0]) + "</dt><dd>" + esc(m[1]) + "</dd></div>"; }).join("") + "</dl>" : "") +
      (b.note ? '<p class="hb-note">' + esc(b.note) + "</p>" : "") +
      (synced ? '<div class="hb-synced">Updated ' + esc(synced) + "</div>" : "") +
      hbBreakdown(b) +
      hbHistory(b) +
      '<div class="hb-actions">' +
      (url ? '<a class="btn sm hb-portal" href="' + esc(url) + '" target="_blank" rel="noopener">Open Portal</a>' : "") +
      '<button class="btn secondary sm" type="button" data-hb-edit="' + esc(b.id) + '">Update</button></div>' +
      (HB.editing === b.id ? hbEditForm(b) : "") +
      "</section>";
  }

  async function hbSave(form, v) {
    var id = form.getAttribute("data-id");
    var bal = v.balanceDue === "" || v.balanceDue === undefined ? null : Number(v.balanceDue);
    if (bal !== null && (!isFinite(bal) || bal < 0)) { HB.editError = "Enter a valid balance."; route(); return; }
    HB.saving = true; HB.editError = "";
    var btn = form.querySelector('button[type="submit"]'); if (btn) { btn.disabled = true; btn.textContent = "Saving…"; }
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


  /* ---------- Subscriptions (live from the private personal backend) ---------- */
  var HS = { list: [], loaded: false, loading: false, error: "", open: "" };

  async function loadSubs() {
    if (!apiConfigured() || HS.loading) return;
    HS.loading = true;
    var r = await api("subs.list");
    HS.loading = false;
    if (r.ok && Array.isArray(r.subscriptions)) { HS.list = r.subscriptions; HS.loaded = true; HS.error = ""; }
    else HS.error = r.error || "network";
    if (currentSection() === "bills") rerenderLive();
  }

  function subsMoney(n) { return "$" + Number(n).toFixed(2); }

  function subRow(x) {
    var url = hbSafeUrl(x.manageUrl);
    var known = x.monthlyAmount !== null && x.monthlyAmount !== undefined && !isNaN(Number(x.monthlyAmount));
    var initial = { netflix: "N", disney: "D+", youtube: "\u25B6", magictv: "M" }[x.id] || String(x.name || "?").charAt(0);
    var open = HS.open === x.id;
    var cancelled = x.status === "cancelled";
    var details = [];
    if (x.plan) details.push(["Plan", x.plan]);
    if (x.cycle) details.push(["Billing cycle", x.cycle]);
    details.push(["Last charge", x.lastCharge || "Not found yet"]);
    details.push(["Next charge", cancelled ? "None \u00b7 cancelled" : (x.nextCharge || "Unknown")]);
    if (cancelled) details.push(["Status", "Cancelled"]);
    if (x.cardLast4) details.push(["Card", "\u2022\u2022" + x.cardLast4]);
    if (x.note) details.push(["Note", x.note]);
    return '<div class="sub-item' + (open ? " open" : "") + (cancelled ? " cancelled" : "") + '">' +
      '<button class="sub-row" type="button" data-sub-toggle="' + esc(x.id) + '" aria-expanded="' + (open ? "true" : "false") + '">' +
      '<span class="sub-ico sub-' + esc(x.id) + '" aria-hidden="true">' + initial + "</span>" +
      '<span class="sub-main"><span class="sub-name">' + esc(x.name || "") + (cancelled ? ' <span class="sub-badge-cancelled">Cancelled</span>' : "") + '</span><span class="sub-next">' + (cancelled ? esc(x.note || "Cancelled") : "Next charge: " + esc(x.nextCharge || "Unknown")) + "</span></span>" +
      '<span class="sub-amt' + (known ? "" : " unknown") + '">' + esc(known ? subsMoney(x.monthlyAmount) : (x.amountDisplay || "Not found yet")) + (known ? '<small>/mo</small>' : "") + "</span>" +
      '<span class="sub-chev" aria-hidden="true"></span></button>' +
      (open ? '<div class="sub-details"><dl class="hb-meta">' + details.map(function (d) { return "<div><dt>" + esc(d[0]) + "</dt><dd>" + esc(d[1]) + "</dd></div>"; }).join("") + "</dl>" +
        (url ? '<a class="btn sm sub-manage" href="' + esc(url) + '" target="_blank" rel="noopener">Manage ' + esc(x.name || "") + "</a>" : "") + "</div>" : "") +
      "</div>";
  }

  function subsSection() {
    var list = HS.list || [];
    list = list.slice().sort(function (a, b) { return (a.status === "cancelled" ? 1 : 0) - (b.status === "cancelled" ? 1 : 0); });
    var activeList = list.filter(function (x) { return x.status !== "cancelled"; });
    var cancelledCount = list.length - activeList.length;
    var known = activeList.filter(function (x) { return x.monthlyAmount !== null && x.monthlyAmount !== undefined && !isNaN(Number(x.monthlyAmount)); });
    var total = known.reduce(function (a, x) { return a + Number(x.monthlyAmount); }, 0);
    var missing = activeList.length - known.length;
    var body;
    if (!list.length) {
      var msg = HS.error === "unknown_action" ? "The backend has not been updated for subscriptions yet."
        : HS.error ? apiErrorText(HS.error)
        : (HS.loading || !HS.loaded) ? "Loading subscriptions\u2026" : "No subscriptions were returned.";
      body = '<p class="empty">' + esc(msg) + "</p>";
    } else {
      body = '<div class="sub-list">' + list.map(subRow).join("") + "</div>" +
        '<div class="sub-total"><span>Monthly total' + (cancelledCount ? ' <small class="sub-total-note">active only</small>' : "") + '</span><strong>' + subsMoney(total) + "</strong></div>" +
        (missing ? '<p class="sub-foot">' + missing + " subscription" + (missing === 1 ? "" : "s") + " with no price found yet " + (missing === 1 ? "is" : "are") + " not included in the total.</p>" : "") +
        (cancelledCount ? '<p class="sub-foot">' + cancelledCount + " cancelled subscription" + (cancelledCount === 1 ? "" : "s") + " not included in the total.</p>" : "");
    }
    return '<section class="card hb-card subs-card mt" aria-label="Subscriptions"><div class="hb-head"><div class="hb-name"><h3>Subscriptions</h3><div class="muted small">Streaming services \u00b7 tap one for details</div></div><span class="hb-cat">' + (list.length ? list.length + " services" : "Subscriptions") + "</span></div>" + body + "</section>";
  }


  /* ---------- Home loan (live from the private personal backend) ---------- */
  var HL = { loan: null, loaded: false, loading: false, error: "", open: false };

  async function loadLoan() {
    if (!apiConfigured() || HL.loading) return;
    HL.loading = true;
    var r = await api("loan.get");
    HL.loading = false;
    if (r.ok && r.loan && typeof r.loan === "object") { HL.loan = r.loan; HL.loaded = true; HL.error = ""; }
    else HL.error = r.error || "network";
    if (currentSection() === "bills") rerenderLive();
  }

  function lm(n) { return (n === null || n === undefined || n === "" || isNaN(Number(n))) ? "\u2014" : money(Number(n)); }

  function loanSection() {
    var m = HL.loan;
    if (!m) {
      var msg = HL.error === "unknown_action" ? "The backend has not been updated for the home loan yet."
        : HL.error ? apiErrorText(HL.error)
        : (HL.loading || !HL.loaded) ? "Loading home loan\u2026" : "No home loan was returned.";
      return '<section class="card hb-card loan-card mt" aria-label="Home Loan"><div class="hb-head"><div class="hb-name"><h3>Home Loan</h3></div></div><p class="empty">' + esc(msg) + "</p></section>";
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
        ["Interest rate", m.interestRate], ["Loan term", m.loanTerm], ["Loan type", m.loanType],
        ["Loan start date", m.startDate], ["Original loan amount", lm(m.originalLoan)],
        ["Original payoff date", m.originalPayoff], ["Estimated new payoff date", m.estimatedPayoff],
        ["Extra payments & savings", lm(m.extraPaymentsSavings)], ["Estimated months reduced", m.monthsReduced],
        ["Escrow balance", lm(m.escrowBalance)], ["AutoPay", m.autoPayLabel], ["Next AutoPay draft", m.nextDraft],
        ["Late fee", m.lateFeeNote], ["Customer service", m.customerService]
      ].filter(function (x) { return x[1]; });
      var y = m.ytd || {};
      var act = Array.isArray(m.activity) ? m.activity : [];
      details = '<div class="loan-details"><dl class="hb-meta loan-meta">' + rows.map(function (x) { return "<div><dt>" + esc(x[0]) + "</dt><dd>" + esc(x[1]) + "</dd></div>"; }).join("") + "</dl>" +
        '<div class="hb-breakdown"><div class="hb-bd-title">' + esc(y.year || "") + ' Year-to-Date Paid</div><ul class="hb-bd-list">' +
        [["Principal", y.principal], ["Interest", y.interest], ["Escrow", y.escrow], ["Total", y.total]].map(function (x) { return '<li><span class="hb-bd-label">' + x[0] + '</span><span class="hb-bd-right"><span class="hb-bd-amt">' + lm(x[1]) + "</span></span></li>"; }).join("") + "</ul></div>" +
        (act.length ? '<div class="hb-breakdown"><div class="hb-bd-title">Recent Activity</div><ul class="hb-bd-list">' + act.map(function (a) {
          return '<li><span class="hb-bd-label">' + esc(a.label || "") + '<span class="loan-act-date">' + esc(a.date || "") + (a.detail ? " \u00b7 " + esc(a.detail) : "") + '</span></span><span class="hb-bd-right"><span class="hb-bd-amt">' + lm(a.amount) + "</span></span></li>";
        }).join("") + "</ul></div>" : "") +
        '<div class="loan-actions">' + (url ? '<a class="btn sm" href="' + esc(url) + '" target="_blank" rel="noopener">Manage at ' + esc(m.lender || "lender") + "</a>" : "") +
        (m.customerService ? '<a class="btn secondary sm" href="tel:' + esc(String(m.customerService).replace(/[^0-9+]/g, "")) + '">Call ' + esc(m.customerService) + "</a>" : "") + "</div>" +
        (m.statementDate ? '<div class="hb-synced">From ' + esc(m.product || m.lender || "") + " and the " + esc(m.statementDate) + " statement</div>" : "") +
        "</div>";
    }
    return '<section class="card hb-card loan-card mt" aria-label="Home Loan">' +
      '<button class="loan-toggle" type="button" data-loan-toggle aria-expanded="' + (HL.open ? "true" : "false") + '">' +
      '<div class="hb-head"><div class="hb-name"><h3>Home Loan</h3><div class="muted small">' + esc(m.lender || "") + (m.product ? " \u00b7 " + esc(m.product) : "") + (m.loanLast4 ? " \u00b7 Loan \u2022\u2022" + esc(m.loanLast4) : "") + "</div></div>" +
      '<span class="loan-head-right">' + (m.autoPay ? '<span class="badge hb-status paid">AutoPay On</span>' : "") + '<span class="sub-chev' + (HL.open ? " up" : "") + '" aria-hidden="true"></span></span></div>' +
      '<div class="loan-balance-row"><div><div class="hb-balance">' + lm(m.principalBalance) + '</div><div class="muted small">Principal balance</div></div>' +
      (m.payoffCountdown ? '<div class="loan-countdown"><div class="loan-cd-val">' + esc(m.payoffCountdown) + '</div><div class="muted small">Payoff countdown</div></div>' : "") + "</div>" +
      '<div class="loan-progress" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="' + paidPct.toFixed(1) + '" aria-label="Principal paid"><span style="width:' + paidPct.toFixed(1) + '%"></span></div>' +
      '<div class="loan-progress-labels"><span>' + paidPct.toFixed(1) + '% paid</span><span>Original ' + lm(m.originalLoan) + "</span></div>" +
      '<div class="loan-next"><div><div class="muted small">Next payment due</div><div class="loan-next-date">' + esc(m.nextPaymentDue || "Unknown") + '</div></div><div class="loan-next-amt">' + lm(m.nextPaymentAmount) + "</div></div>" +
      '<div class="loan-split" aria-hidden="true">' + parts.map(function (x) { return '<span class="loan-seg loan-' + x[2] + '" style="width:' + (x[1] / sum * 100).toFixed(2) + '%"></span>'; }).join("") + "</div>" +
      '<div class="loan-legend">' + parts.map(function (x) { return '<span><i class="loan-dot loan-' + x[2] + '"></i>' + x[0] + " <b>" + lm(x[1]) + "</b></span>"; }).join("") + "</div>" +
      "</button>" + details + "</section>";
  }

  VIEWS.bills = function () {
    var list = HB.bills || [];
    var verified = list.filter(function (b) { return b.balanceDue !== null && b.balanceDue !== undefined && !isNaN(Number(b.balanceDue)); });
    var total = verified.reduce(function (a, b) { return a + Number(b.balanceDue); }, 0);
    var dueCount = list.filter(function (b) { return b.status === "due" || b.status === "past_due"; }).length;
    var head = header("Billing", (HB.property ? HB.property + " · " : "") + "Utility bills load live from your private backend.") +
      '<div class="hb-toolbar"><button class="btn secondary sm" type="button" data-hb-refresh' + (HB.loading ? " disabled" : "") + ">" + (HB.loading ? "Refreshing…" : "Refresh") + "</button>" +
      (HB.fetchedAt ? '<span class="muted small">Last checked ' + esc(HB.fetchedAt.toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit" })) + " PT</span>" : "") + "</div>";
    if (!list.length) {
      var msg = !apiConfigured() ? "The live backend is not deployed yet."
        : HB.error ? hbErrorText(HB.error)
        : (HB.loading || !HB.loaded) ? "Loading utility bills…" : "No utility bills were returned.";
      return head + '<section class="card"><p class="empty">' + esc(msg) + "</p></section>" + loanSection() + subsSection();
    }
    return head +
      (HB.error ? '<div class="note">' + esc(hbErrorText(HB.error)) + " Showing the last loaded bills.</div>" : "") +
      '<div class="grid g2 hb-summary">' +
      '<div class="card stat"><div class="label">Total currently due</div><div class="value">' + money(total) + '</div><div class="desc">Across ' + verified.length + " verified bill" + (verified.length === 1 ? "" : "s") + (dueCount ? " · " + dueCount + " due" : "") + "</div></div>" +
      '<div class="card stat"><div class="label">Linked utilities</div><div class="value">' + list.length + '</div><div class="desc">' + list.map(function (b) { return esc(b.category || ""); }).join(" · ") + "</div></div></div>" +
      '<div class="grid g2 hb-grid mt">' + list.map(hbCard).join("") + "</div>" +
      loanSection() +
      subsSection();
  };

  var EXP_CATS = ["Repairs", "Improvements", "Appliances", "Furniture", "Cleaning", "Landscaping", "Household", "Other"];
  VIEWS.expenses = function () {
    var e = expenses();
    var ym = todayISO().slice(0, 7), y = String(new Date().getFullYear());
    var rows = e.slice().sort(function (a, c) { return String(c.date).localeCompare(String(a.date)); });
    return header("Home Expenses", "Repairs, improvements, and household purchases, with receipts.") +
      '<div class="grid g2"><div class="card stat"><div class="label">This month</div><div class="value">' + money(sumIn(e, "date", ym)) + '</div></div>' +
      '<div class="card stat"><div class="label">This year</div><div class="value">' + money(sumIn(e, "date", y)) + "</div></div></div>" +
      '<section class="card mt"><h2>Add expense</h2><form data-form="expense"><div class="form-grid">' +
      '<label class="field">Category<select name="category">' + EXP_CATS.map(function (c) { return "<option>" + c + "</option>"; }).join("") + "</select></label>" +
      '<label class="field">Vendor<input name="vendor" maxlength="60"></label>' +
      '<label class="field">Description<input name="description" maxlength="120"></label>' +
      '<label class="field">Amount<input name="amount" type="number" min="0" step="0.01" required></label>' +
      '<label class="field">Date<input name="date" type="date" value="' + todayISO() + '" required></label>' +
      '<label class="field">Receipt<input name="file" type="file" accept="application/pdf,image/*"></label>' +
      '</div><div class="form-actions"><button class="btn" type="submit">Save expense</button></div></form></section>' +
      '<section class="card mt">' + (rows.length ? '<div class="table-wrap"><table><thead><tr><th>Date</th><th>Category</th><th>Vendor</th><th>Description</th><th>Amount</th><th>Receipt</th><th></th></tr></thead><tbody>' +
        rows.map(function (x) {
          return "<tr><td>" + esc(x.date) + "</td><td>" + esc(x.category) + "</td><td>" + esc(x.vendor) + "</td><td>" + esc(x.description) + "</td><td>" + money(x.amount) + "</td><td>" +
            (x.file ? '<button class="btn secondary sm" data-file="expenses" data-id="' + x.id + '">View</button>' : '<span class="muted">&mdash;</span>') + '</td><td><button class="btn secondary sm" data-del="expenses" data-id="' + x.id + '">Delete</button></td></tr>';
        }).join("") + "</tbody></table></div>" : '<p class="empty">No expenses saved yet.</p>') + "</section>";
  };

  var MAINT_CATS = ["HVAC filters", "Plumbing", "Electrical", "Roof", "Appliances", "Pest control", "Yard", "Safety", "Other"];
  VIEWS.maintenance = function () {
    var m = maint(), warr = load("warranties", []);
    var rows = m.slice().sort(function (a, c) { return String(a.due).localeCompare(String(c.due)); });
    return header("Maintenance", "Recurring reminders, service records, and warranties.") +
      '<div class="grid g2"><section class="card"><h2>Add reminder</h2><form data-form="maint" class="stack g12">' +
      '<label class="field">Title<input name="title" maxlength="80" required></label>' +
      '<label class="field">Category<select name="category">' + MAINT_CATS.map(function (c) { return "<option>" + c + "</option>"; }).join("") + "</select></label>" +
      '<label class="field">Repeat every (days)<input name="repeat" type="number" min="0" step="1" value="90"></label>' +
      '<label class="field">Next due<input name="due" type="date" value="' + todayISO() + '" required></label>' +
      '<button class="btn" type="submit">Save reminder</button></form></section>' +
      '<section class="card"><h2>Warranties</h2><form data-form="warranty" class="stack g12">' +
      '<label class="field">Item<input name="item" maxlength="80" required></label>' +
      '<label class="field">Expires<input name="expires" type="date"></label>' +
      (warr.length ? '<div class="list">' + warr.map(function (w) {
        return '<div class="row"><span class="grow">' + esc(w.item) + '</span><span class="right">' + esc(w.expires || "") + '<button class="btn secondary sm" data-del="warranties" data-id="' + w.id + '">Delete</button></span></div>';
      }).join("") + "</div>" : "") +
      '<button class="btn" type="submit">Save warranty</button></form></section></div>' +
      '<section class="card mt"><h2>Schedule</h2>' + (rows.length ? '<div class="list">' + rows.map(function (x) {
        return '<div class="row"><span class="grow">' + esc(x.title) + ' &middot; ' + esc(x.category) + (x.repeat ? '<div class="muted small">Repeats every ' + esc(x.repeat) + " days</div>" : "") + (x.log && x.log.length ? '<div class="muted small">Last service: ' + esc(x.log[x.log.length - 1]) + "</div>" : "") +
          '</span><span class="right">' + esc(x.due) + '<button class="btn secondary sm" data-service="' + x.id + '">Log service</button><button class="btn secondary sm" data-del="maintenance" data-id="' + x.id + '">Delete</button></span></div>';
      }).join("") + "</div>" : '<p class="empty">No maintenance reminders yet.</p>') + "</section>";
  };

  var chat = [];
  function assistantAnswer(q) {
    var s = q.toLowerCase();
    var lines = [];
    if (/bill|due|utilit/.test(s)) {
      var open = bills().filter(function (b) { return !b.paid; }).sort(function (a, c) { return String(a.due).localeCompare(String(c.due)); });
      lines.push(open.length ? open.map(function (b) { return (b.provider || b.category) + " (" + b.category + ") " + money(b.amount) + " due " + b.due + (isOverdue(b) ? " (overdue)" : ""); }).join("\n") : "No unpaid bills are saved.");
    }
    if (/expense|spend|spent/.test(s)) {
      var e = expenses();
      lines.push(e.length ? "Saved home expenses this year: " + money(sumIn(e, "date", String(new Date().getFullYear()))) + " across " + e.length + " entries." : "No home expenses are saved.");
    }
    if (/maint|filter|service|warrant/.test(s)) {
      var m = maint().sort(function (a, c) { return String(a.due).localeCompare(String(c.due)); });
      lines.push(m.length ? m.map(function (x) { return x.title + " (" + x.category + ") due " + x.due; }).join("\n") : "No maintenance reminders are saved.");
    }
    if (/door|lock|garage/.test(s)) lines.push("No smart locks are linked, and myQ is not linked, so door and garage state is unknown. I can't confirm any lock or door action.");
    if (/light/.test(s)) lines.push("No lights are linked, so I can't confirm any lighting change.");
    if (/camera|security|alarm/.test(s)) lines.push("Ring and Google Nest are not linked, so no camera feed or alarm state is available.");
    if (/battery|cybertruck|tesla|truck/.test(s)) lines.push("Tesla Fleet API is not linked, so the Cybertruck battery percentage is blank until a real reading arrives.");
    if (/climate|temperature|thermostat/.test(s)) lines.push("No thermostat is linked, so there is no temperature reading.");
    if (!lines.length) lines.push("I can answer from this home's saved records: bills, expenses, and maintenance. Device actions are never reported as done unless an integration confirms them.");
    return lines.join("\n");
  }
  VIEWS.assistant = function () {
    return header("AI Home Assistant", "Answers come from this home's records. Device actions are never reported as done unless an integration confirms them.") +
      '<section class="card"><div class="chat" id="chat">' + (chat.length ? chat.map(function (c) { return '<div class="msg ' + c.who + '">' + esc(c.text).replace(/\n/g, "<br>") + "</div>"; }).join("") : '<p class="empty">Ask about bills, expenses, maintenance, or device status.</p>') +
      '</div><form class="ask" data-form="ask"><label><input name="q" placeholder="What bills are due next week?" maxlength="300" required aria-label="Ask" autocomplete="off"></label><button class="btn auto" type="submit">Send</button></form></section>';
  };

  var WIDGETS = [["security", "security"], ["doors", "doors"], ["lighting", "lighting"], ["climate", "climate"], ["devices", "devices"], ["bills", "bills"], ["maintenance", "maintenance"], ["connectivity", "connectivity"], ["automations", "automations"], ["notifications", "notifications"]];
  VIEWS.settings = function () {
    var theme = load("theme", "light");
    var widgets = load("widgets", {});
    var hidden = navHidden();
    var routines = load("routines", []);
    var people = load("people", []);
    var notes = load("notifications", []);
    var activity = load("activity", []);
    var opt = function (v, label) { return '<option value="' + v + '"' + (theme === v ? " selected" : "") + ">" + label + "</option>"; };
    return header("Settings", "Appearance, navigation, rooms, routines, permissions, and integration status.") +
      '<div class="grid g2"><section class="card"><h2>Appearance</h2><div class="stack g12">' +
      '<label class="field">Theme<select id="theme-select">' + opt("light", "Light") + opt("dark", "Dark") + opt("system", "System") + "</select></label>" +
      '<label class="field">Home name<input id="home-name" maxlength="40" value="' + esc(load("homename", "Home")) + '"></label>' +
      '<label class="check"><input type="checkbox" id="remember"' + (load("remember", true) ? " checked" : "") + "> Keep me signed in on this browser</label>" +
      '</div></section>' +
      '<section class="card"><h2>Overview widgets</h2>' + WIDGETS.map(function (w) {
        return '<label class="check"><input type="checkbox" data-widget="' + w[0] + '"' + (widgets[w[0]] !== false ? " checked" : "") + "> " + w[1] + "</label>";
      }).join("") + "</section></div>" +
      '<section class="card mt"><h2>Sidebar</h2><p class="muted small" class="mb8">Reorder sections or hide the ones you don\'t use.</p><div class="list">' + navOrder().map(function (id, i, arr) {
        var s = sectionById(id);
        return '<div class="row"><label class="check grow"><input type="checkbox" data-navshow="' + id + '"' + (hidden.indexOf(id) < 0 ? " checked" : "") + (id === "settings" || id === "overview" ? " disabled" : "") + "> " + esc(s.label) + '</label><span class="right"><button class="btn secondary sm" data-move="' + id + '" data-dir="-1"' + (i === 0 ? " disabled" : "") + ' aria-label="Move up">&uarr;</button><button class="btn secondary sm" data-move="' + id + '" data-dir="1"' + (i === arr.length - 1 ? " disabled" : "") + ' aria-label="Move down">&darr;</button></span></div>';
      }).join("") + '</div><button class="btn secondary auto mt" type="button" id="nav-reset">Reset sidebar</button></section>' +
      '<section class="card mt"><h2>Integrations</h2>' + integrationCards() +
      integrationRow("nest", "Google Nest", "Thermostats, cameras, and doorbells from your personal Nest account.", LIVE.nestConnected) +
      integrationRow("tesla", "Tesla", "Cybertruck battery percentage only.", LIVE.teslaConnected) + "</section>" +
      '<section class="card mt"><h2>Automations &amp; routines</h2><div class="list">' + (routines.length ? routines.map(function (r) {
        return '<div class="row"><span class="grow">' + esc(r.name) + '</span><span class="right"><button class="chip" data-routine="' + r.id + '">' + (r.on ? "On" : "Off") + '</button><button class="btn secondary sm" data-del="routines" data-id="' + r.id + '">Delete</button></span></div>';
      }).join("") : '<p class="empty">No routines yet.</p>') + '</div><form data-form="routine" class="inline-form mt"><input name="name" placeholder="Custom routine" maxlength="60" required aria-label="Custom routine"><button class="btn auto" type="submit">Add routine</button></form></section>' +
      '<section class="card mt"><h2>People &amp; permissions</h2><p class="muted small">Stored on this browser only.</p>' +
      (people.length ? '<div class="list">' + people.map(function (p) { return '<div class="row"><span class="grow">' + esc(p.name) + '<div class="muted small">' + esc(p.role) + '</div></span><span class="right"><button class="btn secondary sm" data-del="people" data-id="' + p.id + '">Delete</button></span></div>'; }).join("") + "</div>" : "") +
      '<form data-form="person" class="form-grid" class="mt12 person-grid"><label class="field">Name<input name="name" maxlength="60" required></label>' +
      '<label class="field">Role<select name="role"><option>Family member</option><option>Guest</option><option>Service provider</option></select></label><button class="btn auto" type="submit">Add person</button></form></section>' +
      '<section class="card mt"><h2>Notifications</h2>' + (notes.length ? '<div class="list">' + notes.map(function (n) {
        return '<div class="row"><span class="grow">' + esc(n.text) + '</span><span class="right">' + (n.read ? '<span class="badge">Read</span>' : '<button class="btn secondary sm" data-read="' + n.id + '">Mark all read</button>') + "</span></div>";
      }).join("") + "</div>" : '<p class="empty">No notifications.</p>') + "</section>" +
      '<section class="card mt"><h2>Activity</h2>' + (activity.length ? '<div class="list">' + activity.slice(-12).reverse().map(function (a) {
        return '<div class="row"><span class="grow">' + esc(a.what) + '</span><span class="right muted">' + esc(a.detail || "") + "</span></div>";
      }).join("") + "</div>" : '<p class="empty">No activity yet.</p>') + "</section>" +
      '<section class="card mt"><h2>Account</h2><p class="muted small" class="mb12">Signed in with Google. Your saved bills, expenses, and maintenance stay in this browser.</p><button class="btn danger auto" type="button" id="signout">Sign Out</button></section>';
  };

  function logActivity(what, detail) {
    var a = load("activity", []);
    a.push({ what: what, detail: detail || "", at: Date.now() });
    save("activity", a.slice(-50));
  }

  function route() {
    if ($("#app").hidden) return;
    applyTheme();
    var id = currentSection();
    renderNav();
    renderPills();
    $("#view").innerHTML = VIEWS[id]();
    document.title = id === "overview" ? "HOME APP" : sectionById(id).label + " · HOME APP";
    closeDrawer();
    window.scrollTo(0, 0);
    camSyncAfterRender();
    if (id === "bills") { hbEnsure(); if (!HS.loaded && !HS.loading) loadSubs(); if (!HL.loaded && !HL.loading) loadLoan(); }
  }

  /* ---------- File attachments (stored locally as data URLs) ---------- */
  function readAttachment(input) {
    return new Promise(function (resolve) {
      var f = input && input.files && input.files[0];
      if (!f) return resolve(null);
      if (f.size > 1500000) { toast("File is too large to keep in this browser (max 1.5 MB)."); return resolve(null); }
      var r = new FileReader();
      r.onload = function () { resolve({ name: f.name, type: f.type, data: String(r.result) }); };
      r.onerror = function () { resolve(null); };
      r.readAsDataURL(f);
    });
  }

  /* ---------- Events ---------- */
  function fd(form) { var o = {}; new FormData(form).forEach(function (v, k) { if (typeof v === "string") o[k] = v.trim(); }); return o; }
  function push(key, item) { var a = load(key, []); a.push(item); save(key, a); }

  document.addEventListener("submit", async function (ev) {
    var form = ev.target.closest("form[data-form]");
    if (!form) return;
    ev.preventDefault();
    var kind = form.getAttribute("data-form");
    var v = fd(form);
    if (kind === "bill") {
      var fb = await readAttachment(form.elements.file);
      push("bills", { id: uid(), category: v.category, provider: v.provider, nickname: v.nickname, amount: Number(v.amount) || 0, due: v.due, notes: v.notes, file: fb, paid: false });
      logActivity("bill.created", v.provider); toast("Bill saved.");
    } else if (kind === "expense") {
      var fe = await readAttachment(form.elements.file);
      push("expenses", { id: uid(), category: v.category, vendor: v.vendor, description: v.description, amount: Number(v.amount) || 0, date: v.date, file: fe });
      logActivity("expense.created", v.vendor || v.category); toast("Expense saved.");
    } else if (kind === "maint") {
      push("maintenance", { id: uid(), title: v.title, category: v.category, repeat: Number(v.repeat) || 0, due: v.due, log: [] });
      logActivity("maintenance.created", v.title); toast("Reminder saved.");
    } else if (kind === "warranty") {
      push("warranties", { id: uid(), item: v.item, expires: v.expires }); toast("Warranty saved.");
    } else if (kind === "guest") {
      push("guests", { id: uid(), guest: v.guest, start: v.start, end: v.end }); toast("Access window saved.");
    } else if (kind === "schedule") {
      push("lockschedules", { id: uid(), label: v.label, time: v.time }); toast("Schedule saved.");
    } else if (kind === "scene") {
      push("scenes", { id: uid(), name: v.name }); toast("Scene saved.");
    } else if (kind === "named") {
      push(form.getAttribute("data-key"), { id: uid(), name: v.name });
    } else if (kind === "routine") {
      push("routines", { id: uid(), name: v.name, on: false });
    } else if (kind === "person") {
      push("people", { id: uid(), name: v.name, role: v.role });
    } else if (kind === "utility-bill") {
      await hbSave(form, v);
      return;
    } else if (kind === "ask") {
      chat.push({ who: "user", text: v.q });
      chat.push({ who: "bot", text: assistantAnswer(v.q) });
    }
    route();
    if (kind === "ask") { var c = $("#chat"); if (c) c.scrollTop = c.scrollHeight; var q = $('input[name="q"]'); if (q) q.focus(); }
  });

  document.addEventListener("toggle", function (ev) {
    var d = ev.target;
    if (d && d.matches && d.matches("details.hb-history[data-hb-hist]")) HB.openHistory[d.getAttribute("data-hb-hist")] = d.open;
  }, true);

  document.addEventListener("change", function (ev) {
    var t = ev.target;
    if (t.id === "theme-select") { save("theme", t.value); applyTheme(); }
    else if (t.id === "home-name") { save("homename", t.value.trim() || "Home"); }
    else if (t.id === "remember") { save("remember", t.checked); if (!t.checked) { try { localStorage.removeItem(SESSION_KEY); } catch (e) {} } }
    else if (t.hasAttribute("data-widget")) { var w = load("widgets", {}); w[t.getAttribute("data-widget")] = t.checked; save("widgets", w); }
    else if (t.hasAttribute("data-navshow")) {
      var id = t.getAttribute("data-navshow"), h = navHidden().filter(function (x) { return x !== id; });
      if (!t.checked) h.push(id);
      save("nav.hidden", h); renderNav();
    }
  });

  document.addEventListener("click", function (ev) {
    var t = ev.target.closest("button, a, [data-go]");
    if (!t) return;
    if (t.hasAttribute("data-go")) { location.hash = "#/" + t.getAttribute("data-go"); return; }
    if (t.id === "menu-btn") { $("#sidebar").classList.contains("open") ? closeDrawer() : openDrawer(); return; }
    if (t.id === "scrim") { closeDrawer(); return; }
    if (t.id === "signout") { signOut(); return; }
    if (t.hasAttribute("data-connect")) { startConnect(t.getAttribute("data-connect")); return; }
    if (t.hasAttribute("data-hb-refresh")) { loadHomeBills(true); loadSubs(); loadLoan(); return; }
    if (t.hasAttribute("data-loan-toggle")) { HL.open = !HL.open; rerenderLive(); return; }
    if (t.hasAttribute("data-sub-toggle")) { var sid = t.getAttribute("data-sub-toggle"); HS.open = HS.open === sid ? "" : sid; rerenderLive(); return; }
    if (t.hasAttribute("data-hb-edit")) { HB.editing = t.getAttribute("data-hb-edit"); HB.editError = ""; route(); var f = $('[data-form="utility-bill"] input[name="balanceDue"]'); if (f) f.focus(); return; }
    if (t.hasAttribute("data-hb-cancel")) { HB.editing = ""; HB.editError = ""; route(); return; }
    if (t.hasAttribute("data-disconnect")) { disconnect(t.getAttribute("data-disconnect")); return; }
    if (t.hasAttribute("data-wake-truck")) { toast("Waking Cybertruck…"); loadBattery(true).then(rerenderLive); return; }
    if (t.hasAttribute("data-nest-step")) { nestStep(t.getAttribute("data-id"), t.getAttribute("data-nest-step"), Number(t.getAttribute("data-dir"))); return; }
    if (t.hasAttribute("data-nest-mode")) { nestMode(t.getAttribute("data-id"), t.getAttribute("data-nest-mode")); return; }
    if (t.hasAttribute("data-cam-toggle")) { camToggle(t.getAttribute("data-cam-toggle")); return; }
    if (t.hasAttribute("data-cam-mute")) { camMute(t.getAttribute("data-cam-mute")); return; }
    if (t.hasAttribute("data-cam-tap")) { camTap(t.getAttribute("data-cam-tap")); return; }
    if (t.id === "nav-reset") { save("nav.order", []); save("nav.hidden", []); route(); return; }
    if (t.closest("#nav")) { closeDrawer(); return; }
    if (t.hasAttribute("data-quick")) { toast(t.getAttribute("data-quick") + ": no linked integration can confirm this, so nothing was changed."); return; }
    if (t.hasAttribute("data-scene")) { toast(t.getAttribute("data-scene") + " scene: no linked lights can confirm this, so nothing was changed."); return; }
    if (t.hasAttribute("data-del")) {
      var key = t.getAttribute("data-del"), id = t.getAttribute("data-id");
      save(key, load(key, []).filter(function (x) { return x.id !== id; }));
      route(); return;
    }
    if (t.hasAttribute("data-paid")) {
      var pid = t.getAttribute("data-paid");
      save("bills", bills().map(function (b) { if (b.id === pid) { b.paid = true; b.paidOn = todayISO(); } return b; }));
      logActivity("bill.paid", ""); route(); return;
    }
    if (t.hasAttribute("data-service")) {
      var sid = t.getAttribute("data-service");
      save("maintenance", maint().map(function (m) {
        if (m.id === sid) {
          m.log = (m.log || []).concat([todayISO()]);
          if (m.repeat > 0) { var d = new Date(m.due + "T12:00:00"); d.setDate(d.getDate() + m.repeat); m.due = d.toISOString().slice(0, 10); }
        }
        return m;
      }));
      logActivity("maintenance.serviced", ""); route(); return;
    }
    if (t.hasAttribute("data-file")) {
      var list = load(t.getAttribute("data-file"), []);
      var item = list.filter(function (x) { return x.id === t.getAttribute("data-id"); })[0];
      if (item && item.file && /^data:(application\/pdf|image\/(png|jpeg|jpg|webp|gif|heic));/i.test(item.file.data)) {
        var bin = atob(item.file.data.split(",")[1]);
        var bytes = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        var url = URL.createObjectURL(new Blob([bytes], { type: item.file.type }));
        window.open(url, "_blank", "noopener");
      }
      return;
    }
    if (t.hasAttribute("data-routine")) {
      var rid = t.getAttribute("data-routine");
      save("routines", load("routines", []).map(function (r) { if (r.id === rid) r.on = !r.on; return r; }));
      route(); return;
    }
    if (t.hasAttribute("data-read")) {
      save("notifications", load("notifications", []).map(function (n) { n.read = true; return n; }));
      route(); return;
    }
    if (t.hasAttribute("data-move")) {
      var mid = t.getAttribute("data-move"), dir = Number(t.getAttribute("data-dir"));
      var order = navOrder(), idx = order.indexOf(mid), j = idx + dir;
      if (idx >= 0 && j >= 0 && j < order.length) { order.splice(idx, 1); order.splice(j, 0, mid); save("nav.order", order); route(); }
    }
  });

  window.addEventListener("hashchange", route);
  window.addEventListener("online", renderPills);
  window.addEventListener("offline", renderPills);


  /* ---------- Live integrations (Tesla battery + Google Nest via personal backend) ---------- */
  var API_URL = String(CFG.API_URL || "").trim();
  var TESLA_CLIENT_ID = String(CFG.TESLA_CLIENT_ID || "").trim();
  var NEST_PROJECT_ID = String(CFG.NEST_PROJECT_ID || "").trim();
  var SITE_ORIGIN = "https://home.enriqueesparza.com";
  var PENDING_KEY = "homeapp_pending_oauth";

  var LIVE = {
    started: false, loading: false, apiError: "",
    statusKnown: false, teslaConnected: false, nestConnected: false,
    battery: null, asleep: false, batteryAt: null, batteryError: "",
    nestLoaded: false, nestError: "", devices: [], busy: false
  };

  function apiConfigured() { return /^https:\/\/script\.google\.com\//.test(API_URL); }

  async function api(action, extra) {
    if (!apiConfigured()) return { ok: false, error: "api_not_configured" };
    var s = readSession();
    if (!s) return { ok: false, error: "signed_out" };
    var body = Object.assign({ idToken: s.cred, action: action }, extra || {});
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
      return data && typeof data === "object" ? data : { ok: false, error: "bad_response" };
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
    renderNav(); renderPills();
    $("#view").innerHTML = VIEWS[id]();
    window.scrollTo(0, y);
    camSyncAfterRender();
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
    else { LIVE.battery = null; LIVE.batteryAt = null; }
    if (LIVE.nestConnected) jobs.push(loadNest());
    else { LIVE.devices = []; LIVE.nestLoaded = false; }
    await Promise.all(jobs);
    LIVE.loading = false;
    rerenderLive();
  }

  async function loadBattery(wake) {
    var r = await api("teslaBattery", wake ? { wake: true } : {});
    if (r.ok && r.connected === false) { LIVE.teslaConnected = false; LIVE.battery = null; return; }
    if (r.ok) {
      LIVE.teslaConnected = true;
      LIVE.battery = (r.battery_level === null || r.battery_level === undefined) ? null : Number(r.battery_level);
      LIVE.asleep = !!r.asleep;
      LIVE.batteryAt = r.updated_at || null;
      LIVE.batteryError = "";
    } else {
      LIVE.batteryError = r.error || "network";
      if (r.battery_level !== undefined && r.battery_level !== null) LIVE.battery = Number(r.battery_level);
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

  /* OAuth start */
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
    loadHomeBills(false);
    await refreshLive();
  }

  async function disconnect(provider) {
    var label = provider === "tesla" ? "Tesla" : "Google Nest";
    if (!window.confirm("Disconnect " + label + " from HOME APP?")) return;
    var r = await api(provider === "tesla" ? "disconnectTesla" : "disconnectNest");
    if (r.ok) {
      if (provider === "tesla") { LIVE.teslaConnected = false; LIVE.battery = null; }
      else { LIVE.nestConnected = false; LIVE.devices = []; camStopAll(); }
      toast(label + " disconnected.");
    } else toast(apiErrorText(r.error));
    rerenderLive();
  }

  /* Nest helpers */
  function nestThermostats() { return LIVE.devices.filter(function (d) { return d.kind === "thermostat"; }); }
  function nestCameras() { return LIVE.devices.filter(function (d) { return d.kind === "camera"; }); }
  function fmtF(v) { return (v === null || v === undefined || isNaN(Number(v))) ? "&mdash;" : Math.round(Number(v)) + "&deg;"; }
  function modeLabel(m) { return { HEAT: "Heat", COOL: "Cool", HEATCOOL: "Heat \u00b7 Cool", OFF: "Off" }[m] || (m ? String(m) : "\u2014"); }
  function hvacLabel(s) { return { HEATING: "Heating", COOLING: "Cooling", OFF: "Idle" }[s] || ""; }
  function deviceTitle(d) { return d.room || d.name || "Nest"; }

  function connectNestButton(label) {
    if (!apiConfigured()) return "";
    return '<button class="btn auto" type="button" data-connect="nest">' + esc(label || "Connect Google Nest") + "</button>";
  }

  function nestNotice() {
    if (!apiConfigured()) return '<div class="note">The live backend is not deployed yet, so Google Nest readings are not available.</div>';
    if (LIVE.apiError) return '<div class="note">' + esc(apiErrorText(LIVE.apiError)) + "</div>";
    if (!LIVE.statusKnown) return '<div class="note">Checking Google Nest\u2026</div>';
    if (!LIVE.nestConnected) return '<div class="note">Google Nest is not connected. <span class="nest-cta">' + connectNestButton() + "</span></div>";
    if (LIVE.nestError) return '<div class="note">' + esc(apiErrorText(LIVE.nestError)) + "</div>";
    return "";
  }

  function climateTargetText(d) {
    var h = d.heatSetpointF, c = d.coolSetpointF;
    var hasH = h !== null && h !== undefined && !isNaN(Number(h));
    var hasC = c !== null && c !== undefined && !isNaN(Number(c));
    var mode = d.mode || "";
    if (mode === "HEAT") return hasH ? "Heat to " + fmtF(h) : "";
    if (mode === "COOL") return hasC ? "Cool to " + fmtF(c) : "";
    if (mode === "HEATCOOL") return hasH && hasC ? "Heat " + fmtF(h) + " \u00b7 Cool " + fmtF(c) : hasH ? "Heat to " + fmtF(h) : hasC ? "Cool to " + fmtF(c) : "";
    // Off (or unknown mode): still show any saved target Nest reports.
    var saved = [];
    if (hasH) saved.push("Heat to " + fmtF(h));
    if (hasC) saved.push("Cool to " + fmtF(c));
    return saved.join(" \u00b7 ");
  }
  function climateStatusText(d) {
    var mode = d.mode || "";
    if (!mode) return "";
    if (mode === "OFF") return "Off";
    var hv = hvacLabel(d.hvacStatus);
    return "On \u00b7 " + modeLabel(mode) + (hv && hv !== "Idle" ? " \u00b7 " + hv : "");
  }


  /* ---------- Nest-style circular thermostat dial ---------- */
  var DIAL_MIN = 50, DIAL_MAX = 90;          // Nest setpoint range used by the -/+ controls
  var DIAL_START = 135, DIAL_SWEEP = 270;    // degrees, clockwise from lower-left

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
    if (!mode) return "Status unknown";
    if (mode === "OFF") return "Off";
    var hvac = d.hvacStatus || "";
    if (hvac === "HEATING") return "On \u00b7 Heating";
    if (hvac === "COOLING") return "On \u00b7 Cooling";
    return "On \u00b7 " + modeLabel(mode);
  }

  function dialTargetText(d) {
    var mode = d.mode || "";
    var h = dialNum(d.heatSetpointF), c = dialNum(d.coolSetpointF);
    if (mode === "HEAT") return h === null ? "" : "Set to Heat " + dialDeg(h);
    if (mode === "COOL") return c === null ? "" : "Set to Cool " + dialDeg(c);
    if (mode === "HEATCOOL") {
      if (h !== null && c !== null) return "Heat " + dialDeg(h) + " \u00b7 Cool " + dialDeg(c);
      if (h !== null) return "Set to Heat " + dialDeg(h);
      if (c !== null) return "Set to Cool " + dialDeg(c);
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
    if (st !== "off" && cur !== null) {
      var ca = dialAngle(cur);
      var target = st === "cooling" || (mode === "COOL") ? cool : heat;
      var ta = target !== null && mode !== "HEATCOOL" ? dialAngle(target) : null;
      var from = DIAL_START, to = ca;
      if (ta !== null) { from = Math.min(ca, ta); to = Math.max(ca, ta); }
      if (to - from > 0.5) active = '<path class="dial-active" d="' + dialArc(cx, cy, 128, from, to) + '"/>';
    }

    function marker(v, cls, r) {
      var ang = dialAngle(v);
      if (ang === null) return "";
      var p = dialXY(cx, cy, 128, ang);
      return '<circle class="' + cls + '" cx="' + p[0] + '" cy="' + p[1] + '" r="' + r + '"/>';
    }
    var marks = "";
    if (showHeat) marks += marker(heat, "dial-set dial-set-heat", 7);
    if (showCool) marks += marker(cool, "dial-set dial-set-cool", 7);
    if (cur !== null) marks += marker(cur, "dial-cur", 5);

    var room = deviceTitle(d);
    var status = dialStatusText(d) + (d.online === false ? " \u00b7 Offline" : "");
    var target = dialTargetText(d);
    var hum = d.humidity == null ? "" : "Humidity " + d.humidity + "%";

    return '<svg class="dial-svg state-' + st + '" viewBox="0 0 300 300" role="img" aria-label="' +
      esc(room + ": " + status + ", currently " + dialDeg(cur) + (target ? ", " + target : "")) + '">' +
      "<defs>" +
        '<linearGradient id="' + uid + 'b" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#f4f4f6"/><stop offset="0.25" stop-color="#9a9aa0"/><stop offset="0.5" stop-color="#e6e6ea"/><stop offset="0.75" stop-color="#7d7d84"/><stop offset="1" stop-color="#cfcfd4"/></linearGradient>' +
        '<radialGradient id="' + uid + 'f" cx="0.5" cy="0.38" r="0.7"><stop offset="0" stop-color="#2a2a2e"/><stop offset="1" stop-color="#0b0b0d"/></radialGradient>' +
        '<linearGradient id="' + uid + 'h" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#ffb340"/><stop offset="1" stop-color="#ff6a00"/></linearGradient>' +
        '<linearGradient id="' + uid + 'c" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#64d2ff"/><stop offset="1" stop-color="#0a84ff"/></linearGradient>' +
      "</defs>" +
      '<circle class="dial-glow" cx="150" cy="150" r="140"/>' +
      '<circle class="dial-bezel" cx="150" cy="150" r="144" fill="url(#' + uid + 'b)"/>' +
      '<circle class="dial-bezel-inner" cx="150" cy="150" r="136"/>' +
      '<circle class="dial-face" cx="150" cy="150" r="134" fill="url(#' + uid + 'f)"/>' +
      '<path class="dial-track" d="' + dialArc(cx, cy, 128, DIAL_START, DIAL_START + DIAL_SWEEP) + '"/>' +
      active.replace('class="dial-active"', 'class="dial-active" stroke="url(#' + uid + (st === "cooling" ? "c" : "h") + ')"') +
      ticks + marks +
      '<text class="dial-room" x="150" y="104" text-anchor="middle">' + esc(room) + "</text>" +
      '<text class="dial-status" x="150" y="126" text-anchor="middle">' + esc(status) + "</text>" +
      '<text class="dial-temp" x="150" y="184" text-anchor="middle">' + esc(dialDeg(cur)) + "</text>" +
      '<text class="dial-target" x="150" y="212" text-anchor="middle">' + esc(target) + "</text>" +
      '<text class="dial-hum" x="150" y="232" text-anchor="middle">' + esc(hum) + "</text>" +
      "</svg>";
  }


  function thermostatCard(d) {
    var mode = d.mode || "";
    if (mode && mode !== "OFF") save("nest.lastMode." + d.id, mode);
    var canHeat = mode === "HEAT" || mode === "HEATCOOL";
    var canCool = mode === "COOL" || mode === "HEATCOOL";
    var modes = (d.availableModes && d.availableModes.length ? d.availableModes : ["HEAT", "COOL", "HEATCOOL", "OFF"])
      .filter(function (m) { return ["HEAT", "COOL", "HEATCOOL", "OFF"].indexOf(m) >= 0; });
    var step = function (which, val, enabled) {
      return '<div class="tstat-set"><div class="label">' + (which === "heat" ? "Heat to" : "Cool to") + '</div><div class="tstat-ctl">' +
        '<button class="btn secondary sm" type="button" data-nest-step="' + which + '" data-id="' + esc(d.id) + '" data-dir="-1"' + (enabled && !LIVE.busy ? "" : " disabled") + ' aria-label="Lower">&minus;</button>' +
        '<span class="tstat-val">' + fmtF(val) + "</span>" +
        '<button class="btn secondary sm" type="button" data-nest-step="' + which + '" data-id="' + esc(d.id) + '" data-dir="1"' + (enabled && !LIVE.busy ? "" : " disabled") + ' aria-label="Raise">+</button>' +
        "</div></div>";
    };
    var sets = "";
    if (canHeat) sets += step("heat", d.heatSetpointF, true);
    if (canCool) sets += step("cool", d.coolSetpointF, true);
    var hint = mode === "OFF" ? "Tap the dial center to turn on" : "Drag a dial knob to change the target \u00b7 tap the center to turn off";
    return '<section class="card tstat dial-card" data-dial-id="' + esc(d.id) + '" data-mode="' + esc(mode) + '"' +
      ' data-heat="' + esc(d.heatSetpointF == null ? "" : d.heatSetpointF) + '" data-cool="' + esc(d.coolSetpointF == null ? "" : d.coolSetpointF) + '">' +
      '<div class="dial-wrap">' + dialSvg(d) +
        '<svg class="dial-hit" viewBox="0 0 300 300" aria-hidden="true">' +
          '<circle class="dial-ring-hit" cx="150" cy="150" r="128" data-dial-ring="' + esc(d.id) + '"/>' +
          '<circle class="dial-center-hit" cx="150" cy="150" r="98" data-dial-center="' + esc(d.id) + '" role="button" aria-label="Turn thermostat on or off"/>' +
        "</svg>" +
      "</div>" +
      (sets ? '<div class="tstat-sets dial-steps">' + sets + "</div>" : "") +
      '<div class="chips mt12 dial-modes">' + modes.map(function (m) {
        return '<button class="chip' + (m === mode ? " active" : "") + '" type="button" data-nest-mode="' + m + '" data-id="' + esc(d.id) + '"' + (LIVE.busy ? " disabled" : "") + ">" + esc(modeLabel(m)) + "</button>";
      }).join("") + "</div>" +
      '<p class="muted small dial-hint">' + esc(hint) + "</p></section>";
  }

  function thermostatsBlock() {
    var list = nestThermostats();
    var notice = nestNotice();
    if (notice) return notice;
    if (!list.length) return '<div class="note">Google Nest is connected, but it reported no thermostats.</div>';
    return '<div class="grid g2">' + list.map(thermostatCard).join("") + "</div>";
  }

  function cameraCard(d) {
    var type = d.type === "DOORBELL" ? "Doorbell" : d.type === "DISPLAY" ? "Display" : "Camera";
    return '<div class="card stat"><div class="label">' + esc(type) + '</div><div class="value cam-name">' + esc(deviceTitle(d)) + '</div><div class="desc">' +
      (d.online === null || d.online === undefined ? "Status unknown" : d.online ? "Online" : "Offline") + "</div></div>";
  }

  function camerasBlock() {
    var notice = nestNotice();
    if (notice) return notice;
    var cams = nestCameras();
    if (!cams.length) return '<p class="empty">Google Nest is connected, but it reported no cameras or doorbells.</p>';
    return camerasLiveBlock();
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

  function integrationRow(provider, name, desc, connected) {
    var right;
    if (!apiConfigured()) right = '<span class="badge">Backend not deployed</span>';
    else if (!LIVE.statusKnown) right = '<span class="badge">' + (LIVE.apiError ? "Unavailable" : "Checking\u2026") + "</span>";
    else if (connected) right = '<span class="badge paid">Connected</span> <button class="btn secondary sm" type="button" data-disconnect="' + provider + '">Disconnect</button>';
    else right = '<button class="btn sm" type="button" data-connect="' + provider + '">Connect ' + esc(name) + "</button>";
    return '<div class="row mt"><span class="grow">' + esc(name) + '<div class="muted small">' + esc(desc) + '</div></span><span class="right">' + right + "</span></div>";
  }


  /* ---------- Nest live cameras (WebRTC via SDM CameraLiveStream) ---------- */
  var CAM = {};            // device id -> stream session
  var CAM_STOPPED = {};    // device id -> user pressed Stop (no auto-restart until Play)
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
  // protocols unknown (older backend not yet redeployed) -> try WebRTC and report honestly if Nest refuses.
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
    return (id === "overview" || id === "security") && !$("#app").hidden;
  }
  function camCardsOnPage() { return $$("[data-cam-id]").length > 0; }

  function camBadge(s, d) {
    if (camRtspOnly(d)) return ["RTSP only", ""];
    if (d && d.online === false) return ["Offline", "overdue"];
    switch (s.state) {
      case "live": return ["Live", "paid"];
      case "connecting": return ["Connecting\u2026", ""];
      case "error": return ["Unavailable", "overdue"];
      case "stopped": return ["Stopped", ""];
      default: return ["Ready", ""];
    }
  }

  function camCardHtml(d) {
    var s = camSession(d.id);
    var type = d.type === "DOORBELL" ? "Doorbell" : d.type === "DISPLAY" ? "Display" : "Camera";
    var b = camBadge(s, d);
    var rtsp = camRtspOnly(d);
    var running = s.state === "live" || s.state === "connecting";
    var room = d.room && d.room !== d.name ? d.room : "";
    var sub = [type, room, d.online === false ? "Offline" : ""].filter(Boolean).join(" \u00b7 ");
    var overlay = "";
    if (rtsp) overlay = "This camera only offers an RTSP stream, which web browsers cannot play directly.";
    else if (s.msg) overlay = s.msg;
    else if (s.state === "stopped") overlay = "Stopped";
    else if (s.state === "idle") overlay = "Tap Play to start";
    return '<article class="card cam-card" data-cam-id="' + esc(d.id) + '">' +
      '<div class="cam-screen">' +
        '<video class="cam-video" data-cam-video="' + esc(d.id) + '" autoplay playsinline muted></video>' +
        '<span class="cam-overlay" data-cam-overlay' + (overlay && !(s.state === "live") ? "" : " hidden") + '>' + esc(overlay) + "</span>" +
        '<button class="cam-tap" type="button" data-cam-tap="' + esc(d.id) + '"' + (s.needsTap ? "" : " hidden") + ">Tap to play</button>" +
        '<span class="cam-live-dot" data-cam-dot' + (s.state === "live" ? "" : " hidden") + "></span>" +
      "</div>" +
      '<div class="cam-foot">' +
        '<div class="cam-meta"><div class="cam-title">' + esc(d.name || deviceTitle(d)) + '</div><div class="muted small">' + esc(sub) + "</div></div>" +
        '<span class="badge' + (b[1] ? " " + b[1] : "") + '" data-cam-badge>' + esc(b[0]) + "</span>" +
      "</div>" +
      '<div class="cam-actions">' +
        '<button class="btn secondary sm" type="button" data-cam-toggle="' + esc(d.id) + '"' + (rtsp ? " disabled" : "") + ">" + (running ? "Stop" : "Play") + "</button>" +
        '<button class="btn secondary sm" type="button" data-cam-mute="' + esc(d.id) + '"' + (rtsp ? " disabled" : "") + ">" + (s.muted ? "Unmute" : "Mute") + "</button>" +
      "</div></article>";
  }

  function camerasLiveBlock() {
    var cams = nestCameras();
    return '<div class="grid ' + (cams.length === 1 ? "g1" : "g2") + ' cam-grid">' + cams.map(camCardHtml).join("") + "</div>";
  }

  function camUpdateUi(id) {
    var d = camById(id);
    $$("[data-cam-id]").forEach(function (card) {
      if (card.getAttribute("data-cam-id") !== id) return;
      var s = camSession(id);
      var b = camBadge(s, d);
      var badge = $("[data-cam-badge]", card);
      if (badge) { badge.textContent = b[0]; badge.className = "badge" + (b[1] ? " " + b[1] : ""); }
      var running = s.state === "live" || s.state === "connecting";
      var tg = $("[data-cam-toggle]", card); if (tg) tg.textContent = running ? "Stop" : "Play";
      var mu = $("[data-cam-mute]", card); if (mu) mu.textContent = s.muted ? "Unmute" : "Mute";
      var ov = $("[data-cam-overlay]", card);
      if (ov) {
        var txt = "";
        if (camRtspOnly(d)) txt = "This camera only offers an RTSP stream, which web browsers cannot play directly.";
        else if (s.msg) txt = s.msg;
        else if (s.state === "stopped") txt = "Stopped";
        else if (s.state === "idle") txt = "Tap Play to start";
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
    if (r && r.detail === "FAILED_PRECONDITION") return "Nest says this camera is not available for streaming right now (it may be offline or turned off).";
    if (r && r.detail === "PERMISSION_DENIED") return "Nest denied camera access. Check the camera permissions granted to HOME APP in Google's partner connections.";
    return "Could not start the live feed" + (r && r.detail ? " (" + r.detail + ")" : "") + ".";
  }

  async function camStart(id) {
    var d = camById(id);
    if (!d || camRtspOnly(d)) { camUpdateUi(id); return; }
    var s = camSession(id);
    if (s.state === "connecting" || s.state === "live") return;
    if (!window.RTCPeerConnection) { s.state = "error"; s.msg = "This browser does not support live video (WebRTC)."; camUpdateUi(id); return; }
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
    // SDM requires the offer in this exact order: audio (recvonly), video (recvonly), then a data channel.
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
    // Battery doorbells can't extend a WebRTC session: restart it with a fresh offer instead.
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
          var sess = readSession();
          if (sess) navigator.sendBeacon(API_URL, new Blob([JSON.stringify({ idToken: sess.cred, action: "nestWebRtcStop", device: id, mediaSessionId: sid })], { type: "text/plain;charset=utf-8" }));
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

  // Called after every view render (route / rerenderLive): re-attach streams and auto-start on Overview/Security.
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

  window.addEventListener("pagehide", function () { camStopAll({ unload: true }); });
  document.addEventListener("visibilitychange", function () {
    // Stop streams while the app is in the background to save camera battery/bandwidth; resume on return.
    if (document.hidden) camStopAll();
    else if (camSectionActive()) { Object.keys(CAM).forEach(function (id) { if (CAM[id].state === "stopped" && !CAM_STOPPED[id]) CAM[id].state = "idle"; }); camSyncAfterRender(); }
  });


  /* ---------- Dial interaction: drag ring knobs, tap center to toggle On/Off ---------- */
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
    // Map angle onto the 270-degree sweep starting at 135deg.
    var rel = a - DIAL_START;
    if (rel < 0) rel += 360;
    if (rel > DIAL_SWEEP) rel = (rel - DIAL_SWEEP) < (360 - rel) ? DIAL_SWEEP : 0; // in the bottom gap: snap to nearest end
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
    return null; // Off: ring drag does nothing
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
      if (mode === "HEAT") t.textContent = "Set to Heat " + temp + "\u00b0";
      else if (mode === "COOL") t.textContent = "Set to Cool " + temp + "\u00b0";
      else if (mode === "HEATCOOL") t.textContent = "Heat " + (heat === null ? "\u2014" : Math.round(heat) + "\u00b0") + " \u00b7 Cool " + (cool === null ? "\u2014" : Math.round(cool) + "\u00b0");
    }
    var vals = $$(".tstat-set", card);
    vals.forEach(function (s) {
      var lbl = $(".label", s), v = $(".tstat-val", s);
      if (lbl && v && ((which === "heat" && lbl.textContent === "Heat to") || (which === "cool" && lbl.textContent === "Cool to"))) v.textContent = temp + "\u00b0";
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

  // Center tap toggles Off <-> last active mode. Ring drags never reach this (different hit circle).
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

  /* ---------- Boot ---------- */
  (async function boot() {
    var s = readSession();
    if (s && CLIENT_ID) {
      var exp = await verifyCredential(s.cred);
      if (exp) { showApp(); return; }
    }
    clearSession();
    showGate();
  })();
})();
