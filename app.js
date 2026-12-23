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
    { id: "bills", label: "Utilities & Home Bills" },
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
    var n = unreadCount();
    var html = (n ? '<button class="pill alert" type="button" data-go="settings">' + n + " unread</button>" : "") +
      '<span class="pill">' + esc(load("mode", "Home")) + " mode</span>";
    $("#topbar").innerHTML = html + '<span class="spacer"></span>';
    $("#top-pills-mobile").innerHTML = html;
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
      if (LIVE.nestConnected && th0 && th0.ambientTempF != null) stats.push(["Climate", fmtF(th0.ambientTempF), esc(deviceTitle(th0)) + " · " + esc(modeLabel(th0.mode))]);
      else stats.push(["Climate", "&mdash;", LIVE.nestConnected ? "Nest reported no thermostat reading." : "No Nest thermostat reading is available."]);
    }
    if (on("devices")) stats.push(["Devices", "0", "0 of " + INTEGRATIONS.length + " manufacturer accounts linked."]);
    if (on("connectivity")) stats.push(["This browser", navigator.onLine ? "Online" : "Offline", "Home network gear is separate and not linked."]);
    if (on("automations")) stats.push(["Automations", String(load("routines", []).filter(function (r) { return r.on; }).length), "Enabled routines"]);
    if (on("notifications")) stats.push(["Notifications", String(unreadCount()), "Unread"]);

    var upcoming = b.filter(function (x) { return !x.paid; }).sort(function (a, c) { return String(a.due).localeCompare(String(c.due)); }).slice(0, 4);
    var nextMaint = m.filter(function (x) { return !x.done; }).sort(function (a, c) { return String(a.due).localeCompare(String(c.due)); }).slice(0, 4);

    var statsHtml = stats.length ? '<div class="grid g4">' + stats.map(function (s) {
      return '<div class="card stat"><div class="label">' + s[0] + '</div><div class="value">' + s[1] + '</div><div class="desc">' + s[2] + "</div></div>";
    }).join("") + "</div>" : "";
    var quick = '<section class="card"><h2>Quick controls</h2><div class="chips">' +
      ["Lock all doors", "Turn off all lights", "Activate security", "Home", "Away", "Sleep"].map(function (c) { return '<button class="chip" type="button" data-quick="' + esc(c) + '">' + esc(c) + "</button>"; }).join("") +
      '</div><p class="muted small" class="mt12">Commands are sent only to a linked integration. Nothing is marked successful unless that integration confirms it.</p></section>';
    var billsCard = !on("bills") ? "" : '<section class="card"><h2>Upcoming bills</h2>' + (upcoming.length ? '<div class="list">' + upcoming.map(function (x) {
      return '<div class="row"><span class="grow">' + esc(x.provider || x.nickname || x.category) + '</span><span class="right">' + money(x.amount) + " &middot; " + esc(x.due) + (isOverdue(x) ? ' <span class="badge overdue">Overdue</span>' : "") + "</span></div>";
    }).join("") + "</div>" : '<p class="empty">No upcoming bills.</p>') + "</section>";
    var maintCard = !on("maintenance") ? "" : '<section class="card"><h2>Maintenance</h2>' + (nextMaint.length ? '<div class="list">' + nextMaint.map(function (x) {
      return '<div class="row"><span class="grow">' + esc(x.title) + '</span><span class="right">' + esc(x.due) + "</span></div>";
    }).join("") + "</div>" : '<p class="empty">No maintenance scheduled.</p>') + "</section>";

    return '<div class="overview">' + statsHtml + quick +
      (LIVE.nestConnected && nestThermostats().length ? '<section class="card"><h2>Climate</h2>' + thermostatsBlock() + "</section>" : "") +
      '<div class="overview-bottom"><div class="overview-lists">' + billsCard + maintCard + "</div>" + truckCard() + "</div></div>";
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
    return header("Energy Management", "Energy costs come from the utility bills saved in Utilities & Home Bills.") +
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

  var BILL_CATS = ["Electricity", "Gas", "Water", "Trash", "Internet", "Phone", "Insurance", "Mortgage", "HOA", "Other"];
  VIEWS.bills = function () {
    var b = bills();
    var now = new Date();
    var ym = todayISO().slice(0, 7), y = String(now.getFullYear());
    var rows = b.slice().sort(function (a, c) { return String(a.due).localeCompare(String(c.due)); });
    return header("Utilities & Home Bills", "Manual entry and PDF statements. Payments are recorded here and are never sent to a bank automatically.") +
      '<div class="grid g3"><div class="card stat"><div class="label">This month</div><div class="value">' + money(sumIn(b, "due", ym)) + '</div></div>' +
      '<div class="card stat"><div class="label">This year</div><div class="value">' + money(sumIn(b, "due", y)) + '</div></div>' +
      '<div class="card stat"><div class="label">Overdue</div><div class="value">' + b.filter(isOverdue).length + "</div></div></div>" +
      '<section class="card mt"><h2>Add a bill</h2><form data-form="bill"><div class="form-grid">' +
      '<label class="field">Category<select name="category">' + BILL_CATS.map(function (c) { return "<option>" + c + "</option>"; }).join("") + "</select></label>" +
      '<label class="field">Provider<input name="provider" maxlength="60" required></label>' +
      '<label class="field">Nickname<input name="nickname" maxlength="60"></label>' +
      '<label class="field">Amount<input name="amount" type="number" min="0" step="0.01" required></label>' +
      '<label class="field">Due date<input name="due" type="date" value="' + todayISO() + '" required></label>' +
      '<label class="field">PDF or photo<input name="file" type="file" accept="application/pdf,image/*"></label>' +
      '</div><label class="field" class="mt12">Notes<textarea name="notes" maxlength="500"></textarea></label>' +
      '<div class="form-actions"><button class="btn" type="submit">Save bill</button></div>' +
      '<p class="muted small" class="mt12">Email bill recognition stays off until an authorized mailbox is connected.</p></form></section>' +
      '<section class="card mt"><h2>Bills</h2>' + (rows.length ? '<div class="table-wrap"><table><thead><tr><th>Provider</th><th>Category</th><th>Amount</th><th>Due</th><th>Status</th><th>File</th><th></th></tr></thead><tbody>' +
        rows.map(function (x) {
          var st = x.paid ? '<span class="badge paid">Paid</span>' : (isOverdue(x) ? '<span class="badge overdue">Overdue</span>' : '<span class="badge">Due</span>');
          return "<tr><td>" + esc(x.provider) + (x.nickname ? '<div class="muted small">' + esc(x.nickname) + "</div>" : "") + "</td><td>" + esc(x.category) + "</td><td>" + money(x.amount) + "</td><td>" + esc(x.due) + "</td><td>" + st + "</td><td>" +
            (x.file ? '<button class="btn secondary sm" data-file="bills" data-id="' + x.id + '">View</button>' : '<span class="muted">&mdash;</span>') + '</td><td class="nowrap">' +
            (x.paid ? "" : '<button class="btn secondary sm" data-paid="' + x.id + '">Record payment</button> ') +
            '<button class="btn secondary sm" data-del="bills" data-id="' + x.id + '">Delete</button></td></tr>';
        }).join("") + "</tbody></table></div>" : '<p class="empty">No bills saved yet.</p>') + "</section>";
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
    } else if (kind === "ask") {
      chat.push({ who: "user", text: v.q });
      chat.push({ who: "bot", text: assistantAnswer(v.q) });
    }
    route();
    if (kind === "ask") { var c = $("#chat"); if (c) c.scrollTop = c.scrollHeight; var q = $('input[name="q"]'); if (q) q.focus(); }
  });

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
    if (t.hasAttribute("data-disconnect")) { disconnect(t.getAttribute("data-disconnect")); return; }
    if (t.hasAttribute("data-wake-truck")) { toast("Waking Cybertruck…"); loadBattery(true).then(rerenderLive); return; }
    if (t.hasAttribute("data-nest-step")) { nestStep(t.getAttribute("data-id"), t.getAttribute("data-nest-step"), Number(t.getAttribute("data-dir"))); return; }
    if (t.hasAttribute("data-nest-mode")) { nestMode(t.getAttribute("data-id"), t.getAttribute("data-nest-mode")); return; }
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
    var a = document.activeElement;
    if (a && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName) && $("#view").contains(a)) return;
    var y = window.scrollY;
    var id = currentSection();
    renderNav(); renderPills();
    $("#view").innerHTML = VIEWS[id]();
    window.scrollTo(0, y);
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
    await refreshLive();
  }

  async function disconnect(provider) {
    var label = provider === "tesla" ? "Tesla" : "Google Nest";
    if (!window.confirm("Disconnect " + label + " from HOME APP?")) return;
    var r = await api(provider === "tesla" ? "disconnectTesla" : "disconnectNest");
    if (r.ok) {
      if (provider === "tesla") { LIVE.teslaConnected = false; LIVE.battery = null; }
      else { LIVE.nestConnected = false; LIVE.devices = []; }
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

  function thermostatCard(d) {
    var mode = d.mode || "";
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
    var sub = [modeLabel(mode), hvacLabel(d.hvacStatus), d.online === false ? "Offline" : ""].filter(Boolean).join(" \u00b7 ");
    return '<section class="card tstat"><div class="tstat-head"><div><h2>' + esc(deviceTitle(d)) + '</h2><div class="muted small">' + esc(sub) + "</div></div>" +
      '<div class="tstat-now"><div class="value">' + fmtF(d.ambientTempF) + '</div><div class="muted small">' + (d.humidity == null ? "" : "Humidity " + esc(d.humidity) + "%") + "</div></div></div>" +
      (sets ? '<div class="tstat-sets">' + sets + "</div>" : "") +
      '<div class="chips mt12">' + modes.map(function (m) {
        return '<button class="chip' + (m === mode ? " active" : "") + '" type="button" data-nest-mode="' + m + '" data-id="' + esc(d.id) + '"' + (LIVE.busy ? " disabled" : "") + ">" + esc(modeLabel(m)) + "</button>";
      }).join("") + "</div></section>";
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
    return '<div class="grid g3">' + cams.map(cameraCard).join("") + "</div>";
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
