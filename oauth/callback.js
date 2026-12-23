/* HOME APP OAuth callback (Tesla / Google Nest).
   Validates the OAuth state against this tab's sessionStorage, stores the
   authorization code in sessionStorage, strips it from the URL, and returns
   to "/" where the signed-in app exchanges it through the backend. */
(function () {
  "use strict";
  var provider = document.body.getAttribute("data-oauth-provider");
  var q = new URLSearchParams(location.search);
  var pending = { provider: provider, at: Date.now() };
  var saved = null;
  try { saved = sessionStorage.getItem("homeapp_oauth_state_" + provider); } catch (e) {}
  try { sessionStorage.removeItem("homeapp_oauth_state_" + provider); } catch (e) {}

  var code = q.get("code") || "";
  var state = q.get("state") || "";
  if (q.get("error")) {
    pending.error = q.get("error") === "access_denied" ? "cancelled" : "provider_error";
  } else if (!saved || !state || saved !== state) {
    pending.error = "state_mismatch";
  } else if (!code) {
    pending.error = "missing_code";
  } else {
    pending.code = code;
  }
  try { sessionStorage.setItem("homeapp_pending_oauth", JSON.stringify(pending)); } catch (e) {}
  try { history.replaceState(null, "", location.pathname); } catch (e) {}
  location.replace("/");
})();
