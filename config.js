// HOME APP configuration for GitHub Pages.
//
// GOOGLE_CLIENT_ID: the OAuth 2.0 Web client ID from Google Cloud Console
// (APIs & Services > Credentials), created under the owner's personal Google
// account. Add this site's https:// custom-domain origin as an Authorized JavaScript origin.
// While this is empty, the sign-in screen shows the Google button disabled
// with a short "not configured yet" note.
//
// TESLA_CLIENT_ID / NEST_PROJECT_ID / API_URL: public IDs and the personal backend URL.
//
// OWNER_EMAIL_SHA256: SHA-256 hex digest of the one allowed Google account
// email (lowercase, trimmed). The email itself is never stored in this site.
window.HOME_APP_CONFIG = {
  GOOGLE_CLIENT_ID: "655962914835-qmb5bt6fl0h458bdvqbe80q1nu0aprj1.apps.googleusercontent.com",
  OWNER_EMAIL_SHA256: "dfda0ec07ff09758fdb6f6d99938078b19ce9c5afc6797c518040ff30c3e011c",

  // Public identifiers only (no secrets belong in this site).
  TESLA_CLIENT_ID: "4a731364-5fe4-4322-b475-59db291e9097",
  NEST_PROJECT_ID: "adc5ce98-ecb1-43a5-8049-cd3abf103e27",

  // Deployed Google Apps Script Web App URL (https://script.google.com/macros/s/.../exec).
  // Leave empty until the backend is deployed; live data stays blank while empty.
  API_URL: "https://script.google.com/macros/s/AKfycbyHKLpKvAnJWIsH0h91_nijbWbPLJyMVFM6CR6waeJzMcRDUQaXLUla7LFk1FT-j-AK/exec"
};
