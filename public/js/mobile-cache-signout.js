/*
 * Sign-out drops the /mobile page's offline case copies (#3224).
 *
 * /mobile keeps the last loaded case list and case summaries in localStorage under "dfir-mobile:"
 * so a phone can glance at a case while the companion is unreachable. Those copies must not outlive
 * the session that fetched them, and the dashboard and admin pages share the origin, so their
 * sign-out buttons clear them here. "dfir-mobile:tab" is a UI preference, not case data, and stays.
 *
 * A CLASSIC script: dashboard.html and admin.html call clearMobileCaseCache() by bare name.
 */
function clearMobileCaseCache() {
  "use strict";
  try {
    var keys = [];
    for (var i = 0; i < localStorage.length; i++) {
      var k = localStorage.key(i);
      if (k && k.indexOf("dfir-mobile:") === 0 && k !== "dfir-mobile:tab") keys.push(k);
    }
    keys.forEach(function (k) { localStorage.removeItem(k); });
  } catch (e) {
    // Storage disabled (private mode, blocked site data): nothing was cached, nothing to clear.
  }
}
