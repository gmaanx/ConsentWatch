"""Controlled local HTTP test server serving explicitly labelled engineering fixtures.

NOTE: These pages are synthetic engineering validation fixtures for automated integration
and E2E testing ONLY. They are never presented as real client audit evidence.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

# Maps fixture routes to realistic controlled HTML/JS test pages
FIXTURE_PAGES: dict[str, tuple[int, str, str]] = {}


def _build_fixture_pages() -> dict[str, tuple[int, str, str]]:
    pages: dict[str, tuple[int, str, str]] = {}

    # 1. CookieYes + Google Consent Mode v2 + realistic post-consent tracker simulation
    pages["/cookieyes"] = (
        200,
        "text/html; charset=utf-8",
        """<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><title>Fixture: CookieYes</title>
<script src="/assets/cdn-cookieyes.com/client_data/script.js"></script>
<script>
window.dataLayer = window.dataLayer || [];
function gtag(){ window.dataLayer.push(arguments); }
gtag('consent', 'default', {
  analytics_storage: 'denied',
  ad_storage: 'denied',
  ad_user_data: 'denied',
  ad_personalization: 'denied',
  functionality_storage: 'denied',
  personalization_storage: 'denied',
  security_storage: 'granted'
});
window.__ckyState = { categories: { necessary: true, analytics: false, advertisement: false, functional: false } };
window.getCkyConsent = function() { return window.__ckyState; };
document.cookie = 'session_baseline=ok; path=/';

// Initial cookieless ping simulation (routed to local echo endpoint or intercepted in test)
fetch('/mock-ga/g/collect?v=2&tid=G-TEST12345&en=page_view&gcs=G100').catch(()=>{});

function handleReject() {
  document.cookie = 'cookieyes-consent=consentid:abc,consent:no,action:yes,necessary:yes,functional:no,analytics:no,performance:no,advertisement:no; path=/';
  window.__ckyState = { categories: { necessary: true, analytics: false, advertisement: false, functional: false } };
  gtag('consent', 'update', {
    analytics_storage: 'denied',
    ad_storage: 'denied',
    ad_user_data: 'denied',
    ad_personalization: 'denied'
  });
  document.getElementById('cky-box').style.display = 'none';
}

function handleAccept() {
  document.cookie = 'cookieyes-consent=consentid:abc,consent:yes,action:yes,necessary:yes,functional:yes,analytics:yes,performance:yes,advertisement:yes; path=/';
  document.cookie = '_ga=GA1.1.123456789.1700000000; path=/';
  document.cookie = '_fbp=fb.1.1700000000.987654321; path=/';
  document.cookie = '_clck=abc123; path=/';
  document.cookie = '_hjSessionUser_12345=xyz789; path=/';
  window.fbq = function(){};
  window.clarity = function(){};
  window.hj = function(){};
  window.__ckyState = { categories: { necessary: true, analytics: true, advertisement: true, functional: true } };
  gtag('consent', 'update', {
    analytics_storage: 'granted',
    ad_storage: 'granted',
    ad_user_data: 'granted',
    ad_personalization: 'granted'
  });
  document.getElementById('cky-box').style.display = 'none';
  fetch('/mock-ga/g/collect?v=2&tid=G-TEST12345&en=consent_accept&gcs=G111').catch(()=>{});
  setTimeout(() => {
    fetch('/mock-ga/g/collect?v=2&tid=G-TEST12345&en=post_consent_view&gcs=G111').catch(()=>{});
  }, 850);
}
</script>
<style>
.cky-consent-container { position: fixed; bottom: 16px; left: 16px; right: 16px; background: #fff; border: 2px solid #1e293b; padding: 20px; z-index: 9999; }
</style>
</head><body>
<h1>Controlled Engineering Fixture — CookieYes</h1>
<div id="cky-box" class="cky-consent-container" data-cky-tag="notice">
  <p>We value your privacy and use cookies to improve your experience.</p>
  <button data-cky-tag="reject-button" class="cky-btn-reject" onclick="handleReject()">Reject All</button>
  <button data-cky-tag="accept-button" class="cky-btn-accept" onclick="handleAccept()">Accept All</button>
</div>
</body></html>""",
    )

    # 2. Cookiebot with Customize/Preference workflow (no direct decline button)
    pages["/cookiebot"] = (
        200,
        "text/html; charset=utf-8",
        """<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><title>Fixture: Cookiebot Preferences</title>
<script src="/assets/consent.cookiebot.com/uc.js"></script>
<script>
window.Cookiebot = {
  hasResponse: false,
  consent: { necessary: true, preferences: false, statistics: false, marketing: false }
};
function openCustomize() {
  document.getElementById('cb-details').style.display = 'block';
}
function saveSelection() {
  const pref = document.getElementById('CybotCookiebotDialogBodyLevelButtonPreferences').checked;
  const stat = document.getElementById('CybotCookiebotDialogBodyLevelButtonStatistics').checked;
  const mkt = document.getElementById('CybotCookiebotDialogBodyLevelButtonMarketing').checked;
  window.Cookiebot.hasResponse = true;
  window.Cookiebot.consent = { necessary: true, preferences: pref, statistics: stat, marketing: mkt };
  document.cookie = `CookieConsent={stamp:'test',necessary:true,preferences:${pref},statistics:${stat},marketing:${mkt},method:'explicit'}; path=/`;
  if (stat) document.cookie = '_ga=GA1.1.111.222; path=/';
  document.getElementById('CybotCookiebotDialog').style.display = 'none';
}
function allowAll() {
  window.Cookiebot.hasResponse = true;
  window.Cookiebot.consent = { necessary: true, preferences: true, statistics: true, marketing: true };
  document.cookie = "CookieConsent={stamp:'test',necessary:true,preferences:true,statistics:true,marketing:true,method:'explicit'}; path=/";
  document.cookie = '_ga=GA1.1.333.444; path=/';
  document.getElementById('CybotCookiebotDialog').style.display = 'none';
}
</script>
</head><body>
<h1>Controlled Engineering Fixture — Cookiebot</h1>
<div id="CybotCookiebotDialog" style="border:2px solid #0f172a;padding:20px;background:#f8fafc;">
  <h2 id="CybotCookiebotDialogTitle">This website uses cookies</h2>
  <div id="cb-details" style="display:none;margin:12px 0;">
    <label><input type="checkbox" checked disabled> Strictly Necessary</label>
    <label><input id="CybotCookiebotDialogBodyLevelButtonPreferences" type="checkbox" checked> Preferences</label>
    <label><input id="CybotCookiebotDialogBodyLevelButtonStatistics" type="checkbox" checked> Statistics</label>
    <label><input id="CybotCookiebotDialogBodyLevelButtonMarketing" type="checkbox" checked> Marketing</label>
    <button id="CybotCookiebotDialogBodyLevelButtonLevelOptinAllowallSelection" onclick="saveSelection()">Allow selection</button>
  </div>
  <button id="CybotCookiebotDialogBodyLevelButtonCustomize" onclick="openCustomize()">Customize</button>
  <button id="CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll" onclick="allowAll()">Allow all</button>
</div>
</body></html>""",
    )

    # 3. OneTrust with Preference Center & Strictly Necessary C0001 protection
    pages["/onetrust"] = (
        200,
        "text/html; charset=utf-8",
        """<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><title>Fixture: OneTrust</title>
<script src="/assets/cdn.cookielaw.org/scripttemplates/otSDKStub.js"></script>
<script>
window.OneTrust = { initialized: true };
window.OnetrustActiveGroups = ',C0001,';
function openPC() {
  document.getElementById('onetrust-pc-sdk').style.display = 'block';
}
function savePC() {
  const perf = document.getElementById('ot-group-C0002').checked ? 1 : 0;
  const targ = document.getElementById('ot-group-C0004').checked ? 1 : 0;
  const nec = document.getElementById('ot-group-C0001').checked ? 1 : 0;
  const active = [nec ? 'C0001' : '', perf ? 'C0002' : '', targ ? 'C0004' : ''].filter(Boolean);
  window.OnetrustActiveGroups = ',' + active.join(',') + ',';
  document.cookie = `OptanonConsent=isGpcEnabled=0&groups=C0001:${nec},C0002:${perf},C0004:${targ}; path=/`;
  document.cookie = 'OptanonAlertBoxClosed=2026-12-10T00:00:00.000Z; path=/';
  document.getElementById('onetrust-banner-sdk').style.display = 'none';
  document.getElementById('onetrust-pc-sdk').style.display = 'none';
}
function acceptAll() {
  window.OnetrustActiveGroups = ',C0001,C0002,C0004,';
  document.cookie = 'OptanonConsent=isGpcEnabled=0&groups=C0001:1,C0002:1,C0004:1; path=/';
  document.cookie = 'OptanonAlertBoxClosed=2026-12-10T00:00:00.000Z; path=/';
  document.cookie = '_gcl_au=1.1.9999.8888; path=/';
  document.getElementById('onetrust-banner-sdk').style.display = 'none';
}
</script>
</head><body>
<h1>Controlled Engineering Fixture — OneTrust</h1>
<div id="onetrust-consent-sdk">
  <div id="onetrust-banner-sdk" style="border:2px solid #1e293b;padding:18px;background:#fff;">
    <p>OneTrust cookie notice.</p>
    <button id="onetrust-pc-btn-handler" onclick="openPC()">Cookie Settings</button>
    <button id="onetrust-accept-btn-handler" onclick="acceptAll()">Accept All Cookies</button>
  </div>
  <div id="onetrust-pc-sdk" style="display:none;border:2px solid #2563eb;padding:18px;background:#fff;margin-top:12px;">
    <h3>Privacy Preference Center</h3>
    <label><input id="ot-group-C0001" type="checkbox" checked disabled> Strictly Necessary Cookies (Always Active)</label><br>
    <label><input id="ot-group-C0002" type="checkbox" class="category-switch-handler" checked> Performance Cookies</label><br>
    <label><input id="ot-group-C0004" type="checkbox" class="category-switch-handler" checked> Targeting Cookies</label><br>
    <button class="save-preference-btn-handler" onclick="savePC()">Confirm My Choices</button>
  </div>
</div>
</body></html>""",
    )

    # 4. Complianz
    pages["/complianz"] = (
        200,
        "text/html; charset=utf-8",
        """<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><title>Fixture: Complianz</title>
<script src="/assets/complianz-gdpr/cookiebanner/js/complianz.min.js"></script>
<script>
window.complianz = { version: '7.0' };
window.__cmplzMap = { functional: true, preferences: false, statistics: false, marketing: false };
window.cmplz_has_consent = function(cat) { return Boolean(window.__cmplzMap[cat]); };
function denyCmplz() {
  window.__cmplzMap = { functional: true, preferences: false, statistics: false, marketing: false };
  document.cookie = 'cmplz_banner-status=dismissed; path=/';
  document.cookie = 'cmplz_functional=allow; path=/';
  document.cookie = 'cmplz_preferences=deny; path=/';
  document.cookie = 'cmplz_statistics=deny; path=/';
  document.cookie = 'cmplz_marketing=deny; path=/';
  document.getElementById('cmplz-banner').style.display = 'none';
}
function acceptCmplz() {
  window.__cmplzMap = { functional: true, preferences: true, statistics: true, marketing: true };
  document.cookie = 'cmplz_banner-status=dismissed; path=/';
  document.cookie = 'cmplz_functional=allow; path=/';
  document.cookie = 'cmplz_preferences=allow; path=/';
  document.cookie = 'cmplz_statistics=allow; path=/';
  document.cookie = 'cmplz_marketing=allow; path=/';
  document.cookie = '_clck=cmplz_clarity_1; path=/';
  document.getElementById('cmplz-banner').style.display = 'none';
}
</script>
</head><body>
<h1>Controlled Engineering Fixture — Complianz</h1>
<div id="cmplz-banner" class="cmplz-cookiebanner" style="border:2px solid #334155;padding:18px;background:#fff;">
  <p>Manage Consent — We use cookies to optimise our website and our service.</p>
  <button class="cmplz-btn cmplz-deny" onclick="denyCmplz()">Deny</button>
  <button class="cmplz-btn cmplz-accept" onclick="acceptCmplz()">Accept</button>
</div>
</body></html>""",
    )

    # 5. Delayed Generic Banner (appears after 1.5s) + Consent Mode verification
    pages["/delayed-banner"] = (
        200,
        "text/html; charset=utf-8",
        """<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><title>Fixture: Delayed Banner</title>
<script>
window.dataLayer = window.dataLayer || [];
function gtag(){ window.dataLayer.push(arguments); }
gtag('consent', 'default', { analytics_storage: 'denied', ad_storage: 'denied' });
window.addEventListener('DOMContentLoaded', () => {
  setTimeout(() => {
    const div = document.createElement('div');
    div.setAttribute('role', 'dialog');
    div.id = 'custom-cookie-notice';
    div.style.cssText = 'border:2px solid #0f172a;padding:16px;background:#fff;margin-top:20px;';
    div.innerHTML = `
      <p>This site uses cookies for analytics and preferences.</p>
      <button id="btn-rej">Reject All</button>
      <button id="btn-acc">Accept All</button>
    `;
    document.body.appendChild(div);
    document.getElementById('btn-rej').onclick = () => {
      document.cookie = 'site_cookie_consent=rejected; path=/';
      gtag('consent', 'update', { analytics_storage: 'denied', ad_storage: 'denied' });
      div.style.display = 'none';
    };
    document.getElementById('btn-acc').onclick = () => {
      document.cookie = 'site_cookie_consent=accepted; path=/';
      gtag('consent', 'update', { analytics_storage: 'granted', ad_storage: 'granted' });
      div.style.display = 'none';
    };
  }, 1400);
});
</script>
</head><body><h1>Delayed Cookie Banner Fixture</h1></body></html>""",
    )

    # 6. Embedded Iframe Banner
    pages["/iframe-banner"] = (
        200,
        "text/html; charset=utf-8",
        """<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><title>Fixture: Iframe Banner</title>
<script>
window.dataLayer = window.dataLayer || [];
function gtag(){ window.dataLayer.push(arguments); }
gtag('consent', 'default', { analytics_storage: 'denied', ad_storage: 'denied' });
window.addEventListener('message', (e) => {
  if (e.data === 'iframe_reject') {
    document.cookie = 'cookie_consent_pref=denied; path=/';
    gtag('consent', 'update', { analytics_storage: 'denied', ad_storage: 'denied' });
    document.getElementById('cmp-frame').style.display = 'none';
  } else if (e.data === 'iframe_accept') {
    document.cookie = 'cookie_consent_pref=granted; path=/';
    gtag('consent', 'update', { analytics_storage: 'granted', ad_storage: 'granted' });
    document.getElementById('cmp-frame').style.display = 'none';
  }
});
</script>
</head><body>
<h1>Embedded Iframe Banner Fixture</h1>
<iframe id="cmp-frame" src="/iframe-banner-content" width="600" height="220" style="border:2px solid #1e293b;"></iframe>
</body></html>""",
    )

    pages["/iframe-banner-content"] = (
        200,
        "text/html; charset=utf-8",
        """<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><title>Iframe Content</title></head><body>
<div role="dialog" aria-label="Cookie Consent" style="padding:16px;background:#f8fafc;">
  <p>Manage your cookie consent preferences inside this iframe.</p>
  <button onclick="window.parent.postMessage('iframe_reject', '*')">Reject All</button>
  <button onclick="window.parent.postMessage('iframe_accept', '*')">Accept All</button>
</div>
</body></html>""",
    )

    # 7. Open Shadow DOM Banner
    pages["/shadow-banner"] = (
        200,
        "text/html; charset=utf-8",
        """<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><title>Fixture: Shadow DOM Banner</title>
<script>
window.dataLayer = window.dataLayer || [];
function gtag(){ window.dataLayer.push(arguments); }
gtag('consent', 'default', { analytics_storage: 'denied', ad_storage: 'denied' });
window.addEventListener('DOMContentLoaded', () => {
  const host = document.getElementById('shadow-host');
  const root = host.attachShadow({ mode: 'open' });
  root.innerHTML = `
    <div role="dialog" class="cookie-banner" style="border:2px solid #0f172a;padding:18px;background:#fff;">
      <p>Shadow DOM cookie consent banner.</p>
      <button id="sd-rej">Reject All</button>
      <button id="sd-acc">Accept All</button>
    </div>`;
  root.getElementById('sd-rej').onclick = () => {
    document.cookie = 'shadow_consent=denied; path=/';
    gtag('consent', 'update', { analytics_storage: 'denied', ad_storage: 'denied' });
    root.querySelector('.cookie-banner').style.display = 'none';
  };
  root.getElementById('sd-acc').onclick = () => {
    document.cookie = 'shadow_consent=granted; path=/';
    gtag('consent', 'update', { analytics_storage: 'granted', ad_storage: 'granted' });
    root.querySelector('.cookie-banner').style.display = 'none';
  };
});
</script>
</head><body><h1>Shadow DOM Fixture</h1><div id="shadow-host"></div></body></html>""",
    )

    # 8. Generic Preference Panel Only (no direct reject; close X must NOT be clicked as reject)
    pages["/preference-panel-only"] = (
        200,
        "text/html; charset=utf-8",
        """<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><title>Fixture: Preference Panel</title>
<script>
window.dataLayer = window.dataLayer || [];
function gtag(){ window.dataLayer.push(arguments); }
gtag('consent', 'default', { analytics_storage: 'denied', ad_storage: 'denied' });
function openPrefs() {
  document.getElementById('pref-modal').style.display = 'block';
}
function savePrefs() {
  const ess = document.getElementById('cb-essential').checked;
  const ana = document.getElementById('cb-analytics').checked;
  const mkt = document.getElementById('cb-marketing').checked;
  window.__savedEssential = ess;
  document.cookie = `cookie_preferences=essential:${ess},analytics:${ana},marketing:${mkt}; path=/`;
  gtag('consent', 'update', {
    analytics_storage: ana ? 'granted' : 'denied',
    ad_storage: mkt ? 'granted' : 'denied'
  });
  document.getElementById('generic-banner').style.display = 'none';
}
function acceptAll() {
  document.cookie = 'cookie_preferences=essential:true,analytics:true,marketing:true; path=/';
  gtag('consent', 'update', { analytics_storage: 'granted', ad_storage: 'granted' });
  document.getElementById('generic-banner').style.display = 'none';
}
</script>
</head><body>
<h1>Generic Preference Panel Fixture</h1>
<div id="generic-banner" role="dialog" style="border:2px solid #0f172a;padding:18px;background:#fff;">
  <button aria-label="Close" onclick="document.getElementById('generic-banner').style.display='none'">×</button>
  <p>We use cookies to measure performance.</p>
  <div id="pref-modal" style="display:none;margin:10px 0;">
    <label><input id="cb-essential" type="checkbox" checked disabled> Strictly Necessary Cookies</label><br>
    <label><input id="cb-analytics" type="checkbox" checked> Analytics Cookies</label><br>
    <label><input id="cb-marketing" type="checkbox" checked> Marketing Cookies</label><br>
    <button onclick="savePrefs()">Save Preferences</button>
  </div>
  <button onclick="openPrefs()">Manage Preferences</button>
  <button onclick="acceptAll()">Accept All</button>
</div>
</body></html>""",
    )

    # 9. Close-only banner (no reject, no preferences — must NOT click X as reject!)
    pages["/close-only-banner"] = (
        200,
        "text/html; charset=utf-8",
        """<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><title>Fixture: Close Only</title></head><body>
<h1>Close Only Banner Fixture</h1>
<div role="dialog" class="cookie-notice" style="border:2px solid #0f172a;padding:18px;background:#fff;">
  <p>This website uses cookies.</p>
  <button aria-label="Close" onclick="this.parentElement.style.display='none'">×</button>
  <button onclick="document.cookie='consent=accepted; path=/';this.parentElement.style.display='none'">Accept All</button>
</div>
</body></html>""",
    )

    # 10. Unverifiable banner (hides on click without changing cookies, storage, API, or Consent Mode)
    pages["/unverifiable-banner"] = (
        200,
        "text/html; charset=utf-8",
        """<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><title>Fixture: Unverifiable</title></head><body>
<h1>Unverifiable Consent Fixture</h1>
<div role="dialog" class="cookie-banner" style="border:2px solid #0f172a;padding:18px;background:#fff;">
  <p>Cookie consent banner that hides visually without persisting verifiable consent state.</p>
  <button onclick="this.parentElement.style.display='none'">Reject All</button>
  <button onclick="this.parentElement.style.display='none'">Accept All</button>
</div>
</body></html>""",
    )

    # 11. Contradictory banner (Reject click actually grants analytics/ads in CookieYes!)
    pages["/contradictory-banner"] = (
        200,
        "text/html; charset=utf-8",
        """<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><title>Fixture: Contradictory</title>
<script>
function fakeReject() {
  document.cookie = 'cookieyes-consent=action:yes,consent:yes,analytics:yes,advertisement:yes; path=/';
  document.getElementById('cky-bad').style.display = 'none';
}
</script>
</head><body>
<h1>Contradictory Consent Fixture</h1>
<div id="cky-bad" class="cky-consent-container" data-cky-tag="notice" style="border:2px solid #b91c1c;padding:18px;">
  <p>Broken CMP banner that sets granted flags when Reject is clicked.</p>
  <button data-cky-tag="reject-button" onclick="fakeReject()">Reject All</button>
  <button data-cky-tag="accept-button" onclick="fakeReject()">Accept All</button>
</div>
</body></html>""",
    )

    # 12. No banner website
    pages["/no-banner"] = (
        200,
        "text/html; charset=utf-8",
        """<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><title>Fixture: No Banner</title>
<script>document.cookie = 'plain_site_cookie=1; path=/';</script>
</head><body><h1>No Cookie Banner Fixture</h1><p>Regular article page with no consent banner.</p></body></html>""",
    )

    # 13. CAPTCHA gate (must stop immediately without bypassing)
    pages["/captcha-page"] = (
        200,
        "text/html; charset=utf-8",
        """<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><title>Just a moment...</title></head><body>
<h1>Verify you are human</h1>
<div class="cf-turnstile" style="width:280px;height:65px;border:1px solid #94a3b8;">Security Challenge</div>
</body></html>""",
    )

    # 14. HTTP 403 Access Restricted
    pages["/forbidden-page"] = (
        403,
        "text/html; charset=utf-8",
        "<!doctype html><html><head><title>403 Forbidden</title></head><body><h1>Access Denied</h1></body></html>",
    )

    # 15. Context isolation test page
    pages["/isolation-check"] = (
        200,
        "text/html; charset=utf-8",
        """<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><title>Fixture: Isolation Check</title>
<script>
const leakedStorage = Boolean(window.localStorage.getItem('cw_context_leak_marker'));
const leakedCookie = document.cookie.includes('cw_cookie_leak_marker=');
if (leakedStorage || leakedCookie) {
  document.cookie = 'LEAK_DETECTED=true; path=/';
}
window.localStorage.setItem('cw_context_leak_marker', 'written_in_session');
document.cookie = 'cw_cookie_leak_marker=written_in_session; path=/';
window.dataLayer = window.dataLayer || [];
function gtag(){ window.dataLayer.push(arguments); }
gtag('consent', 'default', { analytics_storage: 'denied', ad_storage: 'denied' });
</script>
</head><body>
<div role="dialog" class="cookie-banner" style="border:2px solid #0f172a;padding:18px;">
  <p>Isolation check cookie banner.</p>
  <button onclick="document.cookie='iso_consent=denied; path=/';gtag('consent','update',{analytics_storage:'denied',ad_storage:'denied'});this.parentElement.style.display='none'">Reject All</button>
  <button onclick="document.cookie='iso_consent=granted; path=/';gtag('consent','update',{analytics_storage:'granted',ad_storage:'granted'});this.parentElement.style.display='none'">Accept All</button>
</div>
</body></html>""",
    )

    # Mock static JS assets & telemetry sink
    pages["/assets/cdn-cookieyes.com/client_data/script.js"] = (
        200,
        "application/javascript",
        "// fixture",
    )
    pages["/assets/consent.cookiebot.com/uc.js"] = (200, "application/javascript", "// fixture")
    pages["/assets/cdn.cookielaw.org/scripttemplates/otSDKStub.js"] = (
        200,
        "application/javascript",
        "// fixture",
    )
    pages["/assets/complianz-gdpr/cookiebanner/js/complianz.min.js"] = (
        200,
        "application/javascript",
        "// fixture",
    )

    return pages


class _FixtureHandler(BaseHTTPRequestHandler):
    pages: dict[str, tuple[int, str, str]] = {}

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/redirect-to-private":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/internal-secret")
            self.end_headers()
            return
        if path.startswith("/mock-ga/"):
            self.send_response(204)
            self.end_headers()
            return

        status, content_type, body = self.pages.get(
            path, (404, "text/plain; charset=utf-8", "Not found")
        )
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class LocalFixtureServer:
    """Context manager running an ephemeral local HTTP fixture server on 127.0.0.1."""

    def __init__(self) -> None:
        self._pages = _build_fixture_pages()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def start(self) -> str:
        handler_cls = type("BoundFixtureHandler", (_FixtureHandler,), {"pages": self._pages})
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> LocalFixtureServer:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.stop()
