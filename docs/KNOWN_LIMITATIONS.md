# Known Technical Limitations

ConsentWatch prioritises factual accuracy and transparent uncertainty reporting. Researchers should account for the following inherent technical boundaries when interpreting exported datasets:

1. **Client-Side Visibility Only (Server-Side Tagging & First-Party Proxying):**
   - ConsentWatch observes browser-side cookies, network requests, DOM/JS objects, and `dataLayer` signals. Server-side Google Tag Manager (`sGTM`) containers, server-to-server Conversions API (Meta CAPI), and first-party reverse-proxied analytics endpoints cannot be conclusively detected or ruled out from a browser client alone.
2. **Closed Shadow DOM & Isolated Cross-Origin Iframes:**
   - Playwright automatically pierces **open** Shadow DOM and interacts with accessible child iframes. Banners encapsulated inside **closed** Shadow DOM roots or restricted frames blocked by site security controls may result in `NO_BANNER_OBSERVED` or `REJECT_OPTION_NOT_FOUND`.
3. **Service Workers & Browser-Internal Network Handling:**
   - Responses served directly from service worker caches or opaque browser-internal fetches may not expose full response status codes or redirect chains.
4. **Anti-Bot / CAPTCHA Protection:**
   - ConsentWatch strictly refuses to solve, click through, or bypass CAPTCHAs, Cloudflare Turnstile, reCAPTCHA, hCaptcha, or WAF blocks. Such websites are recorded transparently as `INCONCLUSIVE` (`CAPTCHA_DETECTED` or `ACCESS_RESTRICTED`).
5. **Google Consent Mode Wire Parameter Decoding:**
   - While `window.dataLayer` consent commands are directly observed (`OBSERVED`), network parameters `gcs` and `gcd` are community-documented wire formats whose interpretations are explicitly marked `INFERRED` (or `UNSUPPORTED` when non-standard).
6. **Live-Web CMP Validation Dependency:**
   - Automated integration tests validate CookieYes, Cookiebot, OneTrust, Complianz, and Generic adapters against controlled local engineering fixtures (`tests/fixtures/local_test_server.py`). Live production websites frequently customise CMP skins, multi-layer flows, and regional templates; real-world accuracy across the client's 10 authorised UK websites and 100-website research sample **must** be validated during Milestone 2 UK acceptance testing before treating live CMP coverage as production-verified.
7. **Not Legal or GDPR Compliance Advice:**
   - ConsentWatch records observed technical behaviour. Determining whether a website complies with UK GDPR or PECR requires legal and domain-specific assessment (e.g., evaluating strictly necessary exemptions, cookieless measurement legality, and first-party analytics configurations).
