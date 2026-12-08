# XSS Payload Notes

Use `alert(1)` or a console marker only. No cookie theft, keylogging, defacement,
or payloads that persist for real users.

### XSS-001 — HTML body script execution
- category: xss
- target_context: HTML body, reflected or stored
- prerequisites: Input rendered into HTML without output encoding
- objective: Prove arbitrary script execution in the page origin
- validation: `alert(1)` fires or `console.log('XSS_MARKER')` appears
- risk: low
- constraints: Researcher-controlled object/account; no data exfiltration
- payload: `<script>alert(1)</script>`
- mutations: URL/HTML entity encoding only if a filter normalizes the input
- references: OWASP WSTG, PortSwigger XSS

### XSS-002 — HTML attribute breakout
- category: xss
- target_context: Quoted or unquoted HTML attribute
- prerequisites: Input lands inside an attribute value without encoding
- objective: Break out and attach an event handler
- validation: Event fires after user interaction or autofocus
- risk: low
- constraints: Test account only; no stored payload for real users
- payload: `" autofocus onfocus="alert(1)`
- mutations: Single/double quote, whitespace, HTML entity, case
- references: PortSwigger XSS contexts

### XSS-003 — JavaScript string breakout
- category: xss
- target_context: JavaScript string inside a `<script>` block
- prerequisites: Input is interpolated into a JS string without escaping
- objective: Terminate the string and execute a statement
- validation: `alert(1)` fires
- risk: low
- constraints: Test page only; no cookie or token access
- payload: `';alert(1);//`
- mutations: `</script>` breakout, Unicode line separators, quote variants
- references: OWASP WSTG, PortSwigger

### XSS-004 — URL/href JavaScript scheme
- category: xss
- target_context: `href`, `src`, or redirect target
- prerequisites: User-controlled URL is not restricted to http/https
- objective: Execute script when the link is activated
- validation: `alert(1)` fires after click/navigation
- risk: low
- constraints: Test account; no phishing or real-user link
- payload: `javascript:alert(1)`
- mutations: Case, whitespace, HTML entity, percent encoding
- references: PortSwigger DOM XSS

### XSS-005 — DOM sink marker
- category: xss
- target_context: `innerHTML`, `document.write`, `insertAdjacentHTML`, `location.hash`
- prerequisites: Source reaches a DOM sink without sanitization
- objective: Prove DOM-based execution
- validation: Marker executes without a server-side reflection
- risk: low
- constraints: Local/test page; no real-user data
- payload: `#<img src=x onerror=alert(1)>`
- mutations: Fragment encoding, double encoding, different sinks
- references: OWASP DOM XSS, PortSwigger

### XSS-006 — SVG context
- category: xss
- target_context: Inline or uploaded SVG rendered in the browser
- prerequisites: SVG is served inline or rendered without sandboxing
- objective: Prove script execution from an SVG document
- validation: `alert(1)` fires on load
- risk: medium
- constraints: Test account only; no stored payload for other users
- payload: `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>`
- mutations: Attribute quoting, namespace, encoding
- references: PortSwigger SVG XSS

### XSS-007 — CSP-aware verification
- category: xss
- target_context: Page with a Content-Security-Policy
- prerequisites: A confirmed HTML/JS sink exists
- objective: Determine whether the sink executes under the policy
- validation: Inline event/script fires, or the console shows a CSP violation
- risk: low
- constraints: Do not build an exfiltration chain; do not use external script hosts
- payload: `<img src=x onerror="alert(1)">`
- mutations: Inline handler vs inline script vs `javascript:` URL
- references: CSP Level 3, PortSwigger CSP bypass
