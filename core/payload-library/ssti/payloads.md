# SSTI Payload Notes

Prove template evaluation with arithmetic only. Do not access objects, files,
environment variables, or execute OS commands.

### SSTI-001 — Generic arithmetic
- category: ssti
- target_context: Template-rendered input
- prerequisites: User input is interpolated into a template
- objective: Detect server-side template evaluation
- validation: `49` appears in the rendered output
- risk: low
- constraints: Arithmetic only
- payload: `{{7*7}}`
- mutations: `${7*7}`, `<%= 7*7 %>`, `#{7*7}`, `*{7*7}`
- references: PortSwigger SSTI, OWASP WSTG

### SSTI-002 — Engine fingerprint (Jinja vs Twig)
- category: ssti
- target_context: Python/Jinja2 or PHP/Twig
- prerequisites: `{{7*7}}` evaluates to `49`
- objective: Distinguish string multiplication from arithmetic
- validation: Jinja renders `7777777`; Twig renders `49`
- risk: low
- constraints: Arithmetic/string multiplication only
- payload: `{{7*'7'}}`
- mutations: `{{7*"7"}}`, whitespace, alternate delimiters
- references: Jinja2/Twig documentation

### SSTI-003 — Freemarker / Java EL
- category: ssti
- target_context: Java template or expression language
- prerequisites: Template evaluation is suspected
- objective: Detect Freemarker/Spring EL evaluation
- validation: `49` appears
- risk: low
- constraints: Arithmetic only
- payload: `${7*7}`
- mutations: `#{7*7}`, `*{7*7}`, `[[${7*7}]]`
- references: Freemarker, Spring EL

### SSTI-004 — ERB / Ruby
- category: ssti
- target_context: Ruby ERB template
- prerequisites: ERB evaluation is suspected
- objective: Detect ERB evaluation
- validation: `49` appears
- risk: low
- constraints: Arithmetic only
- payload: `<%= 7*7 %>`
- mutations: `<%=7*7%>`, newlines, whitespace
- references: Ruby ERB documentation

### SSTI-005 — Velocity
- category: ssti
- target_context: Apache Velocity
- prerequisites: Velocity evaluation is suspected
- objective: Detect Velocity evaluation
- validation: `49` appears
- risk: low
- constraints: Arithmetic only
- payload: `#set($x=7*7)$x`
- mutations: `#set($x = 7 * 7)${x}`
- references: Velocity documentation

### SSTI-006 — Context break probe
- category: ssti
- target_context: Template inside HTML/JS/attribute
- prerequisites: Template delimiters are reflected or processed
- objective: Determine whether the engine evaluates or only echoes
- validation: Arithmetic result vs literal payload
- risk: low
- constraints: No object traversal, no RCE
- payload: `{{7*7}}`
- mutations: Add surrounding text to detect truncation
- references: PortSwigger SSTI contexts
