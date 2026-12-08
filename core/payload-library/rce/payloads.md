# RCE / Command Injection Payload Notes

Prove command execution with a harmless marker. No reverse shells, webshells,
file writes, persistence, or sensitive data access.

### RCE-001 — Echo marker (semicolon)
- category: rce
- target_context: OS command constructed from user input
- prerequisites: The input is concatenated into a shell command
- objective: Prove arbitrary command execution
- validation: `CMD_MARKER_49` appears in the response
- risk: low
- constraints: Marker only; no file writes, no shell, no data access
- payload: `;echo CMD_MARKER_49;`
- mutations: `|`, `||`, `&&`, newline, backticks, `$()`
- references: OWASP WSTG command injection

### RCE-002 — Echo marker (pipe)
- category: rce
- target_context: Command pipeline
- prerequisites: Input is passed to a shell pipeline
- objective: Prove execution when `;` is filtered
- validation: Marker appears
- risk: low
- constraints: Marker only
- payload: `|echo CMD_MARKER_49`
- mutations: `||`, `&&`, `%0a`, encoded pipe
- references: PortSwigger OS command injection

### RCE-003 — Arithmetic substitution
- category: rce
- target_context: Shell command with interpolation
- prerequisites: The shell evaluates substitutions
- objective: Prove execution without using a common command word
- validation: `49` appears where the expression is evaluated
- risk: low
- constraints: Arithmetic only; no command chaining
- payload: `;echo $((7*7));`
- mutations: Backticks, `$()`, quoted/unquoted
- references: Shell expansion semantics

### RCE-004 — Time-based marker (max 3s)
- category: rce
- target_context: Command injection with no visible output
- prerequisites: A blind execution context is suspected
- objective: Prove execution through a controlled delay
- validation: Repeatable 3s delay absent from baseline
- risk: low
- constraints: Maximum 3 seconds; no repeated flooding
- payload: `;sleep 3;`
- mutations: `|sleep 3`, `$(sleep 3)`, `&& sleep 3`
- references: OWASP WSTG, PortSwigger

### RCE-005 — Argument injection probe
- category: rce
- target_context: User input is passed as a command argument
- prerequisites: The app invokes a binary with user-controlled arguments
- objective: Determine whether extra arguments alter behavior
- validation: A benign help/version output or controlled file read
- risk: medium
- constraints: Benign flags only; no file write, no shell, no sensitive path
- payload: `--help`
- mutations: `-v`, `--version`, `--config=<benign>`
- references: Argument injection research

### RCE-006 — Template expression is not command injection
- category: rce
- target_context: Template or expression language
- prerequisites: The input is evaluated by a template engine
- objective: Route to SSTI testing instead of shell metacharacters
- validation: Arithmetic evaluation (see SSTI entries)
- risk: low
- constraints: Do not attempt OS commands through the template
- payload: `{{7*7}}`
- mutations: Engine-specific syntax
- references: SSTI payload notes
