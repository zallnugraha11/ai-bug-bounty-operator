# SQL Injection Payload Notes

Prove the injection; do not extract data. No `--dump`, no file read/write, no OS
shell, no stacked destructive statements, no database modification.

### SQLI-001 — Error-based baseline
- category: sqli
- target_context: String or numeric SQL parameter
- prerequisites: Input reaches a SQL query without parameterization
- objective: Elicit a database error or parser difference
- validation: Repeatable DB error or distinct response
- risk: low
- constraints: One probe per parameter; no data extraction
- payload: `'`
- mutations: `"`, `')`, `';`, `\`, numeric context
- references: OWASP WSTG SQLi

### SQLI-002 — Boolean pair
- category: sqli
- target_context: String context
- prerequisites: Error-based probe shows a SQL context
- objective: Show a true/false response difference
- validation: True condition matches baseline; false condition differs
- risk: low
- constraints: Two requests; no enumeration
- payload: `' AND '1'='1` versus `' AND '1'='2`
- mutations: Numeric `1 AND 1=1`, parentheses, comments, case
- references: PortSwigger blind SQLi

### SQLI-003 — Time-based blind (max 3s)
- category: sqli
- target_context: String or numeric SQL parameter
- prerequisites: Boolean difference is inconclusive; DBMS family is known or inferred
- objective: Prove execution through a controlled delay
- validation: 3s delay repeats and is absent in the baseline/false condition
- risk: low
- constraints: Maximum 3 seconds; no repeated flooding; stop after one confirmation
- payload: `' AND SLEEP(3)-- -` (MySQL)
- mutations: `'; SELECT pg_sleep(3)-- -` (PostgreSQL), `'; WAITFOR DELAY '0:0:3'-- -` (MSSQL), `' AND 1=DBMS_PIPE.RECEIVE_MESSAGE('x',3)-- -` (Oracle)
- references: OWASP WSTG, DBMS documentation

### SQLI-004 — UNION marker
- category: sqli
- target_context: SELECT query with visible output
- prerequisites: Column count can be inferred safely
- objective: Prove UNION injection with a harmless marker
- validation: Marker appears in the response
- risk: low
- constraints: Marker only; no table/column/data extraction
- payload: `' UNION SELECT 'SQLI_MARKER',NULL-- -`
- mutations: Adjust NULL count; string/number columns; DBMS-specific comments
- references: PortSwigger UNION SQLi

### SQLI-005 — NoSQL operator probe
- category: sqli
- target_context: JSON body or query parser backed by MongoDB
- prerequisites: JSON input is passed to a NoSQL query
- objective: Test operator injection on a researcher-controlled record
- validation: Authentication/response difference for `$ne`/`$regex` on the test record
- risk: medium
- constraints: Test account only; no enumeration of real users; no data dump
- payload: `{"username":{"$ne":null},"password":{"$ne":null}}`
- mutations: `{"$regex":"^a"}`, `{"$gt":""}`, array forms
- references: OWASP NoSQL injection

### SQLI-006 — ORM/raw fragment probe
- category: sqli
- target_context: Sort/filter/search parameter passed to an ORM raw fragment
- prerequisites: Parameter influences SQL structure, not just a bound value
- objective: Identify unsafe raw SQL construction
- validation: Error/boolean difference tied to the parameter
- risk: low
- constraints: No data extraction; no destructive ORDER BY payloads
- payload: `?sort=id,(select 1)`
- mutations: `?filter=1'`, `?order=id desc-- -`, encoded variants
- references: Framework ORM security docs

### SQLI-007 — WAF normalization probe
- category: sqli
- target_context: SQLi payload is blocked or normalized
- prerequisites: A baseline SQLi probe shows filtering
- objective: Determine which token/encoding is rejected
- validation: A semantically equivalent payload reaches the same sink
- risk: low
- constraints: Small, reasoned mutation set; no brute force; no rate increase
- payload: `'/**/AND/**/'1'='1`
- mutations: Case, inline comments, URL/double encoding, whitespace, `/*!50000*/`
- references: PortSwigger WAF bypass, vendor SQL syntax
