# File Upload Payload Notes

Use a benign marker file. No malware, webshell, polyglot executable, persistence,
or execution on a production host.

### UPLOAD-001 — Extension validation
- category: file-upload
- target_context: Upload with an extension allowlist
- prerequisites: A test account and an upload feature
- objective: Determine whether the extension is validated server-side
- validation: A non-allowed extension is stored and served
- risk: medium
- constraints: Benign text content; no executable code; test account
- payload: `marker.txt.php`
- mutations: `.phtml`, `.php5`, `.phar`, `.php.txt`, `.PhP`, trailing dot/space
- references: OWASP WSTG file upload

### UPLOAD-002 — MIME type validation
- category: file-upload
- target_context: Upload checks `Content-Type`
- prerequisites: The client controls the multipart part header
- objective: Determine whether MIME is trusted instead of content
- validation: A text file labeled `image/png` is accepted
- risk: low
- constraints: Benign marker content only
- payload: `Content-Type: image/png` with body `UPLOAD_MARKER`
- mutations: `application/octet-stream`, `image/svg+xml`, missing type
- references: OWASP WSTG file upload

### UPLOAD-003 — Content signature
- category: file-upload
- target_context: Upload checks magic bytes
- prerequisites: The upload validates file signatures
- objective: Determine whether a signature prefix bypasses content inspection
- validation: The file is accepted and stored
- risk: medium
- constraints: Benign marker after the signature; no executable payload
- payload: `GIF89a` + `UPLOAD_MARKER`
- mutations: `%PDF-1.4`, `\x89PNG`, ZIP header + text
- references: OWASP WSTG file upload

### UPLOAD-004 — Filename handling
- category: file-upload
- target_context: Stored filename/path
- prerequisites: The upload uses the client filename
- objective: Determine whether traversal or overwrite is possible
- validation: The stored path/filename reflects traversal or a different directory
- risk: high
- constraints: Unique marker filename; do not overwrite existing files
- payload: `..%2f..%2fUPLOAD_MARKER.txt`
- mutations: `../../`, backslashes, absolute path, long name, Unicode
- references: Path traversal research

### UPLOAD-005 — Storage exposure
- category: file-upload
- target_context: Uploaded file retrieval
- prerequisites: An uploaded test file
- objective: Determine whether the file is publicly accessible or served with a dangerous type
- validation: The file is retrievable without authorization or rendered inline
- risk: medium
- constraints: Benign marker content; no executable content
- payload: `GET /uploads/<marker>.txt`
- mutations: Direct path, CDN URL, predictable filename
- references: OWASP WSTG file upload

### UPLOAD-006 — SVG marker
- category: file-upload
- target_context: SVG upload rendered in a browser
- prerequisites: SVG upload is allowed and rendered inline
- objective: Determine whether SVG is sanitized/served safely
- validation: The SVG renders; script execution only with a harmless `alert(1)` on a test account
- risk: medium
- constraints: Test account only; no stored payload for real users; no defacement
- payload: `<svg xmlns="http://www.w3.org/2000/svg"><text>UPLOAD_MARKER</text></svg>`
- mutations: Add `onload="alert(1)"` only if script execution is the hypothesis
- references: OWASP WSTG file upload, SVG XSS

### UPLOAD-007 — Archive handling
- category: file-upload
- target_context: ZIP/archive upload and extraction
- prerequisites: The server extracts archives
- objective: Determine whether archive entries can escape the extraction directory
- validation: A benign marker file appears outside the intended directory
- risk: high
- constraints: Benign marker only; no overwrite; test environment; clean up if possible
- payload: ZIP entry `../UPLOAD_MARKER.txt` with marker content
- mutations: Absolute paths, symlinks, nested archives (only benign)
- references: Zip Slip research
