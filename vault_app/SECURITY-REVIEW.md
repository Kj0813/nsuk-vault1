# Security Review

Review date: 2026-11-29

## Finding

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟡 MEDIUM | `app.py` | 687 | Audit CSV export writes user-controlled actor and detail values without spreadsheet-formula neutralization. A value beginning with `=`, `+`, `-`, or `@` may be interpreted as a formula when opened in spreadsheet software. | 9/10 |
| 2 | 🟡 MEDIUM | `templates/setup.html`, `templates/login.html`, `templates/consent.html`, `templates/key_rotation.html` | 18; 18; 11; 26 | These POST forms omit the hidden CSRF token. The request guard allows a POST without a token when `Origin`/`Referer` is absent, so these forms depend on browser headers instead of token validation. | 8/10 |

### Recommendation

1. Neutralize spreadsheet formula prefixes in every untrusted text cell before writing the CSV (including leading tab and carriage-return characters), or use an export format that prevents formula interpretation. Keep the original stored audit values unchanged.
2. Add the CSRF hidden input to each listed POST form and reject all state-changing requests without a valid token.

## Consistency Checks

- Template `url_for(...)` endpoints map to application routes (excluding Flask's built-in `static` endpoint).
- Submitted form field names match the corresponding `request.form.get(...)` keys.
- Inline JavaScript handlers are permitted by the current CSP because `script-src` includes `'unsafe-inline'`.
- Decrypted record plaintext is rendered without `|safe`, so Jinja auto-escaping remains enabled.
- `init_db()` is called during module import, which covers both `python app.py` and Flask's application import for `flask run`.
- SQL table/column references and the audit triggers align with the schema declarations on static inspection. Record encryption uses fresh 12-byte random AES-GCM nonces, fixed matching AAD, 256-bit DEKs/KEKs, and AES key-wrap-compatible key lengths.
- `requirements.txt` declares Flask and cryptography. Werkzeug is currently installed transitively through Flask rather than listed directly.
- The Google Fonts `@import` in `static/style.css` is blocked by the current CSP (`style-src 'self' 'unsafe-inline'`), so the page falls back to local system fonts.
