# MosInbox Support Guide

MosInbox is a local-first household document assistant. Letters, bills,
receipts and documents are photographed, uploaded, emailed or dropped in a
watched folder; MosInbox OCRs and classifies them locally, extracts dates,
amounts and references, and holds uncertain items for review. Originals are
always preserved. MosInbox never auto-pays, auto-replies or auto-deletes.

This guide covers installation, first-run setup, configuration, everyday
use, the API, backup/restore, upgrades, security and troubleshooting.

---

## 1. Installation (Docker)

Requirements: Docker with Compose, ~512 MiB RAM for the container, disk for
your documents and backups.

```bash
git clone https://github.com/moislamm/MosInbox.git
cd MosInbox
docker compose up -d --build
```

Then open `http://<your-server>:8088/` and create the first administrator
account. Data lives in the `mosinbox-data` Docker volume (SQLite database,
originals, archival copies, previews, versions). The watched import folder
is `./import` on the host, mounted at `/import` in the container.

Useful commands:

```bash
docker compose ps                 # status / health
docker compose logs -f mosinbox   # logs
docker compose down               # stop (keeps data volume)
docker compose up -d              # start again
```

Never use `docker compose down -v` unless you intend to delete all data.

### Ports and environment

| Setting | Default | Purpose |
|---|---|---|
| `MOSINBOX_PORT` | 8080 in container, published 8088 | HTTP |
| `MOSINBOX_TLS_PORT` | 8443 | HTTPS when cert/key are mounted |
| `MOSINBOX_MAX_UPLOAD_MB` | 50 | Per-file upload limit |
| `MOSINBOX_SESSION_DAYS` | 14 | Session lifetime |
| `MOSINBOX_DATA` | `/data` | Data directory |
| `MOSINBOX_IMPORT` | `/import` | Watched folder |

Installer environment variables exist for AI, Telegram, RADIUS, Entra,
backup and TLS (see `docker-compose.yml`). Anything set in the admin
Settings UI overrides installer defaults. Secrets belong in Settings or the
installer environment — never in chat, tickets or screenshots.

## 2. First-run setup

1. Open the web UI and create the first administrator (password at least
   10 characters). This local break-glass admin always remains, even if
   RADIUS/Entra are enabled later.
2. Add family members under **Settings → Users & RBAC**. Choose a profile
   (Admin, Household manager, Member, Viewer, Auditor) or create custom
   profiles/groups with granular permissions.
3. Pick a theme under **My profile & theme** (Daylight, Midnight Teal,
   Graphite Violet, system) and set the household default in Settings.
4. Upload a test document under **Add documents** and approve it in the
   **Review queue** to confirm OCR and filing work.

## 3. HTTPS with a self-signed certificate

Camera capture, passkeys, share-target and PWA install need HTTPS (or
localhost). Generate a self-signed certificate for your server IP/hostname:

```bash
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout certs/key.pem -out certs/cert.pem \
  -subj "/CN=mosinbox.home.example" \
  -addext "subjectAltName=IP:192.0.2.10,DNS:mosinbox.home.example"
chmod 600 certs/key.pem
```

Replace the example IP/hostname with your own. The compose file mounts
`./certs` read-only and serves HTTPS on 8443 while HTTP stays on 8088, so
existing bookmarks keep working. Browsers will warn until you trust the
certificate on each device — that is expected for self-signed certificates.
For passkeys, set **Settings → Authentication → Base URL** and **RP ID**
(hostname only, no port) to the HTTPS hostname users browse to.

Keep `certs/` out of version control; the key must never be committed.

## 4. Configuration

All configuration is in **Settings** (admin), grouped in tabs.

### 4.1 AI lookup (optional, off by default)

**Settings → General & AI.** Providers: Muse via Meta's Model API
(default base URL `https://api.meta.ai/v1`, model `muse-spark-1.3`), any
OpenAI-compatible provider, or local Ollama. Paste the API key in Settings
(it is stored encrypted and never shown again), enable lookup, choose who
may ask, then **Test connection** (sends no document content).

Privacy model: MosInbox searches locally first and sends only excerpts from
matching documents plus your question. Original files are never sent.
Answers cite numbered sources. **Suggest with AI** on a document proposes
classification fields for you to approve; nothing auto-applies. Usage is
billed by the provider to your key.

### 4.2 Email / IMAP ingestion

**Settings → Email ingestion.** Enter IMAP host, port, TLS, username and an
app password (for Yahoo/Gmail use an app password, not your main password;
it is stored encrypted/write-only). Choose folder, poll interval and what
to do after import (mark read is the safe default; move/delete/leave
unread are options). **Test connection**, then **Poll now** to verify.

Attachments (PDF/images/Office/text) land in Review with sender/subject
metadata; the body is saved when there are no attachments (or always, if
enabled). Sender/subject rules can set category/tags/owner/visibility.
Duplicates are detected by Message-ID and attachment hash. To use a
forwarding address, forward mail to the monitored mailbox.

### 4.3 Telegram

**Settings → Notifications.** Create a bot with BotFather, paste the bot
token (encrypted/write-only), pair chats by messaging the bot, and set
per-event toggles, digests and quiet hours. MosInbox polls the bot (no
public webhook needed). Photos/PDFs sent to the bot are ingested into
Review; `/status`, `/search` and `/deadlines` commands are supported.
Sending a document to Telegram is summary-only unless you tick
include-original; private/vault documents need extra confirmation.

### 4.4 Email notifications (SMTP)

**Settings → Notifications.** Enter SMTP host/port/TLS, username and
password/app password, from address, per-event toggles, digests and quiet
hours. Use **Send test** to verify. Notification content is summary plus
link only and respects document visibility.

### 4.5 Scheduled backup

**Settings → Backup.** Destinations: local folder, SMB share,
S3-compatible cloud storage, WebDAV or SFTP. Set daily/weekly schedule,
retention (keep N), then **Test destination** and **Run now**. The backup
zip contains originals, metadata (JSON/CSV) and the database. Success and
failure can notify via Telegram/email. Credentials are encrypted and
write-only. SFTP retention pruning is not done client-side — prune on the
server if you use SFTP.

### 4.6 RADIUS

**Settings → Authentication.** Enable RADIUS PAP, enter server, port,
shared secret (encrypted/write-only), timeout, default profile and an
optional group→profile map (JSON, matched against Class/Filter-Id).
**Test RADIUS** with a username/password to verify. Users are provisioned
just-in-time on first successful sign-in. Local accounts and TOTP remain
available; RADIUS users skip MosInbox TOTP because the identity provider
owns MFA.

### 4.7 Microsoft Entra ID (OIDC)

**Settings → Authentication.** Register an app in Entra ID with redirect
URI `https://<your-host>:8443/auth/entra/callback` (HTTPS required), then
enter tenant ID, client ID, client secret (encrypted/write-only), redirect
URI, default profile and group→profile map. Sign-in uses authorisation
code + PKCE with RS256 JWKS validation and just-in-time provisioning.

### 4.8 Ticker, appearance, archive & classifier

- **Settings → Ticker:** header ticker sources — any RSS/Atom feed,
  currency pairs, gold/quotes, custom JSON endpoints; add/edit/reorder,
  scroll speed, enable/disable. Users can hide it per profile.
- **Settings → Appearance / My profile:** themes, accent, density, text
  size, high contrast, document list/grid view.
- **Settings → Archive & classifier:** archival-copy auto-generation,
  backfill, sanity counts, trained-classifier threshold and auto-apply
  switch, manual retrain with training stats.

## 5. Everyday use

### 5.1 Adding documents

- **Add documents:** drag-and-drop or file picker. Accepted: PDF,
  JPG/PNG/HEIC/TIFF, DOCX/XLSX/PPTX/ODT/ODS, TXT/CSV/MD, EML, ZIP.
- **Capture photo:** phone camera with rotate/straighten/crop/contrast
  live editor and multi-page queue (HTTPS needed for camera).
- **Watched folder:** drop files in `./import`; processed files move to
  `import/processed`, rejected/quarantined to `import/failed`.
- **Email/Telegram/share-target:** as configured above.
- **ZIP** imports recursively with file-count/size limits and zip-slip
  protection. **EML** imports the body plus attachments.

### 5.2 Review queue

Check the suggested title, sender, category, type, tags, dates, amount and
reference; edit anything wrong; **Approve & file**. Provider suggestions
("Looks like … — assign?") and classifier/AI suggestions appear here and
on the document page. Nothing is paid, replied to or deleted automatically.

### 5.3 Documents, search, previews

List/grid views with real thumbnails, filters with chips, saved/pinned
views, bulk edit/approve/assign/merge/trash. Search is relevance-ranked
with highlighted snippets. The document page shows a full preview (all PDF
pages, zoom), extracted text, notes, history, similar documents
("More like this"), share links and Telegram send.

### 5.4 Providers & Bills

One card per provider account: latest bill, amount, due date, status,
history with previews, spending trend, renewal date. Template cards are
seeded inactive — enable, edit or delete them, or **Add provider** for your
own. Matching rules are customisable per provider (sender, subject,
filename, content keywords, account-reference pattern): confident matches
auto-assign, uncertain ones ask in Review. **Add bill manually** or
**Upload bill to this provider** on any card; mark bills paid; due dates
feed Deadlines, the dashboard and notifications. Notification-only emails
("your bill is available") create an awaiting-bill reminder cleared when
the PDF is imported. No provider portal logins are used.

### 5.5 Warranties & expiry

**Warranties & expiry → Add warranty/item** with fully manual fields
(name, kind/custom kind, provider, reference/serial, purchase/expiry
dates, reminders, owner, notes — no document needed). **Upload document**
on the page or card links paperwork directly; **Link existing document**
attaches something already filed. Countdown widget, reminder
notifications, ICS download and a subscribable calendar feed (revocable
token), plus Google Calendar add links.

### 5.6 Deadlines, dashboard, reports

Deadlines lists open due/expiry dates and provider bills. The dashboard is
widget-based (stat/chart/list widgets, pie/donut/bar/trend, add/remove/
resize/drag, per-user layout). Reports (executive, deadlines, filing,
review/quality, audit, inventory, custom builder) export branded PDF/CSV
and can be scheduled to email/Telegram. Reports respect RBAC/visibility.

### 5.7 Labels, barcodes and separator pages

**Labels & barcodes:** download printable ASN QR label sheets and a
separator page. Stick a label on paper; when scanned, MosInbox links the
scan to that document as a new version (unassigned labels assign to the
first scan carrying them). Place separator pages between documents in one
batch scan and MosInbox splits them into separate review items. QR,
Code128, EAN and DataMatrix codes are detected on scans.

### 5.8 Versions and PDF editor

On the document page (**Archive, versions & label** card): upload a new
version, download/restore any version, split a PDF by page ranges into new
documents, reorder/rotate/delete pages as a new version. Bulk **Merge**
combines selected PDFs into one document. Originals are retained and all
operations are audited.

### 5.9 Archival copies and classifier

Archival searchable PDFs (OCR text layer) are generated in the background;
status and Original/Archival downloads are on the document page. These are
archival searchable PDFs — full PDF/A conformance is not claimed. The
trained local classifier learns from filed documents and suggests
category/correspondent/type with confidence; it auto-applies only above
the admin threshold when trusted auto-apply is enabled.

### 5.10 Trash and deletion

Delete moves to Trash (soft delete with restore and retention). Filtered
bulk delete shows a dry-run preview first. Permanent purge needs admin
confirmation and is audited.

## 6. API tokens

**Settings → API tokens.** Create scoped tokens (read, search, upload,
edit, delete, reports, admin) with optional expiry; the token is shown
once and stored hashed. List shows last-used; delete/revoke any token.
Endpoints include `GET /api/documents`, `GET /api/documents/<id>`,
`GET /api/search?q=`, `POST /api/upload`, `POST /api/documents/<id>/edit`,
`DELETE /api/documents/<id>`, `GET /api/reports/<kind>`,
`GET /api/settings`. Send `Authorization: Bearer <token>`. RBAC and
document visibility still apply; token create/use/deny/delete are audited.

## 7. Backup and restore

- **Scheduled backup:** see §4.5. Keep at least one copy off the server.
- **Manual export/backup:** Family vault → Download export (originals +
  metadata) or Download backup (also includes the database).
- **Restore:** stop the container, restore the `mosinbox-data` volume (or
  unpack a backup zip's database + originals into a fresh data directory),
  restore `./import` and `certs/` if used, then `docker compose up -d`
  and check `/healthz` and login. Rehearse restores before you need them;
  a backup that has never been restored is a hope, not a backup.

## 8. Upgrading

```bash
git pull
docker compose build
docker compose down        # no -v: data volume is preserved
docker compose up -d
curl -s http://127.0.0.1:8088/healthz
```

Migrations are additive; existing data, users and settings survive.
Back up before upgrading. Rollback: restore the previous source/image and,
if needed, the pre-upgrade backup; do not downgrade against a migrated
database without restoring its backup.

## 9. Security and privacy

- Local-first: documents, OCR and classification stay on your server.
  External calls happen only for features you enable (AI lookup excerpts,
  IMAP, Telegram, SMTP, backup destination, ticker sources).
- Secrets (API keys, app passwords, bot token, RADIUS/Entra secrets,
  backup credentials) are encrypted at rest, write-only in the UI, and
  never displayed or logged.
- RBAC profiles/groups, per-document shared/private/vault visibility
  enforced across lists, search, AI, deadlines, dashboard, export,
  notifications and reports; audit trail for sensitive actions.
- TOTP with backup codes and passkeys (WebAuthn) for local accounts;
  profile-level require-TOTP policy; admin TOTP reset.
- Share links expire and can be revoked; anyone with a link can view that
  document's extracted text, so treat links as secrets.
- Serve HTTPS (even self-signed) on your LAN, keep the host patched, and
  do not expose MosInbox directly to the internet without a proper
  reverse proxy, TLS and authentication in front of it.
- Uploads are type-sniffed; mismatched files are quarantined. ZIP import
  enforces limits and zip-slip protection.

## 10. Troubleshooting

| Symptom | Check |
|---|---|
| Page won't load | `docker compose ps`, `docker compose logs mosinbox`, port 8088 free |
| Health check failing | `curl http://127.0.0.1:8088/healthz`; disk space; volume permissions |
| Upload rejected | File type/size (50 MB default); content/extension mismatch goes to quarantine — see Imports |
| OCR empty | Scanned image quality; tesseract present (`ocr:true` in `/healthz`); try Capture contrast |
| Review page error | Check container logs (tracebacks are logged); report version + log excerpt without secrets |
| Camera/passkey unavailable | Use the HTTPS URL and trust the certificate; RP ID must match hostname |
| IMAP not importing | Test connection; app password (not main password); folder name; poll interval; email log in Settings |
| Telegram silent | Bot token, paired chat, event toggles, quiet hours, notification log |
| Backup failing | Test destination; credentials; SMB share/path; S3 endpoint/bucket; backup log |
| Archival copy stuck | Settings → Archive sanity counts; archival status/error on document; backfill |
| Ticker empty/stale | Source URLs reachable from server; per-source error in Settings → Ticker |
| Forgot admin password | Use another admin, or restore from backup; there is no password recovery by design |
| Certificate warning | Expected for self-signed; trust it per device or use a real certificate |

When reporting a problem, include: MosInbox version (`/healthz`), what you
did, what happened, and relevant log lines with secrets removed.

## 11. FAQ

**Is my data sent anywhere?** No, unless you enable AI lookup (excerpts
only), IMAP/Telegram/SMTP, a backup destination, or ticker sources.

**Can MosInbox pay bills or reply to letters?** No. It tracks and reminds;
you stay in control.

**Paperless-ngx or MosInbox?** Paperless-ngx is a mature pure archive.
MosInbox focuses on household life: providers/bills, warranties,
deadlines, reminders, Telegram, reports and a suite look-and-feel, with
archival PDFs, labels, versions and a trained classifier closing the
archive gaps.

**Which formats?** PDF, JPG/PNG/HEIC/TIFF, DOCX/XLSX/PPTX/ODT/ODS,
TXT/CSV/MD, EML, ZIP. Originals are always preserved.

**Multiple households/users?** One household per instance; family accounts
with RBAC and per-document visibility inside it.

**Mobile app?** Installable PWA with share-target and camera capture
(HTTPS required); documents are never cached on the device.

---

*MosInbox is MIT-licensed. See README.md for features and CHANGELOG.md for
release notes.*
