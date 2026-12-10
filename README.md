# MosInbox

![MosInbox icon](icon.png)

**Local-first household document assistant** — part of the MosSuite family
(alongside [MosNIC](https://github.com/moislamm/MosNIC)), sharing the same
look, themes, login window and icon.

Photograph, upload, email or drop in letters, bills, receipts and
documents. MosInbox OCRs and classifies them locally, extracts sender,
dates, amounts and references, suggests filing, and holds uncertain items
for your review. Originals are always preserved. It never auto-pays,
auto-replies or auto-deletes.

![Dashboard (demo data)](docs/screenshots/dashboard.png)

## Features

- **Ingestion:** web upload (drag-and-drop), camera capture with live
  rotate/straighten/crop/contrast editor, watched folder, email/IMAP
  polling with sender/subject rules, Telegram bot send/receive, phone PWA
  with share-target. Formats: PDF, JPG/PNG/HEIC/TIFF, DOCX/XLSX/PPTX,
  ODT/ODS, TXT/CSV/MD, EML (body + attachments), ZIP (recursive, limits,
  zip-slip protection).
- **Review-first filing:** extracted fields with confidence, auto-filing
  rules (suggest or trusted auto), trained local Naive Bayes classifier,
  optional AI classification suggestions (Muse via Meta Model API,
  OpenAI-compatible, or local Ollama — excerpts only, never originals).
- **Providers & Bills:** one card per provider account, automatic/manual
  email+PDF matching with customisable rules, bill extraction, awaiting
  bill reminders, mark paid, spending trends. No portal logins.
- **Warranties & expiry:** manual items, direct document upload/link,
  countdown widget, reminders, ICS calendar feed.
- **Archive:** archival searchable PDFs with OCR text layer (background
  generation, backfill, sanity checks; PDF/A conformance not claimed),
  document versions with restore, merge/split, PDF page editor,
  barcode/QR ASN label sheets and separator-page splitting.
- **Organisation:** category tree, correspondents, document types, nested
  tags, custom fields, storage-path template, saved/pinned views,
  engine-style filtering, relevance-ranked search with highlighted
  snippets and similar documents.
- **Household:** family accounts, RBAC profiles/groups, per-document
  shared/private/vault visibility, audit trail, share links, trash with
  dry-run bulk delete, MosNIC-style reports (PDF/CSV, scheduled).
- **Notifications & backup:** Telegram/email notifications with digests
  and quiet hours; scheduled backup to local/SMB/S3-compatible/WebDAV/
  SFTP with retention.
- **Auth:** local accounts with TOTP + passkeys, RADIUS PAP, Microsoft
  Entra ID OIDC, scoped API tokens.
- **Suite look:** Daylight / Midnight Teal / Graphite Violet themes,
  collapsible cards, widget dashboard with pie/bar/trend charts,
  configurable news/FX/gold header ticker, help guides.

| Review queue | Providers & Bills |
|---|---|
| ![Review](docs/screenshots/review.png) | ![Providers](docs/screenshots/providers.png) |

*Screenshots use seeded demo data only.*

## Quickstart

```bash
git clone https://github.com/moislamm/MosInbox.git
cd MosInbox
docker compose up -d --build
# open http://<your-server>:8088/ and create the first admin account
```

HTTPS (needed for camera/passkeys/PWA install): generate a self-signed
certificate into `./certs/` as described in
[docs/SUPPORT.md](docs/SUPPORT.md#3-https-with-a-self-signed-certificate);
MosInbox then serves HTTPS on 8443 alongside HTTP on 8088.

Full installation, configuration (AI/IMAP/Telegram/backup/RADIUS/Entra),
everyday use, API, backup/restore, upgrade, security and troubleshooting:
**[docs/SUPPORT.md](docs/SUPPORT.md)**.

## Architecture

Single-file Python web app (`app.py`, standard library plus Pillow,
pillow-heif, pypdf, segno, zxing-cpp), SQLite database, Tesseract OCR and
Poppler for PDF rendering/text. One Docker container (~512 MiB limit),
data in a named volume, watched folder bind-mounted. Background threads
handle watched-folder import, scheduling (backup/reports/notifications),
ticker refresh and archival generation.

## Security notes

- Local-first: external calls only for features you enable (AI excerpts,
  IMAP, Telegram, SMTP, backup destination, ticker sources).
- Secrets are encrypted at rest and write-only in the UI.
- RBAC + per-document visibility enforced across search, AI, export,
  notifications and reports; sensitive actions audited.
- Do not expose directly to the internet without TLS and authentication
  in front; see the support guide.

## Honest limits / roadmap

- Archival PDFs are searchable but not claimed PDF/A-conformant.
- SQLite/single-container design targets a household, not a company
  archive at scale.
- No provider portal-login connectors (email/PDF matching instead).
- Live external integrations (IMAP mailbox, Telegram bot, SMTP, RADIUS,
  Entra, cloud backup) need your own accounts/details in Settings.
- Possible future work: PDF/A output, semantic search, guest upload
  links, Paperless-ngx import/export.

## Tests

```bash
python3 -m unittest discover -s tests
```

## Licence

MIT — see [LICENSE](LICENSE). Release notes: [CHANGELOG.md](CHANGELOG.md).
