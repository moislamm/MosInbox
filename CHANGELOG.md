# Changelog

## v2.4.1 — 2026-12-10
- Fix: Documents list/grid view toggle (`?view=`) returned HTTP 500
  (found by the full component regression pass).

## v2.4.0 — 2026-12-10
- Archival searchable PDFs with OCR text layer, background generation,
  backfill and sanity counts (PDF/A conformance not claimed).
- Formats: HEIC/HEIF, multi-page TIFF, DOCX/XLSX/PPTX, ODT/ODS, EML
  (body + attachments), ZIP (recursive, limits, zip-slip protection),
  CSV/MD, with preview PDFs.
- Barcode/QR ASN label sheets, separator-page splitting, label-scan
  linking (zxing-cpp detection).
- Trained local Naive Bayes classifier (suggest-only by default).
- Document versions, merge/split, PDF page editor.
- Search relevance ranking, highlighted snippets, similar documents.

## v2.3.2 — 2026-12-10
- Review page 500 fix; warranty upload visibility; ticker auto-scroll.

## v2.3.1 — 2026-12-10
- Camera live editor fix; manual providers/bills/warranties with direct
  upload; configurable news/FX/gold ticker.

## v2.3.0 — 2026-12-09
- Providers & Bills with automatic/manual email+PDF matching and
  per-provider cards; self-signed HTTPS alongside HTTP.

## v2.2.0 — 2026-12-09
- Email/IMAP ingestion, phone PWA capture, AI classification,
  warranty/expiry tracker, TOTP/passkeys, actual previews.

## v2.1.0 — 2026-12-09
- Scheduled backup (local/SMB/S3/WebDAV/SFTP), collapsible cards,
  Users/RBAC under Settings, independent sidebar, scoped API tokens,
  chart widgets.

## v2.0.0 — 2026-12-09
- RBAC/visibility, custom categories/correspondents/types/tags/fields,
  widget dashboard, filtering, help, auto-filing rules, trash,
  Telegram/email notifications, Telegram document handling, reports,
  MosSuite themes, RADIUS + Entra OIDC.

## v1.1.0 / v1.0.0 — 2026-12-09
- Optional AI document lookup; first local-first release.
