# ThreatForge Community v0.17.1 — Complete Import Undo

## Fixes

- **Rollback** of an import in Exposure removed the findings but left the person in
  Credentials. The people involved are now counted again from the findings that remain, and
  those without any finding are removed.
- Findings opened from Telegram messages showed internal fields in one block of text. They
  now show the monitored target, the assessment, the confidence and the words found. The
  reasons and the technical data open with a click.

People left in Credentials by a rollback made before this version are removed at the next
rollback in the same tenant.

A finding belongs to the import that brought it first. If a later import repeats it, undoing
the first one removes the finding: import the later file again.

## Upgrade

Install Community and Enterprise 0.17.1 together. There is no migration. Confirm that
`/health` reports `0.17.1`.
