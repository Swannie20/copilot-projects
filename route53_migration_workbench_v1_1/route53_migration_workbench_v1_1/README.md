# Route53 Migration Workbench V1.1

Dark-mode desktop workbench for Locaweb/Route53 DNS migration.

## New in V1.1

- Dark-mode UI.
- Card-based consolidation screen instead of ambiguous tree double-clicking.
- Explicit checkboxes for each child zone.
- Per-root bulk actions:
  - Consolidate All Children
  - Keep All Children Separate
  - Restore Recommendations
- Impact summary per root domain.
- Decision reason included in inventory CSV.
- Local diagnostic API retained at `http://127.0.0.1:8765`.

## Workflow

1. Open workbook in **Import & Normalize**.
2. Go to **Consolidate Zones**.
3. Tick child zones to consolidate into the root hosted zone; untick to keep separate.
4. Go to **Preview & Export** and export the ZIP package.

## Build EXE

```powershell
.uild_exe.ps1
```
