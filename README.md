# Governance Demo Week 1

Hybrid governance demo using Databricks SQL Warehouse for audit storage, local JSON for offline development, and FastAPI for verification and weekly reports.

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Set `DATABRICKS_WAREHOUSE_ID` and `DATABRICKS_TOKEN` in `.env`. The `.env` file is ignored by Git and must stay private.

## Generate offline seed data

```powershell
python databricks/seed_data.py --export-json
```

This writes `databricks/seed_export.json` with 50 synthetic profiles, 2 identity mappings, 4 rules, and 80 chained audit events.

## Seed Databricks

After configuring `.env`, run `python databricks/seed_data.py`. The seeder expects the Unity Catalog tables under `governance_demo.audit` to exist and refuses to create a second audit hash chain when `audit_bronze` already contains rows.

## Run the API and UI

Start the FastAPI app from this directory:

```powershell
uvicorn backend.main:app --reload --port 8000
```

Open `governance demo.html` in Chrome. The UI checks `/api/health`; it uses Databricks when connected and keeps its original browser mock when the API or Warehouse is unavailable. CORS is enabled for the standalone `file://` page and local HTTP origins.

- `POST /api/audit-logs/verify` with optional body `{"tamper_row_id":"evt-0001"}`
- `GET /api/reports/weekly?format=csv`
- `GET /api/reports/weekly?format=xlsx`
- `GET /api/violations`, `POST /api/violations/{id}/action`
- `GET /api/rules`, `PATCH /api/rules/{id}/update`
- `GET /api/audit-logs`, `POST /api/demo/pii-view`, `POST /api/demo/reset`
- `GET /api/health`

Without complete Databricks settings, the routers use `databricks/seed_export.json`, or generate mock data in memory when the export file is absent.
