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

## API routers

Mount `backend.verify.router` and `backend.report.router` in a FastAPI application.

- `POST /api/audit-logs/verify` with optional body `{"tamper_row_id":"evt-0001"}`
- `GET /api/reports/weekly?format=csv`
- `GET /api/reports/weekly?format=xlsx`

Without complete Databricks settings, the routers use `databricks/seed_export.json`, or generate mock data in memory when the export file is absent.
