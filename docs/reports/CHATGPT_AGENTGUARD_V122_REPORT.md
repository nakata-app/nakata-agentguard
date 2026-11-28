# AgentGuard Milestone v1.2.2 — HISTORIC 52,132 Tests (50K+!) & 48th Core Switch: Data-Warehouse, Lakehouse, BI & ETL Security Firewall

- **Version:** `1.2.2` (zero runtime dependencies: `dependencies = []`)
- **48th Core Switch:** `enable_datawarehouse_lakehouse_etl_guard: bool = True`
- **New Detector & Model:** `src/agentguard/detectors/datawarehouse_lakehouse_etl_guard.py` (`DatawarehouseLakehouseEtlFlag`, `scan_datawarehouse_lakehouse_etl_call`) covering:
  - `dw_warehouse_privileged_grant_or_bulk_export_tamper` (`CWE-269`): Snowflake (`snowsql` `GRANT ACCOUNTADMIN/SECURITYADMIN/ALL`, `COPY INTO`, `DROP`, `ALTER ACCOUNT/NETWORK POLICY`), BigQuery (`bq extract/rm/update`, `EXPORT DATA`), AWS Redshift (`modify-cluster`, `delete-cluster`, `authorize-cluster-security-group-ingress`, `get-cluster-credentials`), `SNOWSQL_PWD`/`SNOWFLAKE_PASSWORD`, `~/.snowsql/config`, `~/.bigqueryrc`.
  - `dw_lakehouse_databricks_spark_token_or_fs_tamper` (`CWE-284`): Databricks (`secrets`, `tokens`, `fs cp/rm/mv`, `clusters`, `jobs`, `workspace`), `spark-submit` (`spark.authenticate=false`, `s3://`, `gs://`), `DATABRICKS_TOKEN`, `~/.databrickscfg`.
  - `dw_airflow_dbt_controlplane_or_credential_tamper` (`CWE-798`): Airflow (`variables`, `connections`, `users`, `dags trigger/delete`, `db reset/clean`), dbt (`run-operation`, `seed`), `AIRFLOW__CORE__FERNET_KEY`/`AIRFLOW__WEBSERVER__SECRET_KEY`/`DBT_PASSWORD`, `~/.dbt/profiles.ya?ml`, `airflow.cfg`.
- **Full Pipeline Wiring:** `pyproject.toml`, `__init__.py`, `models.py`, `guard.py`, `policy_bundle.py`, `audit_chain.py`, `incident_forensics.py`, `sarif.py`, `cli.py` (`scan-datawarehouse-etl`), `server.py` (`/v1/datawarehouse-etl/scan`).
- **Verification:** `ruff check`: `0` issues; `PYTHONPATH=src pytest -q`: **HISTORIC `52,132 passed`** (`+2,949` tests in `48.47s`).
