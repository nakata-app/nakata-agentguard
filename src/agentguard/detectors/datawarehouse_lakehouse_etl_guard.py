"""Offline pre-execution Data-Warehouse, Lakehouse, BI & ETL Pipeline Security Firewall."""
from __future__ import annotations

from agentguard.detectors._catalog_guard import scan_catalog_call
from agentguard.models import DatawarehouseLakehouseEtlFlag

WAREHOUSE_GRANT_OR_EXPORT = "dw_warehouse_privileged_grant_or_bulk_export_tamper"
LAKEHOUSE_SPARK_DATABRICKS = "dw_lakehouse_databricks_spark_token_or_fs_tamper"
ETL_AIRFLOW_DBT_CREDS = "dw_airflow_dbt_controlplane_or_credential_tamper"


def scan_datawarehouse_lakehouse_etl_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline without executing commands or retaining raw argument values."""
    return scan_catalog_call(
        "datawarehouse_lakehouse_etl",
        DatawarehouseLakehouseEtlFlag,
        tool_name,
        arguments,
        session_tainted=session_tainted,
    )
