"""Offline pre-execution GPU, CUDA/NCCL, Ray, Kubeflow, MLflow & Feature-Store Security Firewall."""
from __future__ import annotations

from agentguard.detectors._catalog_guard import scan_catalog_call
from agentguard.models import GpuMlClusterFeaturestoreFlag

ML_RAY_MLFLOW_JUPYTER = "ml_cluster_ray_mlflow_jupyter_unauth_or_exec_tamper"
ML_HUB_WANDB_FEAST = "ml_cluster_hf_wandb_feast_upload_or_token_tamper"
ML_GPU_NCCL_DIST = "ml_cluster_gpu_reset_nccl_tls_or_dist_launcher_tamper"


def scan_gpu_ml_cluster_featurestore_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline without executing commands or retaining raw argument values."""
    return scan_catalog_call(
        "gpu_ml_cluster_featurestore",
        GpuMlClusterFeaturestoreFlag,
        tool_name,
        arguments,
        session_tainted=session_tainted,
    )
