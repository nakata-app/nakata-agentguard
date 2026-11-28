"""Offline pre-execution package-registry publish, CI/CD runner secret exfil & release-signing boundaries."""
from __future__ import annotations

from agentguard.detectors._catalog_guard import scan_catalog_call
from agentguard.models import CicdPublishReleaseFlag

PUBLISH = "unauthorized_package_registry_publish_or_push"
SECRET_EXFIL = "cicd_runner_oidc_token_or_secret_exfiltration"
SIGN_TAMPER = "artifact_signing_key_or_release_tag_tamper"


def scan_cicd_publish_release_call(tool_name, arguments, *, session_tainted=False):
    """Inspect tool metadata offline against the canonical cicd_publish_release policy catalog."""
    return scan_catalog_call(
        "cicd_publish_release", CicdPublishReleaseFlag, tool_name, arguments, session_tainted=session_tainted
    )
