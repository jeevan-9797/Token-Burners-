"""Vercel entry point for the protected ChainProof cloud API."""

from chainproof.cloud.api import create_cloud_app

app = create_cloud_app()
