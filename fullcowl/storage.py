"""Content-addressed artifact storage on S3 / MinIO."""
from __future__ import annotations

import asyncio
import hashlib
from dataclasses import dataclass
from pathlib import Path

import boto3
from botocore.client import Config
from botocore.exceptions import ClientError

from .settings import Settings


@dataclass(frozen=True)
class ArtifactRef:
    uri: str
    key: str
    digest: str
    size_bytes: int
    content_type: str


class S3ArtifactStore:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.bucket = settings.s3_bucket
        self.client = boto3.client(
            "s3",
            endpoint_url=settings.s3_endpoint,
            aws_access_key_id=settings.s3_access_key,
            aws_secret_access_key=settings.s3_secret_key.get_secret_value(),
            region_name=settings.s3_region,
            config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
        )

    def key(self, tenant_id: str, case_id: str, kind: str, name: str) -> str:
        return f"tenants/{tenant_id}/cases/{case_id}/{kind}/{name}"

    def uri(self, key: str) -> str:
        return f"s3://{self.bucket}/{key}"

    async def ensure_bucket(self) -> None:
        await asyncio.to_thread(self._ensure_bucket)

    def _ensure_bucket(self) -> None:
        try:
            self.client.head_bucket(Bucket=self.bucket)
        except ClientError:
            self.client.create_bucket(Bucket=self.bucket)

    async def put_bytes(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> ArtifactRef:
        return await asyncio.to_thread(self._put_bytes, key, data, content_type)

    def _put_bytes(self, key: str, data: bytes, content_type: str) -> ArtifactRef:
        self.client.put_object(Bucket=self.bucket, Key=key, Body=data, ContentType=content_type)
        digest = hashlib.sha256(data).hexdigest()
        return ArtifactRef(self.uri(key), key, digest, len(data), content_type)

    async def put_path(self, key: str, path: Path, content_type: str = "application/octet-stream") -> ArtifactRef:
        data = await asyncio.to_thread(path.read_bytes)
        return await self.put_bytes(key, data, content_type)

    async def get_bytes(self, key: str) -> bytes:
        return await asyncio.to_thread(self._get_bytes, key)

    def _get_bytes(self, key: str) -> bytes:
        response = self.client.get_object(Bucket=self.bucket, Key=key)
        return response["Body"].read()

    async def presign(self, key: str, expires_seconds: int = 900) -> str:
        return await asyncio.to_thread(
            self.client.generate_presigned_url,
            "get_object",
            Params={"Bucket": self.bucket, "Key": key},
            ExpiresIn=expires_seconds,
        )
