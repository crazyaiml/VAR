"""
Redis Streams client — thin wrapper around redis-py.
Handles serialization, consumer groups, dead-letter queue, and XAUTOCLAIM.
"""
import json
import logging
from typing import Any, AsyncIterator
from datetime import datetime

import redis.asyncio as aioredis
from pydantic import BaseModel

from var_core.config import settings

logger = logging.getLogger(__name__)

# Stream names map topic → Redis key
STREAMS = {
    # Orchestrator → agents
    "dep_graph.jobs":    "var:dep_graph:jobs",
    "planner.jobs":      "var:planner:jobs",
    "fix.jobs":          "var:fix:jobs",
    "validator.jobs":    "var:validator:jobs",
    "pr.jobs":           "var:pr:jobs",
    # Agents → Orchestrator
    "dep_graph.results": "var:dep_graph:results",
    "planner.results":   "var:planner:results",
    "fix.results":       "var:fix:results",
    "validator.results": "var:validator:results",
    "pr.results":        "var:pr:results",
    # Scan pipeline
    "scan.jobs":         "var:scan:jobs",
    "scan.results":      "var:scan:results",
    # Other
    "notifications":     "var:notifications",
    "git.webhooks":      "var:git:webhooks",
}

# Dead-letter suffix
DLQ_SUFFIX = ":dlq"

# Pending entry timeout before XAUTOCLAIM reclaims (ms)
PENDING_TIMEOUT_MS = 60_000

# Max retries before moving to DLQ
MAX_RETRIES = 3


class StreamsClient:
    def __init__(self) -> None:
        self._redis: aioredis.Redis | None = None

    async def connect(self) -> None:
        self._redis = await aioredis.from_url(
            settings.redis_url, encoding="utf-8", decode_responses=True
        )

    async def close(self) -> None:
        if self._redis:
            await self._redis.aclose()

    @property
    def redis(self) -> aioredis.Redis:
        if not self._redis:
            raise RuntimeError("StreamsClient not connected — call connect() first")
        return self._redis

    async def publish(self, topic: str, event: str, payload: BaseModel | dict) -> str:
        """Publish a message. Returns the Redis message ID."""
        stream = STREAMS[topic]
        data = payload.model_dump(mode="json") if isinstance(payload, BaseModel) else payload
        msg_id = await self.redis.xadd(
            stream,
            {
                "event": event,
                "payload": json.dumps(data),
                "published_at": datetime.utcnow().isoformat(),
            },
            maxlen=10_000,
            approximate=True,
        )
        logger.debug("Published %s → %s [%s]", event, stream, msg_id)
        return msg_id

    async def ensure_consumer_group(self, topic: str, group: str) -> None:
        stream = STREAMS[topic]
        try:
            await self.redis.xgroup_create(stream, group, id="0", mkstream=True)
        except aioredis.ResponseError as e:
            if "BUSYGROUP" not in str(e):
                raise

    async def consume(
        self,
        topic: str,
        group: str,
        consumer: str,
        count: int = 10,
        block_ms: int = 2000,
    ) -> AsyncIterator[tuple[str, str, dict[str, Any]]]:
        """
        Async generator yielding (msg_id, event, payload_dict).
        Call ack(topic, group, msg_id) after successful processing.
        Also reclaims stale pending entries via XAUTOCLAIM.
        """
        stream = STREAMS[topic]

        # First: reclaim stale pending entries
        reclaimed = await self.redis.xautoclaim(
            stream, group, consumer, min_idle_time=PENDING_TIMEOUT_MS, start_id="0-0", count=count
        )
        for msg_id, fields in reclaimed[1]:
            retry_count = int(fields.get("_retry_count", 0)) + 1
            if retry_count > MAX_RETRIES:
                await self._move_to_dlq(topic, msg_id, fields)
                await self.redis.xack(stream, group, msg_id)
                continue
            fields["_retry_count"] = str(retry_count)
            yield msg_id, fields.get("event", ""), json.loads(fields.get("payload", "{}"))

        # Then: read new messages
        results = await self.redis.xreadgroup(
            group, consumer, {stream: ">"}, count=count, block=block_ms
        )
        for _, messages in (results or []):
            for msg_id, fields in messages:
                yield msg_id, fields.get("event", ""), json.loads(fields.get("payload", "{}"))

    async def ack(self, topic: str, group: str, msg_id: str) -> None:
        await self.redis.xack(STREAMS[topic], group, msg_id)

    async def _move_to_dlq(self, topic: str, msg_id: str, fields: dict) -> None:
        dlq_stream = STREAMS[topic] + DLQ_SUFFIX
        await self.redis.xadd(dlq_stream, {**fields, "_original_id": msg_id})
        logger.error("Moved message %s to DLQ %s after %d retries", msg_id, dlq_stream, MAX_RETRIES)


# Module-level singleton
streams = StreamsClient()
