"""Discovery cache: Redis when LEANWALL cache_url is set, otherwise an in-memory LRU."""

from __future__ import annotations

import json
import logging
from collections import OrderedDict
from typing import Any

log = logging.getLogger(__name__)


class Cache:
    def __init__(self, url: str | None = None, max_items: int = 512, ttl_s: int = 3600, prefix: str = "leanwall:"):
        self._lru: OrderedDict[str, Any] = OrderedDict()
        self.max_items, self.ttl_s, self.prefix = max_items, ttl_s, prefix
        self._redis = None
        if url:
            try:
                import redis

                self._redis = redis.Redis.from_url(url, socket_timeout=0.2)
                self._redis.ping()
            except Exception as e:
                log.warning("redis unavailable (%s); using in-memory cache", e)
                self._redis = None

    @property
    def backend(self) -> str:
        return "redis" if self._redis else "memory"

    def get(self, key: str) -> Any:
        if self._redis:
            try:
                raw = self._redis.get(self.prefix + key)
                return json.loads(raw) if raw else None
            except Exception:
                return None
        if key in self._lru:
            self._lru.move_to_end(key)
            return self._lru[key]
        return None

    def set(self, key: str, value: Any) -> None:
        if self._redis:
            try:
                self._redis.set(self.prefix + key, json.dumps(value), ex=self.ttl_s)
                return
            except Exception:
                pass
        self._lru[key] = value
        while len(self._lru) > self.max_items:
            self._lru.popitem(last=False)
