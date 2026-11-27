"""Hybrid tool discovery: BM25 (exact identifiers) + dense embeddings (intent), fused with RRF.

Tool names like `pg_stat_activity` are exact identifiers that embeddings blur together; user
intents like "find slow database queries" share no words with them. Each ranker covers the
other's blind spot, and Reciprocal Rank Fusion combines them without score calibration:

    RRF(d) = sum over rankers of 1 / (k + rank(d)),  k = 60

Dense search is optional (`pip install leanwall[dense]`); without it, BM25 runs alone.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Protocol

from rank_bm25 import BM25Okapi

from .models import ToolSpec

log = logging.getLogger(__name__)

RRF_K = 60

_STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in", "into", "is", "it", "me",
    "my", "of", "on", "or", "that", "the", "this", "to", "with", "i", "we", "you", "all", "any",
    "can", "do", "please", "some", "what", "which", "show", "want", "need", "tool", "using", "use",
}  # fmt: skip

_SYNONYMS = {
    "db": "database", "pg": "postgres", "postgresql": "postgres", "repo": "repository",
    "pr": "pull", "prs": "pull", "msg": "message", "k8s": "kubernetes", "env": "environment",
    "config": "configuration", "err": "error", "errors": "error", "auth": "authentication",
    "info": "information", "stats": "statistics", "stat": "statistics", "remove": "delete",
}  # fmt: skip


def _stem(w: str) -> str:
    if len(w) > 4 and w.endswith("ies"):
        return w[:-3] + "y"
    if len(w) > 5 and w.endswith("ing"):
        return w[:-3]
    if len(w) > 4 and w.endswith("ed"):
        return w[:-2]
    if len(w) > 3 and w.endswith("s") and not w.endswith("ss"):
        return w[:-1]
    return w


def tokenize(text: str) -> list[str]:
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    out = []
    for raw in re.split(r"[^A-Za-z0-9]+", text.lower()):
        if not raw or raw in _STOPWORDS:
            continue
        out.append(_stem(_SYNONYMS.get(raw, raw)))
    return out


def tool_document(tool: ToolSpec) -> str:
    props = (tool.input_schema or {}).get("properties", {}) or {}
    params = " ".join(props)
    # the name is repeated so exact-identifier matches outweigh incidental description words
    return f"{tool.name} {tool.name} {tool.server_id} {tool.description} {params}"


class Embedder(Protocol):
    def embed_documents(self, texts: list[str]) -> Any: ...
    def embed_query(self, text: str) -> Any: ...


class FastEmbedder:
    """bge-small-en-v1.5 via fastembed (ONNX, CPU, no API key)."""

    MODEL = "BAAI/bge-small-en-v1.5"

    def __init__(self) -> None:
        import numpy as np
        from fastembed import TextEmbedding

        self._np = np
        # fastembed's default cache lives in the OS temp dir, which gets cleaned. Models are shared across
        # Leanwall homes (unlike approvals/telemetry), so they don't follow LEANWALL_HOME.
        self._dir = Path(os.environ.get("LEANWALL_MODEL_DIR") or Path.home() / ".leanwall" / "models")
        self._dir.mkdir(parents=True, exist_ok=True)
        self._model = TextEmbedding(self.MODEL, cache_dir=str(self._dir))

    def _norm(self, vecs: Any) -> Any:
        arr = self._np.asarray(list(vecs), dtype="float32")
        return arr / (self._np.linalg.norm(arr, axis=1, keepdims=True) + 1e-12)

    def embed_documents(self, texts: list[str]) -> Any:
        """Embeddings are cached on disk by content hash, so restarts skip re-embedding unchanged tools."""
        digest = hashlib.sha256("\x00".join([self.MODEL, *texts]).encode()).hexdigest()[:16]
        path = self._dir / f"tool-vectors-{digest}.npy"
        if path.exists():
            return self._np.load(path)
        vectors = self._norm(self._model.passage_embed(texts))
        self._np.save(path, vectors)
        return vectors

    def embed_query(self, text: str) -> Any:
        return self._norm(self._model.query_embed([text]))[0]


def load_embedder(mode: str) -> Embedder | None:
    if mode == "off":
        return None
    try:
        return FastEmbedder()
    except Exception as e:  # missing extra, or model download failed offline
        if mode == "on":
            raise RuntimeError(f"dense search requested but unavailable: {e}") from e
        log.info("dense search disabled (%s); using BM25 only", e)
        return None


def rrf(rankings: Iterable[list[int]], k: int = RRF_K) -> dict[int, float]:
    scores: dict[int, float] = {}
    for ranking in rankings:
        for rank, doc in enumerate(ranking, start=1):
            scores[doc] = scores.get(doc, 0.0) + 1.0 / (k + rank)
    return scores


class ToolIndex:
    def __init__(self, tools: list[ToolSpec], embedder: Embedder | None = None):
        self.tools = tools
        self.embedder = embedder
        docs = [tool_document(t) for t in tools]
        self._bm25 = BM25Okapi([tokenize(d) or ["_"] for d in docs]) if tools else None
        self._vectors = embedder.embed_documents(docs) if embedder and tools else None
        # content-based, so a cached discover result never outlives a tool's description
        self.version = hashlib.sha256("\n".join(sorted(docs)).encode()).hexdigest()[:12]

    @property
    def mode(self) -> str:
        return "hybrid" if self._vectors is not None else "bm25"

    def bm25_ranking(self, intent: str, candidates: list[int]) -> list[int]:
        if not self._bm25:
            return []
        scores = self._bm25.get_scores(tokenize(intent))
        ranked = sorted((i for i in candidates if scores[i] > 0), key=lambda i: -scores[i])
        return ranked

    def dense_ranking(self, intent: str, candidates: list[int]) -> list[int]:
        if self._vectors is None or self.embedder is None:
            return []
        q = self.embedder.embed_query(intent)
        sims = self._vectors @ q
        return sorted(candidates, key=lambda i: -float(sims[i]))

    def search(
        self, intent: str, top_k: int = 3, server_filter: str | None = None, method: str = "hybrid"
    ) -> list[tuple[ToolSpec, float]]:
        candidates = [i for i, t in enumerate(self.tools) if not server_filter or t.server_id == server_filter]
        if not candidates:
            return []
        rankings = []
        if method in ("hybrid", "bm25"):
            rankings.append(self.bm25_ranking(intent, candidates))
        if method in ("hybrid", "dense"):
            rankings.append(self.dense_ranking(intent, candidates))
        scores = rrf(r for r in rankings if r)
        ranked = sorted(scores, key=lambda i: -scores[i])[:top_k]
        return [(self.tools[i], round(scores[i], 5)) for i in ranked]


def prune_schema(schema: dict[str, Any], max_desc: int = 160) -> dict[str, Any]:
    """Drop schema noise the model doesn't need to call a tool correctly."""
    drop = {"examples", "example", "$schema", "$comment", "title", "additionalProperties", "default"}

    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            out = {}
            for k, v in node.items():
                if k in drop and not (k == "default" and not isinstance(v, (dict, list))):
                    continue
                if k == "description" and isinstance(v, str) and len(v) > max_desc:
                    v = v[: max_desc - 1] + "…"
                out[k] = walk(v) if k != "properties" else {pk: walk(pv) for pk, pv in v.items()}
            return out
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    return walk(schema or {})
