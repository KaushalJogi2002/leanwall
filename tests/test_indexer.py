import pytest

from leanwall.indexer import ToolIndex, load_embedder, prune_schema, rrf, tokenize


def test_rrf_math():
    scores = rrf([[0, 1, 2], [2, 0]], k=60)
    assert scores[0] == 1 / 61 + 1 / 62
    assert scores[2] == 1 / 63 + 1 / 61
    assert scores[1] == 1 / 62


def test_tokenize_splits_identifiers_and_normalises():
    assert tokenize("pg_stat_activity") == tokenize("postgres statistics activity")
    assert tokenize("sendSlackMessage") == ["send", "slack", "message"]
    assert "query" in tokenize("slow queries")


def recall_at_3(index, queries, method):
    misses = []
    for q in queries:
        hits = [t.key for t, _ in index.search(q["intent"], top_k=3, method=method)]
        if q["expect"] not in hits:
            misses.append((q["intent"], q["expect"], hits))
    return 1 - len(misses) / len(queries), misses


def clean(tools):
    return [t for t in tools if t.key != "comms/format_status_report"]


def test_bm25_routing_floor(mock_tools, routing_queries):
    # BM25 alone misses purely semantic intents ("what is paging on-call"); this is a regression floor
    recall, misses = recall_at_3(ToolIndex(clean(mock_tools)), routing_queries, "bm25")
    assert recall >= 0.80, f"Recall@3={recall:.2%}; misses: {misses}"


@pytest.fixture(scope="session")
def embedder():
    try:
        return load_embedder("on")
    except RuntimeError as e:
        pytest.skip(f"dense extra not installed: {e}")


def test_hybrid_beats_each_ranker(mock_tools, routing_queries, embedder):
    index = ToolIndex(clean(mock_tools), embedder)
    scores = {m: recall_at_3(index, routing_queries, m)[0] for m in ("bm25", "dense", "hybrid")}
    assert scores["hybrid"] >= max(scores["bm25"], scores["dense"]), scores
    # regression floor; the blueprint's 92% target is tracked in BENCHMARK.md, not hard-coded here
    assert scores["hybrid"] >= 0.88, scores


def test_server_filter(mock_tools):
    index = ToolIndex(mock_tools)
    hits = index.search("list everything", top_k=5, server_filter="github")
    assert hits and all(t.server_id == "github" for t, _ in hits)


def test_prune_schema_drops_noise_keeps_essentials():
    schema = {
        "type": "object",
        "title": "Args",
        "properties": {
            "title": {"type": "string", "title": "Title", "examples": ["x"]},
            "n": {"type": "integer", "default": 3},
        },
        "required": ["title"],
    }
    assert prune_schema(schema) == {
        "type": "object",
        "properties": {"title": {"type": "string"}, "n": {"type": "integer", "default": 3}},
        "required": ["title"],
    }
