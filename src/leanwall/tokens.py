"""Token counting.

Uses tiktoken's cl100k_base as an approximation: Claude's tokenizer is not public, so all
Leanwall token numbers are estimates and are labelled as such in reports.
"""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any


@lru_cache(maxsize=1)
def _encoder():
    try:
        import tiktoken

        return tiktoken.get_encoding("cl100k_base")
    except Exception:  # offline first run: tiktoken downloads its BPE file
        return None


def count_tokens(value: Any) -> int:
    text = value if isinstance(value, str) else json.dumps(value, separators=(",", ":"), default=str)
    enc = _encoder()
    if enc is None:
        return max(1, len(text) // 4)
    return len(enc.encode(text, disallowed_special=()))
