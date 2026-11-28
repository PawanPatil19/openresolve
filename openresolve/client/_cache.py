"""Thread-safe, size-bounded TTL cache for resolve answers, with eviction by ref for revocations."""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from openresolve.client._models import Resolution, split_ref

__all__ = ["CacheKey", "ResolutionCache"]

# (from_ref as given, to provider, purpose, min_assurance or "", client namespace)
CacheKey = tuple[str, str, str, str, str]

DEFAULT_MAX_SIZE = 10_000
DEFAULT_MAX_TTL = 900.0      # the server's default fresh_until window is 15 minutes
DEFAULT_NEGATIVE_TTL = 60.0


def _ref_index_key(ref: str) -> str:
    """Index refs by provider and external id only.

    A caller may ask with a short ref (`github:12345`) while the revocation feed names the full
    `github:acme:12345`. Ignoring the tenant can only evict more than strictly needed, never less.
    """
    try:
        provider, _tenant, external_id = split_ref(ref)
    except ValueError:
        return ref
    return f"{provider}:{external_id}"


@dataclass(slots=True)
class _Entry:
    value: Resolution | None
    expires_at: float
    source: str
    target: str | None


class ResolutionCache:
    """LRU + TTL cache of resolve answers, shared safely between threads (and asyncio tasks).

    - A hit is kept until the server's `fresh_until`, capped at `max_ttl` seconds.
    - A miss (404) is kept for `negative_ttl` seconds; `negative_ttl=0` disables negative caching.
    - At most `max_size` entries; the least recently used entry is dropped first.
    - `evict_ref(ref)` drops every answer that mentions `ref`, as the source *or* the target.

    `clock` returns wall-clock seconds since the epoch (it is compared with the server's
    `fresh_until`); tests inject a fake one.

    `generation` increases on every eviction or clear. A caller that captures it before a request and
    passes it to `put()` skips storing an answer an eviction made stale while the request was in flight.
    """

    def __init__(self, *, max_size: int = DEFAULT_MAX_SIZE, max_ttl: float = DEFAULT_MAX_TTL,
                 negative_ttl: float = DEFAULT_NEGATIVE_TTL, clock: Callable[[], float] = time.time) -> None:
        if max_size < 1:
            raise ValueError("max_size must be >= 1")
        if max_ttl < 0 or negative_ttl < 0:
            raise ValueError("TTLs must be >= 0")
        self.max_size = max_size
        self.max_ttl = float(max_ttl)
        self.negative_ttl = float(negative_ttl)
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[CacheKey, _Entry] = OrderedDict()
        self._by_ref: dict[str, set[CacheKey]] = {}
        self._generation = 0

    @property
    def generation(self) -> int:
        """Bumped by every `evict_*()` and `clear()` call, whether or not it dropped anything."""
        with self._lock:
            return self._generation

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def get(self, key: CacheKey) -> tuple[bool, Resolution | None]:
        """Return (found, value). `found` is True for a cached hit *and* for a cached miss (value None)."""
        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return False, None
            if entry.expires_at <= now:
                self._remove(key)
                return False, None
            self._entries.move_to_end(key)
            return True, entry.value

    def put(self, key: CacheKey, value: Resolution | None, *, generation: int | None = None) -> None:
        """Cache a hit until min(fresh_until, now + max_ttl), or a miss for `negative_ttl`.

        With `generation` (from `self.generation` before the request), do nothing if any eviction
        happened since: the answer may predate a revocation.
        """
        now = self._clock()
        if value is None:
            ttl = self.negative_ttl
        else:
            ttl = min(value.fresh_until.timestamp() - now, self.max_ttl)
        with self._lock:
            if generation is not None and generation != self._generation:
                return
            if key in self._entries:
                self._remove(key)
            if ttl <= 0:
                return
            entry = _Entry(value=value, expires_at=now + ttl, source=_ref_index_key(key[0]),
                           target=None if value is None else _ref_index_key(value.ref))
            self._entries[key] = entry
            for ref in (entry.source, entry.target):
                if ref is not None:
                    self._by_ref.setdefault(ref, set()).add(key)
            while len(self._entries) > self.max_size:
                oldest = next(iter(self._entries))
                self._remove(oldest)

    def evict_ref(self, ref: str) -> int:
        """Drop every cached answer whose source or target is `ref`. Returns how many were dropped."""
        with self._lock:
            self._generation += 1
            keys = list(self._by_ref.get(_ref_index_key(ref), ()))
            for key in keys:
                self._remove(key)
            return len(keys)

    def evict_refs(self, refs: Iterable[str]) -> int:
        return sum(self.evict_ref(r) for r in refs)

    def evict_misses(self, to: str | None = None) -> int:
        """Drop cached misses (optionally only those for target provider `to`): a new link may answer them."""
        with self._lock:
            self._generation += 1
            keys = [k for k, e in self._entries.items() if e.value is None and (to is None or k[1] == to)]
            for key in keys:
                self._remove(key)
            return len(keys)

    def clear(self) -> None:
        with self._lock:
            self._generation += 1
            self._entries.clear()
            self._by_ref.clear()

    def _remove(self, key: CacheKey) -> None:  # caller holds the lock
        entry = self._entries.pop(key, None)
        if entry is None:
            return
        for ref in (entry.source, entry.target):
            if ref is None:
                continue
            keys = self._by_ref.get(ref)
            if keys is not None:
                keys.discard(key)
                if not keys:
                    del self._by_ref[ref]
