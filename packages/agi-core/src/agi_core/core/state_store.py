from collections import OrderedDict
from collections.abc import Mapping
import copy
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import threading
from types import MappingProxyType
from typing import Any, Dict, FrozenSet, Optional, Set


def _validate_and_freeze(value: Any) -> Any:
    """
    Validates canonical JSON-serializable structure with strictly string mapping keys
    and recursively freezes mappings into MappingProxyType and sequences into tuples.
    """
    if isinstance(value, Mapping):
        frozen: Dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(
                    f"Canonical state mapping keys must be str, got {type(key).__name__}: {key!r}."
                )
            frozen[key] = _validate_and_freeze(item)
        return MappingProxyType(frozen)
    if isinstance(value, (list, tuple)):
        return tuple(_validate_and_freeze(item) for item in value)
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Canonical state float values must be finite, got {value!r}.")
        return value
    raise TypeError(
        f"Canonical state values must be JSON-serializable primitives/containers, got {type(value).__name__}."
    )


def thaw_canonical(value: Any) -> Any:
    """
    Recursively converts canonical frozen mappings/sequences back to mutable
    JSON-serializable containers while enforcing strictly string mapping keys.
    """
    if isinstance(value, Mapping):
        thawed: Dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(
                    f"Canonical state mapping keys must be str, got {type(key).__name__}: {key!r}."
                )
            thawed[key] = thaw_canonical(item)
        return thawed
    if isinstance(value, (list, tuple)):
        return [thaw_canonical(item) for item in value]
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Canonical state float values must be finite, got {value!r}.")
        return value
    raise TypeError(
        f"Canonical state values must be JSON-serializable primitives/containers, got {type(value).__name__}."
    )


def freeze_canonical(value: Any) -> Any:
    """Recursively validates and freezes canonical state containers."""
    return _validate_and_freeze(value)


def compute_state_digest(state_id: str, layer_states: Mapping[str, Any]) -> str:
    """
    Computes a deterministic SHA-256 hex digest over canonical JSON.
    Rejects non-string mapping keys to prevent integer/string key collisions.
    """
    if not isinstance(state_id, str):
        raise TypeError(f"state_id must be str, got {type(state_id).__name__}.")
    if not isinstance(layer_states, Mapping):
        raise TypeError("layer_states must be a mapping.")
    payload = {
        "state_id": state_id,
        "layer_states": thaw_canonical(layer_states),
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class StateSnapshot:
    """
    Immutable, hash-verified snapshot of cognitive layer states stored in StateStore.
    All mapping keys are strictly strings and all nested containers are frozen.
    """

    state_id: str
    layer_states: Mapping[str, Any]
    digest: str = ""
    version: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.state_id, str):
            raise TypeError(f"StateSnapshot state_id must be str, got {type(self.state_id).__name__}.")
        if not isinstance(self.layer_states, Mapping):
            raise TypeError("StateSnapshot layer_states must be a mapping.")
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 0:
            raise ValueError("StateSnapshot version must be a non-negative integer.")
        expected_digest = compute_state_digest(self.state_id, self.layer_states)
        frozen_states = freeze_canonical(self.layer_states)
        object.__setattr__(self, "layer_states", frozen_states)
        if not self.digest:
            object.__setattr__(self, "digest", expected_digest)

    def verify(self) -> bool:
        """Verifies that the stored SHA-256 digest matches state_id and layer_states."""
        if not isinstance(self.digest, str) or len(self.digest) != 64:
            return False
        try:
            expected_digest = compute_state_digest(self.state_id, self.layer_states)
        except (TypeError, ValueError):
            return False
        return hmac.compare_digest(self.digest, expected_digest)


class StateStore:
    """
    Thread-safe, versioned copy-on-write state store indexed by SHA-256 digest.

    Cognitive layers bind to this store and read their active state through a single
    atomic snapshot reference, eliminating partial-restore split-brain windows.
    """

    def __init__(self, max_history: int = 128) -> None:
        if isinstance(max_history, bool) or not isinstance(max_history, int) or max_history < 1:
            raise ValueError("max_history must be a positive integer.")
        self._lock = threading.RLock()
        self._max_history = max_history
        self._bound_layers: Set[str] = set()
        self._snapshots: "OrderedDict[str, StateSnapshot]" = OrderedDict()
        self._state_id_to_digest: Dict[str, str] = {}
        self._active_snapshot: Optional[StateSnapshot] = None
        self._version_counter: int = 0

    @property
    def max_history(self) -> int:
        return self._max_history

    @property
    def bound_layers(self) -> FrozenSet[str]:
        with self._lock:
            return frozenset(self._bound_layers)

    @property
    def active_snapshot(self) -> Optional[StateSnapshot]:
        return self._active_snapshot

    @property
    def active_digest(self) -> Optional[str]:
        snapshot = self._active_snapshot
        return snapshot.digest if snapshot is not None else None

    @property
    def snapshot_count(self) -> int:
        with self._lock:
            return len(self._snapshots)

    def bind_layer(self, layer_name: str, initial_state: Any = None) -> None:
        """
        Binds a cognitive layer to this StateStore.
        If initial_state is provided, atomically commits a new CoW snapshot
        including that layer's initial state.
        """
        if not isinstance(layer_name, str) or not layer_name.strip():
            raise ValueError("layer_name must be a non-empty string.")
        with self._lock:
            self._bound_layers.add(layer_name)
            if initial_state is not None:
                merged: Dict[str, Any] = {}
                if self._active_snapshot is not None:
                    merged.update(thaw_canonical(self._active_snapshot.layer_states))
                merged[layer_name] = copy.deepcopy(initial_state)
                self.commit_snapshot(
                    state_id=f"bind:{layer_name}:v{self._version_counter + 1}",
                    layer_states=merged,
                    require_bound=True,
                )

    def is_bound(self, layer_name: str) -> bool:
        with self._lock:
            return layer_name in self._bound_layers

    def get_layer_state(self, layer_name: str) -> Any:
        """
        Reads the frozen active state for the given layer from the current
        atomic snapshot reference.
        """
        snapshot = self._active_snapshot
        if snapshot is None or layer_name not in snapshot.layer_states:
            raise KeyError(f"Layer '{layer_name}' has no active state in StateStore.")
        return snapshot.layer_states[layer_name]

    def get_snapshot_by_digest(self, digest: str) -> StateSnapshot:
        with self._lock:
            if digest not in self._snapshots:
                raise KeyError(f"Snapshot with digest '{digest}' not found in StateStore.")
            return self._snapshots[digest]

    def get_snapshot(self, state_id: str) -> StateSnapshot:
        with self._lock:
            if state_id not in self._state_id_to_digest:
                raise KeyError(f"Snapshot '{state_id}' not found in StateStore.")
            digest = self._state_id_to_digest[state_id]
            return self._snapshots[digest]

    def commit_snapshot(
        self,
        state_id: str,
        layer_states: Mapping[str, Any],
        *,
        require_bound: bool = True,
    ) -> StateSnapshot:
        """
        Creates a new immutable StateSnapshot, indexes it by SHA-256 digest,
        and atomically swaps the active snapshot pointer.
        """
        with self._lock:
            if not isinstance(layer_states, Mapping):
                raise TypeError("layer_states must be a mapping.")
            if require_bound:
                self._validate_layers_bound(layer_states)

            next_version = self._version_counter + 1
            snapshot = StateSnapshot(
                state_id=state_id,
                layer_states=layer_states,
                version=next_version,
            )
            self._version_counter = next_version
            self._snapshots[snapshot.digest] = snapshot
            self._snapshots.move_to_end(snapshot.digest)
            self._state_id_to_digest[state_id] = snapshot.digest
            # Single atomic reference swap
            self._active_snapshot = snapshot
            self._prune_locked()
            return snapshot

    def update_layer(
        self,
        layer_name: str,
        state: Any,
        *,
        state_id: Optional[str] = None,
    ) -> StateSnapshot:
        """
        Copy-on-write update of a single bound layer's state.
        Preserves all other layers from the active snapshot and swaps the pointer atomically.
        """
        with self._lock:
            if layer_name not in self._bound_layers:
                raise KeyError(f"Layer '{layer_name}' is not bound in StateStore.")
            merged: Dict[str, Any] = {}
            if self._active_snapshot is not None:
                merged.update(thaw_canonical(self._active_snapshot.layer_states))
            merged[layer_name] = state
            resolved_id = (
                state_id
                if state_id is not None
                else f"cow:{layer_name}:v{self._version_counter + 1}"
            )
            return self.commit_snapshot(
                state_id=resolved_id,
                layer_states=merged,
                require_bound=True,
            )

    def swap_active(
        self,
        target_snapshot: StateSnapshot,
        *,
        require_bound: bool = True,
    ) -> StateSnapshot:
        """
        Validates target_snapshot integrity and layer bindings, then atomically
        swaps the active snapshot pointer under the store lock.
        """
        if not isinstance(target_snapshot, StateSnapshot):
            raise TypeError("target_snapshot must be a StateSnapshot instance.")
        if not target_snapshot.verify():
            raise ValueError(
                f"Target snapshot '{target_snapshot.state_id}' failed integrity verification."
            )

        with self._lock:
            if require_bound:
                self._validate_layers_bound(target_snapshot.layer_states)

            self._snapshots[target_snapshot.digest] = target_snapshot
            self._snapshots.move_to_end(target_snapshot.digest)
            self._state_id_to_digest[target_snapshot.state_id] = target_snapshot.digest
            # Single atomic pointer swap
            self._active_snapshot = target_snapshot
            self._prune_locked()
            return self._active_snapshot

    def prune(self, keep_digests: Optional[Set[str]] = None) -> int:
        """
        Explicitly prunes oldest snapshots beyond max_history (or all non-kept snapshots
        when keep_digests is provided), never evicting the active snapshot.
        Returns the number of evicted snapshots.
        """
        with self._lock:
            protected: Set[str] = set(keep_digests) if keep_digests is not None else set()
            if self._active_snapshot is not None:
                protected.add(self._active_snapshot.digest)

            evicted = 0
            if keep_digests is not None:
                for digest in list(self._snapshots.keys()):
                    if digest not in protected:
                        self._evict_digest_locked(digest)
                        evicted += 1
            else:
                evicted = self._prune_locked(protected)
            return evicted

    def _validate_layers_bound(self, layer_states: Mapping[str, Any]) -> None:
        for layer_name in layer_states.keys():
            if not isinstance(layer_name, str):
                raise TypeError(
                    f"Layer name must be str, got {type(layer_name).__name__}: {layer_name!r}."
                )
            if layer_name not in self._bound_layers:
                raise KeyError(f"Layer '{layer_name}' is not bound in StateStore.")

    def _evict_digest_locked(self, digest: str) -> None:
        self._snapshots.pop(digest, None)
        stale_ids = [
            sid for sid, d in self._state_id_to_digest.items() if d == digest
        ]
        for sid in stale_ids:
            del self._state_id_to_digest[sid]

    def _prune_locked(self, protected: Optional[Set[str]] = None) -> int:
        evicted = 0
        active_digest = (
            self._active_snapshot.digest if self._active_snapshot is not None else None
        )
        protected_set = set(protected) if protected is not None else set()
        if active_digest is not None:
            protected_set.add(active_digest)

        while len(self._snapshots) > self._max_history:
            evicted_one = False
            for digest in list(self._snapshots.keys()):
                if digest not in protected_set:
                    self._evict_digest_locked(digest)
                    evicted += 1
                    evicted_one = True
                    break
            if not evicted_one:
                break
        return evicted
