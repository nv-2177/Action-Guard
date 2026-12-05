"""Compatibility shim for the M2 attack-chain contract: the detector now lives in ``domain.chains``.

Contract (docs/API_CONTRACT.md): ``detect_chain(task_id, event, history) -> (bool, str)``. New code imports
``domain.chains``; the guard calls ``domain.chains.detect_chain``, so patch that module, not this one.
"""

from domain.chains import detect_chain, find_chains

__all__ = ["detect_chain", "find_chains"]
