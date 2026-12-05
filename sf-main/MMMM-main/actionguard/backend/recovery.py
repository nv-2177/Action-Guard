"""Compatibility shim for the M2 recovery contract: the service now lives in ``services.recovery``.

Contract (docs/API_CONTRACT.md): ``save_checkpoint(task_id, state) -> (Checkpoint, str)`` and
``recover(task_id) -> (dict, str)``. New code imports ``services.recovery``; patch that module, not this one.
"""

from services.recovery import list_checkpoints, recover, save_checkpoint

__all__ = ["list_checkpoints", "recover", "save_checkpoint"]
