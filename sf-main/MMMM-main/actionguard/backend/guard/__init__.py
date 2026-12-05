"""The guard: everything between an agent asking for a tool call and the tool running.

* ``pipeline``: ``intercept`` (a short orchestrator) and ``finalize``.
* ``steps``: the named, single-purpose checks the pipeline runs in order.
* ``context``: ``InterceptionContext`` (the state one call carries through the steps).
* ``teammates``: timed, type-checked, fail-closed calls into the M2/M3 engines.
* ``provenance``: the provenance graph for each decision, and attack-chain steps.
* ``approval_flow``: a reviewer's decision on an ESCALATEd call (runs the tool on approval).
* ``attack_lab``: the demos and Attack Lab scenarios, driven through the real pipeline.

``interception`` (the old single module, at the backend root) re-exports every public name for old imports.
"""
