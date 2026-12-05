"""Adapters for the optional Google services: Gemini, Cloud Logging and Secret Manager.

Each SDK is imported lazily, so ActionGuard runs fully offline without them. Every call is bounded by a timeout
and fails safe: an integration can add information, never weaken a decision.
"""
