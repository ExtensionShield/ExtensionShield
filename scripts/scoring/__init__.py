"""Offline scoring tooling (calibration corpus, signal-pack extraction, evidence bundles).

These modules import only local scoring code and read local JSON. They never
call external APIs, trigger scans, or touch any database. See ``corpus`` and
``docs/scoring/corpus.md``.
"""
