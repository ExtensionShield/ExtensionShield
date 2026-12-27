"""The scan pipeline: the scan's steps, and the typed coordinator that runs them.

``steps`` names the steps, ``coordinator`` runs them with plain Python, and
``select`` gives the API what a scan runs through. Nothing in this package
imports LangGraph or LangChain.
"""
