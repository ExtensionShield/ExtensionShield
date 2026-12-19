"""The scan pipeline: the workflow's steps, and the typed coordinator that runs them.

``steps`` names the steps. ``coordinator`` runs them with plain Python, beside
the LangGraph graph in workflow/graph.py. ``select`` picks the coordinator a
scan uses from the ``SCAN_PIPELINE`` setting, and ``compare`` runs both and
compares them. Nothing in this package imports LangGraph or LangChain.
"""
