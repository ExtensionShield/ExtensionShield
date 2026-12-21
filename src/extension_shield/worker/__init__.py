"""Workers: analysis in a restricted child process (ADR 0007 §12).

``launcher.launch`` starts one worker under a profile (``profile``) and ends its
whole process group; ``selftest`` attempts what a worker must not do and writes
the attestation; ``record`` validates what a worker returns. Nothing in the
scan calls this package yet.
"""
