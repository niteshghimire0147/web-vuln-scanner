"""Agentic exploration plane (Layer 2) for the AWPTF hybrid platform.

Off by default. Wraps AWPTF modules as tools, routes every finding through the
deterministic core (never bypassing ``core/verification.py``), and binds claims
to captured HTTP evidence. See docs/AGENTIC_DESIGN.md for the approved design.

Current build scope: Phases 0–3. Phases 4–5 (agentic-only probes, compliance)
are deferred to v2.
"""
