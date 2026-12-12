"""SOVEREIGN reference implementation.

Build order follows ROADMAP.md: the deterministic layers (world isolation,
policy engine, audit) never import the governor package.
"""
__version__ = "0.1.0"
PROTOCOL_VERSION = "1.0"
SUPPORTED_PROTOCOL_MAJOR = 1
