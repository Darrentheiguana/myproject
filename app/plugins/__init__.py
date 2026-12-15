"""Optional extension modules (explainability inspector, live stream, burst detector, etc.).

Core code never imports from here directly; plug-ins register themselves through a
registry added in a later step, so extras can be added or removed without touching the core.
"""
