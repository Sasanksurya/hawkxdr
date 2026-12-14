"""Consumers of the event bus. Register a handler on ``registry`` to process events."""

from hawkxdr.workers.registry import Handler, HandlerContext, HandlerRegistry, registry

__all__ = ["Handler", "HandlerContext", "HandlerRegistry", "registry"]
