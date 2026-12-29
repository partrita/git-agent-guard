"""Temporary helpers the agent added while debugging."""

from __future__ import annotations


def trace(value):
    breakpoint()
    print("DEBUG value:", value)
    return value


# 🤖 Generated with [Claude Code](https://claude.com/claude-code)
