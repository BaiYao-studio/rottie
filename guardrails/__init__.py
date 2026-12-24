#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unified zero-dependency core package for Agent Guardrails Kit v3."""
from __future__ import annotations

import os
from pathlib import Path

__version__ = "3.4.1"


def state_root() -> Path:
    """Return the isolated state directory for ledgers, reviews, and learned rules."""
    env_dir = os.environ.get("AI_HOOK_STATE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.home() / ".cache" / "ai-guardrails-state"
