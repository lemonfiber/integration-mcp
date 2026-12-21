# Copyright (c) 2026 NightWorksIO
"""Every tool the server offers, as the contract describes it.

Generated from the contract lemonfiber 66276a8a502e15c8fb5cd9d786c1cb9d9d1ce035 published, vendored in `contract/web-api/`.
Do not edit: `just generate` rewrites it, and CI fails on any difference.
"""

from typing import Final

from lemonfiber_mcp._generated.actions import ACTIONS
from lemonfiber_mcp._generated.reads import READS
from lemonfiber_mcp.shapes import ToolShape

API_VERSION: Final = 1
"""The `api_version` the tools were generated for."""

CONTRACT: Final = '66276a8a502e15c8fb5cd9d786c1cb9d9d1ce035'
"""The lemonfiber revision whose contract the tools were generated from."""

TOOLS: Final[tuple[ToolShape, ...]] = (*READS, *ACTIONS)
"""Each tool, reads first in the order the contract lists them, then the actions a key may call."""
