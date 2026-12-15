# Copyright (c) 2026 NightWorksIO
"""Every tool the server offers, as the contract describes it.

Generated from the contract lemonfiber 5ab09dea6f902fd172a0f547bf1096d8c8c87870 published, vendored in `contract/web-api/`.
Do not edit: `just generate` rewrites it, and CI fails on any difference.
"""

from typing import Final

from lemonfiber_mcp._generated.actions import ACTIONS
from lemonfiber_mcp._generated.reads import READS
from lemonfiber_mcp.shapes import ToolShape

API_VERSION: Final = 1
"""The `api_version` the tools were generated for."""

CONTRACT: Final = '5ab09dea6f902fd172a0f547bf1096d8c8c87870'
"""The lemonfiber revision whose contract the tools were generated from."""

TOOLS: Final[tuple[ToolShape, ...]] = (*READS, *ACTIONS)
"""Each tool, reads first in the order the contract lists them, then the actions a key may call."""
