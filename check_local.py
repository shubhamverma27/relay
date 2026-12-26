import asyncio
import json
import os
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from check_config import config


async def verify(cfg: dict) -> None:
    async with stdio_client(StdioServerParameters(**cfg)) as io, ClientSession(*io) as session:
        await session.initialize()
        names = {t.name for t in (await session.list_tools()).tools}
        required = {
            "engine_status",
            "browser_navigate",
            "browser_snapshot",
            "browser_screenshot",
            "checkout_inspect",
            "payment_pay",
            "payment_status",
            "payment_reset",
        }
        missing = required - names
        if missing:
            raise RuntimeError(f"Missing Relay tools: {sorted(missing)}")
        res = await session.call_tool("engine_status", {})
        if res.isError:
            raise RuntimeError("engine_status failed")
        data = res.structuredContent or json.loads(res.content[0].text)
        data = data.get("result", data)
        if data.get("engine") != "obscura-mcp":
            raise RuntimeError(f"Unexpected browser engine: {data.get('engine')}")
        print("OK:", json.dumps(data, indent=2))


if __name__ == "__main__":
    asyncio.run(asyncio.wait_for(verify(config(os.environ["OBSCURA_BIN"])), 60))
