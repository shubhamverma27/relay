"""A direct stdio client of the installed Obscura MCP executable."""
import asyncio
import json
import os
import shutil
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from vault import CARDS


def binary():
    path = os.getenv("OBSCURA_BIN") or shutil.which("obscura")
    if not path or not Path(path).is_file() or not os.access(path,os.X_OK):
        raise RuntimeError("Obscura is required. Set OBSCURA_BIN to the absolute executable path.")
    return str(Path(path).resolve())


class Native:
    def __init__(self, client, info, tools):
        self.lock = asyncio.Lock()
        self.client = client
        self.info = info
        self.tools = {t.name:t.inputSchema for t in tools}
        needed = {"browser_navigate","browser_snapshot","browser_click","browser_fill",
                  "browser_evaluate","browser_close"}
        missing = needed - self.tools.keys()
        if missing:
            raise RuntimeError("Missing Obscura MCP tools: "+str(sorted(missing)))

    def key(self,name,*options):
        props = self.tools[name].get("properties",{})
        for key in options:
            if key in props:
                return key
        raise RuntimeError("Incompatible upstream schema for "+name)

    async def call(self,name,**args):
        result = await asyncio.wait_for(self.client.call_tool(name,args),35)
        if result.isError:
            raise RuntimeError("Obscura failed "+name)
        return "\n".join(b.text for b in result.content if b.type=="text")

    async def check(self,expression):
        key=self.key("browser_evaluate","expression","script","code","function")
        result=await self.call("browser_evaluate",**{key:expression})
        if result.strip() not in ("true","True",'"true"'):
            raise ValueError("Sandbox validation failed.")

    async def close_page(self):
        await self.call("browser_close")


@asynccontextmanager
async def connect(sandbox=False, params=None):
    if params is None:
        params=StdioServerParameters(command=binary(),args=["mcp"],
                env={"OBSCURA_ALLOW_PRIVATE_NETWORK":"1"} if sandbox else {})
    async with stdio_client(params) as io, ClientSession(*io) as client:
        hello=await client.initialize()
        tools=(await client.list_tools()).tools
        yield Native(client,hello.serverInfo,tools)


async def probe():
    async with connect(True) as n:
        print("Connected via MCP stdio:",n.info.name,n.info.version)
        print("Discovered",len(n.tools),"tools")
        print("Fill field:",n.key("browser_fill","value","text"))
        print("Script field:",n.key("browser_evaluate","expression","script","code","function"))


if __name__=="__main__":
    asyncio.run(probe())
