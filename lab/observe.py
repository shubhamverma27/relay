import asyncio,base64
async def screenshot(upstream):
    if "browser_screenshot" not in upstream.tools:
        raise RuntimeError("Install a render-enabled Obscura release. This server has no browser_screenshot.")
    result=await asyncio.wait_for(upstream.client.call_tool("browser_screenshot",{}),30)
    if not result.isError:
        for part in result.content:
            if part.type=="image" and part.mimeType=="image/png":
                data=base64.b64decode(part.data,validate=True)
                if data.startswith(b"\x89PNG\r\n\x1a\n"):
                    return data
    raise RuntimeError("No PNG from Obscura. Open a public product first and check the render build.")


