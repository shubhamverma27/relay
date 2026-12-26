"""ChatGPT Web test connector. Use two completely separate Obscura MCP processes."""
import asyncio,os,json,webbrowser
from contextlib import asynccontextmanager
from typing import Literal
from urllib.parse import urlsplit
from pathlib import Path
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from upstream import connect
from fixture import Fixture
from lab_wallet import LabRun

scan=Path(__file__).with_name('inspect_checkout.js').read_text(encoding='utf-8')
run=None
gate=asyncio.Lock()
readonly=ToolAnnotations(readOnlyHint=True)
source=os.getenv('RELAY_STORE','')


def base(u):
    p=urlsplit(u)
    if not p.hostname or p.username is not None or any(c.isspace() or c==chr(92) for c in u):raise ValueError('Bad store URL')
    if p.scheme!='https' and not (p.scheme=='http' and p.hostname in ('127.0.0.1','localhost')):raise ValueError('Unsupported origin')
    return p.scheme+'://'+p.netloc


@asynccontextmanager
async def life(app):
    global shop,lab
    async with connect(urlsplit(source).hostname in ('127.0.0.1','localhost')) as shop,connect(True) as lab:
        lab.lock=gate
        try:yield {}
        finally:
            if run:run.stop();run.site.close()


app=FastMCP("Relay Lab",lifespan=life,instructions="Only inspect the user-selected store. Never log in, place a real order or fill payment fields on the source page. All rehearsal results are simulations. Never ask for credentials in chat.")


async def inspect():
    key=shop.key('browser_evaluate','expression','script','code','function')
    v=json.loads(await shop.call('browser_evaluate',**{key:scan}))
    if isinstance(v,str):v=json.loads(v)
    if v['origin']!=base(source):raise ValueError('The configured store redirected to another origin.')
    return dict(store=v['origin'],item=v['item'][:180],fields=v['fields'],issues=v['issues'],minor_inr=v['minor'])


@app.tool(annotations=readonly)
async def engine_status()->dict:
    """Verify the private Relay connector and Obscura tool discovery."""
    return dict(mode="isolated_rehearsal",store=base(source),engine=shop.info.name,version=shop.info.version,tools=len(shop.tools))


@app.tool()
async def store_open()->dict:
    """Open the checkout URL selected on the Windows PC and inspect field roles. No merchant payment."""
    async with gate:
        if run:return {"error":"Reset the previous rehearsal first."}
        await shop.call("browser_navigate",url=source)
        await asyncio.sleep(.6)
        return await inspect()


@app.tool(annotations=readonly)
async def checkout_inspect()->dict:
    """Read the detected checkout fields and INR total."""
    async with gate:return await inspect()


@app.tool()
async def payment_prepare(scenario:Literal['success','decline','error','challenge']='success')->dict:
    """Open the owner's wallet on their Windows PC and prepare an isolated simulation."""
    global run
    async with gate:
        if run:return run.status()
        d=await inspect()
        if d['issues'] or not d['minor_inr']:return dict(error='No unambiguous checkout',inspection=d)
        site=Fixture(d['store'],d['item'],d['minor_inr'],scenario)
        try:
            run=LabRun(lab,site)
            await run.prepare()
            if not await asyncio.to_thread(webbrowser.open,run.wallet.origin+'/#'+run.wallet.key):
                raise ValueError('Wallet did not open.')
            return run.status()
        except Exception:
            if run:run.stop()
            site.close()
            run=None
            return {"error":"Check local wallet and Obscura availability."}


@app.tool(annotations=readonly)
async def payment_status()->dict:
    """Read the private rehearsal state. Never infer a live purchase."""
    async with gate:
        if not run:return dict(state="idle",merchant_submitted=False)
        state=run.status()
        if state['state'] in ('pending','ready') and not state['seconds']:state['state']='expired'
        return state


@app.tool()
async def payment_submit(order_id:str)->dict:
    """Send the synthetic form once to the local simulator. No store order is placed."""
    async with gate:
        if not run:return {"error":"No rehearsal."}
        return await run.submit(order_id)


@app.tool()
async def rehearsal_reset()->dict:
    """Close the completed local simulation and remove temporary captures."""
    global run
    async with gate:
        if run:
            await run.expire()
            if run.state in ('pending','ready'):return {"error":"Cancel in the wallet first."}
            run.stop()
            run.site.close()
            run=None
            await lab.close_page()
        return {"state":"idle"}


if __name__=='__main__':app.run()
