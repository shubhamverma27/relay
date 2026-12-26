import asyncio,unittest,tempfile,os,json
from pathlib import Path
from unittest.mock import AsyncMock,patch
from urllib.request import build_opener,ProxyHandler
from urllib.parse import urlencode
from fixture import Fixture,OUTCOMES
from lab_wallet import LabRun
from vault import Vault
import relay_lab

class Test(unittest.IsolatedAsyncioTestCase):
 async def test_run(self):
  tools=await relay_lab.app.list_tools()
  assert len(tools)==7
  for scenario,result in OUTCOMES.items():
   with tempfile.TemporaryDirectory() as d:
    v=Vault(Path(d)/'card.bin')
    v.save("4242424242424242","12/34","passphrase-demo")
    site=Fixture("https://example.org","<script>not executable</script>",49900,scenario)
    n=AsyncMock();n.lock=asyncio.Lock()
    n.key=lambda *a:'value'
    fields={};post=[]
    async def call(name,**kw):
        c=build_opener(ProxyHandler({}))
        if name=="browser_navigate":
            assert kw['url']==site.url and '<script>' not in c.open(kw['url']).read().decode()
        elif name=="browser_fill":fields[kw['selector'][6:]]=kw['value']
        elif name=="browser_click":
            post.append(site.url)
            c.open(site.url,urlencode(fields).encode()).read()
    n.call=call
    run=LabRun(n,site,v);run.capture=AsyncMock()
    try:
        await run.prepare()
        assert 'error' in await run.submit(run.ticket)
        await run.owner('/approve',dict(id=run.ticket,password="passphrase-demo",cvv="123"))
        assert run.state=='ready' and not post
        receipt=await run.submit(run.ticket)
        assert receipt['state']==result and receipt['merchant_submitted']==False
        assert 'error' in await run.submit(run.ticket)
        assert len(post)==1 and post[0].startswith('http://127.0.0.1:')
        print('PASS',result)
    finally:
        run.stop();site.close()

unittest.main()
