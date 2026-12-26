"""Private wallet for one existing browser session."""
import asyncio
from datetime import datetime, timezone
import base64
from observe import screenshot
import json
import secrets
import time
from pathlib import Path
from threading import Thread
from http.server import ThreadingHTTPServer
from urllib.parse import parse_qs
from shop import Quiet
from vault import Vault


class Wallet(Quiet):
    def do_GET(self):
        if self.path != "/" or self.headers.get("Host") != self.server.host:
            return self.reply("",404)
        html = Path(__file__).with_name("session_wallet.html").read_bytes()
        self.send_response(200)
        self.send_header("Content-Type","text/html; charset=utf-8")
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Security-Policy","default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
        self.send_header("Content-Length",str(len(html)))
        self.end_headers()
        self.wfile.write(html)

    def do_POST(self):
        s = self.server
        if (self.headers.get("Host") != s.host or self.headers.get("Origin") != s.origin or
                self.headers.get("Authorization") != "Bearer "+s.key or
                self.headers.get("Content-Type") != "application/json"):
            return self.reply("{}",403,"application/json")
        try:
            n = int(self.headers["Content-Length"])
            if not 0 < n <= 2048:
                raise ValueError()
            data = json.loads(self.rfile.read(n))
            task = asyncio.run_coroutine_threadsafe(s.flow.owner(self.path,data),s.loop)
            result = task.result(timeout=90)
        except Exception:
            return self.reply("{}",400,"application/json")
        self.reply(json.dumps(result),200,"application/json")


def server(handler):
    s = ThreadingHTTPServer(("127.0.0.1",0),handler)
    s.host = "127.0.0.1:"+str(s.server_port)
    s.origin = "http://"+s.host
    return s


class LabRun:
    def __init__(self, session, site, vault=None):
        self.site=site
        self.frames={}
        self.capture_failed=False
        self.close_failed=False
        self.attempted_at=None
        self.source=None
        self.reason=None
        self.latest=0
        self.session = session
        self.vault = vault or Vault()
        self.state, self.ticket, self.deadline = "shopping","",0
        self.wallet = server(Wallet)
        self.wallet.key = secrets.token_urlsafe(32)
        self.wallet.flow = self
        self.wallet.loop = asyncio.get_running_loop()
        for s in (self.wallet,):
            Thread(target=s.serve_forever,kwargs={"poll_interval":.05},daemon=True).start()

    def stop(self):
        for s in (self.wallet,):
            s.shutdown()
            s.server_close()

    def status(self):
        result = dict(state=self.state,id=self.ticket,sandbox=True,seconds=0)
        result.update(merchant=self.site.source,item=self.site.item,amount_inr=self.site.minor/100,
                      processor="isolated_rehearsal", merchant_submitted=False, scenario=self.site.scenario,
                      seconds=max(0,int(self.deadline-time.monotonic())) if self.state in ("pending","ready","challenge_required") else 0)
        return result

    async def capture(self,stage):
        try:
            png=await asyncio.wait_for(screenshot(self.session),5)
            if len(png)>6000000:
                raise ValueError()
            self.frames[stage]=base64.b64encode(png).decode()
        except Exception:
            self.capture_failed=True


    async def prepare(self):
        await self.session.call("browser_navigate",url=self.site.url)
        self.ticket=secrets.token_urlsafe(16)
        self.state="pending"
        self.deadline=time.monotonic()+180
        await self.capture("Checkout")

    async def expire(self):
        if self.state in ("pending","ready") and time.monotonic()>=self.deadline:
            self.state="expired"
            await self.session.close_page()

    async def owner(self,path,d):
        async with self.session.lock:
            await self.expire()
            if path=="/status":
                return dict(self.status(),frames=list(self.frames),capture_failed=self.capture_failed)
            if path=="/frame":
                return dict(png=self.frames[d["stage"]])
            if path=="/save":
                self.vault.save(d['pan'],d['expiry'],d['password'])
                return dict(saved=True)
            if d.get('id')!=self.ticket:raise ValueError()
            if path=="/cancel" and self.state in ('pending','ready'):
                self.state="cancelled"
                await self.session.close_page()
                return self.status()
            if path!="/approve" or self.state!="pending" or d.get("cvv")!="123":raise ValueError()
            number,expiry=self.vault.unlock(d['password'])
            n=self.session
            try:
                for k,v in [('number',number),('expiry',expiry),('security','123')]:
                    await n.check('location.href==='+json.dumps(self.site.url))
                    await n.call('browser_fill',selector='#demo-'+k,**{n.key('browser_fill','value','text'):v})
                await self.capture("Autofill")
                self.state="ready"
                self.deadline=time.monotonic()+60
            except Exception:
                self.state="failed"
                raise
            return self.status()

    async def submit(self,ticket):
        await self.expire()
        if self.state!="ready" or self.ticket!=ticket:return {"error":"Not ready or invalid request"}
        await self.session.check('location.href==='+json.dumps(self.site.url))
        self.state="uncertain"
        s=self.site.s
        with s.guard:s.armed=True
        try:
            await self.session.call("browser_click",selector="#rehearse")
            for _ in range(20):
                if s.outcome:break
                await asyncio.sleep(.1)
        except Exception:
            pass
        finally:
            with s.guard:
                s.armed=False
                self.state=s.outcome or "uncertain"
        await self.capture("Result")
        return self.status()
