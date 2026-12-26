"""Ephemeral local receiver. No upstream action URL or merchant HTML is accepted."""
import secrets,threading,html
from urllib.parse import parse_qs
from http.server import ThreadingHTTPServer
from shop import Quiet
from vault import CARDS

OUTCOMES={'success':'test_paid','decline':'declined','error':'payment_error','challenge':'challenge_required'}


class Handler(Quiet):
    def do_GET(self):
        s=self.server
        if self.path!=s.path or self.headers.get("Host")!=s.host:return self.reply("",404)
        self.reply(s.page)

    def do_POST(self):
        s=self.server
        if self.path!=s.path or self.headers.get("Host")!=s.host:return self.reply("",404)
        n=int(self.headers.get('Content-Length','0'))
        if not 0<n<=512:return self.reply("",400)
        data=parse_qs(self.rfile.read(n).decode())
        with s.guard:
            if not s.armed or s.outcome:return self.reply("Duplicate or unapproved",409)
            s.armed=False
            if not (data.get('number',[''])[0] in CARDS and data.get('expiry')==['12/34'] and data.get('security')==['123']):
                return self.reply("Unexpected synthetic values",400)
            s.outcome=OUTCOMES[s.scenario]
        self.reply('<h1>Relay rehearsal</h1><p>'+s.outcome+'</p><p>No order was sent to the store.</p>')


class Fixture:
    def __init__(self,source,item,minor,scenario):
        if scenario not in OUTCOMES or not isinstance(minor,int) or minor<=0:raise ValueError()
        self.source,self.item,self.minor,self.scenario=source,item,minor,scenario
        s=self.s=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        s.host=f'127.0.0.1:{s.server_port}'
        s.guard=threading.Lock()
        s.path='/'+secrets.token_urlsafe(24)
        s.armed,s.outcome,s.scenario=False,None,scenario
        self.url='http://'+s.host+s.path
        s.page=f"""<!doctype html><title>Relay local rehearsal</title><h1>Isolated checkout copy</h1>
        <p>{html.escape(source)} · {html.escape(item)} · INR {minor/100:.2f}</p>
        <form action="{s.path}" method="post" autocomplete="off">
        <p>Test card <input id="demo-number" name="number"></p>
        <p>Expiry <input id="demo-expiry" name="expiry"></p>
        <p>Test CVV <input id="demo-security" name="security" type="password"></p>
        <button id="rehearse" type="submit">Simulate {scenario}</button></form>"""
        threading.Thread(target=s.serve_forever,kwargs={'poll_interval':.05},daemon=True).start()

    def close(self):
        self.s.shutdown()
        self.s.server_close()
