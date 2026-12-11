import os, threading
import json, re, socket, ssl, http.client, ipaddress, concurrent.futures, datetime, urllib.parse, urllib.request
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from html.parser import HTMLParser
ROOT=Path(__file__).parent
CTX=ssl.create_default_context()
SLOTS=threading.BoundedSemaphore(2)
def public(host):
    ips={x[4][0] for x in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)}
    if not ips or any(not ipaddress.ip_address(i).is_global for i in ips): raise ValueError('Endereço não público bloqueado')
    return sorted(ips)
def normalize(value):
    p=urllib.parse.urlsplit(value if '://' in value else 'https://'+value)
    if p.scheme not in ('http','https') or p.username or p.password or p.port not in (None,80,443): raise ValueError('URL inválida')
    h=(p.hostname or '').encode('idna').decode().lower().rstrip('.')
    if not re.fullmatch(r'[a-z0-9.-]+\.[a-z0-9-]+',h): raise ValueError('Domínio inválido')
    return h
class Pinned(http.client.HTTPSConnection):
    def connect(self):
        self.sock=CTX.wrap_socket(socket.create_connection((self.ip,443),timeout=8),server_hostname=self.host)
def fetch(host,path='/'):
    for _ in range(4):
        ip=public(host)[0]; c=Pinned(host,timeout=8); c.ip=ip
        try:
            c.request('GET',path,headers={'User-Agent':'KeyRadar/2.0 public audit','Accept':'text/html','Accept-Encoding':'identity'}); r=c.getresponse(); headers=dict((k.lower(),v) for k,v in r.getheaders())
            if r.status in (301,302,303,307,308):
                u=urllib.parse.urlsplit(urllib.parse.urljoin('https://'+host+path,headers.get('location','')))
                if u.scheme!='https' or u.port not in (None,443) or u.username or u.password: raise ValueError('Redirecionamento inseguro bloqueado')
                host=normalize(u.geturl()); path=u.path or '/'; continue
            return r.status,headers,r.read(750000).decode('utf-8','replace'),host
        finally: c.close()
    raise ValueError('Limite de redirecionamentos')
class Parser(HTMLParser):
    def __init__(self): super().__init__(); self.parts=[]; self.links=[]; self.skip=0
    def handle_starttag(self,t,a):
        if t in ('script','style'): self.skip+=1
        if t=='a': self.links.append(dict(a).get('href',''))
    def handle_endtag(self,t):
        if t in ('script','style'): self.skip=max(0,self.skip-1)
    def handle_data(self,d):
        if not self.skip: self.parts.append(d.strip())
def api(url):
    with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'KeyRadar/2.0'}),timeout=10) as r: return json.loads(r.read(1000000))
def audit(value):
    h=normalize(value); ips=public(h); rows=[]; prices=[]; cn=[]; sources=[]
    def add(cat,name,status,detail,source=''): rows.append(dict(category=cat,name=name,status=status,detail=detail,source=source))
    add('Segurança','DNS público','ok',', '.join(ips))
    base=h.removeprefix('www.'); rdap=None
    try:
        rdap=api('https://rdap.org/domain/'+base); events=rdap.get('events',[]); created=next((e['eventDate'] for e in events if e.get('eventAction')=='registration'),None)
        if created:
            days=(datetime.datetime.now(datetime.timezone.utc)-datetime.datetime.fromisoformat(created.replace('Z','+00:00'))).days
            add('Domínio','Idade do domínio','alerta' if days<365 else 'ok',f'{days} dias; registro {created}','https://rdap.org/domain/'+base)
        else: add('Domínio','Idade do domínio','pendente','Registro sem data disponível')
    except Exception: add('Domínio','RDAP','pendente','Consulta indisponível')
    try:
        status,headers,html,final=fetch(h); add('Segurança','HTTPS/TLS','ok','Certificado validado; HTTP '+str(status),'https://'+final)
        if status>=400: add('Conteúdo','Acesso à página','pendente','HTTP '+str(status))
        else:
            pages=[('/',html)]; p=Parser(); p.feed(html)
            links=[]
            for l in p.links:
                u=urllib.parse.urlsplit(urllib.parse.urljoin('https://'+final+'/',l))
                if u.hostname==final and re.search(r'term|garantia|privacidade|refund|faq|confiavel|sobre',u.path,re.I) and u.path not in links: links.append(u.path)
            for path in links[:5]:
                try:
                    s,_,body,_=fetch(final,path)
                    if s==200: pages.append((path,body))
                except Exception: pass
            patterns={'Aplicativo de ativação':r'aplicativo.{0,70}ativa|ativador','Restrição regional':r'mudar regi[aã]o|restri[çc][ãa]o regional','Antivírus':r'desativ.{0,40}(?:antiv[ií]rus|defender)','Conta compartilhada':r'conta compartilhada','Revenda não oficial':r'n[aã]o somos revendedores oficiais','Multiplayer':r'multiplayer|modo online','PIX':r'\bpix\b','Reembolso':r'reembolso|estorno'}
            for path,body in pages:
                parser=Parser(); parser.feed(body); txt=' '.join(parser.parts); url='https://'+final+path; sources.append(url)
                cn.extend(re.findall(r'\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b',txt))
                for name,pattern in patterns.items():
                    m=re.search(pattern,txt,re.I)
                    if m: add('Licenças' if name not in ('PIX','Reembolso') else 'Comercial',name,'revisar',txt[max(0,m.start()-85):m.end()+110],url)
                if path=='/': prices=re.findall(r'R\$\s*[\d.]+,\d{2}',txt)[:80]
            for k in ('strict-transport-security','content-security-policy','x-content-type-options'):
                add('Segurança',k,'ok' if k in headers else 'revisar','Presente' if k in headers else 'Não observado na resposta principal','https://'+final)
    except Exception as e: add('Segurança','Acesso HTTPS','pendente',str(e)[:200])
    for cnpj in sorted(set(cn))[:3]:
        try:
            data=api('https://brasilapi.com.br/api/cnpj/v1/'+re.sub(r'\D','',cnpj)); add('Empresa','CNPJ '+cnpj,'ok' if data.get('descricao_situacao_cadastral')=='ATIVA' else 'revisar',str({k:data.get(k) for k in ('razao_social','descricao_situacao_cadastral','data_inicio_atividade','municipio','uf','cnae_fiscal_descricao')}),'https://brasilapi.com.br/api/cnpj/v1/'+re.sub(r'\D','',cnpj))
        except Exception: add('Empresa','CNPJ '+cnpj,'pendente','Encontrado no texto; consulta externa indisponível')
    if not cn: add('Empresa','CNPJ','pendente','Não encontrado no HTML coletado; pode existir em conteúdo dinâmico')
    for cat,name,detail in [('Reputação','Reclamações','Consulta independente ainda manual'),('Licenças','Titularidade','Exige confirmação na plataforma oficial'),('Preços','Comparação oficial','Valores coletados não foram associados a edições nem comparados com a Steam'),('Segurança','Malware','Nenhum executável foi baixado ou executado')]: add(cat,name,'pendente',detail)
    return dict(domain=h,date=datetime.datetime.now(datetime.timezone.utc).isoformat(),rows=rows,prices=prices,sources=sources,score=None)
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path!='/': self.send_error(404); return
        b=(ROOT/'index.html').read_bytes(); self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8'); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        try:
            allowed = {'http://localhost:8765', 'http://127.0.0.1:8765', os.environ.get('RENDER_EXTERNAL_URL','').rstrip('/')}
            if self.path!='/audit' or not self.headers.get('Origin') or self.headers.get('Origin') not in allowed: raise ValueError('Origem inválida')
            if self.headers.get('Content-Type','').split(';')[0] != 'application/json': raise ValueError('Formato inválido')
            n=int(self.headers.get('Content-Length',0));
            if not 0<n<8192: raise ValueError('Requisição inválida')
            if not SLOTS.acquire(blocking=False): raise ValueError('Servidor ocupado; tente novamente em instantes')
            try: result=audit(json.loads(self.rfile.read(n))['url']); status=200
            finally: SLOTS.release()
        except Exception as e: result={'error':str(e)[:250]}; status=400
        b=json.dumps(result,ensure_ascii=False).encode(); self.send_response(status); self.send_header('Content-Type','application/json; charset=utf-8'); self.end_headers(); self.wfile.write(b)
if __name__=='__main__':
    port=int(os.environ.get('PORT','8765'))
    print(f'KeyRadar: porta {port}',flush=True)
    ThreadingHTTPServer(('0.0.0.0' if os.environ.get('RENDER') else '127.0.0.1',port),Handler).serve_forever()
