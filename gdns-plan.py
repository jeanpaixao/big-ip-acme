#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
gdns-plan.py — "cérebro" do bigip-gdns.sh (compatível com Python 2.7 e 3.x).

Lê o inventário do BIG-IP (saídas do tmsh gravadas pelo bigip-gdns.sh), consulta
a API do Gestor DNS e a ingress-cert-api de cada cluster Kubernetes, e grava um
plano de ações em TSV que o bigip-gdns.sh executa. NÃO altera nada no BIG-IP.

Modelo: cada cluster tem um IP/VS dedicado, cujo pool padrão é o do cluster
(configurado por você; o script não mexe em roteamento). Uma linha por cluster:
  GDNS_CLUSTER_<NOME>="<vs> [<vs_v6>]|<url da ingress-cert-api>|<X-API-Key>"

Hosts do VS = hosts dos Ingress do cluster cujo DNS (Gestor DNS) aponta para o
IP do VS (registro próprio, CNAME ou curinga *.zona).

Certificado de cada host, nesta ordem:
  1. o VS já tem um que cobre (manual, acme_*)      → nada a fazer
  2. certificado válido do painel do Gestor DNS      → implanta (curinga preferido)
  3. certificado do Secret TLS do Ingress (cluster) → implanta (um profile por Secret)
  4. senão, só avisa (ou pede ao painel, com GDNS_AUTO_REQUEST=1)

Uso:
  gdns-plan.py plan --work DIR --plan ARQUIVO --certs-dir DIR [--dry-run]
  gdns-plan.py check-api

Linhas do plano (separadas por TAB):
  DEPLOY   <id> <profile> <dir_pem> <vs1 vs2 ...> <nomes,...> <valido_ate> <origem>
  DGWRITE  <dg>
  DGREC    <dg> <chave> <valor>
  CHANGE   <texto>
  HOST     <fqdn> <vs> <estado_cert> <detalhe> <cluster>
  ORPHAN   <vs> <profile>
  WARN     <mensagem>
"""
from __future__ import print_function, unicode_literals

import argparse
import calendar
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

try:
    from urllib.parse import quote, urlencode
except ImportError:  # Python 2
    from urllib import quote, urlencode

try:
    text_type = unicode  # noqa: F821 (Python 2)
except NameError:
    text_type = str

PARTITION = os.environ.get('GDNS_PARTITION', 'Common')
PREFIX = os.environ.get('GDNS_OBJECT_PREFIX', 'gdns')
API_BASE = os.environ.get('GDNS_API', '').rstrip('/')
AUTO_REQUEST = os.environ.get('GDNS_AUTO_REQUEST', '0') == '1'
REQUEST_WILDCARD = os.environ.get('GDNS_REQUEST_WILDCARD', '0') == '1'
KEY_TYPE = os.environ.get('GDNS_KEY_TYPE', 'rsa-2048')
MAX_REQUESTS = int(os.environ.get('GDNS_MAX_REQUESTS', '5') or '5')
RESERVED_DGS = set([PREFIX + '_ignore', PREFIX + '_ip_map'])
SERVICE_NAMES = {'https': '443', 'pcsync-https': '8443', 'http': '80'}
ACME_PREFIX = 'acme_'
ACME_CHALLENGE_DG = 'acme_challenges'


def to_text(x):
    if isinstance(x, bytes):
        return x.decode('utf-8', 'replace')
    return text_type(x)


def log(msg):
    # Sempre UTF-8, independente do locale (o iCall roda sem LANG; py2 misturaria str/unicode)
    line = '[%s] [gdns] %s\n' % (to_text(time.strftime('%Y-%m-%d %H:%M:%S')), to_text(msg))
    out = getattr(sys.stdout, 'buffer', sys.stdout)
    out.write(line.encode('utf-8'))
    out.flush()


def load(path):
    if not os.path.exists(path):
        return ''
    with open(path, 'rb') as f:
        return f.read().decode('utf-8', 'replace')


# =============================================================================
# Cliente HTTP (via curl; credenciais vão num arquivo de configuração do curl
# com permissão 600, nunca na linha de comando)
# =============================================================================
class ApiError(Exception):
    def __init__(self, msg, status=None):
        Exception.__init__(self, msg)
        self.status = status


class Api(object):
    def __init__(self, base, header=None, timeout=30, tmpdir=None):
        self.base = base.rstrip('/')
        self.timeout = timeout
        self.tmpdir = tmpdir
        fd, self.cfg = tempfile.mkstemp(prefix='gdns_curl_', dir=tmpdir)
        if header:
            os.write(fd, ('header = "%s"\n' % header.replace('"', '')).encode('utf-8'))
        os.close(fd)

    def close(self):
        try:
            os.remove(self.cfg)
        except OSError:
            pass

    def request(self, method, path, params=None, body=None, raw=False):
        url = self.base + path
        if params:
            url += '?' + urlencode(sorted(params.items()))
        for attempt in range(4):
            hfd, hfile = tempfile.mkstemp(prefix='gdns_hdr_', dir=self.tmpdir)
            os.close(hfd)
            cmd = ['curl', '-sS', '-m', str(self.timeout), '-K', self.cfg,
                   '-X', method, '-H', 'Accept: %s' % ('*/*' if raw else 'application/json'),
                   '-D', hfile, '-w', '\n%{http_code}', url]
            data = None
            if body is not None:
                cmd += ['-H', 'Content-Type: application/json', '--data-binary', '@-']
                data = json.dumps(body).encode('utf-8')
            try:
                p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE)
                out, err = p.communicate(data)
                with open(hfile, 'rb') as f:
                    headers = f.read().decode('latin-1')
            finally:
                try:
                    os.remove(hfile)
                except OSError:
                    pass
            if p.returncode != 0:
                raise ApiError('curl falhou (exit %d) em %s %s%s: %s'
                               % (p.returncode, method, self.base, path, to_text(err).strip()))
            text = to_text(out)
            text, _, code = text.rpartition('\n')
            try:
                code = int(code.strip())
            except ValueError:
                raise ApiError('resposta inesperada de %s %s%s' % (method, self.base, path))
            if code == 429 and attempt < 3:
                m = re.search(r'(?im)^retry-after:\s*(\d+)', headers)
                wait = min(int(m.group(1)) if m else 30, 120)
                log('API limitou a taxa (429); aguardando %ds...' % wait)
                time.sleep(wait)
                continue
            if code >= 400:
                detail = text.strip()
                try:
                    pj = json.loads(detail)
                    if isinstance(pj, dict):
                        d = pj.get('detail') or pj.get('title', '')
                        detail = '%s: %s' % (pj.get('codigo', ''), d if not isinstance(d, list) else json.dumps(d)[:200])
                    else:
                        detail = detail[:300]
                except ValueError:
                    detail = re.sub(r'\s+', ' ', detail)[:300]  # ex.: página HTML de WAF/proxy
                raise ApiError('%s %s%s -> HTTP %d (%s)' % (method, self.base, path, code, detail), code)
            if raw:
                return text
            return json.loads(text) if text.strip() else None
        raise ApiError('%s %s%s: limite de taxa persistente (429)' % (method, self.base, path))

    def paginate(self, path, params=None):
        params = dict(params or {})
        params['limite'] = 200
        while True:
            data = self.request('GET', path, params) or {}
            for item in data.get('dados') or []:
                yield item
            pag = data.get('paginacao') or {}
            if pag.get('tem_mais') and pag.get('proximo_cursor'):
                params['cursor'] = pag['proximo_cursor']
            else:
                break


def gdns_api(tmpdir=None):
    token = os.environ.get('GDNS_TOKEN', '')
    if not API_BASE:
        raise ApiError('GDNS_API não definido (configure em /shared/acme/.env).')
    if not token:
        raise ApiError('GDNS_TOKEN não definido (configure em /shared/acme/.env).')
    return Api(API_BASE, 'Authorization: Bearer %s' % token, tmpdir=tmpdir)


# =============================================================================
# Clusters (ingress-cert-api)
# =============================================================================
def load_clusters():
    """GDNS_CLUSTER_<NOME>="<vs> [<vs_v6>]|<url ingress-cert-api>|<X-API-Key>"."""
    out, errors = [], []
    for k in sorted(os.environ):
        m = re.match(r'^GDNS_CLUSTER_([A-Za-z0-9_]+)$', k)
        if not m:
            continue
        label = m.group(1).lower()
        parts = [p.strip() for p in os.environ[k].split('|')]
        if len(parts) < 2 or not parts[0] or not parts[1].startswith('http'):
            errors.append('%s inválido (esperado "<vs> [<vs_v6>]|<url>|<api-key>")' % k)
            continue
        dg = '%s_%s' % (PREFIX, sanitize(label, 40))
        if dg in RESERVED_DGS:
            errors.append('%s: o nome "%s" é reservado' % (k, label))
            continue
        out.append({'var': k, 'label': label, 'dg': dg, 'vs': [obj(x) for x in parts[0].split()],
                    'url': parts[1].rstrip('/'), 'key': parts[2] if len(parts) > 2 else ''})
    return out, errors


def cluster_api(c, tmpdir=None):
    return Api(c['url'], ('X-API-Key: %s' % c['key']) if c['key'] else None, tmpdir=tmpdir)


def fqdn_norm(h):
    return (h or '').strip().lower().rstrip('.')


def cluster_inventory(c, tmpdir=None):
    """(hosts dos Ingress, {host: HostInfo do Secret TLS}) de um cluster."""
    api = cluster_api(c, tmpdir)
    try:
        ings = api.request('GET', '/ingresses')
        infos = api.request('GET', '/hosts')
    finally:
        api.close()
    if not isinstance(ings, list) or not isinstance(infos, list):
        raise ApiError('%s: /ingresses ou /hosts não retornou uma lista' % c['url'])
    hs, tls = set(), {}
    for ing in ings:
        for h in (ing or {}).get('all_hosts') or []:
            if fqdn_norm(h):
                hs.add(fqdn_norm(h))
    for i in infos:
        h = fqdn_norm((i or {}).get('host'))
        if h:
            tls[h] = i
            hs.add(h)
    return hs, tls


def k8s_problem(info):
    """None se o certificado do Secret serve; senão o motivo."""
    if not info:
        return 'sem TLS no Ingress'
    if not (info.get('has_cert') and info.get('has_key')):
        return 'Secret %s sem tls.crt/tls.key' % info.get('secret_name')
    v = info.get('cert_validity') or {}
    if not v:
        return 'certificado do Secret %s ilegível' % info.get('secret_name')
    if v.get('expired') or (v.get('days_remaining') is not None and v['days_remaining'] < 0):
        return 'certificado do Secret %s vencido' % info.get('secret_name')
    if v.get('subject') and v.get('subject') == v.get('issuer'):
        return 'certificado do Secret %s é autoassinado' % info.get('secret_name')
    return None


def k8s_pem(c, host, version, tmpdir=None):
    api = cluster_api(c, tmpdir)
    try:
        crt = api.request('GET', '/hosts/%s/cert' % quote(host, safe=''), raw=True) or ''
        key = api.request('GET', '/hosts/%s/key' % quote(host, safe=''), raw=True) or ''
    finally:
        api.close()
    blocks = re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', crt, re.S)
    if not blocks or 'PRIVATE KEY-----' not in key:
        raise ApiError('PEM incompleto no cluster para %s (cert ou chave ausente)' % host)
    return {'cert': blocks[0] + '\n', 'chain': ''.join(b + '\n' for b in blocks[1:]),
            'fullchain': ''.join(b + '\n' for b in blocks), 'privkey': key, 'numero_serie': version}


# =============================================================================
# Parser da saída (multi-linha) do tmsh
# Cada nó: {'w': [palavras], 'c': [filhos] ou None (folha)}
# =============================================================================
OPEN, CLOSE, NL = object(), object(), object()


def tokenize(text):
    toks = []
    for line in text.splitlines():
        i, n = 0, len(line)
        while i < n:
            c = line[i]
            if c.isspace():
                i += 1
            elif c == '{':
                toks.append(OPEN)
                i += 1
            elif c == '}':
                toks.append(CLOSE)
                i += 1
            elif c == '"':
                j, buf = i + 1, []
                while j < n and line[j] != '"':
                    if line[j] == '\\' and j + 1 < n:
                        buf.append(line[j + 1])
                        j += 2
                    else:
                        buf.append(line[j])
                        j += 1
                toks.append(''.join(buf))
                i = j + 1
            else:
                j = i
                while j < n and not line[j].isspace() and line[j] not in '{}"':
                    j += 1
                toks.append(line[i:j])
                i = j
        toks.append(NL)
    return toks


def parse(text):
    toks = tokenize(text)
    pos = [0]

    def block():
        nodes, words = [], []
        while pos[0] < len(toks):
            t = toks[pos[0]]
            pos[0] += 1
            if t is NL:
                if words:
                    nodes.append({'w': words, 'c': None})
                    words = []
            elif t is OPEN:
                nodes.append({'w': words, 'c': block()})
                words = []
            elif t is CLOSE:
                if words:
                    nodes.append({'w': words, 'c': None})
                return nodes
            else:
                words.append(t)
        if words:
            nodes.append({'w': words, 'c': None})
        return nodes

    out = []
    while pos[0] < len(toks):
        out.extend(block())
    return out


def leaf(nodes, key):
    for n in nodes or []:
        if n['c'] is None and len(n['w']) >= 2 and n['w'][0] == key:
            return ' '.join(n['w'][1:])
    return None


def child_block(nodes, key):
    for n in nodes or []:
        if n['c'] is not None and n['w'] == [key]:
            return n['c']
    return None


def walk(nodes):
    for n in nodes or []:
        yield n
        for x in walk(n['c']):
            yield x


def obj(name):
    """Nome completo do objeto (/Particao/nome)."""
    name = (name or '').strip()
    return name if name.startswith('/') else '/%s/%s' % (PARTITION, name)


def base(name):
    return name.rsplit('/', 1)[-1]


def norm_ip(s):
    s = (s or '').strip().split('%')[0]
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            return socket.inet_ntop(fam, socket.inet_pton(fam, s))
        except (socket.error, ValueError, OSError):
            pass
    return None


def split_dest(dest):
    """'10.0.0.1:https', '/Common/10.0.0.1%2:443', '2001:db8::1.443' -> (ip, porta)."""
    if not dest:
        return None, None
    addr = dest.rsplit('/', 1)[-1]
    if addr.count(':') > 1:
        ip, _, port = addr.rpartition('.')
    else:
        ip, _, port = addr.rpartition(':')
    return norm_ip(ip), SERVICE_NAMES.get(port, port)


def parse_exp(s):
    if not s:
        return None
    try:
        return calendar.timegm(time.strptime(' '.join(s.split()), '%b %d %H:%M:%S %Y %Z'))
    except ValueError:
        return None


def parse_virtuals(text):
    out = {}
    for n in parse(text):
        w = n['w']
        if w[:2] != ['ltm', 'virtual'] or len(w) < 3:
            continue
        profs = [obj(p['w'][0]) for p in (child_block(n['c'], 'profiles') or []) if p['w']]
        out[obj(w[2])] = {'dest': leaf(n['c'], 'destination'), 'profiles': profs}
    return out


def parse_clientssl(text):
    out = {}
    for n in parse(text):
        w = n['w']
        if w[:3] != ['ltm', 'profile', 'client-ssl'] or len(w) < 4:
            continue
        certs = set()
        for x in walk(n['c']):
            if x['c'] is None and len(x['w']) == 2 and x['w'][0] == 'cert' and x['w'][1] != 'none':
                certs.add(obj(x['w'][1]))
        out[obj(w[3])] = certs
    return out


def parse_certs(text):
    out = {}
    for n in parse(text):
        w = n['w']
        if w[:3] != ['sys', 'crypto', 'cert'] or len(w) < 4:
            continue
        names = set()
        m = re.search(r'(?:^|,)\s*CN=([^,]+)', leaf(n['c'], 'subject') or '')
        if m:
            names.add(m.group(1).strip().lower())
        for part in (leaf(n['c'], 'subject-alternative-name') or '').split(','):
            part = part.strip()
            if part.upper().startswith('DNS:'):
                names.add(part[4:].strip().lower())
        out[obj(w[3])] = {'names': names, 'exp': parse_exp(leaf(n['c'], 'expiration'))}
    return out


def parse_dgs(text):
    out = {}
    for n in parse(text):
        w = n['w']
        if w[:3] != ['ltm', 'data-group', 'internal'] or len(w) < 4:
            continue
        recs = {}
        for r in child_block(n['c'], 'records') or []:
            if r['w']:
                recs[r['w'][0]] = leaf(r['c'], 'data') or ''
        out[base(w[3])] = recs
    return out


# =============================================================================
# Regras de nomes
# =============================================================================
def covers(pattern, fqdn):
    """Nome exato, ou curinga de UM nível (*.a.b cobre x.a.b, não a.b nem y.x.a.b).
    Um curinga (*.a.b) só é coberto pelo próprio *.a.b."""
    p, f = pattern.lower().rstrip('.'), fqdn.lower()
    if p == f:
        return True
    return (p.startswith('*.') and not f.startswith('*.') and '.' in f
            and f.split('.', 1)[1] == p[2:])


def absname(nome, zone):
    n, zone = (nome or '').strip().lower(), zone.lower().rstrip('.')
    if n in ('', '@'):
        return zone
    if n.endswith('.'):
        return n.rstrip('.')
    if n == zone or n.endswith('.' + zone):
        return n
    return n + '.' + zone


def sanitize(name, size=50):
    return re.sub(r'[^A-Za-z0-9_-]', '', name.replace('*', 'wildcard').replace('.', '_'))[:size]


def profile_for(name):
    return '%s_%s_ssl' % (PREFIX, sanitize(name))


def norm_serial(s):
    return re.sub(r'[^0-9a-f]', '', (s or '').lower()).lstrip('0')


def clean(x):
    return re.sub(r'[\t\r\n]+', ' ', to_text(x if x is not None else '')).strip()


def dg_value(x):
    """Valor seguro para um registro de Data Group (sem aspas/chaves)."""
    s = re.sub(r'[^A-Za-z0-9 ._:/=@*,()-]', '', clean(x))
    return re.sub(r' +', ' ', s).strip()[:200]


def is_ignored(fqdn, vs, ignore):
    if fqdn in ignore or vs.lower() in ignore:
        return True
    return any(k.startswith('*.') and fqdn.endswith(k[1:]) for k in ignore)


# =============================================================================
# PEM local (/shared/acme/certs-gdns/<id>/)
# =============================================================================
def local_serial(cdir):
    """Versão do PEM já baixado ('' se faltar o cert ou a chave)."""
    try:
        for fn in ('cert.pem', 'privkey.pem'):
            if not os.path.getsize(os.path.join(cdir, fn)):
                return ''
        return load(os.path.join(cdir, 'serial')).strip()
    except (IOError, OSError):
        return ''


def write_pem(cdir, pem):
    if not pem or not pem.get('privkey'):
        raise ApiError('o PEM veio sem chave privada (o token do Gestor DNS precisa do escopo "registros")')
    if not os.path.isdir(cdir):
        os.makedirs(cdir, 0o700)
    data = {'cert.pem': pem.get('cert'), 'chain.pem': pem.get('chain') or '',
            'fullchain.pem': pem.get('fullchain'), 'privkey.pem': pem.get('privkey'),
            'serial': pem.get('numero_serie') or ''}
    for fn, content in data.items():
        path = os.path.join(cdir, fn)
        tmp = path + '.tmp'
        with open(tmp, 'wb') as f:
            f.write(to_text(content or '').encode('utf-8'))
        os.chmod(tmp, 0o600)
        getattr(os, 'replace', os.rename)(tmp, path)  # replace: py3; rename já sobrescreve no Linux (py2)


# =============================================================================
# PLAN
# =============================================================================
def cmd_plan(a):
    os.umask(0o077)
    work = a.work
    vs_raw = parse_virtuals(load(os.path.join(work, 'virtual.txt')))
    profiles = parse_clientssl(load(os.path.join(work, 'clientssl.txt')))
    certs = parse_certs(load(os.path.join(work, 'certs.txt')))
    dgs = parse_dgs(load(os.path.join(work, 'datagroups.txt')))

    plan = []

    def warn(m):
        log('AVISO: ' + m)
        plan.append(('WARN', m))

    clusters, cerr = load_clusters()
    for e in cerr:
        warn(e)

    ignore = set(k.lower() for k in dgs.get(PREFIX + '_ignore', {}))
    acme_names = set()
    for dgname, recs in dgs.items():
        if dgname.startswith(ACME_PREFIX) and dgname != ACME_CHALLENGE_DG:
            for k in recs:
                if not k.startswith('_'):
                    acme_names.update(x.lower() for x in k.split())

    # ---- VSes de cada cluster (um VS pertence a um só cluster)
    vs_cluster, vs_info, ip_to_vs = {}, {}, {}
    for c in clusters:
        ok_vs = []
        for v in c['vs']:
            if v not in vs_raw:
                warn('%s: VS %s não existe' % (c['var'], v))
            elif v in vs_cluster:
                warn('%s: VS %s já pertence ao cluster %s — ignorado aqui' % (c['var'], v, vs_cluster[v]['label']))
            else:
                vs_cluster[v] = c
                ok_vs.append(v)
        c['vs'] = ok_vs
        for v in ok_vs:
            vs_info[v] = vs_raw[v]
            ip, _port = split_dest(vs_raw[v]['dest'])
            if ip and ip not in ('0.0.0.0', '::'):
                ip_to_vs.setdefault(ip, set()).add(v)
            else:
                warn('VS %s: destino "%s" sem IP utilizável' % (v, vs_raw[v]['dest']))
    for k, val in dgs.get(PREFIX + '_ip_map', {}).items():
        ip = norm_ip(k)
        if not ip:
            warn('gdns_ip_map: "%s" não é um IP válido' % k)
            continue
        for vsn in val.split():
            vsn = obj(vsn)
            if vsn not in vs_info:
                warn('gdns_ip_map: VS %s (IP %s) não está em nenhum GDNS_CLUSTER_<nome>' % (vsn, ip))
                continue
            ip_to_vs.setdefault(ip, set()).add(vsn)

    if not clusters:
        warn('nenhum GDNS_CLUSTER_<nome> configurado em /shared/acme/.env — nada a fazer')
    log('Clusters: %s | IPs: %s'
        % (' '.join('%s(%s)' % (c['label'], ' '.join(base(v) for v in c['vs']) or '-') for c in clusters) or '-',
           ' '.join(sorted(ip_to_vs)) or '-'))

    # ---- O que cada VS já tem: profiles de terceiros (cobertura) e profiles gdns_*
    other_cov, gdns_on_vs = {}, {}
    for vsn, v in vs_info.items():
        for p in v['profiles']:
            if p not in profiles:
                continue  # não é client-ssl
            if base(p).startswith(PREFIX + '_'):
                gdns_on_vs.setdefault(vsn, set()).add(base(p))
                continue
            for c in profiles[p]:
                for nm in (certs.get(c) or {}).get('names', ()):
                    other_cov.setdefault(vsn, []).append((nm, base(p), certs[c]['exp']))

    host_lines = []          # [fqdn, vs, estado, detalhe, cluster]
    deploy, assigned, missing = {}, {}, {}
    via = {}                 # host -> curinga do DNS pelo qual chega ao VS
    incomplete = False       # leitura do DNS incompleta (zona sem permissão)
    failed_clusters = set()
    api = gdns_api(tmpdir=work) if ip_to_vs else None
    try:
        if api:
            # 1) zonas com algum registro contendo o IP (filtro "busca" da API)
            zones = set()
            for ip in sorted(ip_to_vs):
                for d in api.paginate('/dominios', {'busca': ip}):
                    if d.get('situacao') != 'ativo' or d.get('delegacao_externa') or d.get('reverso'):
                        continue
                    zones.add(d['nome'].lower())
            log('Zonas no Gestor DNS com registros para esses IPs: %d' % len(zones))

            # 2) registros A/AAAA publicados que apontam para um IP de VS
            dns, cnames, all_names = {}, [], set()
            for z in sorted(zones):
                path = '/dominios/%s/registros' % quote(z, safe='')
                try:
                    found, zc, zn = [], [], set()
                    for tipo in ('A', 'AAAA'):
                        for r in api.paginate(path, {'tipo': tipo}):
                            if r.get('situacao') != 'publicado':
                                continue
                            name = absname(r.get('nome'), z)
                            zn.add(name)
                            ip = norm_ip(r.get('rdata'))
                            if ip in ip_to_vs:
                                found.append((name, ip))
                    for r in api.paginate(path, {'tipo': 'CNAME'}):
                        if r.get('situacao') == 'publicado':
                            name = absname(r.get('nome'), z)
                            zn.add(name)
                            zc.append((name, absname(r.get('rdata'), z)))
                except ApiError as e:
                    if e.status in (403, 404):
                        warn('zona %s pulada (sem permissão de leitura para este token): %s' % (z, e))
                        incomplete = True
                        continue
                    raise
                for name, ip in found:
                    dns.setdefault(name, set()).add(ip)
                cnames.extend(zc)
                all_names |= zn
            # 3) CNAMEs (dessas mesmas zonas) que levam a um nome já encontrado
            for _ in range(5):
                changed = False
                for name, tgt in cnames:
                    extra = dns.get(tgt, set()) - dns.get(name, set())
                    if extra:
                        dns.setdefault(name, set()).update(extra)
                        changed = True
                if not changed:
                    break
            # Nomes que "existem" na zona (com registro, ou nós intermediários deles):
            # o curinga só responde abaixo do ancestral existente mais próximo (RFC 4592)
            existing = set()
            for n in all_names:
                parts = n.split('.')
                for i in range(len(parts) - 1):
                    if parts[i] != '*' or i > 0:
                        existing.add('.'.join(parts[i:]))

            def dns_vs(h):
                """VSes para os quais o DNS de h aponta (registro próprio ou curinga)."""
                if h in dns:
                    ips = dns[h]
                elif h in existing or h.startswith('*.'):
                    return set()          # tem registro próprio, mas para outro lugar
                else:
                    parts = h.split('.')
                    enc = next(('.'.join(parts[i:]) for i in range(1, len(parts) - 1)
                                if '.'.join(parts[i:]) in existing), None)
                    w = '*.' + enc if enc else None
                    if w not in dns:
                        return set()
                    via[h] = w
                    ips = dns[w]
                out = set()
                for ip in ips:
                    out |= ip_to_vs[ip]
                return out

            # 4) hosts de cada cluster que chegam ao VS dele pelo DNS
            cl_hosts, cl_tls = {}, {}
            for c in clusters:
                if not c['vs']:
                    continue
                try:
                    ing, tls = cluster_inventory(c, tmpdir=work)
                except ApiError as e:
                    warn('API do cluster %s (%s) falhou: %s — cluster não alterado nesta execução'
                         % (c['label'], c['var'], e))
                    failed_clusters.add(c['label'])
                    continue
                cl_tls[c['label']] = tls
                mine = {}
                for h in ing:
                    vss = dns_vs(h) & set(c['vs'])
                    if vss:
                        mine[h] = vss
                cl_hosts[c['label']] = mine
                log('Cluster %s: %d host(s) no Ingress, %d com DNS apontando para %s'
                    % (c['label'], len(ing), len(mine), ' '.join(base(v) for v in c['vs'])))

            # 5) certificados do painel
            valid, blocking = [], []
            for c in api.paginate('/certificados'):
                c['_names'] = [x.get('nome', '').lower() for x in (c.get('nomes') or []) if x.get('nome')]
                if not c['_names']:
                    continue
                c['_profile'] = profile_for(c['_names'][0])
                st = c.get('situacao')
                if st == 'valido':
                    if c.get('chave_disponivel') is False:
                        warn('certificado %s (%s) está válido, mas sem chave disponível'
                             % (c['id'], c['_names'][0]))
                    else:
                        valid.append(c)
                elif st in ('pendente', 'emitindo', 'falhou'):
                    blocking.append(c)
            by_prof = {}
            for c in valid:
                cur = by_prof.get(c['_profile'])
                if cur is None or (c.get('valido_ate') or '') > (cur.get('valido_ate') or ''):
                    by_prof[c['_profile']] = c
            valid = list(by_prof.values())

            # 6) certificado de cada host em cada VS
            now = time.time()
            for c in clusters:
                label = c['label']
                if label not in cl_hosts:
                    continue
                tls = cl_tls[label]
                for fqdn in sorted(cl_hosts[label]):
                    for vsn in sorted(cl_hosts[label][fqdn]):
                        line = [fqdn, vsn, None, None, label]
                        host_lines.append(line)
                        if is_ignored(fqdn, vsn, ignore):
                            line[2:4] = ['ignorado', PREFIX + '_ignore']
                            continue
                        if fqdn in acme_names:
                            line[2:4] = ['acme', 'DG acme_*']
                            continue
                        cov = [x for x in other_cov.get(vsn, []) if covers(x[0], fqdn)]
                        valid_cov = [x for x in cov if not x[2] or x[2] > now]
                        if valid_cov:
                            line[2:4] = ['coberto', valid_cov[0][1]]
                            continue
                        # a) painel do Gestor DNS (curinga preferido)
                        on_vs = gdns_on_vs.get(vsn, set())
                        cands = [p for p in valid if any(covers(n, fqdn) for n in p['_names'])]
                        if cands:
                            cands.sort(key=lambda p: (p['_profile'] in on_vs,
                                                      any(n.startswith('*.') for n in p['_names']),
                                                      p.get('valido_ate') or ''), reverse=True)
                            p = cands[0]
                            d = deploy.setdefault(p['id'], {
                                'profile': p['_profile'], 'names': p['_names'], 'valid': p.get('valido_ate') or '',
                                'source': 'painel', 'vs': set(), 'ver': norm_serial(p.get('numero_serie')),
                                'norm': norm_serial,
                                'fetch': (lambda pid: lambda: api.request(
                                    'GET', '/certificados/%s/pem' % quote(pid, safe=''),
                                    {'incluir_chave': 'true'}))(p['id'])})
                            d['vs'].add(vsn)
                            assigned.setdefault(vsn, set()).add(p['_profile'])
                            line[2:4] = ['ok', p['_profile']]
                            continue
                        # b) Secret TLS do Ingress (cluster)
                        info = tls.get(fqdn)
                        why = k8s_problem(info)
                        if not why:
                            ns, sec = info.get('namespace') or '-', info.get('secret_name') or '-'
                            v = info['cert_validity']
                            cid = 'k8s_%s_%s_%s' % (sanitize(label, 30), sanitize(ns, 60), sanitize(sec, 100))
                            prof = '%s_k8s_%s_%s_%s_ssl' % (PREFIX, sanitize(label, 30), sanitize(ns, 60),
                                                            sanitize(sec, 100))
                            ver = '%s|%s' % (v.get('not_after') or '', v.get('subject') or '')
                            d = deploy.setdefault(cid, {
                                'profile': prof, 'names': [], 'valid': v.get('not_after') or '',
                                'source': 'cluster %s (%s/%s)' % (label, ns, sec), 'vs': set(), 'ver': ver,
                                'norm': lambda s: (s or '').strip(),
                                'fetch': (lambda cc, hh, vv: lambda: k8s_pem(cc, hh, vv, tmpdir=work))(c, fqdn, ver)})
                            d['vs'].add(vsn)
                            if fqdn not in d['names']:
                                d['names'].append(fqdn)
                            assigned.setdefault(vsn, set()).add(prof)
                            line[2:4] = ['ok', prof]
                            continue
                        # c) pedido em andamento no painel
                        pend = [p for p in blocking if any(covers(n, fqdn) for n in p['_names'])]
                        if pend:
                            p = pend[0]
                            if p.get('situacao') == 'falhou':
                                line[2:4] = ['falhou', 'pedido %s: %s' % (p['id'], p.get('ultimo_erro') or '?')]
                            else:
                                line[2:4] = ['aguardando', 'pedido %s %s' % (p['id'], p.get('situacao'))]
                            continue
                        if cov:
                            line[2:4] = ['coberto_vencido', cov[0][1]]
                            continue
                        line[2:4] = ['sem_certificado', 'nem painel nem cluster (%s)' % why]
                        missing.setdefault(fqdn, []).append(line)

            # 7) nomes sem certificado: só avisa, ou pede ao painel (GDNS_AUTO_REQUEST=1)
            made = 0
            for fqdn in sorted(missing):
                if not AUTO_REQUEST:
                    break
                if made >= MAX_REQUESTS:
                    for line in missing[fqdn]:
                        line[3] += ' — limite de %d pedidos por execução atingido' % MAX_REQUESTS
                    continue
                body = {'nomes': [fqdn], 'curingas': REQUEST_WILDCARD, 'tipo_chave': KEY_TYPE,
                        'renovar_auto': True, 'descricao': 'bigip-gdns (automatico)'}
                state, detail = None, None
                if a.dry_run:
                    state, detail = 'solicitado', 'dry-run: pediria %s' % json.dumps(body)
                else:
                    try:
                        r = api.request('POST', '/certificados', body=body)
                        state, detail = 'solicitado', 'pedido %s' % (r or {}).get('id', '?')
                        log('Certificado pedido no painel para %s (%s)' % (fqdn, detail))
                    except ApiError as e:
                        warn('falha ao pedir certificado para %s: %s' % (fqdn, e))
                made += 1
                if state:
                    for line in missing[fqdn]:
                        line[2:4] = [state, detail]

            # 8) baixa o PEM só quando a versão mudou (nº de série no painel; validade no cluster)
            failed = set()
            for cid in sorted(deploy):
                d = deploy[cid]
                cdir = os.path.join(a.certs_dir, cid)
                if d['norm'](local_serial(cdir)) != d['ver']:
                    if a.dry_run:
                        log('dry-run: baixaria o PEM de %s (%s)' % (d['profile'], d['source']))
                    else:
                        try:
                            log('Baixando PEM de %s (%s: %s)...' % (d['profile'], d['source'], ', '.join(d['names'])))
                            write_pem(cdir, d['fetch']())
                        except (ApiError, IOError, OSError) as e:
                            warn('falha ao baixar o PEM de %s (%s): %s' % (d['profile'], d['source'], e))
                            failed.add(d['profile'])
                            continue
                plan.append(('DEPLOY', cid, d['profile'], cdir, ' '.join(sorted(d['vs'])),
                             ','.join(d['names']), d['valid'], d['source']))
            for h in host_lines:
                if h[2] == 'ok' and h[3] in failed:
                    h[2] = 'erro'
    finally:
        if api:
            api.close()

    # ---- DG gdns_<cluster>: retrato dos hosts do cluster (só informativo)
    for c in clusters:
        if c['label'] in failed_clusters or not c['vs'] or not ip_to_vs:
            continue
        cur = dgs.get(c['dg'])
        desired = {'_vs_https': ' '.join(c['vs'])}
        for fqdn, vsn, state, detail, label in host_lines:
            if label == c['label'] and fqdn not in desired:
                desired[fqdn] = dg_value('%s %s%s' % (state, detail, (' via %s' % via[fqdn]) if fqdn in via else ''))
        if incomplete and cur:   # zona pulada: mantém hosts que já estavam
            for k in cur:
                if not k.startswith('_'):
                    desired.setdefault(k, cur[k])
        if desired == cur:
            continue
        cur = cur or {}
        plan.append(('DGWRITE', c['dg']))
        for k in sorted(desired):
            plan.append(('DGREC', c['dg'], k, desired[k]))
        ch, cn = set(k for k in cur if not k.startswith('_')), set(k for k in desired if not k.startswith('_'))
        if ch != cn:
            txt = '%s: %s' % (c['dg'], ' '.join(['+' + x for x in sorted(cn - ch)] + ['-' + x for x in sorted(ch - cn)]))
            log('Hosts ' + txt)
            plan.append(('CHANGE', txt))

    for h in host_lines:
        plan.append(['HOST'] + h)
    if not incomplete:
        for vsn in sorted(gdns_on_vs):
            if vs_cluster.get(vsn, {}).get('label') in failed_clusters:
                continue
            for p in sorted(gdns_on_vs[vsn] - assigned.get(vsn, set())):
                plan.append(('ORPHAN', vsn, p))

    with open(a.plan, 'wb') as f:
        for row in plan:
            f.write(('\t'.join(clean(x) for x in row) + '\n').encode('utf-8'))

    counts = {}
    for h in host_lines:
        counts[h[2]] = counts.get(h[2], 0) + 1
    log('Plano: %d certificado(s) | %d DG(s) a atualizar | %s'
        % (sum(1 for r in plan if r[0] == 'DEPLOY'), sum(1 for r in plan if r[0] == 'DGWRITE'),
           ' | '.join('%s: %d' % kv for kv in sorted(counts.items())) or 'nenhum host'))
    return 0


def cmd_check_api(a):
    rc = 0
    api = gdns_api()
    try:
        conta = api.request('GET', '/conta') or {}
        log('Gestor DNS: token OK — usuário: %s' % conta.get('nome_completo', '?'))
        n = 0
        for c in api.paginate('/certificados'):
            n += 1
            log('  certificado %s  %-9s  até %s  %s' % (c.get('id'), c.get('situacao'),
                                                       (c.get('valido_ate') or '-')[:10],
                                                       ', '.join(x.get('nome', '') for x in c.get('nomes') or [])))
        log('  %d certificado(s) visível(is) para este token.' % n)
    finally:
        api.close()
    clusters, cerr = load_clusters()
    for e in cerr:
        log('ERRO: ' + e)
        rc = 2
    if not clusters:
        log('Nenhum GDNS_CLUSTER_<nome> configurado.')
    for c in clusters:
        try:
            ing, tls = cluster_inventory(c)
            usable = sum(1 for i in tls.values() if not k8s_problem(i))
            log('%s (%s): OK — %d host(s) no Ingress, %d com certificado utilizável no Secret'
                % (c['var'], ' '.join(base(v) for v in c['vs']), len(ing), usable))
        except ApiError as e:
            log('%s: ERRO: %s' % (c['var'], e))
            rc = 2
    return rc


def main():
    ap = argparse.ArgumentParser(description='Planejador do bigip-gdns')
    sub = ap.add_subparsers(dest='cmd')
    p = sub.add_parser('plan')
    p.add_argument('--work', required=True)
    p.add_argument('--plan', required=True)
    p.add_argument('--certs-dir', required=True)
    p.add_argument('--dry-run', action='store_true')
    sub.add_parser('check-api')
    a = ap.parse_args()
    try:
        if a.cmd == 'plan':
            return cmd_plan(a)
        if a.cmd == 'check-api':
            return cmd_check_api(a)
        ap.print_help()
        return 2
    except ApiError as e:
        log('ERRO na API: %s' % e)
        return 2


if __name__ == '__main__':
    sys.exit(main())
