# bigip-gdns: certificados para clusters Kubernetes no BIG-IP

Este é um componente **adicional** ao `bigip-acme.sh`. Cada cluster Kubernetes tem um IP/VS dedicado no BIG-IP. O pool padrão desse VS é o pool do cluster, e **o script não mexe em roteamento**: não usa LTM policy, iRule nem regra por host.

O que o script faz é garantir que cada host do cluster tenha certificado no VS:

1. **Hosts.** São os hosts dos Ingress do cluster cujo DNS, no [Gestor DNS](https://dominios.pb.gov.br), aponta para o IP do VS. Valem o registro próprio do host, um CNAME ou um curinga `*.zona`.
2. **Certificado.** Para cada host, o script segue esta ordem:
   - Se o VS já tem um certificado que cobre o host (manual ou acme), nada é feito.
   - Se o **painel do Gestor DNS** tem um certificado válido que cobre o host, ele é implantado. O curinga é o preferido.
   - Senão, se o **Secret TLS do Ingress** no cluster tem um certificado válido, ele é implantado.
   - Senão, o script só avisa (`sem_certificado`).
3. **Renovação.** Quando a versão muda, o certificado é trocado no BIG-IP. No painel, a versão é o número de série; no cluster, é a validade.

O fluxo HTTP-01 atual não muda: `bigip-acme.sh`, `bigip-hook.sh`, `bigip-acme-watch.sh`, os DGs `acme_*` e os profiles `acme_*_ssl` continuam exatamente como estão.

## Separação do fluxo antigo

| | bigip-acme (atual) | bigip-gdns (novo) |
| --- | --- | --- |
| Origem do certificado | dehydrated + HTTP-01 | Painel do Gestor DNS (DNS-01, aceita curinga) ou Secret TLS do cluster |
| Diretório | `/shared/acme` | `/shared/acme` (`.gdns.lock`, `certs-gdns/`) |
| Data Groups | `acme_<vs>`, `acme_challenges` | `gdns_<cluster>` (informativo), `gdns_ignore`, `gdns_ip_map` |
| Profiles / certs | `acme_*_ssl`, `acme_*-<ts>.crt` | `gdns_*_ssl`, `gdns_k8s_*_ssl`, `gdns_*-<ts>.crt` |
| iCall | `acme_*` | `gdns_scheduler` / `gdns_handler` |
| Log | `logs/acme.log` | `logs/gdns.log` |
| Configuração | `.env` | o mesmo `.env` (variáveis `GDNS_*`) |

O bigip-gdns lê do fluxo antigo apenas o que precisa para não duplicar certificado, e não altera nada dele:

- **DGs `acme_*`:** se o host está lá, o certificado fica com o acme.
- **Profiles que já estão no VS:** se um certificado manual ou acme já cobre o host, nada é implantado.
- **Lock `/shared/acme/.lock`:** se o bigip-acme estiver rodando, o bigip-gdns adia para a próxima execução.

**Nenhum profile é removido automaticamente**, nem os `gdns_*`. Um profile `gdns_*` que fica sem host aparece como `orfao` no log e no Rocket.Chat, e a remoção fica a seu critério.

## Por que DNS e cluster juntos

| Pergunta | Quem responde |
| --- | --- |
| Quais hosts existem? | Cluster (`all_hosts` dos Ingress) |
| O host chega neste VS? | DNS (registro, CNAME ou curinga para o IP do VS) |
| Existe certificado curinga? | Painel do Gestor DNS |
| Existe certificado do próprio host? | Secret TLS do Ingress (cluster) |

- Um host do Ingress cujo DNS aponta para outro lugar, ou que não tem DNS, é ignorado.
- Um host do DNS que o cluster não declara também é ignorado.
- O curinga do DNS segue a regra do DNS (RFC 4592). `*.zona` responde por `app.zona` e `a.b.zona`, mas não por nada abaixo de um nome que já existe na zona. Por exemplo, se existe `rke.zona`, o `*.zona` não cobre `x.rke.zona`.

## Configuração

### 1. Um VS por cluster (você, uma vez)

Crie o VS 443 no IP dedicado, com o pool do cluster como **pool padrão** e um profile client-ssl padrão (`sni-default true`). Esse profile atende quem não tem certificado específico. A porta 80 continua como redirect.

### 2. O cluster no `.env`

Em `/shared/acme/.env`, ponha uma linha por cluster:

```bash
#                  VS(es) do cluster                 | URL da ingress-cert-api                          | X-API-Key
GDNS_CLUSTER_HML="/Common/vs_138_185_34_29|https://ingress-cert-api.<cluster-hml>|<chave>"
GDNS_CLUSTER_PRD="/Common/vs_prd /Common/vs_prd_v6|https://ingress-cert-api.codata.rke.codataprd.pb.gov.br|<chave>"
```

- O nome depois de `GDNS_CLUSTER_` é livre. Ele nomeia o DG (`gdns_hml`) e os profiles do cluster (`gdns_k8s_hml_...`), por isso não deve ser trocado depois.
- Para IPv4 + IPv6, liste os dois VSs separados por espaço.
- O script consulta `GET /ingresses` e `GET /hosts`, com o header `X-API-Key`. Para baixar um certificado, usa `/hosts/{host}/cert` e `/hosts/{host}/key`.
- Se a API de um cluster falhar, **nada daquele cluster é alterado** na execução. Os outros clusters seguem normalmente.
- A chave fica só no `.env` (600). Ela vai para o curl por um arquivo temporário, e não na linha de comando.

## Data Group `gdns_<cluster>` (informativo)

O script mantém um DG por cluster com o retrato dos hosts e da situação de cada um. Esse DG **não afeta o tráfego**: serve para você conferir pela GUI ou com `--status`.

```text
ltm data-group internal gdns_hml
  _vs_https                       /Common/vs_138_185_34_29
  rke.codatahml.pb.gov.br         "ok gdns_rke_codatahml_pb_gov_br_ssl"
  viacuringa.codatahml.pb.gov.br  "ok gdns_wildcard_codatahml_pb_gov_br_ssl via *.codatahml.pb.gov.br"
  x.y.rke.codatahml.pb.gov.br     "ok gdns_k8s_hml_apps_y-tls_ssl"
  velho.codatahml.pb.gov.br       "acme DG acme_*"
  deep.k8s.codatahml.pb.gov.br    "sem_certificado nem painel nem cluster (certificado do Secret deep-tls autoassinado)"
```

| Situação | Significado |
| --- | --- |
| `ok gdns_<nome>_ssl` | Certificado do painel implantado pelo script |
| `ok gdns_k8s_<cluster>_<ns>_<secret>_ssl` | Certificado do Secret do cluster implantado pelo script (um profile por Secret) |
| `coberto <profile>` | O VS já tem um certificado (manual ou acme) que cobre o host |
| `acme` | O host está num DG `acme_*`; o fluxo HTTP-01 cuida do certificado |
| `aguardando` / `falhou` | Há um pedido no painel em andamento, ou que falhou, e o cluster não tem um certificado utilizável |
| `sem_certificado` | Nem o painel nem o cluster têm um certificado utilizável. O motivo vem junto. O host usa o profile padrão do VS |
| `erro` | Falha ao baixar o PEM |

Um certificado do Secret só é usado se estiver **válido e não for autoassinado**. Também é preciso que o Secret tenha `tls.crt` e `tls.key`.

## Implantação

- **Profile.** O script cria um profile client-ssl por certificado, com a mesma política TLS PQC dos `acme_*_ssl`: `pqc_group_v2`, só TLS 1.2/1.3 e `sni-default false`.
- **Versões.** Cert, key e chain são versionados (`-<timestamp>`). A chave é conferida contra o certificado antes de tocar no BIG-IP.
- **Troca.** O profile é associado ao VS, e a versão anterior só é apagada depois do `save sys config`.
- **Idempotência.** Se nada mudou, nada é escrito e nenhum PEM é baixado de novo.

## Instalação

Tudo fica em `/shared/acme`, junto do bigip-acme, com nomes próprios para não colidir com ele:

- o lock é `.gdns.lock`;
- os PEMs ficam em `certs-gdns/`;
- o log é `logs/gdns.log`.

A configuração vai no mesmo `/shared/acme/.env`. Desse arquivo, o bigip-gdns lê só as variáveis `GDNS_*` e `ROCKETCHAT_*`.

```bash
# No seu computador
scp bigip-gdns.sh gdns-plan.py admin@<IP_BIGIP>:/var/tmp/

# No BIG-IP
cp /var/tmp/bigip-gdns.sh /var/tmp/gdns-plan.py /shared/acme/
chmod +x /shared/acme/bigip-gdns.sh
/shared/acme/bigip-gdns.sh --setup
```

O `--setup` é idempotente e faz o seguinte:

- cria `certs-gdns/` (700) e os DGs `gdns_ignore` e `gdns_ip_map`;
- confere se o `/shared/acme/.env` tem permissão 600 e mostra as linhas `GDNS_*` que faltam. Ele não altera o `.env`;
- confere se existem Python (2.7 ou 3), curl, openssl e o cipher group `pqc_group_v2`.

### Token do Gestor DNS

1. No painel, abra **Meus dados → Tokens de API** e gere um token com escopo **`registros`**. É esse escopo que permite baixar a chave privada.
2. Ponha a URL e o token em `/shared/acme/.env` (`GDNS_API=https://dominios.pb.gov.br/api/v1` e `GDNS_TOKEN=gdns_xxxxxxxx_yyyyyyyy`), junto com as linhas `GDNS_CLUSTER_<NOME>`. Nenhuma URL, token ou chave fica no código.

```bash
/shared/acme/bigip-gdns.sh --check-api   # valida o token, lista os certificados do painel e testa cada cluster
```

> O escopo `registros` também permite alterar registros DNS das zonas a que o seu usuário tem acesso. Trate o token como credencial forte.

Se uma API responder 403 em HTML (openresty) mesmo sem credencial, o IP de saída do BIG-IP está bloqueado no servidor. Libere o self-IP de saída (em HA, o de cada unidade) ou use um proxy (`GDNS_HTTPS_PROXY=...` no `.env`, que vale só para o bigip-gdns).

### Primeira execução e agendamento

```bash
/shared/acme/bigip-gdns.sh --dry-run    # mostra hosts e certificados que mudariam, sem alterar nada
/shared/acme/bigip-gdns.sh              # executa
/shared/acme/bigip-gdns.sh --status     # mostra os DGs gdns_*
GDNS_INTERVAL=3600 /shared/acme/bigip-gdns.sh --setup-cron
tail -f /shared/acme/logs/gdns.log
```

Remoção do agendamento:

```bash
tmsh delete sys icall handler periodic gdns_handler
tmsh delete sys icall script gdns_scheduler
tmsh save sys config
```

**Em HA:** o iCall é sincronizado e roda nas duas unidades, mas só a **ativa** age.

## Outros Data Groups

| Data Group | Quem escreve | Para que serve |
| --- | --- | --- |
| `gdns_ignore` | você | Hosts que **não** recebem certificado. A chave pode ser um FQDN, um sufixo `*.x.pb.gov.br` (pega qualquer profundidade) ou um VS (`/Common/vs_x`). |
| `gdns_ip_map` | você | NAT: chave = IP que está no DNS, valor = VS(s) separados por espaço. Os VSs precisam estar num `GDNS_CLUSTER_<NOME>`. |

## Pedido automático ao painel (opcional)

Por padrão, um host sem certificado só gera o aviso `sem_certificado`. Para que o script peça o certificado ao painel, configure o `/shared/acme/.env`:

```bash
GDNS_AUTO_REQUEST=1
GDNS_REQUEST_WILDCARD=0   # 1 = o pedido inclui também *.<nome>
GDNS_KEY_TYPE=rsa-2048    # ecdsa-p256 | rsa-2048 | rsa-4096
GDNS_MAX_REQUESTS=5       # teto de pedidos por execução
```

Um host nunca é pedido duas vezes: enquanto houver no painel um pedido `pendente`, `emitindo` ou `falhou` que o cubra, nada é pedido.

## Configuração (`/shared/acme/.env`)

| Variável | Padrão | Descrição |
| --- | --- | --- |
| `GDNS_API` | — (obrigatória) | URL da API do Gestor DNS, ex.: `https://dominios.pb.gov.br/api/v1` |
| `GDNS_TOKEN` | — (obrigatória) | Token da API do Gestor DNS (escopo `registros`) |
| `GDNS_CLUSTER_<NOME>` | — (pelo menos um) | `vs [vs_v6]\|url\|X-API-Key`, um por cluster |
| `GDNS_INTERVAL` | `3600` | Intervalo do iCall (`--setup-cron`) |
| `GDNS_AUTO_REQUEST` | `0` | Pedir certificado ao painel para hosts sem cobertura |
| `GDNS_REQUEST_WILDCARD` | `0` | Pedido automático inclui `*.<nome>` |
| `GDNS_KEY_TYPE` | `rsa-2048` | Tipo de chave dos pedidos automáticos |
| `GDNS_MAX_REQUESTS` | `5` | Máximo de pedidos por execução |
| `GDNS_HTTPS_PROXY` | — | Proxy para as APIs, só para o bigip-gdns |
| `ROCKETCHAT_WEBHOOK_URL` / `ROCKETCHAT_CHANNEL` | as do bigip-acme | Notificações |

A política TLS fica no topo do `bigip-gdns.sh`.

## Notificações (Rocket.Chat)

| Evento | Quando |
| --- | --- |
| 🔀 Hosts mudaram | Hosts que entraram (+) ou saíram (−) de um cluster |
| ✅ Certificado implantado | Instalação ou renovação de um profile `gdns_*`, com a origem (painel ou cluster) |
| ⚠️ Alertas novos | `sem_certificado`, `falhou`, `orfao`, API de cluster fora... Cada alerta é enviado **uma vez**, e não a cada execução |
| ❌ Falha | API do Gestor DNS fora do ar (avisa uma vez) ou erro ao implantar |

## Arquivos

```text
/shared/acme/
├── bigip-gdns.sh          # execução no BIG-IP (tmsh)
├── gdns-plan.py           # descoberta + APIs + plano (não altera o BIG-IP)
├── .env                   # o do bigip-acme, com GDNS_TOKEN, GDNS_CLUSTER_<NOME>... (600)
├── .gdns.lock
├── .gdns_alerts_state     # alertas já notificados
├── certs-gdns/<id>/       # PEM baixado (painel: <id>; cluster: k8s_<cluster>_<ns>_<secret>)
└── logs/gdns.log
```

## Limitações conhecidas

- **Descoberta.** A descoberta usa a busca por IP da API (`busca`). Um CNAME só é seguido se estiver numa zona que **também** tenha um registro A/AAAA para o VS.
- **Curinga.** Para decidir se um curinga vale, o script considera só os registros A, AAAA e CNAME da zona. Um nome que só tem TXT ou MX não bloqueia o curinga.
- **Partição.** Só considera objetos da partição `Common`, como o fluxo antigo.
- **SNI.** Os `gdns_*_ssl` nascem com `sni-default false`, igual aos `acme_*_ssl`. Por isso o VS precisa ter um profile client-ssl padrão (`sni-default true`). Sem ele, a associação falha, a falha é reportada e nada mais é alterado.
