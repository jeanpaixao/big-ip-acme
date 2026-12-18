#!/bin/bash
# =============================================================================
# bigip-gdns.sh — Vhosts + certificados do Gestor DNS no BIG-IP
#
# Componente ADICIONAL, independente do bigip-acme.sh (HTTP-01/dehydrated):
#   • não altera nada do fluxo antigo. Só LÊ os Data Groups acme_* e os
#     profiles já associados aos VSes, para não duplicar certificados;
#   • tudo o que cria usa o prefixo "gdns_" (Data Groups, profiles, certs,
#     iCall), que o bigip-acme.sh, o watch e o --check não enxergam;
#   • fica em /shared/acme, mas com lock, log e PEMs próprios (.gdns.lock, logs/gdns.log, certs-gdns/)
#
# Modelo: um IP/VS dedicado a cada cluster Kubernetes. O pool padrão do VS é o
# do cluster (você configura; o script NÃO mexe em roteamento). No .env, uma
# linha por cluster, com a ingress-cert-api dele:
#   GDNS_CLUSTER_HML="/Common/vs_138_185_34_29|https://ingress-cert-api...|<X-API-Key>"
#
# Fluxo de cada execução:
#   1. Hosts do VS = hosts dos Ingress do cluster cujo DNS (Gestor DNS) aponta
#      para o IP do VS (registro próprio, CNAME ou curinga *.zona)
#   2. Certificado de cada host, nesta ordem:
#        a. o VS já tem um que cobre (manual, acme_*) → nada a fazer
#        b. certificado válido do painel (curinga preferido) → profile gdns_<nome>_ssl
#        c. certificado do Secret TLS do Ingress → profile gdns_k8s_<cluster>_<ns>_<secret>_ssl
#        d. senão, só avisa (ou pede ao painel, com GDNS_AUTO_REQUEST=1)
#      Profile com PQC, cert/key/chain versionados, associado ao VS.
#   3. Renovação: quando a versão muda (painel: nº de série; cluster: validade), troca
#   4. DG gdns_<cluster>: retrato dos hosts e da situação de cada um (só informativo)
#   Nada muda se nada mudou. Profiles nunca são removidos (só avisados).
#
# Uso:
#   ./bigip-gdns.sh --setup          Cria certs-gdns/ e os DGs globais; confere dependências
#   ./bigip-gdns.sh --check-api      Testa o token do Gestor DNS e a API de cada cluster
#   ./bigip-gdns.sh --dry-run        Mostra o que faria, sem alterar nada
#   ./bigip-gdns.sh                  Execução normal
#   ./bigip-gdns.sh --setup-cron     Agenda via iCall (GDNS_INTERVAL, padrão 3600s)
#   ./bigip-gdns.sh --status         Mostra os DGs gdns_*
#   ./bigip-gdns.sh --help
#
# Tudo fica em /shared/acme, ao lado do bigip-acme, com nomes próprios:
#   bigip-gdns.sh, gdns-plan.py, .gdns.lock, .gdns_alerts_state, certs-gdns/, logs/gdns.log
#
# Configuração no mesmo /shared/acme/.env do bigip-acme (chmod 600). O bigip-gdns
# lê dele só as variáveis GDNS_* e ROCKETCHAT_*:
#   GDNS_API=https://.../api/v1    URL da API do Gestor DNS (obrigatória)
#   GDNS_TOKEN=gdns_xxx_yyy        Token da API (escopo "registros": baixa a chave)
#   GDNS_CLUSTER_<NOME>="vs [vs_v6]|url|key"  Clusters e suas ingress-cert-api (veja acima)
#   GDNS_AUTO_REQUEST=0            1 = pede certificado no painel p/ nomes sem cobertura
#   GDNS_REQUEST_WILDCARD=0        1 = o pedido automático inclui *.<nome>
#   GDNS_KEY_TYPE=rsa-2048         Tipo de chave dos pedidos (ecdsa-p256|rsa-2048|rsa-4096)
#   GDNS_MAX_REQUESTS=5            Máximo de pedidos automáticos por execução
#   GDNS_INTERVAL=3600             Intervalo do iCall (--setup-cron), em segundos
#   GDNS_HTTPS_PROXY=              Proxy para as APIs (só do bigip-gdns; vazio = direto)
#   ROCKETCHAT_*                   As mesmas do bigip-acme
# =============================================================================

set -euo pipefail

# =============================================================================
# CONFIGURAÇÃO
# =============================================================================
GDNS_DIR="${GDNS_DIR:-/shared/acme}"   # mesmo diretório do bigip-acme
PARTITION="Common"
OBJECT_PREFIX="gdns"

# Mesma política TLS dos profiles acme_*_ssl (PQC + somente TLS 1.2/1.3).
# O script não cria o cipher group: se ele não existir, nada é implantado.
TLS_CIPHER_GROUP="pqc_group_v2"
TLS_OPTIONS_STANDARD="dont-insert-empty-fragments no-dtlsv1.2 no-ssl no-tlsv1 no-tlsv1.1"
TLS_OPTIONS_LEGACY="dont-insert-empty-fragments no-dtlsv1.2 no-ssl"
TLS_PARENT_PROFILE="clientssl"
# Profiles gdns_*_ssl que precisam manter TLS 1.0/1.1 (separados por espaço)
LEGACY_TLS_PROFILES=""

# =============================================================================
# CONSTANTES
# =============================================================================
TMSH="${GDNS_TMSH:-/usr/bin/tmsh}"
TMP_BASE="${TMPDIR:-/var/tmp}"
# Arquivos do bigip-gdns em /shared/acme, com nomes que não colidem com os do
# bigip-acme (.lock, certs/, logs/acme.log, .env continuam sendo só dele).
SCRIPT_PATH="$(readlink -f "$0")"
SCRIPT_DIR="$(dirname "${SCRIPT_PATH}")"
PLAN_PY="${SCRIPT_DIR}/gdns-plan.py"
ENV_FILE="${GDNS_DIR}/.env"                     # o mesmo do bigip-acme (só leitura)
CERTS_DIR="${GDNS_DIR}/certs-gdns"
LOG_DIR="${GDNS_DIR}/logs"
LOCK_FILE="${GDNS_DIR}/.gdns.lock"
ALERTS_STATE="${GDNS_DIR}/.gdns_alerts_state"
API_FAIL_STATE="${GDNS_DIR}/.gdns_api_fail"
ACME_LOCK_FILE="${GDNS_DIR}/.lock"              # só lido: não roda junto com o bigip-acme.sh
DG_IGNORE="${OBJECT_PREFIX}_ignore"
DG_IPMAP="${OBJECT_PREFIX}_ip_map"
TLS_LIST_PROPS="cipher-group ciphers defaults-from options sni-default"
WORK=""

# Do .env (compartilhado com o bigip-acme) importa só GDNS_* e ROCKETCHAT_*: as
# demais variáveis do acme não afetam este script. Lido num subshell.
if [[ -f "${ENV_FILE}" ]]; then
    eval "$(
        set +eu
        # shellcheck source=/dev/null
        source "${ENV_FILE}" >/dev/null 2>&1
        for v in ROCKETCHAT_WEBHOOK_URL ROCKETCHAT_CHANNEL $(compgen -v GDNS_); do
            [[ -n "${!v:-}" ]] && printf '%s=%q\n' "${v}" "${!v}"
        done
    )"
fi
# Proxy só para as chamadas deste script (não herda o do acme)
if [[ -n "${GDNS_HTTPS_PROXY:-}" ]]; then
    export https_proxy="${GDNS_HTTPS_PROXY}" HTTPS_PROXY="${GDNS_HTTPS_PROXY}"
fi

ROCKETCHAT_WEBHOOK_URL="${ROCKETCHAT_WEBHOOK_URL:-}"
ROCKETCHAT_CHANNEL="${ROCKETCHAT_CHANNEL:-}"
ROCKETCHAT_USERNAME="${GDNS_ROCKETCHAT_USERNAME:-bigip-gdns}"
GDNS_TOKEN="${GDNS_TOKEN:-}"
GDNS_API="${GDNS_API:-}"
GDNS_INTERVAL="${GDNS_INTERVAL:-3600}"
export GDNS_TOKEN GDNS_API \
    GDNS_PARTITION="${PARTITION}" GDNS_OBJECT_PREFIX="${OBJECT_PREFIX}" \
    GDNS_AUTO_REQUEST="${GDNS_AUTO_REQUEST:-0}" GDNS_REQUEST_WILDCARD="${GDNS_REQUEST_WILDCARD:-0}" \
    GDNS_KEY_TYPE="${GDNS_KEY_TYPE:-rsa-2048}" GDNS_MAX_REQUESTS="${GDNS_MAX_REQUESTS:-5}"
# GDNS_CLUSTER_<NOME> (o .env só define; o Python precisa delas no ambiente)
for _v in $(compgen -v GDNS_CLUSTER_ || true); do export "${_v}"; done

# =============================================================================
# AUXILIARES
# =============================================================================
log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] [gdns] $*"; }
die() { log "ERRO: $*" >&2; exit 1; }

json_escape() {
    local s="${1}"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    printf '%s' "${s}"
}

notify_rocketchat() {
    local message="${1}" color="${2:-good}"
    [[ -z "${ROCKETCHAT_WEBHOOK_URL}" ]] && return 0
    local channel_field=""
    [[ -n "${ROCKETCHAT_CHANNEL}" ]] && channel_field="\"channel\":\"$(json_escape "${ROCKETCHAT_CHANNEL}")\","
    local payload="{\"username\":\"$(json_escape "${ROCKETCHAT_USERNAME}")\",${channel_field}\"attachments\":[{\"text\":\"$(json_escape "${message}")\",\"color\":\"${color}\"}]}"
    curl -fsS -m 10 -X POST -H "Content-Type: application/json" \
        -d "${payload}" "${ROCKETCHAT_WEBHOOK_URL}" >/dev/null 2>&1 \
        || log "AVISO: falha ao enviar notificação para o Rocket.Chat."
}

find_python() {
    local p
    for p in python3 python; do
        command -v "${p}" &>/dev/null && { echo "${p}"; return 0; }
    done
    return 1
}

check_deps() {
    local cmd
    for cmd in curl openssl awk; do
        command -v "${cmd}" &>/dev/null || die "Dependência não encontrada: ${cmd}"
    done
    PY=$(find_python) || die "Python não encontrado (python3 ou python)."
    [[ -f "${PLAN_PY}" ]] || die "${PLAN_PY} não encontrado. Copie o gdns-plan.py para a mesma pasta do bigip-gdns.sh (${SCRIPT_DIR}/)."
}

cleanup_exit() {
    rm -f "${LOCK_FILE}"
    [[ -n "${WORK}" ]] && rm -rf "${WORK}"
    return 0
}

acquire_lock() {
    if [[ -f "${LOCK_FILE}" ]]; then
        local pid
        pid=$(cat "${LOCK_FILE}" 2>/dev/null || echo "")
        if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
            log "Outra execução do bigip-gdns em andamento (PID ${pid}). Saindo."
            exit 0
        fi
        rm -f "${LOCK_FILE}"
    fi
    echo $$ > "${LOCK_FILE}"
    trap cleanup_exit EXIT
    trap 'exit 1' INT TERM
}

# Evita mexer no BIG-IP ao mesmo tempo que o bigip-acme.sh (só lê o lock dele)
acme_running() {
    local pid
    pid=$(cat "${ACME_LOCK_FILE}" 2>/dev/null || echo "")
    [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null
}

# Em HA, só a unidade ativa age (o iCall é sincronizado e roda nas duas)
is_standby() {
    "${TMSH}" show sys failover 2>/dev/null | grep -qi 'standby'
}

dg_exists() { "${TMSH}" list ltm data-group internal "/${PARTITION}/${1}" &>/dev/null; }

# =============================================================================
# POLÍTICA TLS (mesma regra do bigip-acme, aplicada só a profiles gdns_*_ssl)
# =============================================================================
tls_is_legacy_profile() {
    local b="${1##*/}" p
    for p in ${LEGACY_TLS_PROFILES}; do
        [[ "${p##*/}" == "${b}" ]] && return 0
    done
    return 1
}

tls_expected_options() {
    if tls_is_legacy_profile "${1}"; then echo "${TLS_OPTIONS_LEGACY}"; else echo "${TLS_OPTIONS_STANDARD}"; fi
}

tls_norm_set() { tr ' ' '\n' <<< "${1}" | sed '/^$/d' | sort -u | tr '\n' ' ' | sed 's/ $//'; }

# Lista TLS_LIST_PROPS de um profile client-ssl (ou de todos, sem argumento),
# um profile por linha. O tmsh não aceita "one-line" junto com nomes de
# propriedade, então lista em blocos e junta cada bloco numa linha.
# Em falha imprime a mensagem do tmsh e retorna 1.
tls_list_props() {
    local out
    # shellcheck disable=SC2086  # TLS_LIST_PROPS precisa ser expandido em palavras
    out=$("${TMSH}" list ltm profile client-ssl "$@" ${TLS_LIST_PROPS} 2>&1) || { echo "${out}"; return 1; }
    awk '/^ltm profile client-ssl /{ buf = $0; next }
         buf != "" { buf = buf " " $0
                     if ($0 == "}") { gsub(/[ \t]+/, " ", buf); print buf; buf = "" } }' <<< "${out}"
}

# Retorno: 0 = conforme ou corrigido (TLS_POLICY_CHANGED=true se corrigiu); 1 = falha
tls_policy_apply() {
    local profile="${1}" line opts grp ciphers sni parent expected diff=""
    if ! line=$(tls_list_props "${profile}") || [[ -z "${line}" ]]; then
        log "  AVISO: não foi possível ler o profile '${profile}' para verificar a política TLS: ${line:-saída vazia}"
        return 1
    fi

    opts=$(sed -n 's/.* options { \([^}]*\) }.*/\1/p' <<< "${line}")
    [[ -z "${opts}" ]] && opts=$(sed -n 's/.* options \([^ {]*\).*/\1/p' <<< "${line}")
    grp=$(sed -n 's/.* cipher-group \([^ ]*\).*/\1/p' <<< "${line}")
    ciphers=$(sed -n 's/.* ciphers \("[^"]*"\|[^ ]*\).*/\1/p' <<< "${line}")
    sni=$(sed -n 's/.* sni-default \([^ ]*\).*/\1/p' <<< "${line}")
    parent=$(sed -n 's/.* defaults-from \([^ ]*\).*/\1/p' <<< "${line}")
    expected=$(tls_expected_options "${profile}")

    [[ "$(tls_norm_set "${opts}")" != "$(tls_norm_set "${expected}")" ]] && diff+=" options"
    [[ "${grp##*/}" != "${TLS_CIPHER_GROUP}" ]] && diff+=" cipher-group"
    [[ "${ciphers}" != "none" ]] && diff+=" ciphers"
    [[ "${sni}" != "false" ]] && diff+=" sni-default"
    [[ "${parent##*/}" != "${TLS_PARENT_PROFILE}" ]] && \
        log "  AVISO: '${profile}': defaults-from=${parent:-?} (esperado ${TLS_PARENT_PROFILE}) — revise manualmente."
    [[ -z "${diff}" ]] && return 0

    log "  DRIFT TLS em '${profile}': fora do padrão [${diff# }]"
    # shellcheck disable=SC2086  # options precisa ser expandido em palavras
    if "${TMSH}" modify ltm profile client-ssl "${profile}" cipher-group "/${PARTITION}/${TLS_CIPHER_GROUP}" ciphers none options { ${expected} } sni-default false; then
        TLS_POLICY_CHANGED=true
        notify_rocketchat "⚠️ *bigip-gdns*: drift TLS corrigido em *${profile##*/}* (divergia em:${diff})." "warning"
        return 0
    fi
    return 1
}

# =============================================================================
# CERTIFICADO — deploy de um certificado do painel. Cada comando crítico checa
# o próprio retorno: uma falha derruba só este certificado.
# =============================================================================
current_bigip_cert_fingerprint() {
    local cert_obj
    cert_obj=$("${TMSH}" list ltm profile client-ssl "${1}" cert 2>/dev/null | awk '$1=="cert"{print $2; exit}' || true)
    [[ -z "${cert_obj}" || "${cert_obj}" == "none" ]] && return 0
    "${TMSH}" list sys crypto cert "${cert_obj}" 2>/dev/null | \
        awk -F'SHA256/' '/fingerprint/{print $2; exit}' | tr -d ' \r\n' || true
}

attach_ssl_profile_to_vs() {
    local vs="${1}" profile="${2}" out
    if ! "${TMSH}" list ltm virtual "${vs}" &>/dev/null; then
        log "  AVISO: VS '${vs}' não encontrado."
        return 1
    fi
    if "${TMSH}" list ltm virtual "${vs}" profiles 2>/dev/null | grep -qE "(^|/|[[:space:]])${profile##*/}([[:space:]]|\{|$)"; then
        return 0
    fi
    log "  Associando '${profile}' ao VS '${vs}'..."
    if out=$("${TMSH}" -c "modify ltm virtual ${vs} profiles add { ${profile} { context clientside } }" 2>&1); then
        ATTACHED=true
    elif [[ "${out}" == *"already exists"* ]]; then
        return 0
    else
        log "  ERRO ao associar '${profile}' ao VS '${vs}': ${out}"
        return 1
    fi
}

deploy_item() {
    local id="${1}" profile="${2}" cdir="${3}" vs_list="${4}" names="${5}" valid="${6}" source="${7:-painel}"
    local keyfile="${cdir}/privkey.pem" certfile="${cdir}/cert.pem" chainfile="${cdir}/chain.pem"
    local ssl_profile="/${PARTITION}/${profile}" objbase="/${PARTITION}/${profile%_ssl}"
    TLS_POLICY_CHANGED=false
    ATTACHED=false

    log "--- ${profile} (${source}: ${names}) → ${vs_list}"

    [[ -s "${keyfile}" && -s "${certfile}" ]] || { log "  ERRO: PEM ausente em ${cdir}."; return 1; }

    # Chave x certificado (vale para RSA e ECDSA) antes de tocar no BIG-IP
    local pub_key pub_cert
    pub_key=$(openssl pkey -in "${keyfile}" -pubout 2>/dev/null || true)
    pub_cert=$(openssl x509 -in "${certfile}" -noout -pubkey 2>/dev/null || true)
    if [[ -z "${pub_key}" || "${pub_key}" != "${pub_cert}" ]]; then
        log "  ERRO: chave e certificado de ${profile} não combinam. Nada foi alterado."
        return 1
    fi

    local bigip_fp local_fp installed=false old_cert="" old_key="" old_chain=""
    local key_obj="" cert_obj="" chain_obj=""
    bigip_fp=$(current_bigip_cert_fingerprint "${ssl_profile}")
    local_fp=$(openssl x509 -noout -fingerprint -sha256 -in "${certfile}" | cut -d= -f2)

    if [[ "${bigip_fp}" != "${local_fp}" ]]; then
        local ts dump
        ts=$(date +%s)
        key_obj="${objbase}-${ts}.key"
        cert_obj="${objbase}-${ts}.crt"
        chain_obj="${objbase}-${ts}-chain.crt"

        log "  Instalando versão ${ts} (válido até ${valid:-?})..."
        "${TMSH}" install sys crypto key "${key_obj}" from-local-file "${keyfile}" \
            || { log "  ERRO ao instalar a chave ${key_obj}."; return 1; }
        "${TMSH}" install sys crypto cert "${cert_obj}" from-local-file "${certfile}" \
            || { log "  ERRO ao instalar o certificado ${cert_obj}."; return 1; }
        local -a ckc=(cert "${cert_obj}" key "${key_obj}")
        if [[ -s "${chainfile}" ]]; then
            "${TMSH}" install sys crypto cert "${chain_obj}" from-local-file "${chainfile}" \
                || { log "  ERRO ao instalar a chain ${chain_obj}."; return 1; }
            ckc+=(chain "${chain_obj}")
        fi

        dump=$("${TMSH}" list ltm profile client-ssl "${ssl_profile}" 2>/dev/null || true)
        if [[ -n "${dump}" ]]; then
            old_cert=$(printf '%s\n' "${dump}" | awk '$1=="cert"{print $2; exit}')
            old_key=$(printf '%s\n' "${dump}" | awk '$1=="key"{print $2; exit}')
            old_chain=$(printf '%s\n' "${dump}" | awk '$1=="chain"{print $2; exit}')
            log "  Trocando cert-key-chain de '${profile}'..."
            "${TMSH}" modify ltm profile client-ssl "${ssl_profile}" cert-key-chain replace-all-with { default { "${ckc[@]}" } } \
                || { log "  ERRO ao trocar o cert-key-chain de ${profile} (versão nova instalada, profile não alterado)."; return 1; }
        else
            local opts
            opts=$(tls_expected_options "${ssl_profile}")
            log "  Criando profile '${profile}'..."
            # shellcheck disable=SC2086  # options precisa ser expandido em palavras
            "${TMSH}" create ltm profile client-ssl "${ssl_profile}" defaults-from "${TLS_PARENT_PROFILE}" cert-key-chain add { default { "${ckc[@]}" } } cipher-group "/${PARTITION}/${TLS_CIPHER_GROUP}" ciphers none options { ${opts} } sni-default false \
                || { log "  ERRO ao criar o profile ${profile}."; return 1; }
        fi
        installed=true
    fi

    local tls_ok=true attach_ok=true vs
    tls_policy_apply "${ssl_profile}" || tls_ok=false
    for vs in ${vs_list}; do
        attach_ssl_profile_to_vs "${vs}" "${ssl_profile}" || attach_ok=false
    done

    if ${installed} || ${TLS_POLICY_CHANGED} || ${ATTACHED}; then
        "${TMSH}" save sys config >/dev/null || { log "  ERRO no tmsh save sys config."; return 1; }
    fi

    # Cutover salvo: remove a versão anterior (best-effort)
    if ${installed}; then
        local o
        for o in "${old_cert}" "${old_chain}"; do
            [[ -n "${o}" && "${o}" != "none" && "${o}" != "${cert_obj}" && "${o}" != "${chain_obj}" ]] && \
                { "${TMSH}" delete sys crypto cert "${o}" 2>/dev/null || log "  AVISO: não foi possível remover ${o}."; }
        done
        [[ -n "${old_key}" && "${old_key}" != "none" && "${old_key}" != "${key_obj}" ]] && \
            { "${TMSH}" delete sys crypto key "${old_key}" 2>/dev/null || log "  AVISO: não foi possível remover ${old_key}."; }
        notify_rocketchat "✅ *bigip-gdns*: certificado (${source}) *${names}* implantado em *${profile}* (válido até ${valid:0:10}) → ${vs_list}" "good"
    fi

    if ! ${tls_ok} || ! ${attach_ok}; then
        log "  ERRO: ${profile}: política TLS ok=${tls_ok}, associação aos VSes ok=${attach_ok}."
        return 1
    fi
    if ${installed}; then echo "INSTALLED"; elif ${ATTACHED} || ${TLS_POLICY_CHANGED}; then echo "UPDATED"; else echo "UNCHANGED"; fi
}

# =============================================================================
# DG gdns_<cluster> — retrato dos hosts (só informativo; não afeta o tráfego)
# =============================================================================
write_dg() {
    local dg="${1}" plan="${2}" recs="" k v
    while IFS=$'\t' read -r _ _ k v; do
        recs+="\"${k}\" { data \"${v}\" } "
    done < <(awk -F'\t' -v dg="${dg}" '$1=="DGREC" && $2==dg' "${plan}")
    [[ -n "${recs}" ]] || { log "  ERRO: plano sem registros para ${dg}."; return 1; }
    if ! dg_exists "${dg}"; then
        "${TMSH}" create ltm data-group internal "/${PARTITION}/${dg}" type string || return 1
    fi
    "${TMSH}" -c "modify ltm data-group internal /${PARTITION}/${dg} records replace-all-with { ${recs}}"
}

# Notifica só alertas novos (sem_certificado, falhou, órfão, avisos...)
notify_new_alerts() {
    local plan="${1}" failed="${2}" current new
    current=$(awk -F'\t' -v failed=" ${failed} " '
        $1=="HOST" && ($4=="sem_certificado" || $4=="falhou" || $4=="coberto_vencido") { print $4 ": " $2 " (" $3 ")" }
        $1=="HOST" && $4=="ok" && index(failed, " " $5 " ") { print "erro: " $2 " (" $3 ") — falha ao implantar " $5 }
        $1=="HOST" && $4=="erro" { print "erro: " $2 " (" $3 ")" }
        $1=="ORPHAN" { print "orfao: " $3 " está no VS " $2 ", mas nenhum host do cluster precisa mais dele (não removido)" }
        $1=="WARN"   { print "aviso: " $2 }' "${plan}" | sort -u)

    new=$(comm -13 <(sort -u "${ALERTS_STATE}" 2>/dev/null || true) <(printf '%s\n' "${current}" | sed '/^$/d'))
    printf '%s\n' "${current}" | sed '/^$/d' > "${ALERTS_STATE}"
    [[ -z "${new}" ]] && return 0

    local n
    n=$(printf '%s\n' "${new}" | wc -l)
    log "Alertas novos (${n}):"
    printf '%s\n' "${new}" | sed 's/^/    /'
    notify_rocketchat "⚠️ *bigip-gdns*: ${n} alerta(s) novo(s):
$(printf '%s\n' "${new}" | head -30)" "warning"
}

# =============================================================================
# EXECUÇÃO
# =============================================================================
collect_inventory() {
    "${TMSH}" list ltm virtual destination profiles > "${WORK}/virtual.txt" || die "falha ao listar VSes"
    "${TMSH}" list ltm profile client-ssl cert-key-chain > "${WORK}/clientssl.txt" || die "falha ao listar profiles client-ssl"
    "${TMSH}" list sys crypto cert > "${WORK}/certs.txt" || die "falha ao listar certificados"
    "${TMSH}" list ltm data-group internal > "${WORK}/datagroups.txt" || die "falha ao listar Data Groups"
}

print_plan() {
    local plan="${1}"
    echo ""
    echo "== Hosts que entram/saem dos DGs gdns_<cluster> =="
    awk -F'\t' '$1=="CHANGE"{print "  " $2; n++} END{if(!n) print "  (nenhuma mudança)"}' "${plan}"
    echo ""
    echo "== Certificados a garantir (profile ← origem: nomes → VSes) =="
    awk -F'\t' '$1=="DEPLOY"{printf "  %-50s ← %s: %s\n      VS: %s\n", $3, $8, $6, $5; n++} END{if(!n) print "  (nenhum)"}' "${plan}"
    echo ""
    echo "== Hosts do cluster com DNS apontando para o VS (cluster | situação do certificado) =="
    awk -F'\t' '$1=="HOST"{printf "  %-10s %-16s %-42s %-28s %s\n", $6, $4, $2, $3, $5}' "${plan}" | sort
    if grep -q '^ORPHAN' "${plan}"; then
        echo ""
        echo "== Profiles gdns_* em VSes sem host que precise deles (não são removidos) =="
        awk -F'\t' '$1=="ORPHAN"{printf "  %s em %s\n", $3, $2}' "${plan}"
    fi
    if grep -q '^WARN' "${plan}"; then
        echo ""
        echo "== Avisos =="
        awk -F'\t' '$1=="WARN"{print "  " $2}' "${plan}"
    fi
}

require_env() {
    local v
    for v in GDNS_API GDNS_TOKEN; do
        [[ -n "${!v}" ]] || die "${v} não definido em ${ENV_FILE}."
    done
}

cmd_run() {
    local dry="${1:-false}"
    require_env
    check_deps
    mkdir -p "${CERTS_DIR}" "${LOG_DIR}"

    if is_standby; then
        log "Unidade em standby — nada a fazer (só a ativa age)."
        return 0
    fi
    acquire_lock
    if acme_running; then
        log "bigip-acme.sh em execução — adiando para a próxima rodada."
        return 0
    fi
    log "=== bigip-gdns: início$(${dry} && echo ' (dry-run)') ==="
    if ! "${TMSH}" list ltm cipher group "/${PARTITION}/${TLS_CIPHER_GROUP}" &>/dev/null; then
        ${dry} || die "cipher group /${PARTITION}/${TLS_CIPHER_GROUP} não existe — nada foi alterado."
        log "AVISO: cipher group /${PARTITION}/${TLS_CIPHER_GROUP} não existe — a execução real vai abortar."
        log "  Crie antes (mesmo do bigip-acme): tmsh create ltm cipher rule pqc_rule_v2 cipher DEFAULT dh-groups X25519:P256:P384:X25519MLKEM768 signature-algorithms DEFAULT"
        log "                                    tmsh create ltm cipher group ${TLS_CIPHER_GROUP} allow add { pqc_rule_v2 }"
    fi
    WORK=$(mktemp -d "${TMP_BASE}/gdns_XXXXXX")
    collect_inventory

    local plan="${WORK}/plan.tsv"
    local -a py_args=()
    if ${dry}; then py_args+=(--dry-run); fi
    if ! "${PY}" "${PLAN_PY}" plan --work "${WORK}" --plan "${plan}" --certs-dir "${CERTS_DIR}" "${py_args[@]+"${py_args[@]}"}"; then
        if [[ ! -f "${API_FAIL_STATE}" ]] && ! ${dry}; then
            notify_rocketchat "❌ *bigip-gdns*: falha ao montar o plano (API do Gestor DNS?). Nada foi alterado no BIG-IP. Veja ${LOG_DIR}/gdns.log" "danger"
            touch "${API_FAIL_STATE}"
        fi
        die "plano não gerado — nada foi alterado no BIG-IP."
    fi
    rm -f "${API_FAIL_STATE}"

    if ${dry}; then
        print_plan "${plan}"
        log "=== dry-run concluído: nada foi alterado ==="
        return 0
    fi

    # ---- 1) Certificados
    local failed="" n_inst=0 n_upd=0 n_same=0 n_err=0 id profile cdir vs_list names valid source res rc
    local out="${WORK}/deploy.out"
    while IFS=$'\t' read -r _ id profile cdir vs_list names valid source; do
        rc=0
        deploy_item "${id}" "${profile}" "${cdir}" "${vs_list}" "${names}" "${valid}" "${source}" > "${out}" 2>&1 < /dev/null || rc=$?
        grep -vE '^(INSTALLED|UPDATED|UNCHANGED)$' "${out}" || true
        res=$(tail -1 "${out}")
        if [[ ${rc} -eq 0 && "${res}" =~ ^(INSTALLED|UPDATED|UNCHANGED)$ ]]; then
            case "${res}" in
                INSTALLED) n_inst=$((n_inst + 1)) ;;
                UPDATED)   n_upd=$((n_upd + 1)) ;;
                *)         n_same=$((n_same + 1)) ;;
            esac
        else
            n_err=$((n_err + 1))
            failed+="${profile} "
            log "  ${profile}: FALHOU."
            notify_rocketchat "❌ *bigip-gdns*: falha ao implantar *${profile}* (${names}). Veja ${LOG_DIR}/gdns.log" "danger"
        fi
    done < <(grep '^DEPLOY' "${plan}" || true)

    # ---- 2) DGs gdns_<cluster> (retrato dos hosts)
    local dg n_dg=0 n_dg_err=0 changes
    while IFS=$'\t' read -r _ dg; do
        if write_dg "${dg}" "${plan}" < /dev/null; then
            n_dg=$((n_dg + 1)); log "DG ${dg} atualizado."
        else
            n_dg_err=$((n_dg_err + 1)); log "ERRO ao atualizar o DG ${dg}."
        fi
    done < <(grep '^DGWRITE' "${plan}" || true)
    if (( n_dg > 0 )); then
        "${TMSH}" save sys config >/dev/null || log "ERRO no tmsh save sys config."
        changes=$(awk -F'\t' '$1=="CHANGE"{print $2}' "${plan}")
        [[ -n "${changes}" ]] && notify_rocketchat "🔀 *bigip-gdns*: hosts dos clusters mudaram:
${changes}" "good"
    fi

    notify_new_alerts "${plan}" "${failed}"

    log "=== bigip-gdns: fim — certificados: instalados ${n_inst} | ajustados ${n_upd} | inalterados ${n_same} | erros ${n_err} — DGs: ${n_dg} atualizado(s), ${n_dg_err} erro(s) ==="
    [[ ${n_err} -eq 0 && ${n_dg_err} -eq 0 ]]
}

# =============================================================================
# SETUP
# =============================================================================
cmd_setup() {
    log "=== Setup do bigip-gdns (em ${GDNS_DIR}) ==="
    mkdir -p "${CERTS_DIR}" "${LOG_DIR}"
    chmod 700 "${CERTS_DIR}"

    # O .env é o do bigip-acme: o setup não o cria nem altera, só confere
    if [[ ! -f "${ENV_FILE}" ]]; then
        log "AVISO: ${ENV_FILE} não existe."
    elif [[ "$(stat -c %a "${ENV_FILE}" 2>/dev/null)" != "600" ]]; then
        log "AVISO: ${ENV_FILE} deveria ter permissão 600 (vai guardar o token): chmod 600 ${ENV_FILE}"
    fi
    if [[ -z "${GDNS_API}" ]] || [[ -z "${GDNS_TOKEN}" ]] || [[ -z "$(compgen -v GDNS_CLUSTER_ || true)" ]]; then
        log "Acrescente ao ${ENV_FILE}:"
        log "  GDNS_API=https://<gestor-dns>/api/v1"
        log "  GDNS_TOKEN=gdns_xxxxxxxx_yyyyyyyy"
        log "  GDNS_CLUSTER_HML=\"/Common/<vs>|https://<ingress-cert-api>|<X-API-Key>\""
    fi

    local dg
    for dg in "${DG_IGNORE}" "${DG_IPMAP}"; do
        if dg_exists "${dg}"; then
            log "Data Group ${dg}: já existe."
        else
            "${TMSH}" create ltm data-group internal "/${PARTITION}/${dg}" type string
            log "Data Group ${dg}: criado."
        fi
    done
    "${TMSH}" save sys config >/dev/null

    check_deps
    log "Python: $(command -v "${PY}") ($("${PY}" -V 2>&1))"
    "${TMSH}" list ltm cipher group "/${PARTITION}/${TLS_CIPHER_GROUP}" &>/dev/null || \
        log "AVISO: cipher group /${PARTITION}/${TLS_CIPHER_GROUP} não existe (é o mesmo do bigip-acme)."

    log ""
    log "Próximos passos:"
    log "  1. GDNS_API, GDNS_TOKEN e GDNS_CLUSTER_<NOME> em ${ENV_FILE}; teste: $0 --check-api"
    log "  2. Confira o VS: pool padrão = pool do cluster; um client-ssl com sni-default true"
    log "  3. Veja o que seria feito:                      $0 --dry-run"
    log "  4. Rode de verdade:                             $0"
    log "  5. Agende:                                      $0 --setup-cron"
}

cmd_setup_cron() {
    log "=== Agendando bigip-gdns via iCall (a cada ${GDNS_INTERVAL}s) ==="
    mkdir -p "${LOG_DIR}"
    local script_name="${OBJECT_PREFIX}_scheduler" handler_name="${OBJECT_PREFIX}_handler" tmp

    "${TMSH}" list sys icall handler periodic "${handler_name}" &>/dev/null && \
        "${TMSH}" delete sys icall handler periodic "${handler_name}"
    "${TMSH}" list sys icall script "${script_name}" &>/dev/null && \
        "${TMSH}" delete sys icall script "${script_name}"

    tmp=$(mktemp "${TMP_BASE}/gdns_icall_XXXXXX.conf")
    cat > "${tmp}" <<EOF
sys icall script ${script_name} {
    definition {
        catch {
            exec /bin/bash ${SCRIPT_PATH} >> ${LOG_DIR}/gdns.log 2>&1
        }
    }
}
sys icall handler periodic ${handler_name} {
    interval ${GDNS_INTERVAL}
    script ${script_name}
}
EOF
    "${TMSH}" load sys config merge file "${tmp}"
    rm -f "${tmp}"
    "${TMSH}" save sys config >/dev/null

    log "iCall '${handler_name}' criado. Log: ${LOG_DIR}/gdns.log"
    log "Para remover:"
    log "  tmsh delete sys icall handler periodic ${handler_name}"
    log "  tmsh delete sys icall script ${script_name}"
    log "  tmsh save sys config"
}

cmd_check_api() {
    require_env
    check_deps
    "${PY}" "${PLAN_PY}" check-api
}

cmd_status() {
    "${TMSH}" list ltm data-group internal 2>/dev/null | awk -v p="${OBJECT_PREFIX}_" '
        /^ltm data-group internal/ { n=$4; sub(/.*\//, "", n); show=(index(n, p)==1) }
        show { print }'
}

usage() {
    sed -n '/^# Uso:/,/^# =====/{ /^# =====/d; s/^# \{0,1\}//; p }' "$0"
    exit 0
}

main() {
    local cmd="run"
    while [[ $# -gt 0 ]]; do
        case "${1}" in
            --setup)      cmd="setup"; shift ;;
            --setup-cron) cmd="setup-cron"; shift ;;
            --check-api)  cmd="check-api"; shift ;;
            --status)     cmd="status"; shift ;;
            --dry-run)    cmd="dry-run"; shift ;;
            --help|-h)    usage ;;
            *)            die "Argumento desconhecido: '${1}'. Use --help." ;;
        esac
    done
    case "${cmd}" in
        run)        cmd_run false ;;
        dry-run)    cmd_run true ;;
        setup)      cmd_setup ;;
        setup-cron) cmd_setup_cron ;;
        check-api)  cmd_check_api ;;
        status)     cmd_status ;;
    esac
}

main "$@"
