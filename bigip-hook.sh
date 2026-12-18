#!/bin/bash
# =============================================================================
# bigip-hook.sh — Hook do dehydrated para F5 BIG-IP
#
# Callbacks implementados:
#   deploy_challenge   — adiciona token no Data Group para o iRule servir
#   clean_challenge    — remove o token do Data Group após validação
#   deploy_cert        — instala cert/key/chain via tmsh e atualiza perfil SSL
#   unchanged_cert     — log de que o cert ainda é válido (com checagem de drift)
#   startup / exit_hook — reservados para log
#
# Variáveis esperadas do bigip-acme.sh:
#   BIGIP_PARTITION     — ex: "Common"
#   BIGIP_DATAGROUP     — ex: "acme_challenges"
#   BIGIP_OBJECT_PREFIX — ex: "acme"
#   BIGIP_ACME_DIR      — ex: "/shared/acme"
#   ACME_RESULTS_FILE   — arquivo onde cada domínio processado registra seu resultado
#   ROCKETCHAT_WEBHOOK_URL / ROCKETCHAT_CHANNEL / ROCKETCHAT_USERNAME — notificações
# =============================================================================

set -euo pipefail

TMSH="/usr/bin/tmsh"
PARTITION="${BIGIP_PARTITION:-Common}"
DATAGROUP="${BIGIP_DATAGROUP:-acme_challenges}"
OBJECT_PREFIX="${BIGIP_OBJECT_PREFIX:-acme}"
ACME_DIR="${BIGIP_ACME_DIR:-/shared/acme}"
RESULTS_FILE="${ACME_RESULTS_FILE:-${ACME_DIR}/.run_results.txt}"

ROCKETCHAT_WEBHOOK_URL="${ROCKETCHAT_WEBHOOK_URL:-}"
ROCKETCHAT_CHANNEL="${ROCKETCHAT_CHANNEL:-}"
ROCKETCHAT_USERNAME="${ROCKETCHAT_USERNAME:-bigip-acme}"

# Política TLS dos profiles acme_*_ssl (PQC + somente TLS 1.2/1.3).
# A fonte da verdade é o bloco de configuração do bigip-acme.sh, que exporta
# estas variáveis; os valores abaixo são só fallback. BIGIP_LEGACY_TLS_PROFILES
# NÃO tem fallback de propósito: sem ela não dá para saber quais profiles são
# exceção, então o hook se recusa a aplicar/criar com a política (fail-safe).
TLS_CIPHER_GROUP="${BIGIP_TLS_CIPHER_GROUP:-pqc_group_v2}"
TLS_OPTIONS_STANDARD="${BIGIP_TLS_OPTIONS_STANDARD:-dont-insert-empty-fragments no-dtlsv1.2 no-ssl no-tlsv1 no-tlsv1.1}"
TLS_OPTIONS_LEGACY="${BIGIP_TLS_OPTIONS_LEGACY:-dont-insert-empty-fragments no-dtlsv1.2 no-ssl}"
TLS_PARENT_PROFILE="clientssl"
TLS_LIST_PROPS="cipher-group ciphers defaults-from options sni-default"
TLS_POLICY_CHANGED=false

CURRENT_DOMAIN=""
CURRENT_HOOK=""
NOTIFIED_ERROR=false

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [hook] $*"
}

tmsh_cmd() {
    "${TMSH}" "$@"
}

# =============================================================================
# Registro do resultado de cada domínio processado, para o resumo final
# (lido por bigip-acme.sh no fim da execução) — formato: STATUS|EVENTO|DOMINIO|DETALHE
# =============================================================================
record_result() {
    local status="${1}" event="${2}" domain="${3}" detail="${4:-}"
    echo "${status}|${event}|${domain}|${detail//$'\n'/ }" >> "${RESULTS_FILE}"
}

# =============================================================================
# Notificação Rocket.Chat via incoming webhook (silenciosa se não configurada)
# =============================================================================
json_escape() {
    local s="${1}"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    printf '%s' "${s}"
}

notify_rocketchat() {
    local message="${1}"
    local color="${2:-good}"

    [[ -z "${ROCKETCHAT_WEBHOOK_URL}" ]] && return 0

    local esc_msg esc_user channel_field=""
    esc_msg=$(json_escape "${message}")
    esc_user=$(json_escape "${ROCKETCHAT_USERNAME}")
    if [[ -n "${ROCKETCHAT_CHANNEL}" ]]; then
        channel_field="\"channel\":\"$(json_escape "${ROCKETCHAT_CHANNEL}")\","
    fi

    local payload="{\"username\":\"${esc_user}\",${channel_field}\"attachments\":[{\"text\":\"${esc_msg}\",\"color\":\"${color}\"}]}"

    curl -fsS -m 10 -X POST -H "Content-Type: application/json" \
        -d "${payload}" "${ROCKETCHAT_WEBHOOK_URL}" >/dev/null 2>&1 \
        || log "AVISO: falha ao enviar notificação para o Rocket.Chat."
}

# =============================================================================
# Handler de erro — dispara para qualquer falha não tratada explicitamente
# (set -e aciona isso antes de o script sair com código != 0)
# =============================================================================
on_error() {
    local exit_code=$? line_no="${1}" cmd="${2}"

    if ${NOTIFIED_ERROR}; then
        NOTIFIED_ERROR=false
        return
    fi

    log "ERRO: falha na linha ${line_no} (comando: ${cmd}) durante hook '${CURRENT_HOOK}' domínio '${CURRENT_DOMAIN}'."
    record_result "ERROR" "${CURRENT_HOOK:-desconhecido}" "${CURRENT_DOMAIN:-desconhecido}" "${cmd} (exit ${exit_code})"
    notify_rocketchat "❌ *bigip-acme*: falha ao processar *${CURRENT_DOMAIN:-desconhecido}* (hook: ${CURRENT_HOOK}).
Comando: \`${cmd}\`
Exit: ${exit_code}" "danger"
}
trap 'on_error "${LINENO}" "${BASH_COMMAND}"' ERR

# =============================================================================
# Sanitiza o nome do domínio para uso como nome de objeto no BIG-IP
# BIG-IP aceita letras, números, hífen, ponto e underscore (max 63 chars)
# =============================================================================
sanitize_name() {
    local domain="${1}"
    # Substitui * (wildcard) por "wildcard"
    domain="${domain//\*/wildcard}"
    # Substitui pontos por underscore — BIG-IP usa o ponto como separador de extensão
    # (ex: "nome.key", "nome.crt"), então pontos no nome causam ambiguidade
    domain="${domain//./_}"
    # Remove qualquer outro caractere inválido
    echo "${domain}" | tr -cd '[:alnum:]_-' | cut -c1-63
}

# =============================================================================
# Nome do profile SSL client esperado para um domínio (mesma convenção usada
# em deploy_cert). Centralizado aqui porque unchanged_cert() também precisa.
# =============================================================================
ssl_profile_for_domain() {
    local domain="${1}"
    local cert_name
    cert_name="${OBJECT_PREFIX}_$(sanitize_name "${domain}")"
    echo "/${PARTITION}/${cert_name}_ssl"
}

# =============================================================================
# Detecta se o BIG-IP está fora de sincronia com o cert local do dehydrated,
# consultando o fingerprint do certificado REALMENTE em uso pelo profile
# (não um marcador local — evita falso-positivo em domínios que já estão
# corretos e falso-negativo se o marcador ficar desatualizado/for perdido).
# =============================================================================
current_bigip_cert_fingerprint() {
    local ssl_profile="${1}"
    local cert_obj
    # "|| true" evita que um tmsh não-zero (profile inexistente) derrube o
    # script inteiro via set -e/pipefail — ausência do profile é tratada logo
    # abaixo, não é um erro fatal aqui.
    cert_obj=$("${TMSH}" list ltm profile client-ssl "${ssl_profile}" cert 2>/dev/null | \
        awk '$1=="cert"{print $2; exit}' || true)
    [[ -z "${cert_obj}" ]] && return 1

    "${TMSH}" list sys crypto cert "${cert_obj}" 2>/dev/null | \
        awk -F'SHA256/' '/fingerprint/{print $2; exit}' | tr -d ' \r\n' || true
}

cert_deploy_drifted() {
    local domain="${1}" certfile="${2}" ssl_profile="${3}"
    local bigip_fp local_fp

    # "|| true": current_bigip_cert_fingerprint retorna 1 quando não há
    # profile/cert ainda — isso não pode derrubar o script via set -e aqui.
    bigip_fp=$(current_bigip_cert_fingerprint "${ssl_profile}" || true)
    [[ -z "${bigip_fp}" ]] && return 0  # sem profile/cert associado ainda -> força deploy

    local_fp=$(openssl x509 -noout -fingerprint -sha256 -in "${certfile}" 2>/dev/null | cut -d= -f2 || true)
    [[ -z "${local_fp}" ]] && return 1

    [[ "${bigip_fp}" != "${local_fp}" ]]
}

# =============================================================================
# POLÍTICA TLS — padrão PQC / TLS 1.2+1.3 para os profiles acme_*_ssl
#
#   Padrão : cipher-group pqc_group_v2, ciphers none, sni-default false,
#            options { dont-insert-empty-fragments no-dtlsv1.2 no-ssl no-tlsv1 no-tlsv1.1 }
#   Exceção: profiles em BIGIP_LEGACY_TLS_PROFILES — mesmo cipher-group, mas
#            options { dont-insert-empty-fragments no-dtlsv1.2 no-ssl } (TLS 1.0/1.1)
#   defaults-from clientssl é só verificado (não corrigido automaticamente:
#   trocar o pai faz o profile re-herdar todos os atributos não definidos).
#
#   Só atua em profiles <prefixo>_*_ssl — nunca em clientssl-default-sni nem
#   em qualquer outro profile do BIG-IP.
# =============================================================================
tls_policy_ready() {
    [[ -n "${BIGIP_LEGACY_TLS_PROFILES+x}" ]]
}

tls_is_managed_profile() {
    local base="${1##*/}"
    [[ "${base}" == "${OBJECT_PREFIX}_"*"_ssl" ]] && [[ "${base}" != "clientssl-default-sni" ]]
}

tls_is_legacy_profile() {
    local base="${1##*/}" p
    for p in ${BIGIP_LEGACY_TLS_PROFILES:-}; do
        [[ "${p##*/}" == "${base}" ]] && return 0
    done
    return 1
}

tls_expected_options() {
    if tls_is_legacy_profile "${1}"; then
        echo "${TLS_OPTIONS_LEGACY}"
    else
        echo "${TLS_OPTIONS_STANDARD}"
    fi
}

# Normaliza uma lista de options (o tmsh não garante a ordem) para comparação
tls_norm_set() {
    tr ' ' '\n' <<< "${1}" | sed '/^$/d' | sort -u | tr '\n' ' ' | sed 's/ $//'
}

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

# Avalia uma linha de tls_list_props:
#   ltm profile client-ssl <nome> { cipher-group X ciphers Y defaults-from Z options { ... } sni-default W }
# Preenche TLS_DIFF (atributos corrigíveis fora do padrão; vazio = conforme),
# TLS_WARN (divergências só reportadas) e TLS_CUR (valores atuais, para log).
tls_eval_line() {
    local line="${1}"
    local name opts grp ciphers sni parent expected
    name=$(awk '{print $4}' <<< "${line}")
    opts=$(sed -n 's/.* options { \([^}]*\) }.*/\1/p' <<< "${line}")
    if [[ -z "${opts}" ]]; then
        opts=$(sed -n 's/.* options \([^ {]*\).*/\1/p' <<< "${line}")   # ex.: "options none"
    fi
    grp=$(sed -n 's/.* cipher-group \([^ ]*\).*/\1/p' <<< "${line}")
    ciphers=$(sed -n 's/.* ciphers \("[^"]*"\|[^ ]*\).*/\1/p' <<< "${line}")
    sni=$(sed -n 's/.* sni-default \([^ ]*\).*/\1/p' <<< "${line}")
    parent=$(sed -n 's/.* defaults-from \([^ ]*\).*/\1/p' <<< "${line}")
    expected=$(tls_expected_options "${name}")

    TLS_CUR="options { ${opts} } cipher-group ${grp:-?} ciphers ${ciphers:-?} sni-default ${sni:-?} defaults-from ${parent:-?}"
    TLS_DIFF=""
    TLS_WARN=""
    if [[ "$(tls_norm_set "${opts}")" != "$(tls_norm_set "${expected}")" ]]; then TLS_DIFF+=" options"; fi
    if [[ "${grp##*/}" != "${TLS_CIPHER_GROUP##*/}" ]]; then TLS_DIFF+=" cipher-group"; fi
    if [[ "${ciphers}" != "none" ]]; then TLS_DIFF+=" ciphers"; fi
    if [[ "${sni}" != "false" ]]; then TLS_DIFF+=" sni-default"; fi
    if [[ "${parent##*/}" != "${TLS_PARENT_PROFILE}" ]]; then TLS_WARN="defaults-from=${parent:-?} (esperado ${TLS_PARENT_PROFILE})"; fi
    TLS_DIFF="${TLS_DIFF# }"
}

# tls_policy_apply PROFILE [check|fix]
#   Confere options/cipher-group/ciphers/sni-default do profile e, em modo fix,
#   corrige com UM modify (nunca delete/create). Toda correção é logada como
#   DRIFT e notificada — indica que alguém/algo mudou o profile fora do padrão.
#   Retorno: 0 = conforme ou corrigido; 1 = divergente (check) ou falha.
tls_policy_apply() {
    local profile="${1}" mode="${2:-fix}"

    if ! tls_is_managed_profile "${profile}"; then
        log "  AVISO: '${profile}' não é um profile ${OBJECT_PREFIX}_*_ssl — política TLS não aplicada."
        return 0
    fi
    if ! tls_policy_ready; then
        log "  AVISO: BIGIP_LEGACY_TLS_PROFILES não definida (hook chamado fora do bigip-acme.sh atualizado?) — política TLS não verificada em '${profile}'."
        return 1
    fi

    local line
    if ! line=$(tls_list_props "${profile}") || [[ -z "${line}" ]]; then
        log "  AVISO: não foi possível ler o profile '${profile}' para verificar a política TLS: ${line:-saída vazia}"
        return 1
    fi

    tls_eval_line "${line}"
    if [[ -n "${TLS_WARN}" ]]; then
        log "  AVISO: '${profile}': ${TLS_WARN} — não corrigido automaticamente, revise manualmente."
    fi
    if [[ -z "${TLS_DIFF}" ]]; then
        return 0
    fi

    log "  DRIFT TLS em '${profile}': fora do padrão [${TLS_DIFF}] — atual: ${TLS_CUR}"
    if [[ "${mode}" != "fix" ]]; then
        return 1
    fi

    local expected
    expected=$(tls_expected_options "${profile}")
    # shellcheck disable=SC2086  # options precisa ser expandido em palavras
    if "${TMSH}" modify ltm profile client-ssl "${profile}" cipher-group "/${PARTITION}/${TLS_CIPHER_GROUP}" ciphers none options { ${expected} } sni-default false; then
        TLS_POLICY_CHANGED=true
        log "  CORRIGIDO: '${profile}' → cipher-group ${TLS_CIPHER_GROUP} ciphers none options { ${expected} } sni-default false"
        notify_rocketchat "⚠️ *bigip-acme*: drift TLS corrigido em *${profile##*/}* (divergia em: ${TLS_DIFF})." "warning"
        return 0
    fi
    log "  ERRO: falha ao corrigir a política TLS de '${profile}'."
    return 1
}

# tls_check — modo verificação (somente leitura), chamado por "bigip-acme.sh --check".
# Lista cada profile <prefixo>_*_ssl (uma linha por profile) e aponta os fora do padrão/exceção.
# Retorno: 0 = todos conformes; 1 = há divergências; 2 = erro.
tls_check() {
    trap - ERR
    set +e

    if ! tls_policy_ready; then
        echo "ERRO: BIGIP_LEGACY_TLS_PROFILES não definida — rode via 'bigip-acme.sh --check'."
        return 2
    fi

    local out
    if ! out=$(tls_list_props); then
        echo "ERRO: falha ao listar profiles client-ssl: ${out}"
        return 2
    fi

    local total=0 bad=0 warn=0 line name kind seen=" "
    while IFS= read -r line; do
        [[ "${line}" == "ltm profile client-ssl "* ]] || continue
        name=$(awk '{print $4}' <<< "${line}")
        tls_is_managed_profile "${name}" || continue
        total=$((total + 1))
        seen+="${name##*/} "
        kind="padrão"
        tls_is_legacy_profile "${name}" && kind="exceção legado"

        tls_eval_line "${line}"
        echo "${line}"
        if [[ -n "${TLS_DIFF}" ]]; then
            bad=$((bad + 1))
            echo "    >>> FORA DO PADRÃO (${kind}) — divergem: ${TLS_DIFF}"
            echo "        esperado: cipher-group ${TLS_CIPHER_GROUP} ciphers none options { $(tls_expected_options "${name}") } sni-default false"
        else
            echo "    OK (${kind})"
        fi
        if [[ -n "${TLS_WARN}" ]]; then
            warn=$((warn + 1))
            echo "    AVISO: ${TLS_WARN}"
        fi
    done <<< "${out}"

    local p
    for p in ${BIGIP_LEGACY_TLS_PROFILES}; do
        if [[ "${seen}" != *" ${p##*/} "* ]]; then
            echo "AVISO: '${p}' está em LEGACY_TLS_PROFILES mas não existe — remova-o da lista se o legado já foi migrado."
        fi
    done

    echo ""
    echo "Resumo: ${total} profile(s) ${OBJECT_PREFIX}_*_ssl | conformes: $((total - bad)) | fora do padrão: ${bad} | avisos: ${warn}"
    [[ ${bad} -eq 0 ]] && return 0
    return 1
}

# =============================================================================
# deploy_challenge DOMAIN TOKEN_FILENAME KEY_AUTH
#   Chamado para cada domínio antes da verificação ACME.
#   Insere o token no Data Group para que a iRule responda ao challenge.
# =============================================================================
deploy_challenge() {
    local domain="${1}"
    local token_file="${2}"
    local key_auth="${3}"

    CURRENT_DOMAIN="${domain}"
    CURRENT_HOOK="deploy_challenge"

    log "deploy_challenge: domínio=${domain} token=${token_file}"

    # Adiciona ou atualiza o registro no Data Group
    # Se o Data Group já tiver o token, o modify records add é idempotente
    tmsh_cmd modify ltm data-group internal \
        "/${PARTITION}/${DATAGROUP}" \
        records add { "${token_file}" { data "${key_auth}" } } 2>&1 | \
        grep -v "^$" || true

    # Pequena pausa para garantir propagação no plano de dados
    sleep 2
    log "deploy_challenge: token '${token_file}' inserido no Data Group."
}

# =============================================================================
# clean_challenge DOMAIN TOKEN_FILENAME KEY_AUTH
#   Chamado após a verificação (sucesso ou falha).
#   Remove o token do Data Group.
# =============================================================================
clean_challenge() {
    local domain="${1}"
    local token_file="${2}"
    local key_auth="${3}"

    CURRENT_DOMAIN="${domain}"
    CURRENT_HOOK="clean_challenge"

    log "clean_challenge: removendo token '${token_file}' do Data Group..."

    tmsh_cmd modify ltm data-group internal \
        "/${PARTITION}/${DATAGROUP}" \
        records delete { "${token_file}" } 2>&1 | \
        grep -v "^$" || true

    log "clean_challenge: token removido."
}

# =============================================================================
# deploy_cert DOMAIN KEYFILE CERTFILE FULLCHAINFILE CHAINFILE TIMESTAMP [EVENTO]
#   Chamado após emissão/renovação bem-sucedida (ou por unchanged_cert, quando
#   detecta que o BIG-IP está fora de sincronia com o cert local).
#
#   Instala o certificado no BIG-IP sob um nome de objeto ÚNICO por versão
#   (sufixo = timestamp) em vez de sobrescrever o objeto fixo em uso pelo
#   profile — sobrescrever um key/cert vinculado a um profile ativo é o que
#   causava o erro "key and certificate do not match" (BIG-IP não garante que
#   o overwrite in-place seja aplicado de forma consistente nos dois objetos).
#   Depois do cutover do profile confirmado, a versão anterior é removida.
# =============================================================================
deploy_cert() {
    local domain="${1}"
    local keyfile="${2}"
    local certfile="${3}"
    local fullchainfile="${4}"
    local chainfile="${5}"
    local timestamp="${6:-$(date +%s)}"
    local event="${7:-deploy_cert}"

    CURRENT_DOMAIN="${domain}"
    CURRENT_HOOK="${event}"

    local cert_name
    cert_name="${OBJECT_PREFIX}_$(sanitize_name "${domain}")"
    local bigip_cert="/${PARTITION}/${cert_name}"
    local ssl_profile="${bigip_cert}_ssl"

    # Nomes de objeto versionados — nunca reaproveita um nome já em uso
    local key_obj="${bigip_cert}-${timestamp}.key"
    local cert_obj="${bigip_cert}-${timestamp}.crt"
    local chain_obj="${bigip_cert}-${timestamp}-chain.crt"

    log "deploy_cert: instalando certificado para '${domain}' como '${cert_name}' (versão ${timestamp})"

    # Sanidade: confirma que a chave e o certificado emitidos combinam entre
    # si ANTES de mexer no BIG-IP (isola bug do dehydrated de bug do BIG-IP)
    local mod_key mod_cert
    mod_key=$(openssl rsa -noout -modulus -in "${keyfile}" 2>/dev/null | openssl md5)
    mod_cert=$(openssl x509 -noout -modulus -in "${certfile}" 2>/dev/null | openssl md5)
    if [[ -z "${mod_key}" ]] || [[ "${mod_key}" != "${mod_cert}" ]]; then
        log "ERRO: chave e certificado de '${domain}' não combinam entre si. Abortando antes do BIG-IP."
        record_result "ERROR" "${event}" "${domain}" "key/cert do dehydrated não combinam (antes de tocar no BIG-IP)"
        NOTIFIED_ERROR=true
        notify_rocketchat "❌ *bigip-acme*: chave/certificado emitidos para *${domain}* não combinam entre si. Deploy abortado sem alterar o BIG-IP." "danger"
        return 1
    fi

    # Política TLS: sem a lista de exceções ou sem o cipher group PQC, aborta
    # ANTES de tocar no BIG-IP — nunca cria profile caindo para ciphers DEFAULT.
    local tls_err=""
    if ! tls_policy_ready; then
        tls_err="BIGIP_LEGACY_TLS_PROFILES não definida (atualize o bigip-acme.sh junto com o hook)"
    elif ! "${TMSH}" list ltm cipher group "/${PARTITION}/${TLS_CIPHER_GROUP}" &>/dev/null; then
        tls_err="cipher group /${PARTITION}/${TLS_CIPHER_GROUP} não existe no BIG-IP"
    fi
    if [[ -n "${tls_err}" ]]; then
        log "ERRO: ${tls_err}. Deploy de '${domain}' abortado sem alterar o BIG-IP."
        record_result "ERROR" "${event}" "${domain}" "${tls_err}"
        NOTIFIED_ERROR=true
        notify_rocketchat "❌ *bigip-acme*: deploy de *${domain}* abortado — ${tls_err}." "danger"
        return 1
    fi

    log "  Instalando chave privada (${key_obj})..."
    tmsh_cmd install sys crypto key "${key_obj}" from-local-file "${keyfile}"

    log "  Instalando certificado (${cert_obj})..."
    tmsh_cmd install sys crypto cert "${cert_obj}" from-local-file "${certfile}"

    local has_chain=false
    if [[ -f "${chainfile}" ]] && [[ -s "${chainfile}" ]]; then
        log "  Instalando chain (${chain_obj})..."
        tmsh_cmd install sys crypto cert "${chain_obj}" from-local-file "${chainfile}"
        has_chain=true
    fi

    # Guarda os objetos da versão anterior (se houver) para limpeza após o cutover
    local profile_dump old_cert old_key old_chain
    profile_dump=$("${TMSH}" list ltm profile client-ssl "${ssl_profile}" 2>/dev/null || true)
    # "exit" no 1º match: cert/key/chain podem aparecer tanto no bloco
    # cert-key-chain quanto como atributo legado de nível superior.
    old_cert=$(printf '%s\n' "${profile_dump}" | awk '$1=="cert"{print $2; exit}')
    old_key=$(printf '%s\n' "${profile_dump}" | awk '$1=="key"{print $2; exit}')
    old_chain=$(printf '%s\n' "${profile_dump}" | awk '$1=="chain"{print $2; exit}')

    local -a ckc=(cert "${cert_obj}" key "${key_obj}")
    ${has_chain} && ckc+=(chain "${chain_obj}")

    if [[ -n "${profile_dump}" ]]; then
        # Renovação: altera SOMENTE o cert-key-chain. options, ciphers,
        # cipher-group, defaults-from e sni-default não são enviados.
        log "  Atualizando cert-key-chain do perfil '${cert_name}_ssl' → versão ${timestamp}..."
        "${TMSH}" modify ltm profile client-ssl "${ssl_profile}" cert-key-chain replace-all-with { default { "${ckc[@]}" } }
    else
        # Criação: já nasce no padrão PQC / TLS 1.2+1.3 (ou na exceção legado)
        local new_opts
        new_opts=$(tls_expected_options "${ssl_profile}")
        log "  Criando perfil SSL client '${cert_name}_ssl' (cipher-group ${TLS_CIPHER_GROUP}, options { ${new_opts} })..."
        # shellcheck disable=SC2086  # options precisa ser expandido em palavras
        "${TMSH}" create ltm profile client-ssl "${ssl_profile}" defaults-from "${TLS_PARENT_PROFILE}" cert-key-chain add { default { "${ckc[@]}" } } cipher-group "/${PARTITION}/${TLS_CIPHER_GROUP}" ciphers none options { ${new_opts} } sni-default false
    fi

    # Idempotência: confere options/cipher-group/ciphers/sni-default e corrige
    # com modify se algo divergir (loga DRIFT). Não derruba o deploy do cert.
    local tls_ok=true
    tls_policy_apply "${ssl_profile}" fix || tls_ok=false

    # -------------------------------------------------------------------------
    # Associar perfil SSL aos VSes HTTPS (se --vs-https foi passado)
    # -------------------------------------------------------------------------
    if [[ -n "${BIGIP_HTTPS_VS:-}" ]]; then
        for vs in ${BIGIP_HTTPS_VS}; do
            attach_ssl_profile_to_vs "${vs}" "${ssl_profile}"
        done
    else
        log "  Dica: use --vs-https /Common/<vs> para associar o perfil automaticamente."
    fi

    log "  Salvando configuração (tmsh save sys config)..."
    tmsh_cmd save sys config

    # Cutover confirmado — agora é seguro remover a versão anterior (best-effort)
    if [[ -n "${old_cert}" ]] && [[ "${old_cert}" != "${cert_obj}" ]]; then
        tmsh_cmd delete sys crypto cert "${old_cert}" 2>/dev/null \
            && log "  Removida versão anterior do certificado: ${old_cert}" \
            || log "  AVISO: não foi possível remover ${old_cert} (deixado para limpeza manual)."
    fi
    if [[ -n "${old_key}" ]] && [[ "${old_key}" != "${key_obj}" ]]; then
        tmsh_cmd delete sys crypto key "${old_key}" 2>/dev/null \
            && log "  Removida versão anterior da chave: ${old_key}" \
            || log "  AVISO: não foi possível remover ${old_key} (deixado para limpeza manual)."
    fi
    if [[ -n "${old_chain}" ]] && [[ "${old_chain}" != "${chain_obj}" ]]; then
        tmsh_cmd delete sys crypto cert "${old_chain}" 2>/dev/null || true
    fi

    if ${tls_ok}; then
        record_result "OK" "${event}" "${domain}" "instalado como versão ${timestamp}"
    else
        record_result "ERROR" "${event}" "${domain}" "cert instalado (versão ${timestamp}), mas a política TLS do profile não pôde ser confirmada/corrigida"
        notify_rocketchat "❌ *bigip-acme*: cert de *${domain}* instalado, mas o profile *${ssl_profile##*/}* está fora do padrão TLS e não foi corrigido. Rode: bigip-acme.sh --check" "danger"
    fi

    log "deploy_cert: concluído para '${domain}'."
    log "  -> Cert :  ${cert_obj}"
    log "  -> Key  :  ${key_obj}"
    log "  -> Perfil: ${ssl_profile}"

    notify_rocketchat "✅ *bigip-acme*: certificado de *${domain}* renovado e implantado com sucesso (versão ${timestamp})." "good"
}

# =============================================================================
# attach_ssl_profile_to_vs VS_NAME SSL_PROFILE
#   Associa um perfil SSL client a um VS HTTPS (contexto clientside).
#   Usa "tmsh -c" para que os { } sejam interpretados pelo próprio tmsh.
# =============================================================================
attach_ssl_profile_to_vs() {
    local vs="${1}"
    local profile="${2}"
    # tmsh costuma omitir o prefixo "/Partição/" ao listar objetos que estão
    # na partição corrente — comparar pelo caminho completo dá falso negativo
    # (perfil já associado não é detectado) e o "modify ... profiles add"
    # seguinte falha com "already exists". Por isso comparamos pelo nome-base.
    local profile_basename="${profile##*/}"

    if ! "${TMSH}" list ltm virtual "${vs}" &>/dev/null 2>&1; then
        log "  AVISO: VS HTTPS '${vs}' não encontrado. Ignorando."
        return
    fi

    # Verifica se o perfil já está no VS
    if "${TMSH}" list ltm virtual "${vs}" profiles 2>/dev/null | \
        grep -qE "(^|/)${profile_basename}([[:space:]]|\{|$)"; then
        log "  Perfil '${profile}' já está no VS '${vs}'."
        return
    fi

    log "  Associando perfil '${profile}' ao VS HTTPS '${vs}'..."
    # profiles add suporta o modificador "add" (diferente de "rules")
    local out
    if out=$("${TMSH}" -c "modify ltm virtual ${vs} profiles add { ${profile} { context clientside } }" 2>&1); then
        log "  Perfil associado ao VS '${vs}'."
        SSL_PROFILE_ATTACHED=true
    elif [[ "${out}" == *"already exists"* ]]; then
        # Checagem acima não pegou (formato de saída inesperado) mas o
        # próprio BIG-IP confirma que já está associado — segue sem erro.
        log "  Perfil '${profile}' já estava no VS '${vs}'."
    else
        log "  ERRO ao associar perfil: ${out}"
        return 1
    fi
}

# =============================================================================
# unchanged_cert DOMAIN KEYFILE CERTFILE FULLCHAINFILE CHAINFILE TIMESTAMP
#   Chamado quando o dehydrated acha que o cert local ainda não precisa ser
#   renovado. Isso NÃO garante que o BIG-IP tenha o mesmo certificado — se o
#   deploy_cert de uma renovação anterior falhou depois do cert já ter sido
#   emitido/gravado localmente, o dehydrated segue achando tudo atualizado e
#   nunca mais tenta reimplantar sozinho. Por isso comparamos aqui o fingerprint
#   do cert que o profile SSL realmente está usando no BIG-IP; só reimplanta
#   se divergir de verdade — domínios já corretos não são tocados.
# =============================================================================
unchanged_cert() {
    local domain="${1}"
    local keyfile="${2}"
    local certfile="${3}"
    local fullchainfile="${4}"
    local chainfile="${5}"
    local timestamp="${6:-}"

    CURRENT_DOMAIN="${domain}"
    CURRENT_HOOK="unchanged_cert"

    log "unchanged_cert: '${domain}' ainda válido. Nenhuma ação necessária."

    local expiry
    expiry=$(openssl x509 -enddate -noout -in "${certfile}" 2>/dev/null | \
        cut -d= -f2 || echo "desconhecido")
    log "  Expira em: ${expiry}"

    local ssl_profile
    ssl_profile=$(ssl_profile_for_domain "${domain}")

    if cert_deploy_drifted "${domain}" "${certfile}" "${ssl_profile}"; then
        log "  AVISO: o certificado em uso no BIG-IP não corresponde ao cert local de '${domain}'. Reimplantando..."
        notify_rocketchat "⚠️ *bigip-acme*: *${domain}* tem certificado local válido, mas sem confirmação de deploy no BIG-IP (provável falha anterior). Reimplantando automaticamente." "warning"
        deploy_cert "${domain}" "${keyfile}" "${certfile}" "${fullchainfile}" "${chainfile}" "${timestamp:-$(date +%s)}" "redeploy_drift"
        return
    fi

    # Cert já correto no BIG-IP, mas um VS HTTPS pode ter sido adicionado ao
    # _vs_https depois do último deploy — associa o perfil onde estiver faltando.
    # Também confere a política TLS do profile (drift manual é corrigido aqui).
    SSL_PROFILE_ATTACHED=false
    if "${TMSH}" list ltm profile client-ssl "${ssl_profile}" &>/dev/null; then
        if [[ -n "${BIGIP_HTTPS_VS:-}" ]]; then
            local vs
            for vs in ${BIGIP_HTTPS_VS}; do
                attach_ssl_profile_to_vs "${vs}" "${ssl_profile}" || true
            done
        fi
        tls_policy_apply "${ssl_profile}" fix || true
        if ${SSL_PROFILE_ATTACHED} || ${TLS_POLICY_CHANGED}; then
            log "  Salvando configuração (tmsh save sys config)..."
            tmsh_cmd save sys config
        fi
    fi

    record_result "OK" "unchanged_cert" "${domain}" "válido até ${expiry}"
}

# =============================================================================
# invalid_challenge DOMAIN TOKEN RESPONSE
# =============================================================================
invalid_challenge() {
    local domain="${1}"
    local token="${2:-}"
    local response="${3:-}"

    CURRENT_DOMAIN="${domain}"
    CURRENT_HOOK="invalid_challenge"

    log "ERRO invalid_challenge: falha na validação para '${domain}'. Resposta: ${response}"
    record_result "ERROR" "invalid_challenge" "${domain}" "${response}"
    notify_rocketchat "❌ *bigip-acme*: falha na validação ACME (challenge inválido) para *${domain}*.
Resposta da CA: ${response}" "danger"
}

# =============================================================================
# request_failure STATUSCODE BODY CHAIN
# =============================================================================
request_failure() {
    local status="${1}"
    local body="${2:-}"
    local chain="${3:-}"

    CURRENT_DOMAIN="${chain:-desconhecido}"
    CURRENT_HOOK="request_failure"

    log "ERRO request_failure: status=${status} chain=${chain}"
    log "  Corpo: ${body}"
    record_result "ERROR" "request_failure" "${chain:-desconhecido}" "HTTP ${status}: ${body}"
    notify_rocketchat "❌ *bigip-acme*: falha na requisição à CA (status ${status}).
Domínio(s): ${chain}
Corpo: ${body}" "danger"
}

# =============================================================================
# startup_hook / exit_hook
# =============================================================================
startup_hook() {
    log "startup_hook: dehydrated iniciado."
}

exit_hook() {
    local exit_code="${1:-0}"
    log "exit_hook: dehydrated finalizado (exit=${exit_code})."

    if [[ -n "${exit_code}" ]] && [[ "${exit_code}" != "0" ]]; then
        notify_rocketchat "⚠️ *bigip-acme*: dehydrated finalizou com problema: ${exit_code}" "warning"
    fi
}

# =============================================================================
# DISPATCHER — dehydrated chama este script com o nome do hook como $1
# =============================================================================
main() {
    local hook="${1}"
    shift

    case "${hook}" in
        deploy_challenge)   deploy_challenge "$@" ;;
        clean_challenge)    clean_challenge "$@" ;;
        deploy_cert)        deploy_cert "$@" ;;
        unchanged_cert)     unchanged_cert "$@" ;;
        invalid_challenge)  invalid_challenge "$@" ;;
        request_failure)    request_failure "$@" ;;
        startup_hook)       startup_hook ;;
        exit_hook)          exit_hook "$@" ;;
        tls_check)          tls_check || exit $? ;;   # usado por bigip-acme.sh --check
        *)
            log "Hook desconhecido: '${hook}' (args: $*) — ignorando."
            ;;
    esac
}

main "$@"
