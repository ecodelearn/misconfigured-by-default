#!/usr/bin/env bash
# Gera um blocklist.conf pro net_guard a partir da lista Spamhaus DROP,
# preservando entradas manuais e respeitando um teto de capacidade.
#
# A LIÇÃO POR TRÁS DO TETO (ver audits/firewall-application-control/ pro
# incidente completo): o mapa BPF que carrega essa blocklist tem capacidade
# FIXA definida em tempo de compilação (`max_entries`). Passar do limite não
# é "ignora o excesso e segue" -- foi observado o processo tratando isso como
# erro FATAL e saindo, e como o systemd reinicia automaticamente
# (`Restart=on-failure`), o processo tenta carregar o arquivo inteiro de novo,
# falha no mesmo ponto, sai de novo -- crash loop infinito, enforcement nunca
# fica estável. Por isso este script corta o total de propósito, em vez de
# assumir que "mais entradas" é sempre seguro só porque o formato do arquivo
# está correto.
#
# Uso: update-net-guard-blocklist.sh [max_entries_spamhaus] > blocklist.conf
# Depois: sudo cp blocklist.conf /etc/net_guard/blocklist.conf && sudo systemctl restart net_guard
#
# Nota de implementação: todo texto explicativo abaixo vai para stderr (>&2),
# nunca para stdout -- stdout é redirecionado pro arquivo de blocklist real
# (`> blocklist.conf`), então qualquer `echo` sem redirecionamento explícito
# viraria uma linha inválida dentro do próprio arquivo de regras.

set -euo pipefail

MAX_SPAMHAUS="${1:-999}"
MANUAL_ENTRIES=(
    "1.1.1.1"
)

echo "Gerando blocklist: ${MAX_SPAMHAUS} entradas do Spamhaus DROP + ${#MANUAL_ENTRIES[@]} manual(is)." >&2
echo "Ajuste o teto testando a capacidade real do seu mapa BPF antes de aumentar --" >&2
echo "não assuma que o limite observado numa auditoria antiga ainda vale pra sua versão/config." >&2

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

curl -sL --max-time 15 https://www.spamhaus.org/drop/drop.txt -o "$tmp"

echo "# net_guard blocklist"
echo "# Uma regra por linha: IPv4 ou IPv4/prefixlen. Linhas em branco e '#' sao ignoradas."
echo "#"
echo "# --- entradas manuais ---"
for e in "${MANUAL_ENTRIES[@]}"; do
    echo "$e"
done
echo
echo "# --- Spamhaus DROP list (netblocks sequestrados/usados por crime organizado) ---"
echo "# Fonte: https://www.spamhaus.org/drop/drop.txt"
echo "# Baixado em: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "# LIMITADO a $MAX_SPAMHAUS entradas -- ver aviso no topo do arquivo sobre capacidade do mapa BPF"
grep -oE '^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?' "$tmp" | head -n "$MAX_SPAMHAUS"

echo "OK: blocklist gerada. Revise o arquivo antes de instalar; reinicie o serviço" >&2
echo "e confirme 'NRestarts=0' depois -- um contador de reinícios subindo é o" >&2
echo "sinal de que o novo total ainda estourou a capacidade do mapa." >&2
