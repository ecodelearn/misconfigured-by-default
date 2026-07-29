# SSH em VPS/cloud: o bug de configuração que te faz achar que está protegido quando não está

Lições consolidadas de auditorias reais de SSH em servidores cloud/VPS auto-gerenciados (Contabo, Hetzner, DigitalOcean, qualquer provedor que entrega uma imagem base + cloud-init). O padrão central que se repete: **o arquivo principal do `sshd_config` pode estar correto e o servidor continuar vulnerável mesmo assim**, por causa de como o OpenSSH resolve diretivas conflitantes entre arquivos.

## A lição central: `Include` + "primeira ocorrência vence"

A maioria das imagens de VPS vem com `/etc/ssh/sshd_config` principal contendo uma linha perto do topo:

```
Include /etc/ssh/sshd_config.d/*.conf
```

E é comum que essa linha venha **antes** de diretivas de segurança configuradas manualmente mais abaixo no mesmo arquivo. O detalhe que derruba isso: o OpenSSH aplica a **primeira ocorrência** de cada diretiva encontrada durante o parsing — não a última. Ver [`man sshd_config`](https://man.openbsd.org/sshd_config): *"For each keyword, the first obtained value will be used."*

Consequência prática: se um drop-in gerado por cloud-init (tipicamente `/etc/ssh/sshd_config.d/50-cloud-init.conf`) define `PasswordAuthentication yes` e é carregado pelo `Include` *antes* de uma linha manual `PasswordAuthentication no` no arquivo principal, **o `yes` do cloud-init vence** — silenciosamente. Um administrador que edite o arquivo principal, rode `sshd -t` (que só valida sintaxe, não conflitos de precedência) e assuma que está protegido, pode estar completamente exposto sem nenhum sinal de erro.

**Como isso passa despercebido**: `grep PasswordAuthentication /etc/ssh/sshd_config` retorna `no` — o arquivo "diz a coisa certa". A única forma confiável de saber o que está *realmente* em vigor é perguntar ao próprio daemon:

```sh
sshd -T | grep -iE "passwordauthentication|permitrootlogin"
```

`sshd -T` (test mode) imprime a configuração **efetiva**, já resolvida através de toda a cadeia de `Include`, exatamente como o daemon a interpreta. Nunca confie só na leitura do arquivo principal.

## Correção: um drop-in que ordena antes do cloud-init

A correção mais robusta não é editar o arquivo do cloud-init (uma atualização do provedor pode recriá-lo) nem só reordenar linhas no arquivo principal (frágil a futuras edições) — é criar um drop-in próprio com nome que ordene **lexicograficamente antes** do arquivo do cloud-init, aproveitando a mesma regra de "primeira ocorrência vence" a seu favor:

```sh
# /etc/ssh/sshd_config.d/00-hardening.conf
PasswordAuthentication no
PermitRootLogin prohibit-password
AllowTcpForwarding no
PermitTunnel no
GatewayPorts no
```

`00-` ordena antes de `50-cloud-init.conf` no glob `*.conf`, então essas diretivas são lidas primeiro e vencem. Aplicar com cautela:

```sh
sshd -t                              # valida sintaxe antes de recarregar
systemctl reload sshd                # reload, não restart — não derruba sessões ativas
sshd -T | grep -iE "passwordauthentication|permitrootlogin"   # confirmar o efetivo pós-reload
```

**Checar sempre**: `passwd -S root` — mesmo com `PasswordAuthentication no` bem aplicado, uma conta root com senha definida (`P` no output) é risco residual via outros caminhos (console de emergência do provedor, VPN local mal configurada).

## O vetor menos óbvio: túnel SSH reverso não aparece como "porta aberta" em lugar nenhum

Um cenário fácil de esquecer numa auditoria de perímetro: se uma máquina cliente (ou qualquer processo automatizado nela) roda `ssh -R <porta>:localhost:22 root@servidor`, isso abre uma conexão de **saída** — permitida por qualquer política padrão de `allow outgoing`, e indistinguível de um login SSH normal para um firewall de aplicação (o popup mostra processo+IP+porta, não as flags `-R`/`-L`/`-D`). Resultado: o servidor remoto passa a escutar uma porta que devolve acesso ao SSH da máquina cliente. Se o servidor remoto for comprometido, quem estiver nele ganha caminho de volta para a máquina cliente **sem nunca precisar de uma regra `ALLOW IN`** — porque nada "entrou" do ponto de vista do firewall de entrada, foi tráfego dentro de uma sessão que o próprio cliente abriu.

Fechar essa classe inteira, se forwarding/túnel não é usado deliberadamente contra aquele host:

```
AllowTcpForwarding no
PermitTunnel no
GatewayPorts no
```

Isso não impede login normal, `scp` nem `git` via SSH — só recusa qualquer pedido de `-L`/`-R`/`-D` na conexão, não importa o que o cliente peça.

## Docker Swarm (ou qualquer daemon com bind direto) vs UFW: a distinção que decide se você está protegido

`ss -tulnp` numa VPS rodando Docker Swarm costuma mostrar `dockerd` escutando em `*:2377` (API de gerência do Swarm), `*:7946` (gossip, tcp+udp) e `*:4789` (VXLAN overlay, udp) — em **todas as interfaces**, não só localhost. Isso parece crítico à primeira vista (API de Swarm sem auth adicional = RCE se alcançável), mas a resposta certa depende de uma distinção que é fácil de errar:

- **Porta publicada por container via `docker run -p`** usa DNAT na chain `PREROUTING`/`nat` do netfilter, que é processada **antes** da chain `INPUT` — onde o UFW instala suas regras. Resultado: o UFW pode dizer `deny incoming` e a porta publicada continuar acessível de fora mesmo assim. Esse é o problema clássico e bem documentado ["Docker bypassa o UFW"](https://github.com/chaifeng/ufw-docker).
- **Bind direto de um processo no namespace de rede do host** (como o próprio `dockerd` fazendo bind nas portas de gerência do Swarm) passa pela chain `INPUT` normal — e aí o `deny incoming` do UFW **se aplica de verdade**.

A única forma de saber qual dos dois casos se aplica é testar alcance real de fora, não confiar em `ufw status`:

```sh
timeout 5 bash -c 'cat < /dev/null > /dev/tcp/<IP>/<porta>' && echo "ALCANÇÁVEL" || echo "bloqueado"
```

**Pegadinha pra lembrar em auditoria futura**: essa distinção (bind direto do processo vs porta publicada via `-p`/DNAT) é o que decide se o UFW protege ou não. Publicar uma porta nova de container sem checar isso é a forma mais fácil de vazar algo sem perceber, mesmo com UFW "ativo" e com a política certa configurada.

## Controle de acesso por rede (Tailscale/WireGuard `Match Address`) precisa cobrir o caminho de fallback, não só o caminho feliz

Um padrão de proteção comum: usar o bloco `Match Address` do `sshd_config` para restringir `PermitRootLogin prohibit-password` só a conexões vindas de uma rede overlay (Tailscale, WireGuard):

```
Match Address 100.64.0.0/10,fd7a:115c:a1e0::/48
    PermitRootLogin prohibit-password
```

A pegadinha: isso só define o valor **dentro** do bloco `Match`. Fora dele — ou seja, para qualquer conexão vinda da internet pública, que é exatamente o caminho que se queria bloquear — vale a diretiva global. Se essa diretiva global for `PasswordAuthentication yes` (herdada do mesmo problema de `Include`/cloud-init descrito acima), a intenção de "só entra via rede privada" nunca protegeu a porta pública. A única forma de confirmar é testar ao vivo pelo caminho que deveria estar bloqueado — autenticar direto pelo IP público, fora da rede overlay — e não assumir que a existência do bloco `Match` já implica proteção efetiva.

## Egress: fechar o SSH não fecha "a VPS comprometida conecta pra fora"

Nenhuma correção de `sshd_config` impede que outro processo qualquer na mesma VPS abra conexões de saída — o cliente SSH (ou qualquer outro binário) saindo não passa pelo daemon que foi endurecido. Fechar esse lado exige controle de egress equivalente ao que se aplicaria num desktop (allowlist de saída por processo/eBPF), mas isso é **operacionalmente mais arriscado** de aplicar às cegas numa VPS com serviço de produção rodando — um `deny outgoing` mal calibrado derruba integrações reais (webhooks, APIs externas, gateways de mensagem) sem aviso.

Duas coisas ajudam antes de qualquer bloqueio de egress:

1. **Inventário estático primeiro**: `docker inspect` das variáveis de ambiente de cada container, filtrando por URL/host (sem expor as chaves em si), dá uma lista inicial de para onde a aplicação fala de propósito. Mas isso **não é suficiente sozinho** — APIs cujo endpoint é fixo no SDK do provedor (não configurável por env) não aparecem numa varredura de env vars.
2. **Janela de observação de tráfego real** (`ss`/`conntrack` periódico) antes de qualquer allowlist — uma política `deny outgoing + allowlist` desenhada só a partir do inventário estático tende a quebrar integrações reais no primeiro uso.

## O achado que pesa mais que qualquer configuração de sshd: automação com tool-use rodando como root

O achado de maior impacto numa auditoria desse tipo geralmente não é uma diretiva de `sshd_config` — é a arquitetura por trás. **Agentes autônomos ou pipelines de automação com acesso a ferramentas (tool-use), processando conteúdo externo não confiável (crawlers, webhooks, mensagens recebidas), rodando com privilégio de root numa máquina exposta à internet**, é o pior caso possível de superfície de prompt-injection: uma única injeção bem-sucedida em qualquer agente já é comprometimento total da máquina, sem nenhum passo de escalonamento de privilégio necessário — porque já começa como root.

Isso não é uma vulnerabilidade de um produto específico, é um anti-padrão arquitetural que vale tratar como prioridade máxima sempre que aparecer numa auditoria:

- Usuário não-root dedicado por agente/processo automatizado, nunca um ambiente root compartilhado.
- Sandboxing real: container com `--cap-drop=ALL` + `--security-opt=no-new-privileges`, ou `DynamicUser=`/`ProtectSystem=strict`/`CapabilityBoundingSet=` se for uma unit systemd direta.
- Egress control por processo (não só por host) — o mesmo princípio de allowlist de saída mencionado acima, mas aplicado por UID/cgroup, não só por IP de destino.
- Credenciais/API keys segregadas por agente, não um `.env` root compartilhado entre tudo que roda na máquina.

Se você audita uma máquina e encontra essa combinação (automação com tool-use + root + exposição a conteúdo externo não confiável), trate isso como o achado crítico da auditoria, independente de mais nada na lista — o resto é defesa em profundidade em torno de um problema que já é suficiente sozinho.

## Checklist reutilizável

- [ ] `sshd -T | grep -iE "passwordauthentication|permitrootlogin"` em cada host — nunca confiar só no `grep` do arquivo principal; `Include` pode ser sobrescrito por um drop-in carregado antes (primeira ocorrência vence, não a última)
- [ ] `passwd -S root` — conta root tem senha definida? Mesmo com `PasswordAuthentication no`, isso é risco residual (console de emergência do provedor, VPN local, etc.)
- [ ] Testar alcance externo de verdade (`timeout 5 bash -c 'cat < /dev/null > /dev/tcp/IP/PORTA'` de fora) em vez de confiar só em `ufw status`/`iptables -L` — a política pode estar certa e ainda assim algo vazar por outro caminho (DNAT de container, bind direto de outro daemon)
- [ ] `sshd -T | grep -iE "allowtcpforwarding|permittunnel|gatewayports"` — se não usa forward/túnel de propósito contra aquele host, travar os três
- [ ] `docker ps --format '{{.Names}}: {{.Ports}}'` em cada host Docker — qualquer porta com `0.0.0.0:X->Y` é candidata a checar alcance externo; distinguir bind direto de processo (respeita UFW) de porta publicada via `-p`/DNAT (pode não respeitar)
- [ ] Se algum bloco `Match Address`/rede overlay restringe autenticação — testar o caminho de fallback (fora da rede restrita) explicitamente, não assumir que o bloco cobre tudo
- [ ] Qualquer agente/processo autônomo com tool-use rodando como root numa máquina exposta — tratar como prioridade máxima de mitigação, independente de mais nada na lista

## Fontes

- [`man sshd_config`](https://man.openbsd.org/sshd_config) — `Include`, regra de "primeira ocorrência vence", `PermitRootLogin` (`prohibit-password`/`without-password`), `AllowTcpForwarding`, `GatewayPorts`, `PermitTunnel`, `Match`
- [Docker Swarm — network ports used](https://docs.docker.com/engine/swarm/swarm-tutorial/#open-protocols-and-ports-between-the-hosts) — 2377/tcp (gerência), 7946/tcp+udp (gossip), 4789/udp (VXLAN overlay)
- [Docker and UFW — known bypass via DNAT](https://github.com/chaifeng/ufw-docker) — por que porta publicada de container (`-p`) pode ignorar a política do UFW mesmo com `deny incoming`, diferente de bind direto de processo no host
