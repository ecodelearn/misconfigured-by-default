# Firewall + controle de saída por aplicação: 7 formas de estar "protegido" e não estar

Checklist derivado de uma auditoria real de um stack de firewall/controle de saída em desktop Linux — UFW (perímetro), um firewall de aplicação por popup (classe OpenSnitch) e um enforcement próprio em eBPF/LSM. A lição central se repete em todos os sete achados: **"o serviço está ativo" não é a mesma coisa que "o serviço está bloqueando alguma coisa"**. Isso vale pra qualquer combinação equivalente (ex.: `nftables` + `Portmaster`/`Little Snitch`/`OpenSnitch` + um LSM eBPF próprio).

## Achado 1 (crítico): firewall de aplicação rodando em modo "permitir tudo"

Config do daemon (`/etc/opensnitchd/default-config.json` no caso auditado) tinha:

```json
"DefaultAction": "allow",
"InterceptUnknown": false,
```

Com o diretório de regras salvas **vazio** (zero regras). Resultado: o daemon estava ativo, monitorando via eBPF, logando tudo — mas **nunca bloqueava nem perguntava nada**. Qualquer processo novo conectava livremente. Isso derrota o propósito central de um firewall de aplicação (allow-list explícita, negar por padrão o que não foi decidido).

**Por que isso passa despercebido**: o daemon aparece `active (running)` no `systemctl status`, tem log de tráfego, tem interface gráfica funcionando — todos os sinais de "está funcionando" exceto o único que importa (`DefaultAction`). Instaladores e pacotes de distro às vezes vêm com o default mais permissivo, presumindo que o usuário vai apertar para "deny" na primeira configuração — o que não acontece se ninguém verificar o arquivo de config diretamente.

**Correção**: `DefaultAction: "deny"`, `InterceptUnknown: true`, restart do daemon. Testar ao vivo (não confiar só na config escrita): abrir algo que gere conexão nova e confirmar no log que caiu em `deny`.

**Efeito colateral esperado, não bug**: com zero regras pré-existentes, os primeiros minutos de uso normal geram bastante popup de decisão — cada aplicativo que nunca teve uma conexão decidida antes vai perguntar uma vez. Regras com duração "once" (o padrão comum) não persistem — se ninguém responder o popup a tempo, a conexão cai no `DefaultAction` (deny), mas nada fica gravado permanentemente; a próxima tentativa gera novo prompt.

### Sub-achado: ferramentas de automação (CLI) precisam de regra permanente

Sem regra salva, chamadas de CLI feitas por automação (cron, agente, script sem humano pra clicar no popup) caem em `deny` a cada nova conexão. Resolvido com regras de duração permanente para os binários específicos usados por automação:

```json
{
  "action": "allow",
  "duration": "always",
  "operator": { "type": "simple", "operand": "process.path", "data": "/usr/bin/git", "sensitive": false }
}
```

Formato de regra confirmado contra a [wiki oficial de Rules do OpenSnitch](https://github.com/evilsocket/opensnitch/wiki/Rules) antes de aplicar — vale sempre confirmar contra a documentação do projeto real em vez de assumir formato por analogia com outra ferramenta.

## Achado 2: arquivo de "nomes amigáveis" de rede faltando

Um arquivo opcional que dá nome legível a faixas de IP nos prompts/logs (em vez de só mostrar o IP cru) não existia — resultado: warning no log e prompts menos legíveis. Formato confirmado contra o arquivo padrão real do projeto ([`daemon/data/network_aliases.json`](https://github.com/evilsocket/opensnitch/blob/master/daemon/data/network_aliases.json)):

```json
{ "AliasName": ["cidr1", "cidr2", ...] }
```

Recriado com os defaults do próprio projeto (LAN, MULTICAST) mais as faixas específicas do ambiente do usuário — útil especialmente depois de ligar `deny` de verdade, quando os próprios servidores/serviços legítimos passam a aparecer com frequência nos logs e vale ter nome em vez de IP cru pra reconhecer rápido o que é esperado.

## Achado 3: UFW — nada a corrigir, mas vale registrar como baseline confirmado

Regras de "porta de atacante conhecida" (NTP, SMTP, NetBIOS, SMB, NetBus, SubSeven, BackOrifice, MSSQL, RDP, VNC, IRC, Metasploit) confirmadas presentes em IPv4 e IPv6, política padrão `deny incoming / allow outgoing`, sem nenhuma regra `ALLOW IN` inesperada. Log do kernel (`journalctl -k --grep "UFW BLOCK"`) revisado: mais de mil entradas, **100% tráfego local normal** (gateway da própria rede local e vizinhos `fe80::/10` fazendo descoberta/broadcast) — zero indício de atacante externo.

**Lição de metodologia**: não basta contar quantas entradas o log de bloqueio tem — o volume por si só não diz nada sobre risco. É preciso olhar a *origem* de cada uma (rede local vs. internet) antes de decidir se algo merece investigação.

## Achado 4 (incidente real durante a correção): mapa BPF de enforcement próprio tem capacidade fixa

Ao tentar carregar uma lista de bloqueio grande — no caso, a [lista Spamhaus DROP](https://www.spamhaus.org/drop/drop.txt) (~1700 blocos CIDR, lista curada de netblocks sequestrados/usados por crime organizado) — num daemon próprio de enforcement em eBPF:

```
net_guard[...]: failed to update blocklist for <bloco>: No space left on device
```

Sempre no mesmo ponto do arquivo (por volta da entrada de número ~1026). **Pior do que "ignora o resto"**: o processo tratava isso como erro fatal e **saía**; o gerenciador de serviços reiniciava (`Restart=on-failure`), o processo tentava carregar o arquivo inteiro de novo, falhava exatamente no mesmo ponto, saía de novo — loop de crash infinito (`activating (auto-restart)` permanente, nunca chegando a `active (running)`).

**Risco real**: durante o loop, o enforcement não fica estável — não dá pra assumir que está ativo de forma confiável nesse estado, mesmo que hooks antigos pareçam sobreviver entre tentativas. Confirmado via `bpftool prog list`: um hook independente (carregado antes do parsing da blocklist) nunca caiu, mas o hook que depende da blocklist só voltou a um estado limpo (novo id de programa, novo timestamp de carregamento) depois da correção.

**Correção**: cortar a lista para ficar com margem confortável abaixo do limite observado (capacidade do mapa BPF, `max_entries`, é fixada em tempo de compilação). Confirmado estável: contador de reinícios zerado, log terminando em estado normal, hook com timestamp novo batendo com o restart bem-sucedido.

**Lição pra qualquer ferramenta própria que carregue dado externo num mapa BPF**: capacidade de mapa costuma ser fixa em tempo de compilação, e falhar ao atingir o limite pode significar **crash total do processo**, não degradação graciosa (ex.: logar e pular a entrada excedente). Antes de alimentar uma lista externa grande, teste o tamanho real que o mapa aguenta — não assuma que "mais dados" é sempre seguro só porque o formato do arquivo está correto. Ver [`scripts/update-net-guard-blocklist.sh`](../../scripts/update-net-guard-blocklist.sh) neste repo para um exemplo de script que já limita o total de entradas de propósito.

## Achado 5: UFW aceitava mDNS/SSDP de entrada por padrão do próprio template

`/etc/ufw/before.rules` (e o equivalente IPv6, `before6.rules`) tem, por padrão do **próprio UFW** — não algo que o usuário costuma adicionar — regras fixas que aceitam entrada multicast independente da política configurada:

```
-A ufw-before-input -p udp -d 224.0.0.251 --dport 5353 -j ACCEPT   # mDNS
-A ufw-before-input -p udp -d 239.255.255.250 --dport 1900 -j ACCEPT  # SSDP/UPnP
```

Se o serviço que responderia nessas portas (ex.: `avahi-daemon`) já está desabilitado, nada responde hoje — mas a porta continuava aceita no firewall, dependendo só da ausência de um listener pra não ser descoberta. Isso é frágil: qualquer coisa que reative um listener nessas portas no futuro herda a porta já aberta, sem passar por decisão explícita. Comentar as quatro linhas (IPv4 + IPv6) diretamente nos arquivos de template e recarregar o firewall torna o bloqueio explícito, não dependente de "nada estar escutando".

## Achado 6: escrever direto no arquivo de regra do daemon corre contra o próprio live-reload dele

Ferramentas dessa classe frequentemente observam o próprio diretório de regras salvas e recarregam ao detectar qualquer mudança — inclusive reescrevendo o arquivo por conta própria (apagar+recriar) como parte da normalização interna. Um script externo que só faz uma substituição atômica de arquivo (`mv`) seguida de ajuste de permissão (`chmod`) pode colidir com essa reescrita: o `chmod` roda exatamente na janela em que o daemon apagou o arquivo pra recriar, e falha com "arquivo não existe" — mesmo o `mv` anterior tendo retornado sucesso segundos antes.

**Como confirmar que é o daemon, não um bug do próprio script**: compare o número e o tipo de eventos de filesystem gerados por uma operação isolada idêntica (mesma origem, mesmo destino, sobrescrita de arquivo existente, mesmo filesystem) contra os eventos observados na operação real, usando `inotifywait` no diretório de regras:

```bash
inotifywait -m -e create,delete,modify,attrib,moved_to,moved_from \
  --format '%T %e %w%f' --timefmt '%H:%M:%S' /caminho/do/diretorio/de/regras/
```

Um `mv` simples que sobrescreve um arquivo existente no mesmo filesystem gera **`MOVED_TO` + `ATTRIB`** (2 eventos) — nunca `DELETE`/`CREATE` separados, porque é uma única chamada de sistema `rename()` atômica. Se a operação real gerar eventos a mais do tipo `DELETE`→`CREATE`→`MODIFY`→`ATTRIB` (repetidos, no mesmo instante), é sinal de que outro processo está reagindo à mudança e reescrevendo o arquivo por conta própria.

**Por que isso é traiçoeiro de diagnosticar**: o sintoma parece um bug de permissão intermitente ou corrupção aleatória de arquivo — o script falha em execuções diferentes, às vezes de forma limpa. Sem o teste de controle acima, é fácil gastar tempo revisando a lógica do próprio script (que está correta) em vez de suspeitar do daemon.

**Mitigação**: tolerar a corrida com um retry curto e limitado (repetir a operação por até 1 segundo, em passos de 100-200ms) antes de declarar falha — na prática, o daemon termina de reescrever quase instantaneamente e o conteúdo é preservado. A alternativa mais segura, quando a operação não é urgente, é parar o daemon, editar o arquivo, e religar — eliminando a corrida por completo.

## Achado 7 (incidente real, meses depois do Achado 4): o processo morria em silêncio no suspend/resume, sem crash-loop nenhum pra avisar

Meses depois de fechar o Achado 4, o mesmo daemon de enforcement em eBPF apareceu `inactive (dead)` — sem nenhuma linha de erro, sem crash-loop, `NRestarts=0`. Quem pegou foi um monitor de drift de enforcement (ver [`audits/enforcement-drift-detection/`](../enforcement-drift-detection/)) rodando periodicamente, não um alarme do próprio serviço.

O loop principal do daemon, em C, tinha esse formato:

```c
while (!exiting) {                      /* exiting só vira 1 dentro do handler de SIGINT/SIGTERM */
    err = ring_buffer__poll(rb, 100);   /* usa epoll_wait() por baixo */
    if (err == -EINTR) {
        err = 0;
        break;                          /* trata QUALQUER EINTR como pedido de saída */
    }
    ...
}
```

**A causa não é o sinal que o processo trata — é o que `epoll_wait()` faz com qualquer sinal.** `epoll_wait()` retorna `-EINTR` sempre que *alguma* entrega de sinal interrompe a chamada bloqueada, independente de existir um handler de verdade instalado para aquele sinal específico. O mecanismo interno do freezer do kernel, usado pra congelar processos em espaço de usuário durante o ciclo de suspend/resume (`Freezing user space processes` / `Restarting tasks` no log do kernel), passa por esse mesmo caminho. O código acima não distinguia "recebi o sinal que trato de verdade" de "uma chamada bloqueada foi interrompida por qualquer motivo" — tratava os dois como "hora de sair", e saía com `exit(0)`.

**Por que isso não vira crash-loop (e por que isso é pior de detectar que o Achado 4)**: `exit(0)` é sucesso do ponto de vista do gerenciador de serviços. `Restart=on-failure` só reage a saída com código diferente de zero ou morte por sinal — uma saída "limpa" não conta como falha, então o processo simplesmente fica parado, sem nenhum reinício automático, sem contador de reinícios subindo, sem nenhuma das pistas que o Achado 4 deixava (`activating (auto-restart)` permanente). O estado final — `inactive (dead)`, `NRestarts=0`, log terminando sem mensagem de erro — é indistinguível de alguém ter parado o serviço de propósito com `systemctl stop`.

**Confirmação de que é race, não morte garantida a cada suspend**: cruzando o histórico de suspend/resume do kernel com o histórico do próprio serviço, as quedas batiam no segundo exato do `Waking up from system sleep state S3` — mas nem todo ciclo de suspend derrubava o processo. Isso é esperado de uma race: o `epoll_wait()` só está de fato bloqueado (e portanto vulnerável a ser interrompido) numa fração do tempo — no resto, ou não tem chamada em voo, ou o retorno chega fora da janela de freeze. Um daemon que dorme mais tempo bloqueado no poll (timeout maior, ou tráfego mais raro fazendo o `poll` ficar parado por mais tempo) teria uma janela de exposição maior, não menor.

**Correção**: distinguir os dois casos. Só o flag setado pelo handler de sinal de verdade deve decidir se o loop termina; `EINTR` sem isso é "tenta de novo":

```c
if (err == -EINTR) {
    err = 0;
    continue;   /* deixa o while (!exiting) decidir — não sai por conta própria */
}
```

**Lição pra qualquer daemon com loop de poll/epoll manual, especialmente um de enforcement que precisa ficar de pé o tempo todo**: `EINTR` significa "uma chamada de sistema bloqueada foi interrompida por um sinal", nunca "o sinal que você espera chegou". Confundir os dois é fácil quando só se testa com `kill -TERM` na mão — o `SIGTERM` de teste sempre bate no mesmo branch que o `EINTR` "de verdade" trataria, então o bug fica invisível em qualquer teste manual e só aparece meses depois, num evento de sistema que ninguém pensou em testar (suspend/resume, mudança de fuso horário do NTP, `ptrace` de uma ferramenta de profiling, qualquer coisa que entregue sinal ao processo). Trate `EINTR` como "repete a chamada", e decida "hora de sair" só por um flag próprio que só o handler do sinal que você realmente trata pode setar. E, como rede de segurança separada — não como substituto do fix —, `Restart=on-failure` tem um ponto cego estrutural pra esse tipo de bug: se o daemon nunca deveria terminar sozinho fora de receber um sinal real de shutdown, `Restart=always` fecha esse ponto cego sem custo (reinicia até em saída "bem-sucedida" inesperada).

## Checklist reutilizável

- [ ] `ufw status verbose` — política padrão certa, sem `ALLOW IN` inesperado
- [ ] `journalctl -k --grep "UFW BLOCK"` — origem dos bloqueios é externa de verdade ou só ruído de rede local?
- [ ] `grep -n "5353\|1900" /etc/ufw/before*.rules` — mDNS/SSDP comentados se não usa discovery de rede (são aceitos por padrão do próprio template do UFW, independente da política configurada)
- [ ] Configuração do firewall de aplicação — `DefaultAction`/equivalente é "negar" (não "permitir")? Modo de interceptar desconhecidos está ligado?
- [ ] Existem regras permanentes pras ferramentas de automação que rodam sem humano pra clicar em popup?
- [ ] Arquivo de aliases/nomes de rede existe e está atualizado com as faixas conhecidas do próprio ambiente?
- [ ] `bpftool prog list | grep -A1 <nome-do-hook>` (ou equivalente pra qualquer enforcement BPF-LSM próprio) — hooks ativos, timestamp de carregamento recente/consistente com o boot ou último restart esperado, sem sinal de crash loop
- [ ] `systemctl show <unit> -p NRestarts` pra qualquer daemon de enforcement próprio — contador alto ou crescendo é sinal de crash loop mesmo que o `systemctl status` pareça "ok" num snapshot único
- [ ] Scripts que escrevem regra direto no arquivo (fora da API/GUI do daemon) foram testados contra o comportamento de live-reload dele — retry tolerante à corrida, ou daemon parado durante a edição?
- [ ] Loop de poll/epoll de qualquer daemon próprio distingue `EINTR` do sinal que ele trata de verdade (`continue`, não `break`/`exit`), ou qualquer sinal — inclusive o freezer do kernel no suspend/resume — derruba o processo em silêncio?
- [ ] Pra esse mesmo daemon, `Restart=` é `always`, não só `on-failure`? Uma saída limpa (`exit(0)`) não é falha do ponto de vista do systemd, e um bug desse tipo não gera crash-loop nem contador de reinício pra avisar.

## Fontes

- [OpenSnitch Wiki — Configurations](https://github.com/evilsocket/opensnitch/wiki/Configurations)
- [OpenSnitch Wiki — Rules](https://github.com/evilsocket/opensnitch/wiki/Rules)
- [`daemon/data/network_aliases.json` — formato oficial](https://github.com/evilsocket/opensnitch/blob/master/daemon/data/network_aliases.json)
- [Spamhaus DROP List](https://www.spamhaus.org/drop/drop.txt) / [Spamhaus DROP FAQ](https://www.spamhaus.org/faqs/do-not-route-or-peer-drop/)
- [`epoll_wait(2)` — seção sobre `EINTR`](https://man7.org/linux/man-pages/man2/epoll_wait.2.html)
- [Kernel docs — Freezing of Tasks](https://www.kernel.org/doc/html/latest/power/freezing-of-tasks.html)
- [`systemd.service` — semântica de `Restart=`](https://www.freedesktop.org/software/systemd/man/systemd.service.html#Restart=)
