# Enforcement que deixa de enforçar: detectando drift sem depender da sua memória

*[Read this in English](./README.en.md)*

As outras entradas deste repositório mostram controles que *pareciam* protegidos e
não estavam. Esta trata do que vem depois: você corrigiu tudo — e como saber, seis
meses depois, que continua corrigido?

A resposta desconfortável é que a maioria das pessoas não sabe. Descobre por
acidente, ou não descobre. O caso que originou esta entrada: duas mitigações
aplicadas e verificadas ficaram **duas semanas desfeitas** sem que nenhum
indicador mudasse de aparência.

## O padrão: o modo de falha nunca é "controle ausente"

Juntando os achados deste repositório, nenhum deles foi "o controle não está
instalado". Todos foram controle presente, ativo, e silenciosamente sem
enforcement:

| Sintoma | O que um check ingênuo mostrava |
|---|---|
| Firewall de aplicação com ação padrão "permitir" | `active (running)` |
| Daemon de enforcement em crash-loop | unit existe, hook antigo ainda listado |
| Unit mascarada sem `--now`, socket vivo no kernel | `Loaded: masked` |
| Mask aplicado só na instância de sistema, não na `--user` | `masked` (na instância errada) |
| LSM instalado mas ausente do `lsm=` do cmdline | serviço `active`, zero enforcement |
| Perfis de confinamento carregados em modo permissivo | perfil "carregado" |
| WAF em modo somente-detecção | regras carregadas e casando |

Todos passam por `is-active` e `is-enabled`. O nicho a cobrir é a distância entre
a **configuração declarada** e a **verdade do runtime/kernel** — que nem um
verificador de integridade de arquivos (classe `rkhunter`/`AIDE`) nem uma auditoria
de superfície de ataque cobrem. São três perguntas diferentes:

- *o arquivo mudou?* → integridade
- *o que está exposto?* → superfície
- *o que está aplicado ainda está aplicando?* → esta entrada

## Propriedade de desenho que decide se o monitor vale algo

**Três estados, nunca dois: OK / FALHA / INDETERMINADO — e indeterminado nunca
vira OK.**

Sem privilégio, comandos como listar programas BPF, imprimir o ruleset de
firewall ou ler perfis de confinamento em `securityfs` retornam vazio de um jeito
que *parece* sucesso. Um monitor que reporta "tudo certo" porque não conseguiu ler
nada é pior do que monitor nenhum: ele produz confiança sem base.

Consequências práticas do princípio:

- capture a saída **antes** de processar. `comando | grep -c padrão` seguido de
  teste do código de saída testa o `grep`, que devolve 1 quando a contagem é zero
  — ou seja, "nenhum hook carregado" (o caso exato que se quer detectar) vira
  "não consegui verificar";
- o resumo conta indeterminados **separadamente**, e o código de saída os
  distingue de falha;
- todo estado possível produz uma linha. Um `if`/`elif` sem `else` faz o check
  **sumir** do relatório quando a unit está num estado inesperado, e linha ausente
  é lida como "não checado" por qualquer humano.

## Achado estrutural: risco de drift acompanha *onde* a mitigação mora

Este é o resultado mais reutilizável do caso. Das ~20 verificações, as que
falharam tinham uma coisa em comum, e não era importância:

| Sobreviveram a meses de atualizações | Onde moram |
|---|---|
| units mascaradas | symlinks criados por você em `/etc/systemd/system` |
| parâmetros de kernel (`sysctl`) | arquivo próprio em `/etc/sysctl.d/` |
| regra de firewall por cgroup | unit própria criada por você |
| LSM habilitado no boot | configuração do bootloader |

| Reverteram silenciosamente | Onde moram |
|---|---|
| ação padrão do firewall de aplicação | arquivo de config **do pacote** |
| regras de template do firewall de perímetro | arquivos **do pacote** |
| arquivo de aliases de rede | diretório **do pacote** |

**Risco de drift correlaciona com onde a mitigação está gravada, não com quão
importante ela é.** Toda mitigação que vive em arquivo pertencente a um pacote
está exposta a ser desfeita por atualização ou reinstalação; toda mitigação em
arquivo criado por você está fora do alcance desse vetor.

Isso é acionável e prospectivo: liste seus arquivos de mitigação, descubra quais
pertencem a pacotes, e você tem a lista exata do que vigiar — antes de qualquer
incidente.

### O check que generaliza o vetor

Em vez de um check por regra específica, cruze a lista de arquivos que você editou
à mão com o que o gerenciador de pacotes reporta:

```bash
# Arch/pacman — adapte para dpkg --verify, rpm -V, etc.
pacman -Qii <pacote> | grep '<caminho do arquivo>'
```

Dois sinais distintos:

- arquivo reportado como **não modificado** → sua edição foi sobrescrita;
- arquivo **fora do array de backup** do pacote → não existe `.pacnew`/`.dpkg-dist`
  possível, o próximo update sobrescreve em silêncio. Vetor aberto mesmo que hoje
  o conteúdo esteja certo.

**Limitação honesta, medida na prática**: esse check pega reversão *total* e o
vetor "sem backup". Ele é **cego para reversão parcial** de um arquivo que tenha
qualquer outra divergência local — o gerenciador diz "modificado" e isso não
informa se a *sua* linha específica sobreviveu. Por isso um check de conteúdo, que
lê a linha de fato, continua necessário. Metadado de pacote é sinal barato; quem
declara a mitigação viva é a leitura do conteúdo.

### Fechando o vetor

Na maioria dos gerenciadores dá para declarar que um arquivo nunca deve ser
sobrescrito (`NoUpgrade` no `pacman.conf`, `dpkg-divert`, `%config(noreplace)`).
O efeito é o gerenciador passar a gravar a versão nova ao lado, em vez de por
cima. Combine com um check que avise quando houver uma versão nova pendente de
revisão.

## Um terceiro jeito de regredir: remediação de incidente cobrindo só o sintoma que quebrou

As duas categorias acima (arquivo de pacote vs. arquivo seu) não esgotam os
jeitos de uma mitigação sumir. Um terceiro caso, visto na prática: um baseline
documentado tinha **quatro** processos com regra de rede permanente. Um deles
tinha o caminho do binário desatualizado (o mesmo padrão do achado "regra
derivada de log histórico", acima) e quebrou uma ferramenta essencial. O
script de correção, escrito sob pressão pra devolver a ferramenta ao ar,
**reescreveu só a regra do processo que quebrou** — resolveu o sintoma,
confirmou "corrigido" e seguiu em frente.

Os outros três processos do mesmo baseline documentado **nunca foram
recriados**. Nenhum alarme disparou, porque nada estava "quebrado" no sentido
óbvio — cada um continuava funcionando, só que via aprovação manual repetida
(popup) em vez de regra permanente. O gap ficou invisível por semanas: sintoma
nenhum, só um incômodo recorrente (aprovar o mesmo popup de novo) fácil de
atribuir a "esse processo que sempre pede" em vez de reconhecer como
regressão de baseline.

**Por que isso não é coberto pelo check de `pacman -Qii`/`dpkg --verify` da
seção anterior**: aquele check detecta arquivo revertido a partir do pacote.
Este caso é diferente — o arquivo em si nunca foi recriado após ser apagado
num incidente anterior; não há "versão original" pra comparar via metadado de
pacote, porque a fonte de verdade é uma decisão/documento, não um arquivo
gerenciado por gerenciador nenhum.

**Mitigação que generaliza**: depois de qualquer script de correção de
incidente, o passo final não é "o sintoma sumiu" — é **diferenciar o estado
resultante contra o baseline documentado inteiro**, não só contra o item que
quebrou. Se o baseline diz "N processos com regra permanente", o script de
verificação lista os N nomes esperados e falha explicitamente se algum
estiver faltando, em vez de só testar que o processo corrigido agora
funciona:

```bash
# ruim: só confirma que o sintoma sumiu
comando-que-dependia-do-processo-corrigido --version

# melhor: confere o baseline inteiro, nomeando cada item esperado
for regra in item-a item-b item-c item-d; do
  test -f "/caminho/das/regras/${regra}.json" || echo "FALTANDO: $regra"
done
```

## Verificação: só um teste diferencial prova enforcement

Depois de ligar uma política restritiva, o instinto é testar que "o que deve
funcionar funciona". Isso não prova nada — funcionaria igual com a política
permissiva.

O que prova é o **par**, no mesmo instante, contra o mesmo destino:

```bash
# processo NA lista de permissão
curl -sS -o /dev/null -w "%{http_code}\n" https://exemplo-publico/    # → 200

# processo FORA da lista, mesmo host, mesma porta
python3 -c "import socket;s=socket.socket();s.settimeout(10);s.connect(('exemplo-publico',443))"
# → TimeoutError
```

O contraste é o valor do teste. Testar só o lado que deve funcionar é o mesmo erro
de amostra que faz alguém declarar "zero falso-positivo" numa janela de observação
onde não houve tráfego nenhum.

## Armadilhas encontradas ao construir o monitor

Estas custaram tempo real e nenhuma seria pega revisando código — só aparecem
confrontando o programa com o estado verdadeiro da máquina.

### `policy accept` numa chain de nftables não abre o firewall

Exigir que **toda** chain base com `hook input` esteja em `drop` produz falso
positivo imediato. Em nftables várias chains base convivem no mesmo hook e todas
são percorridas; `policy accept` numa delas significa apenas "esta chain não se
opõe", e basta uma dropar para o pacote morrer. Firewalls de aplicação que usam
backend nftables criam as próprias tabelas com chains em `accept` — é onde
injetam as regras deles, e é funcionamento normal.

Verifique a chain que de fato carrega a postura padrão (com backend
`iptables-nft`, a chain `INPUT` das tabelas `ip filter` e `ip6 filter`), e trate as
demais como informação. **Cheque as duas famílias**: um parser que para no
primeiro resultado reporta `OK` com IPv4 em `drop` mesmo que IPv6 esteja aberto.

### Regra derivada de log histórico é afirmação sobre o passado

Uma lista de permissão montada a partir de logs de semanas atrás continha o
caminho de um binário que **não existia mais** — a ferramenta havia migrado de
pacote da distribuição para instalador próprio versionado sob `$HOME`. A regra
estava sintaticamente perfeita, o daemon a carregou sem reclamar, e ela não casava
com processo nenhum. Resultado: aquele programa perdeu acesso à rede em silêncio.

Duas lições. Primeira: **valide contra o disco de hoje** antes de aplicar — um
laço que confere existência de cada caminho e aborta antes de trocar a política.
Segunda: se o binário mora em diretório versionado, um caminho fixo volta a
quebrar no próximo update; use um padrão que cubra qualquer versão, e saiba que
permitir um caminho sob `$HOME` é mais fraco do que sob `/usr/bin`, porque é
gravável pelo próprio usuário.

### Root-ownership do script sem root-ownership da unit é teatro

Agendar o monitor como timer de usuário e depois instalar o script como
`root:root` "para que nada rodando como você altere o que executa" **não protege
nada**. Quem decide o que será executado é o `ExecStart=` do unit file, e o unit
file de um timer de usuário mora em diretório gravável pelo usuário. Basta
reescrevê-lo.

O vetor só fecha com **unit e script** fora do alcance de escrita do usuário — ou
seja, unit de sistema. De quebra, rodando como root o monitor deixa de precisar de
regra `NOPASSWD` no sudoers para os checks privilegiados, que seria uma superfície
de escalação maior que o problema original.

### Consultar a instância de usuário do systemd a partir do root

`systemctl --user` executado como root fala com a instância **do próprio root**.
Apontar a variável de runtime não basta, porque o barramento autentica o peer. O
caminho suportado é `--machine=<usuário>@.host`, que não depende de `sudo` — o que
importa porque um `NoNewPrivileges=` na unit bloquearia binários setuid de
qualquer forma. E se a sessão do usuário não existir, o veredito é
**indeterminado, nunca falha**: não se afirma que uma proteção caiu quando não foi
possível nem perguntar.

### Cobertura nova não é regressão

Ao comparar contra um baseline, distinga um valor que **mudou** de um valor que
**passou a existir**. Um check antes indeterminado que agora é mensurável — ou um
check novo adicionado ao script — não é drift. Contá-lo como tal gera alarme
diário sobre mudança de instrumentação, e um monitor que grita sem motivo é um
monitor que se aprende a ignorar.

### Baseline capturado num ambiente, comparado noutro

Se o baseline é congelado à mão e a execução agendada roda com variáveis de
ambiente diferentes, checks que uma delas consegue medir e a outra não vão
divergir para sempre. Ofereça um caminho de aceitação que use **exatamente** a
mesma definição de ambiente da execução agendada.

## Disciplina de baseline: registrar decisão, nunca silenciar alarme

Todo monitor de drift precisa de um comando "aceite este estado como o novo
normal" — sem ele, o ruído acumula e a ferramenta é abandonada em duas semanas.
E é justamente esse comando que pode destruir o valor da ferramenta.

Aceite **apenas** quando as duas condições valerem juntas:

1. o monitor apontou uma diferença;
2. você sabe que aquela diferença foi intencional.

Diante de drift que você não causou, o caminho é investigar e corrigir. Ao
corrigir, o valor volta a bater com o baseline sozinho — nenhuma aceitação é
necessária. Aceitar ali congela o problema como se fosse o estado esperado, e o
monitor passa a garantir ativamente que ninguém mais vai reclamar dele.

O paralelo é a ferramenta de integridade instalada mas que nunca teve sua base de
referência inicializada: presente, ocupando espaço, sem produzir sinal.

## Sinal: como o resultado chega até você

Um relatório que só existe no log do sistema reproduz a condição original —
informação existindo em algum lugar, sem nada que a empurre para frente.

Uma solução barata, sem montar notificação: mapeie os códigos de saída para que o
agendador trate falha como falha.

```ini
# exit 0 = tudo verificado e OK        -> sucesso
# exit 1 = falha ou drift              -> unit FALHA, de propósito
# exit 2 = nada falhou, mas há INDET   -> sucesso
SuccessExitStatus=0 2
```

O `2` precisa ser sucesso porque é o resultado normal de execução sem privilégio;
tratá-lo como erro deixa a unit permanentemente vermelha e o sinal vira ruído. Já
o `1` faz a unit falhar, e ela aparece em `systemctl list-units --failed` e em
qualquer barra de status que leia units falhas.

## Checklist reutilizável

- [ ] Cada check tem três estados, e "não consegui verificar" nunca é reportado como OK?
- [ ] A saída de comando privilegiado é capturada **antes** de ser processada por `grep -c` ou similar?
- [ ] Todo caminho de `if`/`elif` produz uma linha no relatório, inclusive estados inesperados?
- [ ] Você listou quais dos seus arquivos de mitigação pertencem a pacotes?
- [ ] Esses arquivos estão protegidos contra sobrescrita, e há check para versão nova pendente?
- [ ] Há um check de **conteúdo** para cada mitigação crítica, além do metadado do gerenciador de pacotes?
- [ ] O enforcement foi verificado por teste **diferencial** (um caso que deve passar e um que deve falhar, no mesmo instante)?
- [ ] Listas de permissão foram validadas contra o disco **atual**, não só contra o log de onde saíram?
- [ ] Se o monitor é agendado, unit **e** script estão fora do alcance de escrita do usuário?
- [ ] A verificação da política de firewall cobre IPv4 **e** IPv6?
- [ ] O baseline é aceito no mesmo ambiente em que a execução agendada roda?
- [ ] Falha do monitor produz sinal visível, ou fica só no log?
- [ ] Depois de qualquer correção de incidente, o baseline documentado **inteiro** foi conferido — não só o item que quebrou?

## Fontes

- [`systemd.service` — `SuccessExitStatus=`](https://www.freedesktop.org/software/systemd/man/systemd.service.html#SuccessExitStatus=)
- [`systemd.exec` — diretivas de sandbox (`ProtectSystem`, `NoNewPrivileges`)](https://www.freedesktop.org/software/systemd/man/systemd.exec.html)
- [nftables — chains base, hooks e prioridades](https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains)
- [Arch Wiki — `pacman/Pacnew and Pacsave`](https://wiki.archlinux.org/title/Pacman/Pacnew_and_Pacsave)
