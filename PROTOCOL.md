# Protocolo — Comitê, Cofres e Ancoragem L1

Especificação das regras de consenso e de custódia que **valem hoje** no Qtreexo:
- rotação do comitê BFT;
- cofres de Peg-In registrados na cadeia;
- âncoras L1 que ordenam o histórico;
- assinantes de âncora com limiar;
- recuperação das chaves de âncora pelo Bitcoin;
- segurança pós-quântica do transporte P2P.

As decisões D1–D40 (§8) são citadas no código. A estrutura do código está em [ARCHITECTURE.md](ARCHITECTURE.md), e os comandos de operação no [README](README.md) (§4.1–§4.6). O histórico das fases R0–R8, com os desenhos originais, as alternativas descartadas e os relatórios de mutação, está no git: o desenho vivia em `COMMITTEE_ROTATION.md`, removido depois da R8.

Todas as mudanças de formato descritas aqui criaram cadeias novas durante o desenvolvimento. Nada disso tem compatibilidade com bancos anteriores.

## 1. Modelo de confiança

| Papel | Chave | Autoridade | Não pode |
|---|---|---|---|
| Comitê BFT (N ≥ 4, quorum ⌊2N/3⌋+1) | ML-DSA-65 + identidade libp2p | finalizar blocos; aprovar mudanças de comitê e de cofre | trocar as chaves de âncora; desfazer uma âncora |
| Cofre de Peg-In | secp256k1 (`internal_key`, `recovery_key`) | guardar os BTC; consentir na troca normal de cofre | nada no consenso além do consentimento |
| Assinantes de âncora (m-de-n, `multi_a`) | secp256k1 quentes | ordenar o histórico: qual bloco existia primeiro em cada altura | criar blocos ou moedas |
| Quorum de recuperação (m-de-n, `multi_a`) | secp256k1 frias | trocar os assinantes de âncora e revogar âncoras recentes, por transação Bitcoin | criar blocos ou moedas; revogar além de `max_revoke_l1_blocks` |
| Release (`checkpoints.json`) | confiança no software | checkpoints e emendas das regras de ancoragem (último recurso) | — |

Invariantes:
1. Todo bloco exige o quorum do comitê da sua altura. A âncora **ordena, não valida**.
2. Toda altura tem exatamente um comitê e um conjunto de cofres, derivados só da cadeia. Nenhuma regra de consenso vem de flag local.
3. Tudo o que é assinado é escopado pelo `chain_id`: nada da testnet vale na mainnet, mesmo com a chave reutilizada.
4. As âncoras, as épocas de chaves de âncora e as recuperações se reconstroem só com a gênese e o Bitcoin, pelo nó e pelo verificador externo, com o mesmo código.

## 2. Comitê e rotação

### 2.1 Épocas e gênese

```text
CommitteeEpoch  { epoch: u32, activation_height: u64, members: Vec<CommitteeMember>, quorum_threshold }
CommitteeMember { ml_dsa_pk, p2p_peer_id }
committee_hash = H(chain_id || epoch || activation_height || members || quorum)
```

- O comitê da altura h é a época de maior `activation_height` ≤ h. A época 0 vem do `genesis.json`.
- O `genesis.json` é a fonte única: chain id, rede Bitcoin, timestamp, comitê (chave ML-DSA em hex e PeerId em base58), cofre, `rotation`, `vault_rotation` e `anchoring`.
  - `genesis_hash` é o BLAKE3 da codificação postcard canônica. Formatação e ordem das chaves do JSON não importam.
  - O banco fica preso à gênese (`meta`), e o tip da altura 0 tem o hash dela, então o bloco 1 e a cadeia inteira se comprometem com ela.
  - O `protocol_version` do identify leva um prefixo de 8 bytes da gênese: nós com outra gênese são desconectados.
- 4 ≤ N ≤ `MAX_COMMITTEE_SIZE` = 32. O tamanho do comitê multiplica o custo de cada bloco (assinatura ML-DSA-65 = 3.309 B) e o das provas de Peg-Out.
- O índice do validador é a posição da chave do keystore no comitê da altura. Fora do comitê, o nó é observador: valida mas não vota.

### 2.2 Compromisso no cabeçalho e digests

- `BlockHeader` leva `chain_id`, `committee_hash`, `committee_update_hash` e `vault_update_hash` (zero sem update), todos cobertos pelo hash do cabeçalho.
- Os digests BFT (`bft_proposal`, `bft_prevote`, `bft_precommit_nil`) incluem `chain_id` e `committee_hash`. Sem isso, um voto nil da testnet seria idêntico ao da mainnet e, somado a um voto real, forjaria uma equivocação contra um validador honesto.
- O bloco leva **exatamente** `quorum_threshold` votos, os de menor índice. Votos a mais são rejeitados (`ExcessCommitteeVotes`).

### 2.3 `CommitteeUpdate` e autorização (D1)

```text
Block.committee_update: Option<CommitteeUpdate>   // amarrado por header.committee_update_hash
CommitteeUpdate { new_epoch, activation_height, valid_until_height, members,
                  possession_proofs, approvals: Vec<(u16, MlDsaSignature)> }
```

- É um campo do bloco, não uma transação: não move valor, não precisa de UTXO nem de taxa.
- Digests escopados pelo chain id:
  - `committee-update-body`: chain, época nova, validade, membros;
  - `committee-approval`: chain, `parent_committee_hash`, corpo;
  - `committee-possession`: chain, época nova, chave ML-DSA, PeerId.
- **Aprovações:** exatamente o quorum do comitê vigente, com a chave de consenso (do keystore, nunca o token da API), índices distintos e crescentes. Ficam registradas no bloco, então qualquer nó e qualquer verificador de prova confere quem aprovou.
  - `parent_committee_hash` impede reaproveitar a aprovação numa época posterior;
  - `valid_until_height` impede incluir um update esquecido meses depois.
- A `activation_height` fica fora das aprovações: o builder a fixa na inclusão.
- O update circula pelo gossip do tópico BFT (deduplicado pelo hash) ou por `POST /committee/updates`. O `CompactBlock` o leva inline, porque nenhum peer consegue reconstruí-lo do mempool.

### 2.4 Regras de validade (D2, D3)

Checadas por todos os nós (`domain/rotation.rs`):
1. `new_epoch` = época atual + 1, e **nenhuma mudança pendente**.
2. Altura do bloco ≤ `valid_until_height`; `activation_height` = altura de inclusão + `rotation.activation_delay` (D3: padrão 64, mínimo 16, máximo 100.000).
3. 4 ≤ N' ≤ 32, chaves ML-DSA e PeerIds sem repetição. Um update que não muda nada é recusado.
4. **Piso de continuidade (D2):** os membros que permanecem (mesma chave) são ≥ quorum do comitê novo. Os membros que já assinam conseguem, sozinhos, finalizar blocos depois da ativação. Sem isso, ativar um comitê sem quorum disponível pararia a cadeia de vez. Com N' = N = 3f+1, equivale a no máximo f trocas; adicionar membros conta, porque aumenta o quorum.
5. **Limite opcional da rede:** `rotation.max_member_changes_per_update`, por cima do piso.
6. **Prova de posse** de cada membro novo (inclusive quem só muda de PeerId), com a chave ML-DSA **e** com a chave libp2p. Impede uma chave que ninguém controla e o registro do PeerId de terceiros, que ganhariam a allowlist e os candidatos do Bridge.

Uma chave comprometida segue o mesmo fluxo (troca 1 de N). Até a ativação ela é uma de N, com f < N/3. O nó do membro novo precisa estar sincronizado **antes** das aprovações.

### 2.5 Ativação, motor BFT e rede

- A troca acontece **entre alturas**: o motor recebe o comitê junto com a altura (`committee_at(h)`). `proposer_for` usa o comitê de h. Quem sai vira observador; quem entra começa a votar sem reiniciar.
- Votos e evidências são verificados contra o comitê **da altura deles**.
- **Horizonte conhecido:** um nó na altura h conhece o comitê de qualquer altura ≤ h + `activation_delay`. Mensagens BFT além disso recebem `Ignore` no gossip, não `Reject`. Sem isso, na troca de época, um nó um bloco atrás rejeitaria votos honestos e mandaria peers honestos para a graylist.
- `NodeEvent::CommitteeChanged { current, pending }` atualiza no loop P2P a verificação BFT, a allowlist dos validadores, os builder clients do Bridge e os *explicit peers*. Quem sai é desconectado. As flags manuais só acrescentam peers.

### 2.6 Armazenamento e API

- Tabela `committees` (época → `CommitteeEpoch`). A época vigente e a pendente ficam em memória: nenhuma verificação do caminho quente lê o redb.
- A época é gravada na **mesma transação ACID** do bloco que a agenda, e o rollback desse bloco a remove.
- `GET /committee` mostra o cronograma. CLI: `qtreexo committee status | propose | pop | approve | show | submit`.

### 2.7 Cadeia de épocas na prova de Peg-Out

- `PegOutBurnProof` leva a época que assinou o bloco (`committee`) e a `epoch_chain` desde uma época que o verificador já confia: a gênese por padrão, ou a pedida com `from_epoch`.
- Cada passo (`CommitteeTransition`) traz o `CommitteeUpdate`, o **cabeçalho do bloco que o incluiu** e o quorum do comitê anterior sobre esse cabeçalho.
  - O bloco de inclusão é o que torna o passo confiável. Uma proposta aprovada que expirou sem entrar num bloco não forja uma época paralela: forjar um passo exige o quorum anterior assinando um bloco conflitante.
- `verify_epoch_chain` refaz, para cada passo, as regras de inclusão a partir do cabeçalho:
  - rede e `committee_update_hash`;
  - comitê anterior já ativo e validade;
  - ativação = altura + atraso;
  - autorização completa (D1, D2, posse);
  - quorum sobre o cabeçalho.

  O comitê alcançado precisa ser o que assinou o burn, e o burn não pode ser anterior à ativação dele.
- `MAX_EPOCH_CHAIN_STEPS` = 64, conferido antes de qualquer assinatura. Um passo com N = 4 mede ~31,5 KB em postcard; quem paga deve partir de uma época recente já ancorada.
- A cadeia de épocas sozinha não protege contra chaves aposentadas: o bloco do burn precisa estar ligado a uma âncora (§4.6).

## 3. Cofres de Peg-In

O endereço do cofre afeta o consenso: cada nó confere os Peg-Ins de um bloco contra ele. Por isso o cofre é registrado na cadeia e trocado por um update determinista (D4: opção A, custódia separada do comitê).

### 3.1 Descritor e gênese

```text
VaultDescriptor { internal_key, recovery_key, timelock_blocks }   // x-only; CSV da folha de saída
script = P2TR(internal_key, <timelock> OP_CSV OP_DROP <recovery_key> OP_CHECKSIG)
vault_id = H("qtreexo/vault-descriptor" || chain_id || descritor)
```

- O endereço é **derivado**, nunca digitado. As duas chaves são pontos válidos e diferentes; `timelock_blocks` vai de 144 a 65.535.
- Gênese: no máximo um cofre (cofre vazio = rede sem Peg-In). O endereço derivado vai no arquivo e é conferido na leitura.
- `vault_rotation`, coberto pelo `genesis_hash` (D12):

| Parâmetro | Padrão | Limites | Uso |
|---|---|---|---|
| `grace_l1_blocks` | 144 | 6 a 4.032 | janela em que o cofre antigo ainda vale |
| `emergency_delay_l1_blocks` | 1.008 | ≥ `grace_l1_blocks`, ≤ 52.560 | atraso do cofre novo na emergência |

### 3.2 `VaultUpdate`

```text
VaultUpdate { kind: Normal | Emergency, new_vault, valid_until_height,
              approvals,                  // exatamente o quorum do comitê da altura (D1)
              current_vault_sig: Option,  // BIP-340 da internal_key vigente (só Normal)
              new_internal_pop, new_recovery_pop }
```

Campo próprio do bloco, amarrado por `vault_update_hash` (D10). Digests com chain id:

| Digest | Conteúdo | Assinado por |
|---|---|---|
| `vault-update-body` | `kind`, `new_vault`, validade, `vault_state_hash` atual | base dos demais |
| `vault-approval` | `committee_hash`, corpo | quorum do comitê (ML-DSA) |
| `vault-current-consent` | `vault_id` vigente, corpo | `internal_key` vigente (BIP-340) |
| `vault-possession` | `vault_id` novo, papel (`internal`/`recovery`) | cada chave nova (BIP-340) |

O `vault_state_hash` amarra o update ao estado atual: uma aprovação antiga não serve depois de outra troca.

### 3.3 Caminhos normal e de emergência (D9, D11)

| | Normal | Emergência |
|---|---|---|
| Quando | troca planejada | chave do cofre atual perdida ou comprometida |
| Quorum do comitê e posse das chaves novas | sim | sim |
| Consentimento da chave do cofre atual | **sim** | não (o campo precisa estar vazio) |
| Cofre novo vale | a partir de A + 1 | a partir de A + 1 + `emergency_delay` |
| Cofre antigo vale | até A + 1 + `grace` | até A + 1 + `grace` |

- **Normal:** o comitê sozinho não redireciona os depósitos novos para uma chave sua.
- **Emergência:** existe para a rede não ficar presa a um cofre cuja chave sumiu. O atraso longo e público (`GET /vaults`, alertas, carteiras) dá tempo de reagir a uma troca hostil. O cofre antigo fecha mesmo assim, para não cunhar L2 contra fundos que um terceiro pode levar; entre `A + grace` e `A + emergency_delay` os Peg-Ins ficam suspensos.
- **Primeiro cofre** de uma rede sem cofre: só pelo caminho normal, sem `current_vault_sig`.

### 3.4 Janelas em altura L1

`A` é o `l1_anchor_height` do cabeçalho que inclui o update (monotônico, regra de consenso). As janelas são em altura **Bitcoin**, porque é ela que decide se um depósito já existia.

- Um Peg-In é válido se o script pago é o de um cofre cujo intervalo `[início, fim)` contém a altura L1 do depósito. `MIN_L1_CONFIRMATIONS` (6) e a janela de maturação continuam valendo.
- Um depósito no cofre antigo feito até `A + grace` é cunhado quando amadurecer, mesmo depois do fim da janela. Um cofre fechado continua observado até seus últimos depósitos amadurecerem.
- **No máximo dois cofres valem ao mesmo tempo:** um update só entra se nenhum outro estiver pendente ou drenando na âncora L1 do bloco candidato.
- O cronograma (`VaultSchedule`) deriva dos blocos: o rollback do bloco de inclusão desfaz a troca (tabela `vaults`, mesma transação do bloco).

### 3.5 Regras de validade

1. `vault_update_hash` do cabeçalho igual ao hash do update (zero sem update).
2. Altura ≤ `valid_until_height`.
3. Exatamente o quorum do comitê da altura, índices distintos e crescentes, assinaturas válidas; só comitê BFT.
4. Normal com cofre vigente: `current_vault_sig` válida. Emergência: campo vazio. Rede sem cofre: só Normal, sem assinatura.
5. Provas de posse das duas chaves novas.
6. Descritor dentro dos limites e **nunca usado antes**.
7. Nenhuma troca pendente ou drenando.

### 3.6 Superfície e procedimentos

- `GET /vaults` mostra o cofre de depósito, a troca pendente e o cofre drenando. `POST /vaults/updates` envia ao Bridge, sem gossip: ele monta os blocos e é quem observa a L1.
- CLI `qtreexo vault status | deposit-address | propose | pop | sign-current | approve | show | submit`.
  - `deposit-address` recusa um endereço cuja janela feche em menos de 12 blocos L1, ou quando nenhum cofre aceita depósitos (regra de cliente, não de consenso).
- Depósito em cofre fora da janela: não é cunhado; métrica `qtreexo.l1.pegin.expired_vault` e aviso único por depósito.
- **Fora do nó, de propósito:** mover os fundos do cofre antigo para o novo e devolver depósitos tardios. É uma transação L1 de quem tem a chave antiga; o nó não guarda essa chave. Na emergência, os fundos antigos saem pela folha `recovery_key` + timelock.

## 4. Âncoras L1

### 4.1 Princípio

Depois de uma rotação, as chaves que saíram continuam válidas para as alturas em que eram comitê, e podem assinar um histórico alternativo (ataque de longo alcance). O BFT dá finalidade a quem acompanhou a rede ao vivo, não a quem chega depois.

> **Para cada altura L2 ancorada, vale o bloco da primeira âncora autorizada confirmada no Bitcoin.** Uma cadeia que a contradiz é recusada.

Uma cadeia forjada com chaves aposentadas só pode ser ancorada depois que elas saíram, ou seja, depois da âncora honesta. Basta uma âncora honesta posterior ao ponto de divergência: o hash do bloco ancorado cobre todo o histórico anterior.

### 4.2 Formato

```text
OP_RETURN v2 (80 B): MAGIC("QTRX"|"QTRZ") || chain_id_be(4) || l2_height_be(8) || l2_block_hash(32) || commitment_hash(32)
```

- O `commitment_hash` cobre o hash do bloco, a raiz Utreexo, a raiz dos Peg-Outs e, no `QTRZ`, a extensão ZK da época. O hash do bloco vai em claro para que qualquer nó, inclusive *stateless*, confira a âncora.
- **Transação de âncora:**
  - **exatamente uma entrada:** o UTXO do script da política de assinantes (§5.1), gasta pelo script path com `SIGHASH_DEFAULT`;
  - **saída 0:** o compromisso P2TR ou P2MR (BIP-360), com internal key NUMS e exatamente `ANCHOR_DUST_SATS` = 546;
  - **saída 1:** o `OP_RETURN` v2;
  - **saída 2 (opcional):** o troco, para o mesmo script.

### 4.3 Autorização e índice (D13, D14)

- Só conta uma transação que gasta uma saída cuja **output key P2TR** está no conjunto vigente na altura L1 dela (§6.3) e que traz o `OP_RETURN` v2 da rede. O índice não olha a witness: a validade do gasto é do consenso do Bitcoin.
  - Autorizar é necessário porque qualquer um publica um `OP_RETURN`: sem isso, lixo em alturas futuras travaria a rede.
  - Também resolve a busca: o Esplora não indexa `OP_RETURN`, mas devolve o histórico de um endereço.
- O poller (`refresh_anchors`) lê `/address/{addr}/txs` de **todo script já autorizado**, paginando, e conta só transações com 6 confirmações.
- **Primeira âncora:** a de menor `(altura L1, txid)` entre as autorizadas pela época de cada uma. O desempate só precisa ser determinista.
- O nó guarda as âncoras brutas com a output key que gastaram (`anchors_v2`). Elas são fatos do Bitcoin e não voltam em reorg L2. Nada de I/O na validação de bloco: o índice fica em memória.

### 4.4 Regras no nó (D16)

1. **Sync e aplicação de bloco:** um bloco numa altura ancorada precisa ter o hash da âncora. Senão é recusado (`AnchorConflict`, antes de qualquer verificação ML-DSA) e o peer vai para a graylist (gossip `Reject`; no sync unicast, blacklist e desconexão).
2. **Retrocesso do sufixo não ancorado:** quando chega o bloco ancorado e ele não estende o topo, o nó desfaz os blocos desde a última altura ancorada que bate (até `MAX_UNDO_HISTORY`) e retoma o sync. Antes, confere o quorum do bloco ancorado contra o comitê agendado: uma chave de âncora vazada sozinha não provoca retrocesso.
3. **Âncora que chega depois do bloco** (o caso normal ao vivo): se contradiz o bloco que o nó tem, ele entra em `anchor_conflict`. Isso aparece no `/health` e em `qtreexo.l1.anchor.conflicts`, e o nó serve sync só abaixo da altura em conflito. **Não reverte** um bloco finalizado: isso só acontece com chave de âncora vazada ou quebra ativa do comitê, e exige o operador.
4. **Alerta de lacuna:** a altura ancorada mais recente mais de `anchoring.max_gap_blocks` (padrão 4.096) atrás do topo gera aviso com histerese e a métrica `qtreexo.l1.anchor.gap_blocks`. É monitoramento, não consenso: a ancoragem nunca trava a produção de blocos.
5. **Nó sem Bitcoin:** sincroniza contra checkpoints (`--checkpoint h:hash`, `--checkpoints-file`), que têm precedência sobre as âncoras. Um validador de rede com `anchoring.signers` sem Esplora nem checkpoint não inicia (tenta por até `--l1-startup-timeout-secs`).

### 4.5 Quarentena de âncoras prematuras (D31)

Uma âncora honesta nunca aparece antes do bloco que ela ancora. Quem tem as chaves de âncora pode publicar hashes falsos em alturas futuras; sem a quarentena, quando a cadeia chegasse lá, todos os nós recusariam o bloco honesto e a rede pararia.

- Um nó **ao vivo** que indexa uma âncora para altura acima do próprio topo a marca como prematura (tabela `anchor_quarantine`, sobrevive a reinícios). Ela dispara o alerta `anchor_ahead_of_tip`, mas **não é aplicada** ao aceitar blocos nem ao retroceder.
- **Ao vivo** = varredura de âncoras pronta, topo com altura > 0 e timestamp a menos de `ANCHOR_LIVE_WINDOW_SECS` = 120 s. No instante em que fica ao vivo, o nó guarda a altura L1 corrente (`live_since_l1`) e só coloca em quarentena âncoras **mineradas depois** dela.
  - O timestamp sozinho não basta: quem alimenta um nó em sincronização com uma cadeia forjada escolhe os timestamps.
- Nós em sincronização aplicam todas as âncoras: a proteção de longo alcance existe para eles.
- **Por que é seguro:** a quarentena só relaxa uma recusa, nunca faz um nó aceitar bloco sem quorum do comitê vigente. Dois nós que discordem sobre ela divergem no máximo em liveness.
- **Até a recuperação com revogação (§6.3):** nós novos param na altura envenenada; os nós ao vivo, depois de passarem por ela, entram em `anchor_conflict`; e as provas cuja âncora seguinte é a envenenada ficam pendentes. Com os assinantes com limiar (§5), envenenar exige m chaves.
- **Sync durante o envenenamento:** um nó em `anchor_conflict` serve sync até a primeira altura que um checkpoint ou uma âncora **fora da quarentena** contradiz. Um conflito apoiado só em âncoras em quarentena não corta o sync.
- **Quarentena pelo operador** (`start --quarantine-anchor <txid>`, repetível): um nó que estava desligado durante o envenenamento volta sem a quarentena e para na altura envenenada. O operador copia os txids de `quarantined` no `GET /anchoring` de um nó ao vivo confiável. Eles ficam gravados como a quarentena do próprio nó, e o validador alcança a rede sem esperar a recuperação. Para uma altura só, `--checkpoint h:hash` também serve, porque checkpoints têm precedência sobre âncoras.

### 4.6 Prova de Peg-Out ancorada (D15, D18–D22)

```text
PegOutBurnProof { ..., committee, epoch_chain, anchor_link: Option<AnchorLink> }
AnchorLink { headers: Vec<BlockHeader>,   // burn+1 ..= altura ancorada; no máximo MAX_ANCHOR_LINK_HEADERS = 1024
             l1_txid, l1_block_height }   // informativos: o verificador não confia neles (D21)
```

- A ligação é por `prev_block_hash`, com alturas consecutivas e o `chain_id` da rede, sem assinaturas. Quem decide que o hash é canônico é a âncora. Lista vazia: o próprio bloco do burn é o ancorado.
- Quem monta usa a primeira altura ancorada ≥ burn; quem verifica aceita qualquer altura ≥ burn, desde que seja a âncora **vencedora** daquela altura.
- **API (D20):** `GET /l1/pegouts/{txid}/{vout}/proof`.
  - `200` com o vínculo.
  - `202` + `Retry-After: 30` enquanto não há âncora madura, ou se a primeira está a mais de 1.024 blocos.
  - `409` se o nó está em conflito numa altura ≤ alvo.
  - `?allow_unanchored=true` devolve a prova sem vínculo, para inspeção.
  - No gRPC, os mesmos casos viram `FAILED_PRECONDITION` e o campo `allow_unanchored`.
- **Verificação (D19):** `verify-peg-out-proof --genesis` em três modos.
  - **Completa** (`--esplora-url`): reconstrói no Bitcoin as épocas de chaves (§6.3) e o índice, com o mesmo código do nó. A vencedora na altura do alvo precisa ter o hash do alvo.
  - **Por checkpoint** (`--checkpoint`, `--checkpoints-file`, incluindo as emendas).
  - **Inspeção:** em rede ancorada, sai com erro sem `--allow-unanchored`.

  Em todos os modos continuam valendo a cadeia de épocas e o quorum sobre o burn.

## 5. Assinantes de âncora com limiar

Uma chave sozinha não forma uma âncora válida no Bitcoin. Para envenenar, um atacante precisa de m chaves, ou do Bridge mais m assinantes que burlem a própria política.

### 5.1 Política m-de-n (D32, D33)

```text
SignerPolicy { keys, threshold }   // texto: "m:<x-only>,<x-only>,..."
script = P2TR(NUMS, folha multi_a: <k1> OP_CHECKSIG <k2> OP_CHECKSIGADD ... <m> OP_NUMEQUAL)
witness = [sig_n … sig_1, script, control_block]   // vazio para quem não assina
```

- É o mesmo script dos dois papéis: assinantes (`anchoring.signers`) e recuperação (`anchoring.recovery`). Limites: 1 ≤ m ≤ n ≤ 5, chaves distintas, nenhuma chave nos dois papéis.
- Orientação de produção: **3 de 5** (D40, §5.5); 2 de 3 para redes menores; 1 de 1 em dev, pelo mesmo caminho de código.
- Por que `multi_a` e não MuSig2 ou FROST:
  - o MuSig2 é n-de-n;
  - o `multi_a` dá limiar real numa rodada, sem estado de nonce para guardar ou reutilizar por engano;
  - tolera assinante fora do ar sem protocolo extra.

  Custa ~70 vB por âncora.
- O nó não precisa conhecer a política: o índice trabalha com output keys. Quem a usa é o Bridge, que monta a witness, e os assinantes. O `/anchoring` mostra as políticas conhecidas (gênese e emendas) e, para as instaladas por recuperação, a output key.

### 5.2 Assinante remoto e protocolo (D34)

- `qtreexo anchor-signer` roda ao lado de um **nó completo próprio**, de outro operador, e confia só nele. O chain id e o conjunto vigente vêm desse nó.
- **Protocolo:** `POST /v1/sign-anchor` com o pacote JSON `{ version, unsigned_tx_hex, prevouts, policy, commitment, epoch_proofs_hex }`.
  - Resposta `{ key, signature }`, ou `409` com um motivo tipado (`{"reason": "height_above_tip", ...}`).
  - Limites: 32 MiB por pedido e 8 provas de época.
- **Sem estado de sessão:** a assinatura é BIP-340 com aux rand. O único estado persistido é o da regra 6 (§5.3).
- **Bridge:**
  - `--l1-anchor-signer <url>` (repetível), com um token por assinante;
  - as chaves de `--l1-anchor-sk` viram assinantes em processo com a mesma interface (dev, 1 de 1, exercícios);
  - a rodada roda numa thread de bloqueio, fora do actor, e um mutex impede duas âncoras simultâneas gastando a mesma saída.

### 5.3 Política do assinante (D35)

O assinante só assina quando todas as seis regras valem. A regra 6 é conferida antes das 3–5, para que uma recusa de frequência nunca chegue ao nó.

1. **Forma.** Exatamente a transação de âncora da §4.2 para o compromisso pedido: uma entrada do script da própria política, compromisso com o valor de poeira, `OP_RETURN` v2, troco opcional ao mesmo script. Nada mais.
2. **Taxa.** Fee ≤ `--max-fee-sats` (padrão 5.000) e feerate ≤ `--max-feerate` (padrão 50), calculada com a witness de m assinaturas e arredondada para cima.
3. **Conteúdo, no nó próprio** (`POST /anchoring/check`):
   - nó ao vivo (§4.5) e sem `anchor_conflict`;
   - chain id;
   - 0 < altura ≤ topo;
   - hash do bloco, raiz Utreexo e raiz dos Peg-Outs iguais, byte a byte, aos que o nó calcula.
4. **ZK** (`QTRZ`): §5.4.
5. **Conjunto vigente.** A output key da política está no conjunto vigente segundo o nó. O assinante não assina para um conjunto aposentado.
6. **Frequência.**
   - Nunca uma altura menor que a última assinada.
   - A mesma altura gastando a mesma saída é assinada na hora: as duas transações conflitam e só uma confirma (queda para `QTRX`, RBF).
   - A mesma altura com outra saída só depois de `--min-resign-secs` (600).
   - Altura nova no máximo a cada `--min-interval-secs` (60).

   O estado é gravado atomicamente antes de a assinatura sair.

As regras 3–5 são uma chamada só ao nó, que responde com o mesmo motivo tipado que o assinante devolve.

Um Bridge comprometido não obtém de um assinante honesto uma âncora envenenada (altura acima do topo ou hash diferente). As recusas que contradizem o nó próprio (`height_above_tip`, `block_hash_mismatch`, raízes, ZK) são alerta: Bridge comprometido ou nó próprio atrasado.

### 5.4 ZK no nó do assinante (D36)

- O pedido de um `QTRZ` leva a cadeia de provas de época que termina na altura ancorada. Para cada prova, o nó do assinante:
  - confere o cabeçalho público e o compromisso de I/O sem estado contra os próprios blocos;
  - verifica o STARK;
  - exige que o `prev_zk_state` continue a cadeia de estados ZK que ele conhece.

  A extensão final precisa ser a do compromisso.
- **Validador *stateless*:** aprende a cadeia gravando em `zk_state_roots` o `new_zk_state` de cada prova que a continua (a altura 0 é o acumulador vazio). O rollback de uma altura remove o estado dela.
  - Se falta um elo, o nó responde `zk_state_gap{known_height}`, e o Bridge reenvia a cadeia a partir dali: até 8 provas por pedido; uma lacuna maior avança a cada rodada.
- Um Bridge com m−1 assinantes comprometidos não consegue um `QTRZ` com raiz ZK falsa: o m-ésimo nó recusa (`zk_state_mismatch`).
- Um `QTRZ` que não junta m assinaturas é ancorado na mesma altura como `QTRX`.

### 5.5 Coleta no Bridge, sorteio e metadados (D40)

Com o `multi_a`, a witness de cada âncora revela quais assinantes assinaram. Isso não ajuda a envenenar, mas diz a um atacante **quando** a rede está no limite (por exemplo, 2 de 3 com um fora) para atacar a liveness.

- O Bridge pede a **todos** ao mesmo tempo e confere cada assinatura contra a chave da política (chave na política, sem duplicata, BIP-340 válida).
- Espera todos ou `--l1-anchor-signer-grace-ms` (padrão 2.000) depois da m-ésima válida, dentro de `--l1-anchor-signer-timeout-ms` (padrão 10.000).
- Sorteia m entre as válidas (Fisher-Yates parcial com `getrandom`).
  - Com todos no ar, nada vaza: nem padrão, nem latência.
  - Uma ausência só aparece estatisticamente: a chance de um assinante faltar em k âncoras seguidas por acaso é (1 − m/n)^k.
  - De quebra, toda rodada testa cada assinante.
- Sem m assinaturas, não ancora: registra `anchor_signers_below_threshold` e tenta na próxima rodada.
- Limite fundamental: enquanto as assinaturas forem atribuíveis, uma ausência longa aparece com o tempo. Só a agregação a esconderia, e ela traz de volta o estado de nonce. Por isso a orientação de produção é 3 de 5: saber de uma falha não basta para parar as âncoras.

### 5.6 Autenticação, chaves e observabilidade (D37, D38)

- O conteúdo do pedido é público, e as assinaturas se autenticam sozinhas. O token protege só contra abuso (gastar taxa), que a regra 6 já limita.
  - Bearer por assinante, comparado em tempo constante.
  - TLS nativo opcional (`--tls-cert`/`--tls-key`, rustls com `aws-lc-rs` e troca de chaves híbrida X25519MLKEM768).
  - O Bridge confere `https://` contra as raízes WebPKI; um certificado próprio precisa de um proxy TLS na frente.
- **Produção:** o Bridge não tem nenhuma chave da política. Sozinho, só consegue parar de ancorar, o que dispara o alerta de lacuna. Modo misto (o Bridge com uma das m) é permitido, mas reduz o requisito para "Bridge + m−1".
- **Bridge:** `qtreexo_l1_anchor_signatures_total{signer, result}`, `qtreexo_l1_anchor_signers_valid`, `qtreexo_l1_anchor_signers_below_threshold`. O `/health` aberto não expõe contagem nem identidade dos assinantes.
- **Assinante:** `qtreexo_signer_requests_total{result, reason}`. `/health` e `/metrics` só em loopback ou com o token.
- **Exercício:** `qtreexo anchoring signer-drill` pede uma âncora para uma altura futura e falha se algum assinante assinar ou se nenhum responder.

## 6. Recuperação das chaves de âncora

A troca dos assinantes não pode depender de um bloco L2: no cenário de vazamento a cadeia pode estar parada. E o comitê não pode ser autoridade sobre as âncoras, porque elas existem justamente para proteger contra um quorum aposentado. Por isso a troca é uma **transação Bitcoin** de um quorum frio, um mecanismo só para trocas planejadas e emergências (D23, D24).

### 6.1 Gênese

```json
"anchoring": {
  "signers":  { "keys": ["<x-only>", "<x-only>", "<x-only>"], "threshold": 2 },
  "max_gap_blocks": 4096,
  "recovery": { "keys": ["<x-only>", "<x-only>", "<x-only>"], "threshold": 2, "max_revoke_l1_blocks": 4032 }
}
```

- O quorum de recuperação é obrigatório quando há `signers`. São chaves frias, offline e em custódias separadas, que nunca ancoram.
- `max_revoke_l1_blocks`: padrão 4.032 (~4 semanas), faixa 144 a 52.560. Os endereços dos dois scripts vão no arquivo e são conferidos na leitura.

### 6.2 A transação de recuperação `QRK1` (D25)

```text
vin:         gasta uma saída do script de recuperação vigente
out 0..n-1:  P2TR de cada política nova de assinantes (1 ≤ n ≤ 3, distintas; já financia o Bridge)
out n:       P2TR do próximo script de recuperação (o mesmo, ou um novo)
out n+1:     OP_RETURN "QRK1" || chain_id_be(4) || versão(1) || n(1) || revoke_from_l1_be(4)   // 0 = sem revogação
```

- **Válida** quando:
  - tem 6 confirmações;
  - gasta o script de recuperação vigente naquele ponto da ordem L1;
  - traz exatamente um `QRK1` deste chain id, e as saídas `0..n` são P2TR;
  - se `revoke_from_l1 = X ≠ 0`: `h_R − max_revoke_l1_blocks ≤ X ≤ h_R`.

  Qualquer violação faz a transação ser ignorada inteira.
- As recuperações são processadas em ordem `(altura L1, txid)`. Cada uma gasta o UTXO vigente e devolve o troco ao próximo script, então duas sobre a mesma saída seriam gasto duplo.
- **Cerimônia:** `qtreexo anchoring recover build | show | sign | finalize`, com pacote JSON versão 2.
  - `build` confere no Esplora o script gasto.
  - `show` e `sign` mostram, offline, rede, saída gasta, políticas novas com endereço, próximo quorum, revogação, taxa e assinaturas.
  - `sign --expect-new-anchor-signers` recusa um pacote que instale outra política.
  - `finalize` monta a witness com exatamente m assinaturas.

### 6.3 Épocas de chaves e revogação (D26)

```text
S_antigo vale para âncoras com altura L1 < h_R   (com revoke_from_l1 = X, só < X)
S_novo   vale para âncoras com altura L1 > h_R
em h_R nenhuma âncora conta
```

- **Corte seco, sem janela:** uma âncora é republicável. Uma janela deixaria a chave retirada valendo justamente quando ela pode estar vazada.
- O índice é uma função determinística de (gênese, emendas, recuperações válidas, todas as âncoras de qualquer script já autorizado) mais os checkpoints (`KeyEpochs`, domínio puro, o mesmo para nó e verificador).
- **A revogação destrava a rede:** as âncoras com altura L1 ≥ X saem do índice, o `anchor_conflict` apoiado nelas é limpo e o nó emite `NodeEvent::AnchorsRevised`. O P2P tira da lista negra os peers banidos por conflito, e a cadeia volta a andar sem release.
- **Por que limitar X:** quem tivesse o quorum de recuperação **e** um quorum aposentado poderia revogar tudo desde a gênese. O limite preserva as âncoras honestas mais antigas que `h_R − max_revoke_l1_blocks`.

### 6.4 Bridge e alerta (D28)

- O Bridge ancora com uma política do conjunto vigente para a qual tem m assinantes (locais e remotos). As políticas vêm da gênese, das emendas e de `--l1-anchor-policy` (as instaladas por recuperação).
- Ele troca **assim que vê a recuperação minerada** (1 confirmação), porque `S_novo` vale para alturas L1 > `h_R`. Se ela cair num reorg, ancora de novo.
- **`anchor_ahead_of_tip`:** uma âncora autorizada e madura acima do topo de um nó ao vivo prova o uso indevido das chaves quentes. Aparece no `/health` e em `qtreexo.l1.anchor.ahead_of_tip`, e é o gatilho da cerimônia.
- `GET /anchoring` e o gRPC `GetAnchoring` mostram:
  - o conjunto vigente e as políticas;
  - o script de recuperação vigente;
  - as recuperações e as emendas aplicadas;
  - as âncoras em quarentena e o alerta.

### 6.5 Verificação externa e checkpoints da release (D29)

- O `verify-peg-out-proof --esplora-url` lê no Bitcoin a cadeia de recuperação desde a gênese, monta as épocas e o índice com o mesmo código do nó. A prova de Peg-Out não muda.
- `qtreexo checkpoints export` gera o `checkpoints.json` com duas fontes obrigatórias:
  - as âncoras lidas no Bitcoin;
  - os hashes lidos no nó (`GET /blocks/{h}`).

  Só exporta alturas com âncora autorizada madura e fora da quarentena, e recusa nó em conflito ou divergência entre as fontes. Opções: `--every`, `--at` e `--merge`.

### 6.6 Emenda de release (D27)

Último recurso, para quando o quorum de recuperação também se perdeu ou foi roubado.

```json
{
  "genesis_hash": "<hex>",
  "checkpoints": [ { "height": 4096, "block_hash": "<hex>" } ],
  "anchoring_amendments": [
    { "from_l1_height": 912345, "revoke_from_l1": 912000,
      "signers": [ { "keys": ["<x-only>"], "threshold": 1 } ],
      "recovery": { "keys": ["..."], "threshold": 2, "max_revoke_l1_blocks": 4032 },
      "reason": "recovery quorum compromised" }
  ]
}
```

- A emenda é uma recuperação sintética em Y = `from_l1_height`, com revogação a partir de X sem limite:
  - as recuperações com altura L1 em [X, Y] são nulas;
  - **todas** as épocas terminam em X, e nada conta entre X e Y;
  - em Y + 1 começa uma época com `signers`;
  - o script de recuperação e o `max_revoke_l1_blocks` passam a ser os da emenda.
- **Regras do arquivo:**
  - exige ao menos um checkpoint (os checkpoints têm precedência sobre as âncoras);
  - X ≤ Y, e Y estritamente crescente;
  - políticas validadas como na gênese;
  - rede sem ancoragem recusa emendas.

  O hash da emenda cobre as políticas, mas não o `reason`. As emendas se acumulam a cada release.
- Vive na configuração (`--checkpoints-file`), não no banco. É um hard fork que preserva o estado: nós sem a release param no alerta de lacuna ou de conflito, sem seguir nada errado.
- CLI: `qtreexo checkpoints amend`. Ele recusa arquivo sem checkpoint e avisa quando o checkpoint mais novo não cobre o trecho atacado.

## 7. Ameaças e limites

| Ameaça | Defesa |
|---|---|
| Proponente malicioso troca o comitê | update só vale com o quorum de aprovações do comitê atual (§2.3) |
| Minoria corrompida toma o comitê | piso de continuidade e atraso de ativação; tomar o comitê exige várias épocas aprovadas pela maioria honesta (§2.4) |
| Chave ML-DSA vazada | troca 1 de N; até a ativação, é uma de N com f < N/3 (§2.4) |
| Chave nova que ninguém controla, ou PeerId de terceiro | prova de posse com as duas chaves (§2.4) |
| Update que ativa um comitê sem quorum | piso de continuidade (§2.4) |
| Voto ou evidência reaproveitados de outra rede ou época | `chain_id` e `committee_hash` em todos os digests (§2.2) |
| Votos honestos rejeitados na troca de época | verificação por altura e `Ignore` além do horizonte (§2.5) |
| Proposta aprovada e não incluída forja uma época paralela | cada passo da cadeia de épocas exige o bloco de inclusão com quorum (§2.7) |
| Nós divergem sobre o comitê ou o cofre vigente | ambos derivados só da cadeia, com troca entre alturas (§2.5, §3.4) |
| Comitê comprometido redireciona depósitos | caminho normal exige a chave do cofre atual; emergência com atraso longo e público (§3.3) |
| Abuso do caminho de emergência | não alcança depósitos feitos; pode pausar Peg-Ins e receber depósitos de quem ignorar o aviso. A defesa completa seria a custódia amarrada ao comitê (§9) |
| Endereço de cofre errado | endereço derivado do descritor; posse das chaves novas (§3.1) |
| Ataque de longo alcance com chaves aposentadas | primeira âncora autorizada por altura vence, no sync e nas provas; checkpoints para nós sem Bitcoin (§4) |
| Âncoras falsas de terceiros | só contam gastos de scripts autorizados (§4.3) |
| Reorg do Bitcoin desfaz uma âncora | só contam âncoras com 6 confirmações |
| Uma chave de assinante vazada | não-evento: sozinha não satisfaz o `multi_a` (§5.1) |
| Bridge comprometido | não tem chave; os assinantes recusam âncoras envenenadas e alertam; pode parar de ancorar (lacuna) ou gastar taxa até os limites da regra 6 (§5.3) |
| Bridge + m−1 assinantes comprometidos | o m-ésimo recusa, inclusive `QTRZ` com raiz ZK falsa (§5.3, §5.4) |
| m assinantes comprometidos | quarentena mantém a rede ao vivo, `anchor_ahead_of_tip` avisa em ~1 h, recuperação com revogação destrava (§4.5, §6.3) |
| Nós próprios de m assinantes enganados | exige alimentar m nós completos com blocos com quorum válido |
| Observador lê a witness para saber quem está fora | sorteio esconde ausências curtas; 3 de 5 tira o valor da informação (§5.5) |
| Assinantes ou chaves quentes perdidos | recuperação sem revogação, que já financia a política nova (§6.2) |
| Comitê atual comprometido | não tem papel nas âncoras (§6) |
| Menos de m chaves de recuperação roubadas | inofensivo; trocar o script de recuperação com as restantes |
| Quorum de recuperação roubado ou perdido | emenda de release (§6.6) |

**Limites que permanecem:**
- **Recuperação e quorum aposentado juntos.** Quem comprometer o quorum de recuperação **e** mais de 2/3 de um comitê que saiu dentro de `max_revoke_l1_blocks` (padrão ~4 semanas) pode revogar as âncoras honestas desse trecho e ancorar um histórico forjado por cima. São dois comprometimentos independentes, e sem rotação na janela não existe quorum aposentado utilizável.
  - Nós ao vivo não seguem a troca: não revertem blocos finalizados e entram em `anchor_conflict`.
  - Os checkpoints da release têm precedência sobre as âncoras e protegem nós novos.
  - A defesa operacional é destruir as chaves de quem sai do comitê logo depois da ativação da rotação.
- **Nó eclipsado durante o sync.** Um atacante que isole um nó em sincronização pode entregar a ele uma cadeia forjada por um comitê que saiu numa rotação posterior à última âncora madura, cerca de 1 h antes. Ele mantém a ponta forjada abaixo das âncoras honestas novas, que o nó, já ao vivo, põe em quarentena como prematuras. **Não exige chaves de âncora.**
  - O nó detecta: `anchor_ahead_of_tip` assim que as âncoras honestas amadurecem, e `anchor_conflict` quando a cadeia forjada passa das alturas delas.
  - O atacante não monta prova de Peg-Out para queimas forjadas, porque não tem âncora para elas.
  - Fechar por completo exigiria que a ativação de uma rotação dependesse de uma âncora madura, o que tiraria dos nós sem Bitcoin a capacidade de validar. Fica no ROADMAP.
- **Validador desligado durante um envenenamento** volta sem a quarentena e para na altura envenenada. Mais de f assim ao mesmo tempo parariam a rede. Os nós ao vivo continuam servindo sync nesse caso, e o operador destrava com `--quarantine-anchor` (§4.5), sem esperar a recuperação.

## 8. Decisões

| # | Decisão |
|---|---|
| D1 | Autorização de mudanças: aprovações com a chave de consenso de exatamente o quorum vigente, registradas no bloco |
| D2 | Trocas por update: piso fixo (membros que permanecem ≥ quorum novo) mais o limite opcional `rotation.max_member_changes_per_update` |
| D3 | `rotation.activation_delay` na gênese: padrão 64, mínimo 16, máximo 100.000 |
| D4 | Custódia L1 separada do comitê, com cofres registrados na cadeia (opção A); custódia amarrada ao comitê fica no ROADMAP |
| D5 | Mudanças de formato criam cadeia nova (aceitável antes de produção) |
| D6 | `genesis.json` como fonte única no lugar de flags |
| D7 | `MAX_COMMITTEE_SIZE` = 32 |
| D8 | Correções independentes da rotação (`chain_id`, votos = quorum) aplicadas antes dela |
| D9 | Troca de cofre: normal = quorum + chave do cofre atual + posse; emergência = quorum + posse, com atraso |
| D10 | Compromisso próprio `vault_update_hash` no cabeçalho |
| D11 | Na emergência, o cofre antigo fecha após `grace_l1_blocks`, aceitando um intervalo sem Peg-In |
| D12 | Janelas padrão: `grace_l1_blocks` 144, `emergency_delay_l1_blocks` 1.008 |
| D13 | Âncoras autorizadas pelos scripts da gênese; a chave ordena, não valida |
| D14 | Por altura vale a primeira âncora autorizada com 6 confirmações, desempate `(altura L1, txid)`; conflito tardio alerta sem reverter |
| D15 | Prova de Peg-Out com `AnchorLink` até a primeira altura ancorada |
| D16 | Nó sem Bitcoin usa checkpoints; validador de rede ancorada sem Esplora nem checkpoint não inicia |
| D17 | Troca das chaves de âncora fora do bloco L2 (substituída pela D23–D24) |
| D18 | Alvo do `AnchorLink`: o montador usa a primeira ancorada ≥ burn; o verificador aceita qualquer vencedora ≥ burn |
| D19 | Verificação por Esplora (completa), checkpoint ou inspeção |
| D20 | Prova pendente: REST `202` + `Retry-After`, `409` em conflito, `allow_unanchored`; gRPC `FAILED_PRECONDITION` |
| D21 | O verificador reconstrói o índice no Bitcoin e não confia no `l1_txid` da prova |
| D22 | Prova ancorada exercitada na testnet (`smoke-l1.sh --anchored-pegout`) |
| D23 | Quorum de recuperação m-de-n `multi_a` na gênese, obrigatório com âncoras |
| D24 | Um só mecanismo de troca: transação de recuperação no Bitcoin; o comitê não tem papel |
| D25 | Formato `QRK1`: gasta o script vigente, políticas novas como saídas P2TR, troco ao próximo script |
| D26 | Corte seco em `h_R`; revogação a partir de X limitada por `max_revoke_l1_blocks` |
| D27 | Último recurso: emenda de release com checkpoint obrigatório |
| D28 | Bridge troca de chave na 1ª confirmação da recuperação; alerta `anchor_ahead_of_tip` |
| D29 | Verificador reconstrói as épocas no Bitcoin com o código do nó; `checkpoints export` com duas fontes |
| D30 | R7 em duas fases (recuperação e quarentena; verificador, export e emenda) |
| D31 | Quarentena de âncoras prematuras em nós ao vivo, ancorada em `live_since_l1` |
| D32 | Limiar por tapscript `multi_a` m-de-n com internal key NUMS, em vez de MuSig2 ou FROST |
| D33 | `anchoring.signers` no lugar de `anchoring.keys`; todo gasto pelo script path; políticas na recuperação e na emenda |
| D34 | Assinante remoto `anchor-signer`: REST/JSON (pacote JSON, sem PSBT), o Bridge coordena, sem estado de sessão |
| D35 | Política do assinante com o conteúdo conferido byte a byte no nó próprio (`POST /anchoring/check`) |
| D36 | O nó do assinante verifica as provas de época e mantém a cadeia de estados ZK |
| D37 | Bearer por assinante e TLS nativo opcional; mTLS descartado |
| D38 | Nenhuma chave de âncora no Bridge em produção; local só em dev e 1 de 1 |
| D39 | R8 em duas fases (script de limiar; assinantes remotos e política) |
| D40 | Coletar de todos e sortear m; `/health` aberto sem detalhe dos assinantes; 3 de 5 em produção |

## 9. Fora do escopo

Itens conscientemente deixados para depois, acompanhados no [ROADMAP](ROADMAP.MD):
- **Custódia dos cofres por limiar amarrada ao comitê** (opção B da D4): cada membro com uma chave secp256k1 e o cofre como agregado t-de-n, migrado a cada rotação. Exige geração distribuída de chaves, cerimônia de nonces e sweep automático, com criptografia clássica enquanto o Bitcoin não tem assinaturas pós-quânticas. O `VaultUpdate` é o ponto de encaixe.
- **Sync rápido por checkpoint**, trazendo a época vigente com a cadeia de `committee_hash` desde a gênese.
- **HSM/PKCS#11 nos assinantes de âncora:** a chave já fica atrás de um trait.
- **Assinatura do `checkpoints.json` da release** (hoje a confiança é a mesma do binário).
- **Poda dos votos de blocos antigos já ancorados:** o custo dos votos cresce linearmente com o quorum (~0,86 GB/dia com N = 4 a 1 bloco/s).
- **Seleção de validadores por stake ou eleição:** a entrada continua permissionada e decidida pelo próprio comitê.

## 10. Transporte P2P pós-quântico

Toda conexão P2P tem confidencialidade híbrida **X25519 + ML-KEM-768** (TLS 1.3, grupo `X25519MLKEM768`, aws-lc-rs). A ameaça coberta é *harvest-now, decrypt-later*: tráfego gravado hoje (votos BFT, sync, `BuildCandidate`, origem das transações) não pode ser decifrado depois por um computador quântico.

| Caminho | Segurança | Grupo |
|---|---|---|
| TCP | `libp2p-tls` (`/tls/1.0.0`) com `PqTlsConfig` | **exigido** |
| Circuit Relay v2 (sessão fim a fim dentro do circuito) | idem | **exigido** |
| QUIC-v1 | `libp2p-tls` dentro do `libp2p-quic` | preferido pelos dois lados |

- **T1 — Só TLS, sem Noise.** A escolha do protocolo de segurança é feita pelo `multistream-select`, que não é autenticado. Com uma alternativa clássica oferecida, um intermediário ativo apagaria a oferta TLS e gravaria uma sessão X25519. O binário não contém Noise: um par que só fala Noise recebe `na`.
- **T2 — Grupo exigido no TCP e no relay.** O `PqTlsConfig` (`src/adapters/pq_tls.rs`) envolve o `libp2p_tls::Config` e, depois do handshake e antes de qualquer byte de aplicação, derruba a sessão cujo grupo negociado não seja `X25519MLKEM768`. A verificação do certificado continua a do `libp2p-tls`.
  - **QUIC:** o `libp2p-quic` não expõe gancho para conferir o grupo. Os dois lados oferecem o híbrido primeiro e o servidor o escolhe mesmo quando o cliente o põe depois; rebaixar exigiria forjar em tempo real a assinatura Ed25519 do handshake, que cobre o transcript. Um teste fixa o híbrido em primeiro lugar nas configurações que o QUIC usa, para que uma atualização de dependência não o tire em silêncio.
- **T3 — Observabilidade.** `qtreexo_p2p_secure_handshakes_total{transport="tcp|relay", group, result="ok|rejected|failed"}` e `warn!` com o `PeerId` a cada recusa por troca clássica (nó desatualizado ou tentativa de rebaixamento).
- **T4 — `SSLKEYLOGFILE` recusado.** O `libp2p-tls` instala o `KeyLogFile` do rustls em todas as sessões, QUIC incluído. Com a variável definida, o nó não sobe a pilha P2P, porque os segredos de todas as sessões iriam para um arquivo em texto puro.
- **T5 — Grupo `X25519MLKEM768`.** É o híbrido padronizado pela IETF e implantado em escala, nível 3 do NIST, e casa com o ML-KEM-768 do envelope selado.

**Custo:** cerca de 2,3 KB a mais por handshake; TLS 1.3 com 1 RTT, contra 1,5 RTT do Noise XX.

**Limites:**
- **Autenticação clássica.** O certificado libp2p e o `PeerId` são Ed25519, e a libp2p não tem identidade ML-DSA. Um adversário quântico futuro e **ativo** poderia se passar por um par em tempo real. Ele espionaria e atrapalharia a conectividade, mas não forjaria consenso: votos BFT, atualizações do comitê e transações L2 são assinados com ML-DSA-65. As âncoras e os cofres na L1 usam Schnorr por imposição do Bitcoin, um limite que não depende do transporte. A assinatura gossipsub (Ed25519) serve ao roteamento e à pontuação de pares, não à validade das mensagens.
- O `PqSealedEnvelope` continua necessário: ele protege o conteúdo da transação **de ponta a ponta até o Bridge**, e o transporte protege cada salto.
- As APIs HTTP/gRPC terminam TLS no proxy de borda, que deve oferecer `X25519MLKEM768`.

