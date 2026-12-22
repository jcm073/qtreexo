# Rotação do Comitê BFT On-Chain — Desenho

Status: **R0–R5 implementadas** (§14.4–§14.8); **R6 implementada** (R6a §15.12, R6b §15.13); **R7 implementada** (R7a §16.13, R7b §16.15); **R8a implementada** (§17.16); R8b em desenho (§17). Revisada quanto a segurança e performance (§14). Corresponde ao item "Rotação do comitê BFT on-chain" da Etapa 7 do [ROADMAP](ROADMAP.MD). As decisões em aberto estão na §13.

## 1. Estado atual

O comitê é uma lista fixa de chaves ML-DSA-65 (`CommitteeConfig { members, quorum_threshold }`, `src/domain/model.rs`). Ela é lida de `--committee-pk` na inicialização e gravada numa única chave da tabela `meta` do redb (`META_KEY_COMMITTEE`). Hoje a mesma lista é usada em:

| Onde | Uso |
|---|---|
| `StumpValidator::verify_committee_quorum` (`state.rs`) | todo bloco precisa de ≥ `quorum_threshold` votos válidos, sem repetição, sobre `header.vote_digest()` |
| `ValidatorVote { validator_index: u16, signature }` | o voto guarda o **índice** do membro (2 bytes), não a chave de 1.952 bytes |
| `BftEngine` / `bft_driver.rs` | verificação de propostas e votos; `proposer_for(committee, height, round) = (height + round) % N` |
| `--validator-index` (`main.rs`) | o validador declara o próprio índice, fixo |
| `PegOutBurnProof::verify(committee)` (`l1.rs`) | a prova carrega os votos do bloco, e quem verifica fornece o comitê |
| P2P (`p2p_network.rs`) | `bft_committee` (verificação antes do repasse), allowlist `--p2p-allow-peer` e `--block-builder-client`, estes em **PeerIds libp2p**, não em chaves ML-DSA |

Consequências:
- trocar um membro, ou a chave de um membro comprometido, exige uma cadeia nova;
- um `validator_index` só tem sentido junto com o comitê que o emitiu, então uma prova de Peg-Out antiga fica ambígua depois de uma troca.

**Custódia na L1:** os BTC de Peg-In ficam num endereço Taproot/P2MR configurado por `--l1-vault-address`, controlado por uma chave **secp256k1** gerada com `qtreexo l1-keygen`. O nó só observa os depósitos. O pagamento dos Peg-Outs na L1 é feito fora do nó por quem detém essa chave, usando a `PegOutBurnProof`. **O comitê ML-DSA da L2 e a chave do cofre L1 são independentes no código atual** (§10).

As provas ZK-STARK de época não são afetadas: as assinaturas ML-DSA ficam fora da aritmetização (ZK_STARK_GUIDE).

## 2. Objetivos e não-objetivos

**Objetivos:**
1. Trocar a chave de um membro (rotação por comprometimento ou rotina) sem cadeia nova.
2. Entrada e saída de membros, mantendo N ≥ 4 e a tolerância f < N/3 em todo momento.
3. Toda altura tem exatamente um comitê, que qualquer nó deriva só da cadeia: determinístico, e válido também para quem sincroniza do zero.
4. Provas e votos autodescritivos: um bloco diz por qual comitê foi assinado.
5. A rede (verificação BFT no gossip, allowlist e builder clients) acompanha o comitê vigente sem reconfiguração manual.

**Não-objetivos (por enquanto):**
- Seleção de validadores por stake ou eleição: a entrada continua permissionada, decidida pelo próprio comitê.
- Custódia L1 por limiar (MuSig2/FROST) amarrada ao comitê (§10, opção B).
- Mudar o protocolo BFT (Tendermint, quorum 2N/3+1).

## 3. Modelo: épocas de comitê

```text
CommitteeEpoch {
    epoch: u32,                 // 0 = gênese
    activation_height: u64,     // primeiro bloco assinado por este comitê
    members: Vec<CommitteeMember>,
    quorum_threshold: usize,    // floor(2N/3) + 1
}
CommitteeMember {
    ml_dsa_pk: MlDsaPublicKey,  // chave de consenso
    p2p_peer_id: PeerId,        // identidade libp2p (allowlist, builder clients)
}
committee_hash = H("qtreexo/committee/v1" || chain_id || epoch || activation_height || members || quorum)
```

- O comitê da altura h é a época de maior `activation_height` ≤ h.
- A época 0 vem da configuração de gênese (hoje `--committee-pk`; depois, um arquivo de gênese que também traga os PeerIds).
- `CommitteeMember` passa a incluir o `PeerId` para que a camada de rede derive a allowlist e os builder clients da cadeia (§9). Esse é o único dado novo por membro.
- **Tamanho máximo:** `MAX_COMMITTEE_SIZE = 32`, não `u16::MAX`. O tamanho do comitê multiplica o custo de cada bloco (§14.3) e o tamanho das provas de Peg-Out.
- O `chain_id` entra no `committee_hash` e em todos os digests deste documento (aprovação, prova de posse), para que nada assinado na testnet valha na mainnet quando um operador reutiliza a mesma chave.

## 4. Compromisso no cabeçalho

Acrescentar ao `BlockHeader`:

```text
chain_id: u32             // hoje o cabeçalho não tem chain id (§14.1)
committee_hash: Hash256   // hash da época que assina ESTE bloco
```

Isso dá três garantias:
- o `vote_digest` de cada voto passa a cobrir o comitê, então um voto não pode ser reaproveitado com outro comitê;
- uma `PegOutBurnProof` mostra qual comitê a assinou: quem verifica confere `H(comitê fornecido) == header.committee_hash`;
- as âncoras L1 (`QTRX`/`QTRZ`) gravam o hash do bloco e, por transitividade, o comitê.

A mudança altera o formato do cabeçalho e o hash dos blocos, então **exige uma cadeia nova**, o que é aceitável antes de produção (decisão D5).

## 5. A mudança de comitê (`CommitteeUpdate`)

### 5.1 Onde fica

**Proposta (recomendada): um campo do bloco**, fora das transações de valor:

```text
Block { header, transactions, committee_votes, committee_update: Option<CommitteeUpdate> }
BlockHeader { …, committee_update_hash: Hash256 }   // zero se ausente
CommitteeUpdate {
    new_epoch: u32,
    activation_height: u64,
    members: Vec<CommitteeMember>,
    possession_proofs: Vec<MlDsaSignature>,  // 1 por membro NOVO (§5.3)
}
```

```text
CommitteeUpdate { …, valid_until_height: u64, approvals: Vec<(u16, MlDsaSignature)> }   // §5.2
```

Motivo: uma mudança de comitê não move valor e não precisa de UTXO nem de taxa.

Alternativa descartada: um novo tipo de transação. Exigiria um campo `kind` no `TxBody`, que mudaria a serialização e as regras de toda transação, além de um caminho especial na mempool só para um evento raro.

### 5.2 Autorização: aprovações assinadas e registradas no bloco

Cada operador do comitê **atual** aprova o update assinando com a sua chave de consenso ML-DSA (a do keystore, com senha):

```text
approval_digest = H("qtreexo/committee/approve/v1" || chain_id || parent_committee_hash
                    || H(new_epoch || members) || valid_until_height)
```

As aprovações circulam pelo gossip num tópico próprio, ou são trocadas por fora. Um proponente só inclui o update quando já tem `quorum_threshold` aprovações distintas e válidas do comitê atual, e elas vão no bloco. A validade passa a ser **determinista**: qualquer nó, inclusive quem verifica uma prova de Peg-Out (§8), confere as assinaturas.

Por que não usar só os votos do bloco como autorização (a primeira versão deste desenho):
- **Liveness:** um proponente que inclui um update ainda não aprovado pela maioria derruba a rodada (os outros votam nil). Com aprovações explícitas, um update sem quorum de aprovações é inválido e nunca chega a ser votado.
- **Auditoria:** o registro diz quem aprovou. O voto num bloco só diz que o validador aceitou o bloco, não que conferiu o update.
- **Credencial certa:** aprovar exige a chave de consenso, não o token da API REST. Uma "aprovação local" gravada via API tornaria o token uma credencial de consenso.

Proteções no digest:
- `parent_committee_hash` impede reaproveitar uma aprovação numa época posterior;
- `valid_until_height` impede que um update aprovado e esquecido seja incluído meses depois;
- `chain_id` impede reaproveitar entre redes.

Fluxo operacional:
1. Um operador gera o update (`qtreexo committee propose …`).
2. O operador do membro novo sobe e sincroniza o nó **antes** de as aprovações começarem (§5.3, liveness).
3. Cada operador confere e assina (`qtreexo committee approve`).
4. O proponente seguinte com quorum de aprovações inclui o update.

### 5.3 Regras de validade (deterministas, checadas por todos os nós)

- `new_epoch = época atual + 1`, e **no máximo uma mudança pendente** (nenhuma época com `activation_height` > altura atual).
- `activation_height = altura do bloco + ACTIVATION_DELAY` (proposta: 64 blocos; decisão D3).
- 4 ≤ N' ≤ `MAX_COMMITTEE_SIZE`; chaves ML-DSA e PeerIds sem repetição.
- **Aprovações:** pelo menos `quorum_threshold` (do comitê atual) assinaturas válidas e distintas sobre o `approval_digest`, e altura do bloco ≤ `valid_until_height`.
- **Continuidade com liveness:** os membros que permanecem (presentes no comitê atual e no novo, com a mesma chave) precisam ser **≥ quorum do comitê novo**. Assim os membros que já estão assinando conseguem, sozinhos, finalizar blocos depois da ativação, mesmo que os membros novos não apareçam. Sem essa regra, ativar um comitê que não alcança quorum **para a cadeia de vez**: nenhum comitê consegue assinar o bloco que corrigiria o problema, e a saída seria uma cadeia nova. Com N = 3f+1 e N' = N, isso equivale a no máximo f trocas; adicionar membros conta, porque aumenta o quorum (4 → 5 membros faz o quorum ir de 3 para 4).
- **Prova de posse:** cada membro **novo** assina `H("qtreexo/committee/pop/v1" || chain_id || committee_hash_novo || p2p_peer_id)` com a chave ML-DSA **e** com a chave libp2p do `PeerId`. Isso impede incluir uma chave que ninguém controla (erro de digitação) e impede registrar o `PeerId` de outra pessoa, que ganharia acesso à allowlist e ao serviço de candidatos.

### 5.4 Troca de chave de emergência

Uma chave **comprometida** segue esse mesmo fluxo (troca 1 de N). Enquanto a troca não ativa, a chave vazada sozinha não decide nada (é uma de N, f < N/3). Com ela, o atacante consegue assinar uma aprovação, que conta como uma só, e votos contraditórios, que a tolerância f absorve. O atraso de ativação (D3) é o tempo de exposição. Como o nó novo já precisa estar sincronizado antes das aprovações (§5.2), o atraso não precisa cobrir o tempo de subir nós.

## 6. Ativação e o motor BFT

- No bloco `activation_height`, todos os nós passam a validar com a nova época. A troca acontece **entre alturas**, nunca no meio de uma rodada: o `BftEngine` recebe o comitê junto com a altura (`committee_at(h)`).
- `proposer_for` passa a usar o comitê de h; a rotação de proponentes recomeça na nova composição.
- **Índice do validador dinâmico:** `--validator-index` sai. O nó descobre o próprio índice procurando a chave pública do keystore no comitê de h:
  - se não encontra, atua como observador (valida, mas não vota);
  - um validador que entrou passa a votar sozinho na altura de ativação;
  - um que saiu para de votar sozinho.
- Votos e evidências de equivocação de uma altura são verificados contra o comitê **daquela altura**. Uma evidência da época anterior continua verificável porque carrega a altura.
- **Horizonte de comitê conhecido:** como todo update ativa no mínimo `ACTIVATION_DELAY` blocos depois de incluído, um nó na altura h conhece com certeza o comitê de qualquer altura ≤ h + `ACTIVATION_DELAY`. Mensagens BFT de alturas além disso não podem ser julgadas e são **ignoradas, não rejeitadas** (§9).

## 7. Armazenamento e sincronização

- A chave única `META_KEY_COMMITTEE` vira a tabela redb `committees` (`epoch → CommitteeEpoch`), com índice por `activation_height`.
- **Cache em memória:** a época vigente e a pendente ficam em memória no `NodeActor`, no motor BFT e no loop P2P. Nenhuma verificação de voto ou bloco no caminho quente lê o redb; a tabela só é consultada para alturas antigas (provas, API).
- Gravar uma época faz parte da **mesma transação ACID do bloco** que a contém. O `UndoData` do bloco registra a época criada, para o rollback numa reorganização. Com finalidade BFT imediata isso é raro, mas o caminho de reorg existe e precisa ficar consistente.
- **Nó novo:** começa com a época 0 da gênese e aplica as mudanças à medida que valida os blocos. Não precisa confiar em ninguém para saber o comitê atual, **desde que** confira a cadeia contra as âncoras L1 ou um checkpoint confiável (§14.2). Sem isso, chaves aposentadas poderiam forjar um histórico alternativo.
- **Sync rápido (futuro):** um checkpoint pode trazer a época vigente, junto com a cadeia de `committee_hash` desde a gênese, cada passo assinado pelo comitê anterior.
- Uma nova API `GET /committee` (e `/committee/{height}`), com o equivalente gRPC, mostra a época vigente, a pendente e o histórico.

## 8. Provas de Peg-Out

- `PegOutBurnProof` passa a carregar a `CommitteeEpoch` que assinou o bloco, cerca de N × 2 KB, o que mantém a prova autossuficiente.
- `verify()` confere:
  1. `H(epoch) == block_header.committee_hash`;
  2. o quorum dos votos contra essa época.
- Para quem paga na L1 confiar que aquela época é legítima, a prova leva a **cadeia de épocas** (`epoch_chain`) desde uma época que quem verifica já conhece: a gênese por padrão, ou a época pedida com `from_epoch`. ✅ R4.
- Cada passo (`CommitteeTransition`) leva:
  1. o `CommitteeUpdate` completo;
  2. o **cabeçalho do bloco que o incluiu**;
  3. os votos do quorum do comitê anterior sobre esse cabeçalho.
- O bloco de inclusão é o que torna o passo confiável. As aprovações só mostram que o comitê anterior concordou com o update, não que a cadeia o adotou. Uma proposta A pode ser aprovada, expirar sem entrar num bloco, e a proposta B da mesma época ser incluída. Sem o bloco, A geraria uma época paralela verificável. Com o bloco, forjar um passo exige que o quorum do comitê anterior assine um bloco conflitante, o que já está fora do modelo (mais de f bizantinos).
- `verify(trusted, rotation_params, chain_id, peer_verifier)` refaz, para cada passo, as regras de inclusão a partir do cabeçalho:
  - o cabeçalho é da rede e compromete exatamente aquele update (`committee_update_hash`);
  - foi incluído depois da ativação do comitê anterior (nenhuma mudança pendente) e dentro do `valid_until_height`;
  - `activation_height = altura de inclusão + activation_delay`;
  - autorização completa do update (D1, D2, provas de posse);
  - quorum de votos do comitê anterior sobre o cabeçalho.

  No fim, o comitê alcançado precisa ser o que assinou o bloco do burn, e o burn não pode ser anterior à ativação desse comitê. Os parâmetros de rotação vêm da gênese de quem verifica.
- **Limite:** `MAX_EPOCH_CHAIN_STEPS = 64` passos por prova, conferidos antes de qualquer assinatura. Quem precisar de mais parte de uma época mais recente.
- **Tamanho medido de um passo** (N = 4, uma troca): 31,5 KB em postcard (gRPC `proof_bytes`) e cerca de 64 KB em JSON (REST). Com N = 32, mais de 200 KB por passo. Quem paga deve fixar uma época recente já ancorada, em vez de partir sempre da gênese.
- **Formato:** o campo novo quebra a compatibilidade binária (postcard) da `PegOutBurnProof`, o que é aceitável antes da produção. Em JSON, provas sem o campo decodificam com a cadeia vazia.
- **O bloco da prova precisa estar ancorado** (`QTRX`/`QTRZ`), ou ser ancestral de um bloco ancorado, e quem paga confere a âncora no Bitcoin. Só a cadeia de épocas não basta contra chaves aposentadas (§14.2).

## 9. Camada de rede

Hoje a rede recebe listas fixas na inicialização (`bft_committee`, `allowed_peers`, `block_builder_clients`). Proposta:
- o `NodeActor` emite `NodeEvent::CommitteeChanged { current, pending }` quando um update é incluído, na ativação e na partida;
- a verificação BFT antes do repasse usa o comitê **da altura da mensagem** (`committee_at(msg.height)`), com a época pendente já carregada. Mensagens além do horizonte conhecido (§6) recebem `Ignore`. **Sem isso, na troca de época um nó um bloco atrás rejeitaria votos honestos da altura de ativação e penalizaria peers honestos (P4) até a graylist;**
- o loop P2P atualiza em tempo real:
  - o comitê usado na verificação BFT antes do repasse;
  - a allowlist dos validadores: PeerIds do comitê mais os configurados à mão, como o do Bridge;
  - os builder clients do Bridge;
  - os *explicit peers* do gossipsub;
- membros que saíram perdem o acesso, com desconexão, na ativação seguinte;
- as flags manuais continuam valendo como **acréscimo**, para peers fora do comitê como o Bridge.

Com isso o `PeerId` entra no `CommitteeMember` (§3): sem ele, a allowlist dos validadores, que é por identidade libp2p, não teria como acompanhar o comitê.

## 10. Custódia L1 (o cofre de Peg-In)

Como está hoje: o cofre vem da gênese (`vaults[0].address`, no máximo um), a chave secp256k1 fica fora do nó e os pagamentos de Peg-Out são feitos fora do nó. Trocar o comitê da L2 não move nada na L1.

**O endereço do cofre afeta o consenso:** cada nó confere os Peg-Ins de um bloco contra o cofre (`verify_block_pegin_outputs` → `verify_pegin_output` → `fetch_and_inspect_pegin`, que exige `scriptpubkey == vault_script`). Qualquer troca de cofre precisa, portanto, ser **on-chain**, determinista e igual para todos os nós.

Decisão D4: **opção A** (custódia separada, cofres registrados na cadeia) agora; **opção B** (custódia por limiar amarrada ao comitê, FROST/MuSig2) fica como item futuro (§10.9).

### 10.1 O que a R5 entrega e o que fica fora

Entrega:
- cofres descritos na cadeia (gênese + `VaultUpdate`), com o endereço **derivado** e não digitado;
- a validade de cada Peg-In decidida pelo cronograma de cofres na altura L1 do depósito;
- dois caminhos de aprovação, normal e de emergência;
- superfície de operação: API, CLI, métrica e alerta.

Fica fora, de propósito:
- **migração de fundos pelo nó.** Mover os UTXOs do cofre antigo para o novo é uma transação L1 assinada por quem tem a chave antiga. O nó não guarda essa chave e não deve guardar. O procedimento é documentado, e o nó só informa o que existe no cofre antigo (§10.7);
- **veto pela chave do cofre atual.** Foi descartado: o mesmo quorum que aprova a troca poderia censurar a transação de veto, então ele não protege contra o comitê e ainda adiciona um caminho de travamento.

### 10.2 Descritor de cofre

```text
VaultDescriptor {
    internal_key:    [u8; 32],  // x-only, caminho cooperativo (key path)
    recovery_key:    [u8; 32],  // x-only, folha de saída por timelock
    timelock_blocks: u16,       // CSV da folha de saída (Forced Exit)
}
```

- O endereço é `P2TR(internal_key, merkle_root(<timelock_blocks> OP_CSV OP_DROP <recovery_key> OP_CHECKSIG))` na rede `btc_network` da gênese, o mesmo cálculo de `TaprootVault` (`bitcoin_taproot.rs`). Todo nó deriva o `script_pubkey` do descritor; ninguém confere um endereço digitado.
- Com isso um erro de digitação no endereço deixa de existir, e o script de saída (Forced Exit) do cofre fica auditável na própria cadeia.
- Limites: as duas chaves precisam ser pontos válidos e diferentes; `timelock_blocks` entre 144 e 65.535 (o máximo do CSV em blocos).
- `vault_id = H("qtreexo/vault-descriptor" || chain_id || descritor)`.

**Gênese (formato muda, cadeia nova):** `vaults` passa a ser uma lista de descritores. A lista continua com no máximo um item; cofre vazio continua permitido (rede sem Peg-In). O `genesis init` recebe o descritor gerado pelo `l1-keygen` em vez de `--vault-address`.

Parâmetros novos no `genesis.json`, cobertos pelo `genesis_hash` como a seção `rotation`:

```json
"vault_rotation": {
  "grace_l1_blocks": 144,
  "emergency_delay_l1_blocks": 1008
}
```

| Parâmetro | Padrão | Limites | Para que serve |
|---|---|---|---|
| `grace_l1_blocks` | 144 (cerca de 1 dia) | 6 a 4.032 (6 só em regtest) | janela em que o cofre antigo ainda vale |
| `emergency_delay_l1_blocks` | 1.008 (cerca de 1 semana) | ≥ `grace_l1_blocks`, ≤ 52.560 | atraso antes do cofre novo valer no caminho de emergência |

### 10.3 O `VaultUpdate`

Fica no bloco, ao lado do `committee_update`, com compromisso próprio no cabeçalho:

```text
BlockHeader { ..., committee_update_hash, vault_update_hash, ... }   // zero quando não há update

VaultUpdate {
    kind:               Normal | Emergency,
    new_vault:          VaultDescriptor,
    valid_until_height: u64,                // altura L2 máxima para inclusão
    approvals:          Vec<ValidatorVote>,  // exatamente o quorum do comitê da altura de inclusão (D1)
    current_vault_sig:  Option<[u8; 64]>,    // BIP-340 da internal_key do cofre vigente (só Normal)
    new_internal_pop:   [u8; 64],            // BIP-340 da nova internal_key
    new_recovery_pop:   [u8; 64],            // BIP-340 da nova recovery_key
}
```

Digests, todos escopados pelo `chain_id` (como em §14.6):

| Digest | Conteúdo | Assinado por |
|---|---|---|
| `vault-update-body` | chain, `kind`, `new_vault`, `valid_until_height`, `vault_set_hash` atual | base dos demais |
| `vault-approval` | chain, `parent_committee_hash`, corpo | quorum do comitê (ML-DSA, chave de consenso) |
| `vault-current-consent` | chain, `vault_id` vigente, corpo | `internal_key` do cofre vigente (BIP-340) |
| `vault-possession` | chain, `vault_id` novo, papel (`internal`/`recovery`) | cada chave nova (BIP-340) |

O `vault_set_hash` amarra o update ao estado atual dos cofres: uma aprovação antiga não pode ser reaproveitada depois que outra troca aconteceu.

**Por que um campo separado no cabeçalho, e não um `governance_update_hash` genérico:** cada compromisso continua com um significado só, a prova de Peg-Out (R4) não precisa carregar o update de cofre, e um bloco pode carregar as duas mudanças sem ambiguidade. O custo é 32 bytes por cabeçalho (D10).

### 10.4 Caminhos de aprovação

| | Normal | Emergência |
|---|---|---|
| Quando usar | troca planejada, a chave do cofre atual está disponível | chave do cofre atual perdida ou comprometida |
| Quorum do comitê | sim | sim |
| Assinatura da chave do cofre atual | **sim** | não |
| Posse das chaves novas | sim | sim |
| Cofre novo passa a valer | logo depois da âncora L1 do bloco de inclusão | `emergency_delay_l1_blocks` depois |
| Cofre antigo deixa de valer | depois de `grace_l1_blocks` | depois de `grace_l1_blocks` |

- **Normal:** o comitê sozinho não troca o cofre. É preciso também a concordância de quem guarda os fundos, o que fecha o caminho "comitê comprometido redireciona os depósitos novos para uma chave sua".
- **Emergência:** existe para a rede não ficar presa a um cofre cuja chave sumiu. O atraso longo e público (`GET /vaults`, alerta nos nós, aviso nas carteiras) dá tempo para usuários e operadores reagirem a uma troca hostil antes que qualquer depósito vá para o cofre novo.
- O cofre antigo **fecha** depois da janela também na emergência. Se a chave foi comprometida, continuar aceitando depósitos nele seria cunhar L2 contra fundos que um terceiro pode levar. Isso cria um intervalo sem nenhum cofre válido (de `A + grace` até `A + emergency_delay`), em que Peg-Ins ficam suspensos (D11).
- **Primeiro cofre** de uma rede criada sem cofre: caminho Normal sem `current_vault_sig` (não há cofre atual); o cofre vale a partir da âncora do bloco de inclusão.

### 10.5 Janelas em altura L1

As janelas são medidas na altura do **Bitcoin**, não da L2, porque é ela que decide se um depósito já existia: um depósito com 6 confirmações pode ser cunhado vários blocos L2 depois.

Seja `A = header.l1_anchor_height` do bloco que inclui o update (o campo é monotônico e já é regra de consenso). O cronograma (`VaultSchedule`) passa a ter, por cofre, um intervalo `[início, fim)` em altura L1:

```text
Normal:      novo   = [A + 1, ∞)                 antigo = [início_antigo, A + 1 + grace)
Emergência:  novo   = [A + 1 + emergency_delay, ∞)  antigo = [início_antigo, A + 1 + grace)
```

Um Peg-In é válido se o `script_pubkey` da saída é o de um cofre cujo intervalo contém `origin.l1_block_height` (a altura do bloco L1 do depósito). Continuam valendo `MIN_L1_CONFIRMATIONS` e a janela de maturação `pegin_in_window`; a R5 só troca "o cofre" por "o cofre vigente na altura do depósito".

Propriedades:
- **Determinista:** `A` e os parâmetros estão na cadeia; nenhum nó consulta configuração local.
- **Sem corrida com depósitos em trânsito:** um depósito no cofre antigo feito até `A + grace` é cunhado quando amadurecer, mesmo que isso ocorra depois do fim da janela.
- **No máximo dois cofres valem ao mesmo tempo.** Regra de inclusão: um `VaultUpdate` só entra se nenhum outro estiver pendente (cofre novo ainda não começou) ou drenando (cofre antigo ainda dentro da janela), comparando com a âncora do bloco candidato.
- **Reorg da L2:** o cronograma é derivado dos blocos, então desfazer o bloco de inclusão desfaz a troca (mesma tabela e rollback das épocas de comitê).

### 10.6 Regras de validade (checadas por todos os nós)

1. `vault_update_hash` do cabeçalho igual ao hash do `VaultUpdate` (ou zero sem update).
2. Altura do bloco ≤ `valid_until_height`.
3. Aprovações: exatamente o quorum do comitê vigente na altura, índices distintos e crescentes, assinaturas válidas (as mesmas regras de `verify_update_authorization`).
4. `Normal` com cofre vigente: `current_vault_sig` válida pela `internal_key` vigente. `Emergency`: o campo precisa estar vazio. Rede sem cofre: só `Normal`, sem assinatura.
5. Provas de posse das duas chaves novas válidas.
6. Descritor dentro dos limites (§10.2) e diferente do vigente.
7. Nenhuma troca pendente ou drenando (§10.5).

### 10.7 Superfície do nó e do operador

- `GET /vaults`: cofre de depósito atual (endereço e descritor), troca pendente (tipo, início em altura L1, blocos L1 restantes) e cofre drenando (fim da janela). Carteiras e o comando `peg-in` passam a ler o endereço daqui ou da gênese mais o cronograma, nunca de flag.
- `POST /vaults/updates`: envia um update completo ao pool do nó. Diferente do update de comitê, **não há gossip**: o update vai ao Bridge, que monta os blocos (os validadores *stateless* pedem o candidato a ele) e é o único que observa os depósitos L1.
- CLI `qtreexo vault`:
  - `propose --descriptor <arquivo> [--emergency]` monta o corpo;
  - `pop` assina as provas de posse com as chaves novas;
  - `sign-current` assina a concordância com a chave do cofre atual;
  - `approve` assina com a chave de consenso de um validador;
  - `submit` junta tudo e envia;
  - `show` e `status` leem `/vaults`.
- Observador de Peg-In: depósito com QPI1 em cofre fora da janela gera métrica (`qtreexo_l1_pegin_expired_vault_total`) e alerta no log; não é cunhado.
- Procedimento documentado (fora do nó) para os detentores da chave antiga: varrer o cofre antigo para o novo depois do fim da janela e devolver depósitos tardios. Na emergência, os fundos do cofre antigo só saem pela folha de saída (`recovery_key` + timelock).

**Proteção na carteira (regra de cliente, não de consenso):** o `qtreexo vault deposit-address` lê `GET /vaults` e se recusa a devolver um endereço quando a janela do cofre fecha em menos de `MIN_L1_CONFIRMATIONS + 6` = 12 blocos L1 (`--min-remaining-l1-blocks`), ou quando nenhum cofre aceita depósitos (cofre de emergência que ainda não começou). Isso evita que um usuário perca o depósito por engano numa troca em andamento.

**Provas de posse:** um único formato de digest (`vault-possession`) para as duas chaves novas, com o papel (`internal` ou `recovery`) dentro do digest; uma prova não serve para o outro papel.

### 10.8 Testes

- Domínio: cada regra de §10.6 com teste próprio; derivação de endereço igual à do `TaprootVault`; janela de emergência com intervalo sem cofre; reorg desfaz a troca.
- Mutação nas regras de autorização e janela, como nas fases anteriores.
- Testnet: `smoke-l1.sh --vault-rotate` com `grace_l1_blocks` pequeno na gênese de regtest:
  - depósito no cofre novo é cunhado;
  - depósito no cofre antigo dentro da janela é cunhado;
  - depósito no cofre antigo depois da janela não é cunhado, e a métrica sobe;
  - os nós continuam concordando (nenhum gossip rejeitado).

### 10.9 Opção B (futuro): custódia por limiar amarrada ao comitê

- Cada membro também tem uma chave secp256k1, e o cofre é um agregado t-de-n (FROST/MuSig2) do comitê. A rotação do comitê dispara a migração do cofre para o novo agregado.
- É um projeto grande: geração distribuída de chaves, cerimônia de nonces, sweep automático e falhas parciais. Além disso a criptografia é **clássica** (secp256k1), não pós-quântica, porque o Bitcoin ainda não tem assinaturas PQ.
- O `VaultUpdate` da R5 é o ponto de encaixe: o agregado novo vira um `VaultDescriptor` com `internal_key` agregada.

## 11. Ameaças

| Ameaça | Defesa |
|---|---|
| Proponente malicioso troca o comitê | o update só é válido com quorum de aprovações assinadas pelo comitê atual (§5.2) |
| Minoria corrompida toma o comitê | no máximo f trocas por época, mais o atraso de ativação; tomar o comitê exige várias épocas seguidas com aprovação da maioria honesta |
| Chave ML-DSA vazada | troca de chave 1 de N pelo fluxo normal; até a ativação, a chave vazada é uma de N < N/3 |
| Chave nova que ninguém controla (erro) derruba a tolerância | prova de posse obrigatória para membros novos (§5.3) |
| Nós divergem sobre o comitê vigente | regra determinista (época de maior `activation_height` ≤ h), aplicada só pela cadeia; troca entre alturas; `committee_hash` no cabeçalho detecta divergência no primeiro bloco |
| Voto ou prova reaproveitados com outro comitê | `committee_hash` coberto pelo `vote_digest` (§4) |
| Ataque de longo alcance: chaves aposentadas assinam uma cadeia alternativa | primeira âncora L1 autorizada por altura vence, no sync e nas provas de Peg-Out (§15); checkpoints para nós sem Bitcoin; operadores destroem chaves aposentadas |
| Voto nil reaproveitado de outra rede ou época para forjar equivocação | `chain_id` e `committee_hash` em todos os digests BFT (§14.1) |
| Update que ativa um comitê sem quorum para a cadeia | regra de continuidade com liveness (§5.3) |
| `PeerId` de terceiro registrado num membro | prova de posse também com a chave libp2p (§5.3) |
| Votos honestos rejeitados na troca de época, peers honestos na graylist | verificação por `committee_at(altura)` + `Ignore` além do horizonte (§6, §9) |
| Nós com cofres L1 diferentes discordam | cofres e cronograma derivados só da cadeia (§10.5) |
| Comitê comprometido redireciona depósitos para uma chave sua | caminho normal exige a assinatura da chave do cofre atual; o de emergência tem atraso longo e público (§10.4) |
| Endereço de cofre digitado errado ou chave que ninguém controla | endereço derivado do descritor e prova de posse das duas chaves novas (§10.2, §10.6) |
| Chave do cofre atual perdida | caminho de emergência; fundos antigos saem pela folha de saída com timelock (§10.4, §10.7) |
| Abuso do caminho de emergência por um comitê comprometido | não alcança depósitos já feitos; o que ele consegue é pausar Peg-Ins (DoS) e, depois do atraso, receber depósitos de quem ignorar o aviso. Por isso o atraso é longo e a troca fica visível em `GET /vaults`, nos alertas dos nós e nas carteiras durante todo o período; a defesa completa contra o comitê é a opção B (§10.9) |
| Cofre antigo continua recebendo depósitos depois da troca | janela em altura L1, depois disso não cunha; métrica e alerta (§10.5, §10.7) |
| Aprovação de troca de cofre reaproveitada | digests com `chain_id`, `parent_committee_hash` e `vault_set_hash` (§10.3) |

## 12. Fases de implementação

| Fase | Conteúdo | Testes |
|---|---|---|
| R0 ✅ | Correções que valem já, independentes da rotação (§14.1, §14.3): `chain_id` no cabeçalho e em todos os digests BFT; bloco com exatamente `quorum_threshold` votos | voto nil de outra rede rejeitado; bloco com votos a mais rejeitado; tamanho do bloco reduzido |
| R1 ✅ | `CommitteeEpoch`/`CommitteeMember`, tabela `committees` com cache, `committee_at(h)`, `committee_hash` no cabeçalho e nos digests, `MAX_COMMITTEE_SIZE`, gênese com PeerIds e cofres, `PegOutBurnProof` com a época; ainda sem updates (cadeia nova) | blocos assinados por outro comitê são rejeitados; prova de Peg-Out com época errada falha; teste de ida e volta da gênese |
| R2 ✅ | `CommitteeUpdate` com aprovações assinadas (`qtreexo committee propose/approve`), regras §5.3, ativação com atraso, índice de validador dinâmico | troca de chave 1 de 4 em rede de 4 nós em processo; update sem quorum de aprovações, expirado ou de outra época rejeitado; update que deixaria o comitê sem quorum rejeitado; prova de posse inválida (ML-DSA ou libp2p) rejeitada; validador que sai para de votar e o que entra começa |
| R3 ✅ | `NodeEvent::CommitteeChanged` e rede acompanhando o comitê (verificação BFT por altura, horizonte, allowlist, builder clients, explicit peers) | membro removido perde a allowlist e é desconectado; membro novo é aceito sem reiniciar; **votos da altura de ativação vindos de um peer um bloco à frente não penalizam ninguém** |
| R4 ✅ | API `/committee` e rollback da época (entregues com R2/R3); cadeia de épocas na prova de Peg-Out, cada passo com o bloco de inclusão (§8, §14.7) | reorg desfaz a época; prova com cadeia de épocas verificável a partir da gênese ou de uma época confiável; proposta aprovada e não incluída não forja época |
| R5 ✅ | Cofres L1 na cadeia (§10): `VaultDescriptor` na gênese, `VaultUpdate` com caminhos normal e de emergência, `vault_update_hash` no cabeçalho, cronograma em altura L1, `GET /vaults` e `qtreexo vault` | regras de §10.6; depósito no cofre antigo dentro e fora da janela; emergência com intervalo sem cofre; reorg desfaz a troca; `smoke-l1.sh --vault-rotate` |
| R6 ✅ | Sync e provas conferidos contra âncoras L1 autorizadas ou checkpoints (§15): R6a (índice de âncoras, regra no sync, conflito, checkpoints) e R6b (prova de Peg-Out ancorada) | cadeia alternativa assinada por chaves aposentadas rejeitada por um nó novo; prova de Peg-Out forjada sem ligação a âncora recusada (§15.11) |
| R7 ✅ | Troca das chaves de âncora por transação de recuperação no Bitcoin e quarentena de âncoras prematuras (§16) | troca planejada e recuperação com revogação; rede ao vivo não para com âncora futura envenenada (§16.12) |
| R8 (R8a ✅) | Âncoras com limiar: script `multi_a` m-de-n gasto pelo script path (R8a, §17.16), com assinantes remotos e política própria (R8b) (§17) | uma chave quente vazada sozinha não ancora |
| Testnet ✅ | `smoke.sh --rotate`: troca a chave de um validador com a rede no ar | consenso contínuo durante a troca e na ativação |

## 13. Decisões

D1–D3 decididas e implementadas (§14.6); D4–D8 seguem a proposta; D9–D12 decididas para a R5; D13–D17 decididas para a R6; D18–D22 decididas e implementadas na R6b (§15.13); D23–D31 decididas e implementadas na R7; D32–D40 decididas para a R8 (§17.13), com D32, D33 e D39 implementadas na R8a e a parte local da D38 e da D40 também (§17.16); D34–D37 e o restante da D38 e da D40 ficam para a R8b.

| # | Decisão | Proposta |
|---|---|---|
| D1 | Autorização | aprovações assinadas com a chave de consenso, quorum do comitê atual, registradas no bloco (§5.2) |
| D2 | Trocas por update | **piso fixo no código:** membros que permanecem (mesma chave) ≥ quorum do comitê novo; **mais um limite opcional da rede**, `rotation.max_member_changes_per_update` no `genesis.json` (vale o mais restritivo). Uma troca de chave conta 1, uma entrada ou saída conta 1, uma mudança de PeerId conta 1. É regra de consenso: nunca flag de CLI |
| D3 | `ACTIVATION_DELAY` | `rotation.activation_delay` no `genesis.json`: padrão 64 blocos (cerca de 1 min com 1 bloco/s), mínimo 16, máximo 100.000; o nó novo já está sincronizado antes das aprovações |
| D4 | Custódia L1 | opção A agora; B como item futuro do ROADMAP |
| D5 | Compatibilidade | cadeia nova (mudança de formato do cabeçalho), aceitável antes de produção |
| D6 | Gênese | arquivo de gênese (`genesis.json`: chain id, comitê com PeerIds, cofres L1, parâmetros) em vez de `--committee-pk` e `--l1-vault-address` |
| D7 | `MAX_COMMITTEE_SIZE` | 32 (§14.3) |
| D8 | R0 antes da rotação | sim: as correções de §14.1 e §14.3 valem para a cadeia atual |
| D9 | Aprovação da troca de cofre | normal = quorum do comitê + chave do cofre atual + posse das chaves novas; emergência = quorum + posse, com atraso longo (§10.4). A emergência usa o mesmo quorum: exigir mais travaria a rede justamente quando chaves foram perdidas |
| D10 | Compromisso no cabeçalho | campo próprio `vault_update_hash` (§10.3) |
| D11 | Cofre antigo na emergência | fecha após `grace_l1_blocks`, aceitando um intervalo sem Peg-In (§10.4) |
| D12 | Janelas padrão | `grace_l1_blocks` 144, `emergency_delay_l1_blocks` 1.008, configuráveis na gênese (§10.2) |
| D13 | Autoridade das âncoras (R6) | **decidido:** chaves de âncora na gênese (`anchoring.keys`, até 3); só contam âncoras que gastam uma delas; a chave ordena, não valida (§15.3). Na R8, `anchoring.keys` deu lugar a `anchoring.signers` (D33) |
| D14 | Regra de conflito (R6) | **decidido:** por altura, vale a primeira âncora autorizada com 6 confirmações, desempate por `(altura L1, txid)`; o nó recusa no sync e alerta, sem reverter, quando o conflito aparece depois (§15.5, §15.6) |
| D15 | Prova de Peg-Out (R6) | **decidido:** `AnchorLink` com os cabeçalhos do burn até a primeira altura ancorada; verificação completa com `--esplora-url`; `202` enquanto a âncora não confirma (§15.7) |
| D16 | Nó sem Bitcoin (R6) | **decidido:** checkpoints (`--checkpoint`, `checkpoints.json`); validadores de rede com `anchoring.keys` não iniciam sem Esplora nem checkpoint (§15.6) |
| D18 | Alvo do `AnchorLink` (R6b) | **decidida (R6b):** quem monta a prova usa a primeira altura ancorada ≥ burn; quem verifica aceita qualquer altura ≥ burn, desde que seja a âncora vencedora daquela altura. Cabeçalhos sem assinaturas, no máximo 1.024 (§15.13.2) |
| D19 | Fontes de confiança da verificação (R6b) | **decidida (R6b):** Esplora (completa), checkpoint (`--checkpoint`/`--checkpoints-file`) ou nenhuma (inspeção). Em rede com `anchoring.keys`, sair com erro sem âncora, salvo `--allow-unanchored` (§15.13.4) |
| D20 | Prova pendente na API (R6b) | **decidida (R6b):** REST `202` + `Retry-After`; `409` se o nó estiver em conflito na faixa da prova; `?allow_unanchored=true` devolve sem vínculo; gRPC `FAILED_PRECONDITION` + campo `allow_unanchored` (§15.13.3) |
| D21 | "Primeira âncora" na verificação (R6b) | **decidida (R6b):** o verificador relê o histórico das chaves de âncora no Esplora (mesmo código do poller da R6a) e compara com o índice que montou; não confia no `l1_txid` informado pela prova (§15.13.4) |
| D22 | Prova na testnet (R6b) | **decidida (R6b):** nova fase no `smoke-l1.sh`: burn das recompensas do validator-0, `202` até a âncora confirmar, `verify-peg-out-proof --esplora-url` dentro da rede Docker (§15.13.6) |
| D17 | Troca da chave de âncora | **decidido:** fica para a R7, reaproveitando o mecanismo do `VaultUpdate`; na R6 a recuperação é por checkpoint (§15.8) |
| D23 | Autoridade sobre as chaves de âncora (R7) | **decidida:** quorum de recuperação m-de-n na gênese (`anchoring.recovery`, chaves frias, `multi_a` com internal key NUMS), obrigatório quando há `anchoring.keys`; 2 de 3 em produção, 1 de 1 só em dev (§16.3) |
| D24 | Mecanismo de troca (R7) | **decidida:** um só, a transação de recuperação no Bitcoin, para trocas planejadas e emergências; nada no bloco nem no cabeçalho L2; o comitê não tem papel (§16.2, §16.4) |
| D25 | Formato da recuperação (R7) | **decidida:** gasta o script de recuperação vigente; chaves novas como saídas P2TR; troco para o próximo script de recuperação; `OP_RETURN` `QRK1` com `chain_id`, versão, `n` e `revoke_from_l1`; o conjunto passa a ser guardado como scripts P2TR (§16.4) |
| D26 | Épocas e revogação (R7) | **decidida:** corte seco em `h_R` (conjunto antigo < `h_R`, novo > `h_R`), sem janela; `revoke_from_l1 = X` anula âncoras do conjunto antigo com L1 ≥ X; limite `max_revoke_l1_blocks` na gênese, padrão 4.032 (§16.5) |
| D27 | Último recurso (R7) | **decidida:** emenda de release no `checkpoints.json` (recuperação sintética + checkpoint obrigatório), hard fork que preserva o estado (§16.8) |
| D28 | Bridge e alerta (R7) | **decidida:** `--l1-anchor-sk` repetível, troca na 1ª confirmação da recuperação; alerta `anchor_ahead_of_tip` para âncora madura acima do topo (§16.6) |
| D29 | Verificação externa (R7) | **decidida:** o verificador reconstrói as épocas a partir do Bitcoin com o mesmo código do nó; a prova de Peg-Out não muda; `qtreexo checkpoints export` (§16.7) |
| D30 | Fases e escopo (R7) | **decidida:** R7a (épocas, revogação, quarentena, Bridge, alerta, CLI) e R7b (verificador, export, emenda); testnet com troca planejada + vazamento simulado; âncoras com limiar ficam para a R8 (§16.12) |
| D31 | Quarentena de âncoras prematuras (R7a) | **decidida:** um nó sincronizado que indexa uma âncora acima do próprio topo a marca como prematura (persistida) e não a aplica ao aceitar blocos; nós em sincronização aplicam tudo como hoje. A rede ao vivo não para com uma chave vazada; só nós novos e provas da faixa esperam a recuperação (§16.6) |
| D32 | Âncoras com limiar (R8) | **decidida e implementada (R8a):** script tapscript `multi_a` m-de-n (internal key NUMS), gasto pelo script path, em vez de MuSig2, que é n-de-n; sem mudança no índice nem no verificador (§17.2, §17.16) |
| D33–D40 | Formato, assinante remoto, política, ZK, autenticação, chaves no Bridge, fases e metadados (R8) | **decididas** como recomendado (§17.13); D33 e D39 implementadas na R8a, D38 e D40 em parte; D34–D37 na R8b |

## 14. Revisão de segurança e performance

Revisão da primeira versão deste desenho, conferida contra o código. As correções já estão incorporadas nas seções acima; aqui ficam o problema, a gravidade e onde foi tratado.

### 14.1 Falhas de segurança

| # | Achado | Gravidade | Tratamento |
|---|---|---|---|
| S1 | **Já existe hoje:** os digests BFT não têm `chain_id` nem comitê. `bft_prevote(h, r, None)` e `bft_precommit_nil(h, r)` (`crypto.rs`) são idênticos em qualquer rede e época. Um voto nil da testnet, de um operador que reusa a chave, pode ser reaproveitado na mainnet na mesma `(altura, rodada)`; somado a um voto real, vira uma "equivocação" forjada contra um validador honesto. O `BlockHeader` também não tem `chain_id` | alta (forja de evidência), pré-existente | ✅ R0: `chain_id` no cabeçalho e em todos os digests BFT (contextos `blockchain v2`); R1: `committee_hash` também |
| S2 | Autorização pelos votos do bloco: rodadas derrubadas por proponentes com update ainda sem maioria (liveness), sem registro auditável de quem aprovou, e uma "aprovação local" via API transformaria o token REST em credencial de consenso | média | §5.2: aprovações assinadas com a chave de consenso, registradas no bloco |
| S3 | A regra "no máximo f trocas" não garantia liveness quando o comitê cresce: adicionar membros aumenta o quorum, e um comitê novo sem quorum disponível **para a cadeia de vez** | alta (parada permanente) | §5.3: membros que permanecem ≥ quorum do comitê novo; nó novo sincronizado antes das aprovações |
| S4 | Prova de posse não amarrava o `PeerId`: um membro poderia registrar o `PeerId` de terceiros e dar a eles acesso à allowlist e aos candidatos do Bridge | baixa | §5.3: prova de posse também com a chave libp2p |
| S5 | Aprovações sem validade nem época de origem: um update aprovado e esquecido poderia ser incluído muito depois, ou numa época posterior | média | §5.2: `valid_until_height` e `parent_committee_hash` no digest |
| S6 | Na troca de época, um nó um bloco atrás verificaria votos da altura de ativação com o comitê antigo e os **rejeitaria**; com a pontuação P4 que já está ativa, peers honestos iriam para a graylist exatamente na troca | alta (partição na troca) | §6 e §9: verificação por `committee_at(altura)`, horizonte de `ACTIVATION_DELAY` e `Ignore` além dele |
| S7 | **Ataque de longo alcance:** chaves aposentadas não têm mais nada a perder e podem assinar um histórico alternativo a partir de uma altura antiga. O desenho citava as âncoras L1 como defesa, mas **hoje o sync não confere as âncoras**, e uma prova de Peg-Out com cadeia de épocas forjada enganaria quem paga na L1 | alta | §7 e §8: sync e provas conferidos contra âncoras ou checkpoints (fase R6); bloco da prova de Peg-Out precisa estar ancorado. Limite: a âncora é publicada por uma única chave L1 do Bridge, então a confiança nela é a confiança nessa chave |
| S8 | **Já existe hoje:** o cofre L1 afeta o consenso (cada nó confere Peg-Ins contra o próprio `--l1-vault-address`), mas é configurado por flag em cada nó. Na opção A original, a janela de cofres também seria por flag, o que dividiria a rede numa troca mal coordenada | alta, pré-existente | §10: cofres na gênese e em `VaultUpdate` com aprovações |
| S9 | Depósitos no cofre antigo depois da janela ficam presos sob a chave antiga | média (fundos de usuário) | §10: alerta e procedimento de devolução |

### 14.2 Requisito que a rotação torna obrigatório

Hoje um nó novo aceita qualquer cadeia que tenha quorum do comitê da gênese, e isso é seguro enquanto as chaves da gênese são as chaves ativas. Com rotação, chaves que saíram continuam podendo assinar alturas antigas. Por isso, **conferir a cadeia contra âncoras L1 (ou checkpoints assinados e distribuídos com o software) passa a ser obrigatório** no sync e na verificação de provas de Peg-Out (fase R6).

### 14.3 Gargalos de performance

| # | Achado | Impacto | Tratamento |
|---|---|---|---|
| P1 | O bloco leva **todos** os precommits coletados para o bloco (`bft.rs`: filtra só por `block_hash`), não só o quorum. Assinatura ML-DSA-65 = 3.309 bytes | com N = 4, 4 votos = 13,2 KB por bloco em vez de 9,9 KB (+33%) | ✅ R0: exatamente `quorum_threshold` votos, os de menor índice, de forma determinista; bloco com votos a mais é rejeitado (`ExcessCommitteeVotes`) |
| P2 | O custo das assinaturas cresce com o quorum e domina o tamanho dos blocos vazios. A 1 bloco/s, só de votos: N = 4 (q = 3) ≈ 0,86 GB/dia; N = 7 (q = 5) ≈ 1,4 GB/dia; N = 21 (q = 15) ≈ 4,3 GB/dia; N = 100 (q = 67) ≈ 19 GB/dia. O `CompactBlock` repete os votos, então o gossip paga o mesmo | disco, banda e sync crescem linearmente com N | `MAX_COMMITTEE_SIZE = 32` (D7). Mais adiante: podar votos de blocos antigos já ancorados, já que a âncora L1 passa a ser a prova, ou reduzir a frequência de blocos sem transações |
| P3 | Verificação: quorum verificações ML-DSA por bloco (em paralelo com rayon) mais uma verificação por mensagem BFT no gossip, em cada salto | baixo: ML-DSA-65 verifica em ~0,1 ms; com N = 32, cerca de 22 verificações por bloco | só exige o cache em memória (P4) |
| P4 | `committee_at(h)` no caminho quente (cada voto no gossip, cada bloco) não pode ler o redb | latência no loop P2P e no ator | §7: época vigente e pendente em memória; redb só para alturas antigas |
| P5 | A prova de Peg-Out cresce com o número de rotações desde a época de referência (medido: 31,5 KB por passo com N = 4 em postcard, com o bloco de inclusão; mais de 200 KB com N = 32) | provas grandes para quem parte da gênese | ✅ R4: `from_epoch` (quem paga fixa uma época recente já ancorada) e teto de 64 passos por prova |
| P6 | O bloco com update carrega N' chaves (1,9 KB cada), quorum aprovações e até f provas de posse | com N' = 32: cerca de 62 KB + 22 × 3,3 KB + provas de posse ≈ 150 KB, raro e bem abaixo do limite de 4 MiB | nenhum, só o limite de tamanho do comitê |

### 14.4 R0 implementada

| Mudança | Onde | Teste |
|---|---|---|
| `BlockHeader.chain_id`, coberto pelo hash do cabeçalho (e portanto por todo voto de bloco); bloco com chain id diferente é rejeitado (`InvalidChainId`) | `model.rs`, `state.rs::validate_block_stateless` | `blocks_carry_exactly_a_quorum_and_are_chain_scoped`: bloco de outra rede e bloco só com o cabeçalho trocado são rejeitados |
| `chain_id` em `bft_proposal`, `bft_prevote` e `bft_precommit_nil`; contextos BLAKE3 passam a `blockchain v2`; `BftProposal::verify` também confere o chain id do bloco proposto | `crypto.rs`, `bft.rs` | `bft_votes_and_proposals_are_chain_scoped`: votos nil de outra rede não verificam, a evidência de equivocação forjada com um voto de outra rede é rejeitada, e uma proposta de bloco de outra rede é recusada |
| `BftEngine::new`, `BftDriverConfig::new`, `sign`/`verify` recebem o chain id **explicitamente**, sem valor padrão | `bft.rs`, `bft_driver.rs`, `p2p_network.rs`, `main.rs` | compilação |
| Commit com exatamente `quorum_threshold` votos (menores índices); `ExcessCommitteeVotes` na validação (e conta como culpa do remetente no gossip); `mine` com votantes também corta no quorum | `bft.rs`, `state.rs`, `node_actor.rs` | `late_committing_engine_keeps_exactly_a_quorum_of_votes`: nó que recebe os 4 precommits antes de validar a proposta commita com os votos 0, 1, 2 |

Os testes foram conferidos por mutação: sem o corte no quorum, e sem a checagem do chain id do cabeçalho, os testes correspondentes falham.

**Cadeia nova:** o formato do cabeçalho e os digests mudaram, então blocos e votos anteriores não são mais válidos. Bancos de testnet existentes precisam ser recriados.

### 14.5 R1 implementada

| Mudança | Onde | Teste |
|---|---|---|
| `genesis.json` como fonte única: chain id, rede Bitcoin, timestamp, comitê (chave ML-DSA em hex + PeerId em base58) e no máximo um cofre. `genesis_hash` = BLAKE3 da codificação postcard canônica (formatação e ordem das chaves do JSON não importam). `qtreexo genesis init` / `genesis hash`; `start --genesis` (env `QTREEXO_GENESIS`) substitui `--committee-pk`, `--l1-vault-address` e `--validator-index`. `--chain-id`/`--btc-network` divergentes da gênese são erro | `domain/genesis.rs`, `adapters/genesis_file.rs`, `main.rs` | `genesis_json_round_trips_and_hash_ignores_formatting`, `invalid_genesis_files_are_rejected` (3 membros, chave/PeerId duplicados, PeerId inválido, endereço de outra rede, 2 cofres, campo desconhecido, > 32 membros, quorum não canônico) |
| `CommitteeMember { ml_dsa_pk, p2p_peer_id }` (bytes, sem libp2p no domínio), `CommitteeEpoch { epoch, activation_height, members, quorum_threshold }`, `MAX_COMMITTEE_SIZE = 32`, quorum canônico validado. `CommitteeConfig` passa a ser uma época mais o `committee_hash` | `model.rs` | idem |
| `committee_hash` (com chain id, época, ativação, membros e quorum) no `BlockHeader` e em `bft_proposal`/`bft_prevote`/`bft_precommit_nil` (contextos `blockchain v3`); conferido na validação de quorum e na proposta (`CommitteeHashMismatch`, ignorado no gossip para não penalizar peers na futura troca de época) | `crypto.rs`, `bft.rs`, `state.rs` | `committee_hash_binds_blocks_and_votes_to_one_epoch`: mesmas chaves, época diferente → voto nil e bloco rejeitados; cabeçalho reetiquetado invalida as assinaturas |
| Tabela redb `committees` (época → `CommitteeEpoch`), `committee_epoch_at(h)`, `genesis_hash` no `meta`: o banco recusa outra gênese, um comitê ad hoc sem a gênese, e a adoção de uma cadeia criada sem gênese. O tip da altura 0 tem o hash da gênese, então o bloco 1 (e por ele a cadeia inteira) se compromete com ela | `redb_store.rs`, `node_actor.rs` | `database_is_pinned_to_its_genesis_and_block_1_commits_to_it` |
| `PegOutBurnProof.committee` (a época que assinou), `verify_self_contained` (confere `H(época) == header.committee_hash` e o quorum) e `verify(trusted, …)` (além disso, exige um comitê conhecido) | `l1.rs` | `pegout_burn_proof_bft_quorum_and_odd_merkle_verification`: época trocada, outra rede, outro comitê confiável e construção com comitê errado falham |
| Prefixo de 8 bytes da gênese no `protocol_version` do identify: nós com o mesmo chain id e outra gênese são desconectados | `p2p_network.rs` | `nodes_from_another_genesis_are_disconnected` |
| Índice do validador derivado da chave do keystore no comitê; validador fora do comitê não inicia. A allowlist dos validadores e os builder clients do Bridge incluem os PeerIds do comitê automaticamente (as flags só acrescentam peers) | `main.rs` | testnet Docker |

Mutação conferida: sem a checagem de `committee_hash` na validação, sem o `committee_hash` no digest nil, sem a trava de gênese no banco, sem o tip ligado à gênese, sem a gênese no identify, sem o `committee_hash` no hash do cabeçalho e sem o limite de 32 membros, algum teste falha.

**Fora da R1 (decidido):** o cofre da gênese não tem `from_height`; janelas de validade de cofre chegam com o `VaultUpdate` (R5), para não ter na gênese um campo de consenso que nada aplica. Com uma única época, a tabela `committees` tem só a época 0 e o cache em memória é o próprio comitê vigente do `NodeActor`.

**Cadeia nova:** cabeçalho e digests mudaram de novo; bancos existentes precisam ser recriados, agora com um `genesis.json`.

### 14.6 R2 e R3 implementadas

| Mudança | Onde | Teste |
|---|---|---|
| `CommitteeUpdate { new_epoch, activation_height, valid_until_height, members, possession_proofs, approvals }` como campo do bloco (`Block.committee_update`), amarrado por `BlockHeader.committee_update_hash` (zero sem update; conferido em `validate_block_stateless`, `CommitteeUpdateHashMismatch`) | `domain/rotation.rs`, `model.rs`, `state.rs` | `live_bft_committee_key_swap_activates_and_new_member_votes` |
| Digests escopados pelo chain id: corpo (`committee-update-body`: chain, época nova, validade, membros), aprovação (`committee-approval`: chain, `parent_committee_hash`, corpo), posse (`committee-possession`: chain, época nova, chave, PeerId). A `activation_height` fica fora das aprovações: o builder a fixa na inclusão em `altura + activation_delay` | `crypto.rs`, `rotation.rs` | `approvals_bind_body_chain_and_parent` |
| D1: aprovações com a chave de consenso de **exatamente** o quorum do comitê vigente, índices distintos e crescentes | `rotation.rs::verify_update_authorization` | `approvals_must_be_exactly_the_parent_quorum`, `approvals_must_be_ascending_distinct_and_signed_by_the_parent` |
| D2: piso de continuidade (`CommitteeContinuityViolation`) e limite opcional da gênese (`TooManyCommitteeChanges`); update que não muda nada é recusado; só comitês BFT (N ≥ 4) rotacionam, para 4..=32 membros | `rotation.rs` | `safety_floor_rejects_replacing_too_many_members_at_once` (troca de 2 de 4; 4 → 7 de uma vez), `network_change_limit_applies_on_top_of_the_floor`, `membership_delta_counts_swaps_additions_removals_and_peer_moves` |
| Prova de posse de cada membro novo (inclusive quem só muda de PeerId) com a chave ML-DSA **e** a chave libp2p; a verificação libp2p fica atrás do trait de domínio `PeerSignatureVerifier` (adapter `Libp2pPeerVerifier`); chave/assinatura libp2p limitadas a 128 bytes | `rotation.rs`, `adapters/peer_identity.rs` | `possession_proofs_cover_both_keys_of_every_new_member`, `peer_id_move_needs_a_possession_proof_for_the_new_peer_id` |
| Inclusão (`validate_included_update`): nenhuma mudança pendente, dentro do `valid_until_height`, ativação = altura + atraso, autorização contra o comitê da altura | `rotation.rs` | `inclusion_checks_expiry_activation_and_pending_changes` |
| D3 e D2 configuráveis por rede: seção `rotation` do `genesis.json` (`activation_delay`, `max_member_changes_per_update`), coberta pelo `genesis_hash`; `genesis init --activation-delay` / `--max-member-changes-per-update`; aviso quando N não é 3f+1 | `genesis.rs`, `genesis_file.rs`, `main.rs` | `rotation_params_are_bounded`, testes de gênese |
| `CommitteeSchedule` (épocas por altura de ativação) no `NodeActor`; a época nova é gravada na tabela `committees` **na mesma transação** do bloco que a agenda, e o rollback desse bloco a remove; ao reiniciar, o cronograma vem do banco | `node_actor.rs`, `redb_store.rs`, `ports/storage.rs` | teste ao vivo: nó que reprocessa a cadeia mantém a época após reiniciar e a perde no rollback |
| Pool de um update (`POST /committee/updates`, gossip `WireMessage::CommitteeUpdate` no tópico BFT, deduplicado pelo hash) e inclusão pelo builder; `GET /committee` com o cronograma | `node_actor.rs`, `p2p_network.rs`, `rest_api.rs`, `committee_file.rs` | teste ao vivo (submetido a um validador *stateless*, chega ao Bridge pelo gossip) |
| Motor BFT com índice local derivado da chave em cada comitê (`set_committee`); o driver troca de comitê ao avançar de altura. Quem sai vira observador; quem entra começa a votar sem reiniciar | `bft.rs`, `bft_driver.rs` | teste ao vivo: com os validadores 2 e 3 parados, o quorum {0, 1, 4} só fecha blocos com o voto do novo membro |
| R3: verificação de mensagens BFT no gossip pelo comitê da altura (`CommitteeView`), `Ignore` além de `tip + activation_delay`; allowlist, *trusted peers* e builder clients do Bridge seguem os PeerIds do comitê vigente e pendente (mais as flags manuais), e quem sai é desconectado | `p2p_network.rs` | `committee_view_ignores_heights_beyond_the_horizon`, `forged_bft_votes_are_dropped_and_graylist_the_sender`, testnet |
| O `CompactBlock` leva o update inline (nenhum peer consegue reconstruí-lo do mempool). Achado pela testnet: sem isso, o bloco da mudança chegava por gossip compacto sem o update, era rejeitado (`CommitteeUpdateHashMismatch`), penalizava o remetente honesto e só entrava pelo sync | `model.rs`, `mempool.rs` | `committee_update_is_bound_by_the_header` (ida e volta compacta) |
| CLI `qtreexo committee status / propose / pop / approve / show / submit`: proposta em JSON que fixa o comitê pai (hash conferido ao decodificar), assinada em etapas por máquinas diferentes, sem que nenhuma chave passe pela API | `main.rs`, `committee_file.rs` | `proposal_json_round_trips_and_pins_the_parent`, `smoke.sh --rotate` |

Mutação conferida (21 mutantes, 20 mortos):

- sem o piso, sem o limite, sem a recusa de update vazio;
- sem a verificação libp2p ou ML-DSA da prova de posse, sem o limite de tamanho da prova;
- contagem de aprovações `<` em vez de `!=`, aprovador duplicado aceito, digest de aprovação sem o comitê pai;
- sem a checagem de época, de pendência, de validade ou de ativação, sem a recusa de comitês com N < 4;
- horizonte sempre aberto;
- sem a checagem e sem o campo `committee_update_hash` no hash do cabeçalho;
- `CompactBlock` sem o update;
- rollback sem remover a época, motor sem trocar de comitê.

Em todos esses casos algum teste falha. O sobrevivente (tirar o chain id do digest de aprovação) é equivalente, porque o `body_hash` aprovado já inclui o chain id.

**Testnet:** `gen-keys.sh` gera um validador reserva (`validator-4`, fora do comitê, roda como observador) e a gênese com `activation_delay = 16`; `smoke.sh --rotate` troca o validador 3 pelo 4 com a rede no ar e prova que o 4 vota parando os validadores 2 e 3.

**Cadeia nova:** o cabeçalho ganhou `committee_update_hash`; bancos existentes precisam ser recriados.

### 14.7 R4 implementada

| Mudança | Onde | Teste |
|---|---|---|
| `CommitteeTransition { update, inclusion_header, inclusion_votes }` e `verify_epoch_chain(trusted, steps, params, chain_id, peer_verifier)`: refaz as regras de inclusão a partir do cabeçalho (rede, `committee_update_hash`, comitê anterior já ativo, validade, ativação = altura + atraso), a autorização completa do update e o quorum do comitê anterior sobre o cabeçalho; `MAX_EPOCH_CHAIN_STEPS = 64` (`EpochChainTooLong`) antes de qualquer assinatura | `domain/rotation.rs` | `epoch_chain_links_genesis_to_the_latest_committee`, `epoch_chain_replays_the_inclusion_rules`, `epoch_chain_must_be_contiguous_and_bounded`, `quorum_signed_inclusion_does_not_replace_the_update_rules`, `epoch_chain_rejects_invalid_rotation_params` |
| Ataque da proposta aprovada e não incluída: trocar o update dentro do bloco real de inclusão (`CommitteeUpdateHashMismatch`), forjar votos com a chave aposentada mais a chave do intruso (`InvalidValidatorSignature`), ou só os votos que o atacante tem (`InsufficientQuorum`) | `domain/rotation.rs` | `approved_but_unincluded_update_cannot_fork_the_epoch_chain` |
| `PegOutBurnProof.epoch_chain` (`#[serde(default)]`), `with_epoch_chain`; `verify(trusted, params, chain_id, peer_verifier)` percorre a cadeia e exige que o comitê alcançado assine o bloco; `verify_self_contained` recusa burn anterior à ativação do comitê | `domain/l1.rs` | `pegout_proof_after_rotations_verifies_from_genesis_or_a_trusted_epoch`, `burn_block_cannot_predate_its_committee` |
| Montagem no nó: para cada época de `from_epoch + 1` até a que assinou o burn, o bloco em `activation_height - activation_delay` vem do store e precisa agendar exatamente aquela época | `node_actor.rs` (`epoch_chain`) | teste ao vivo: burn finalizado pela época 1 em rede real de 5 nós, prova com 1 passo verificada a partir da gênese; `from_epoch=1` sem passos; `from_epoch=2` recusado |
| `GET /l1/pegouts/{txid}/{vout}/proof?from_epoch=N`; gRPC `GetPegOutProofRequest.from_epoch` com `committee_epoch` e `epoch_chain_steps` na resposta; CLI `peg-out-proof --from-epoch` e `verify-peg-out-proof --proof --genesis [--trusted-epoch]` | `rest_api.rs`, `grpc_api.rs`, `proto/qtreexo.proto`, `main.rs` | `l1_settlement_tests` (REST 200/400), `grpc_tests` |

Mutação conferida (14 mutantes, 14 mortos):

- sem cada uma das checagens do passo: rede, `committee_update_hash`, comitê anterior ativo, validade, ativação, autorização do update, quorum sobre o cabeçalho;
- sem o teto de passos, sem validar os parâmetros, passos ignorados no laço;
- sem a checagem final do comitê que assinou o burn, burn antes da ativação aceito;
- nó que monta a prova sem a cadeia ou ignorando `from_epoch`.

Os dois primeiros sobreviventes (autorização do update dentro de um bloco assinado pelo quorum, e parâmetros inválidos) apontaram lacunas de teste, fechadas com os dois últimos testes da primeira linha da tabela.

**Testnet:** `smoke.sh --rotate`, depois da troca do validador 3 pelo 4, faz o validador 0 queimar recompensas com `qtreexo peg-out --rpc-url` (assinado dentro do container, enviado ao Bridge). A prova do burn, assinada pela época 1, precisa trazer 1 passo e passar em `verify-peg-out-proof` só com o `genesis.json`. A mesma prova sem a cadeia é recusada, e `?from_epoch=1` devolve 0 passos.

**Fica para a R6:** a cadeia de épocas sozinha não protege contra chaves aposentadas (§14.2). Os passos já trazem as alturas reais de inclusão, então exigir âncoras L1 desses blocos não muda o formato da prova.

### 14.8 R5 implementada

| Mudança | Onde | Teste |
|---|---|---|
| `VaultDescriptor { internal_key, recovery_key, timelock_blocks }`: chaves x-only válidas e diferentes, timelock ≥ 144; `script_pubkey` P2TR derivado (independe da rede), `vault_id` escopado pelo chain id; `TaprootVault::from_descriptor` usa a mesma derivação | `domain/vault.rs`, `bitcoin_taproot.rs` | `descriptor_derives_the_taproot_vault_and_rejects_bad_keys` |
| Gênese com descritores (`vaults`, no máximo 1) e `vault_rotation { grace_l1_blocks, emergency_delay_l1_blocks }` (6..=4032; ≥ grace e ≤ 52.560), cobertos pelo `genesis_hash`; o arquivo traz o endereço derivado e o loader recusa um endereço que não bate; `genesis init --vault-internal-key/--vault-recovery-key/...` no lugar de `--vault-address` | `genesis.rs`, `genesis_file.rs`, `main.rs` | `rotation_params_are_bounded`, `genesis_tests` |
| `VaultUpdate` no bloco, `vault_update_hash` no cabeçalho (contexto do hash do cabeçalho v4) e no `CompactBlock`; digests `vault-update-body` / `vault-approval` / `vault-current-consent` / `vault-possession` com chain id, `committee_hash`, `vault_state_hash` e papel da chave | `model.rs`, `state.rs`, `crypto.rs`, `vault.rs` | `updates_are_bound_to_the_vault_state_they_replace`, `possession_proofs_are_required_and_bound_to_their_role` |
| Regras §10.6: caminho normal exige a concordância BIP-340 da chave interna vigente; emergência não leva essa assinatura; primeiro cofre só pelo caminho normal; descritor nunca usado antes; exatamente o quorum do comitê da altura, em ordem; só comitê BFT; expiração; nenhuma troca pendente ou drenando na âncora L1 do bloco | `vault.rs` | `normal_path_needs_the_current_vault_key`, `approvals_must_be_exactly_the_quorum_of_the_committee_in_force`, `inclusion_rules_expiry_and_first_vault` |
| `VaultSchedule`: janelas `[start_l1, end_l1)` por cofre, `accepts(script, altura L1 do depósito)`, `deposit_vault_at`, `watched_scripts` (cofre fechado continua observado até seus últimos depósitos amadurecerem), `is_busy`, `state_hash` | `vault.rs` | `normal_replacement_opens_the_new_vault_and_drains_the_old_one`, `emergency_replacement_is_delayed_and_closes_the_old_vault`, `a_network_without_vaults_accepts_no_pegin` |
| Observador L1 sem "o cofre": vigia os scripts que o nó informa (`set_watched_vaults`) e devolve o script pago (`VerifiedPegIn`, `ObservedL1PegIn.vault_script`); o nó confere cada Peg-In do bloco contra o cronograma (`PegInVaultNotAccepted`), o builder só cunha depósitos aceitos, e a checagem anticensura ignora depósitos em cofre fechado | `ports/settlement.rs`, `l1_settlement.rs`, `node_actor.rs` | teste de nó abaixo; `esplora_mock_end_to_end_pegin_anchor_and_pegout_rpc` |
| Épocas de cofre gravadas na tabela `vaults` na mesma transação do bloco e removidas no rollback; banco preso ao cofre da gênese; pool com um update, descartado quando expira ou o estado muda | `redb_store.rs`, `node_actor.rs` | `bridge_includes_a_vault_replacement_and_mints_by_the_new_schedule` (inclusão, rollback, reinclusão, cunhagem pelo cronograma novo, bloco com depósito tardio recusado) |
| `GET /vaults`, `POST /vaults/updates`; CLI `qtreexo vault status/deposit-address/propose/pop/sign-current/approve/show/submit`; métrica `qtreexo.l1.pegin.expired_vault` com aviso único por depósito | `vault_file.rs`, `rest_api.rs`, `main.rs`, `observability.rs` | `proposal_file_round_trips` |

Mutação conferida (21 mutantes, 20 mortos, 1 equivalente):

- descritor (chaves iguais, timelock), reuso de cofre, concordância da chave atual, assinatura proibida na emergência, emergência como primeiro cofre, provas de posse, só comitê BFT, contagem, ordem e assinaturas das aprovações, expiração, troca pendente/drenando, atraso da emergência, início e fim da janela;
- no nó: conferência do Peg-In contra o cronograma, filtro do builder, registro da época nova, rollback.

O sobrevivente do "só comitê BFT" apontou uma lacuna de teste (update sem aprovações contra um comitê aberto), fechada em `approvals_must_be_exactly_the_quorum_of_the_committee_in_force`. O equivalente é tirar `seq` do `vault_state_hash`: como um descritor nunca volta a ser usado, o descritor do cofre vigente já identifica o estado; o `seq` fica como defesa em profundidade.

**Testnet:** `gen-keys.sh` gera dois descritores de cofre; a gênese L1 usa janelas de 24 blocos L1. `smoke-l1.sh --vault-rotate` faz a troca normal com a CLI (posse das chaves novas, concordância da chave atual, aprovação dos validadores 0..2, envio ao Bridge). Em seguida confere que os 5 nós têm o mesmo `vault_state_hash`, que o depósito no cofre novo e o depósito no antigo dentro da janela são cunhados, que um depósito no antigo depois da janela não é, e que os nós seguem no mesmo bloco.

## 15. R6: sync e provas conferidos contra âncoras L1

Status: **aprovada (D13–D22); R6a implementada (§15.12); R6b implementada (§15.13).** Fecha a falha S7 (§14.1) e o requisito da §14.2.

### 15.1 O problema

Depois de uma rotação, as chaves que saíram continuam válidas para as alturas em que eram comitê. Quem tiver o quorum de uma época antiga pode, a qualquer momento:

1. assinar um bloco alternativo numa altura daquela época;
2. incluir nele um `CommitteeUpdate` que entrega o comitê seguinte às próprias chaves;
3. estender essa cadeia indefinidamente.

Um nó novo, ou quem verifica uma prova de Peg-Out a partir da gênese, vê duas cadeias com quorum válido em cada bloco e não tem como escolher. O BFT dá finalidade a quem acompanhou a rede ao vivo, não a quem chega depois.

### 15.2 Ideia: o Bitcoin como relógio

O Bridge já grava no Bitcoin, a cada `L1_ANCHOR_INTERVAL` blocos, um compromisso com o bloco L2 daquela altura. A regra da R6 é:

> **Para cada altura L2 ancorada, vale o bloco da primeira âncora autorizada confirmada no Bitcoin.** Uma cadeia que contradiz essa âncora é recusada.

Uma cadeia forjada com chaves aposentadas só pode ser criada, e portanto ancorada, depois que as chaves saíram, ou seja, depois da âncora honesta. Basta uma âncora honesta numa altura posterior ao ponto de divergência: o hash do bloco ancorado cobre todo o histórico anterior, pelo `prev_block_hash`. Para divergir depois da última âncora honesta, o atacante precisaria do comitê vigente, e isso já não é ataque de longo alcance.

A âncora **não torna um bloco válido**. Cada bloco continua exigindo o quorum do seu comitê. A âncora só decide qual de duas cadeias válidas existia primeiro.

### 15.3 Por que a âncora precisa ser autorizada

Hoje o `OP_RETURN` da âncora tem `MAGIC || chain_id || altura || commitment_hash` (48 bytes). Isso não basta:

- **Qualquer pessoa pode publicar um `OP_RETURN` igual.** Com "a primeira vence" sem autenticação, um atacante publicaria lixo para alturas futuras e travaria o sync de toda a rede. Também não dá para ignorar âncoras que não abrem para um bloco válido: o nó não sabe se o bloco existe até alguém mostrá-lo.
- **Não dá para buscar âncoras de qualquer origem.** O Esplora não indexa o conteúdo de `OP_RETURN`. Já o histórico de um endereço conhecido sai num único endpoint (`/address/{addr}/txs`).

**Recomendação (D13):** chaves de âncora autorizadas na gênese, `anchoring.keys` (x-only, até 3). Uma âncora só conta se a transação gasta uma saída P2TR de uma dessas chaves. O Bridge já ancora assim: a âncora gasta UTXOs do endereço do signer.

Modelo de confiança: a chave de âncora **ordena**, não valida.
- Sozinha, ela não cria bloco nem moeda.
- Se vazar, o pior caso é publicar âncoras erradas. Isso trava a entrada de nós novos naquela altura (falha de disponibilidade, detectável) e não permite roubo.
- Para enganar alguém, ela precisa estar combinada com o quorum de uma época antiga.

Alternativas descartadas:
- **Qualquer âncora vale:** permite o ataque de lixo descrito acima e não dá para buscar.
- **Âncora assinada pelo quorum:** três assinaturas ML-DSA (~10 KB de witness) por âncora custam caro na mainnet.

### 15.4 Formato da âncora (quebra de formato, cadeia nova)

O `OP_RETURN` passa a carregar o hash do bloco, para que qualquer nó confira a âncora sem recalcular o compromisso. O compromisso cobre também a raiz Utreexo, a raiz de Peg-Outs e a extensão ZK, que um validador *stateless* não tem.

```text
OP_RETURN v2 (80 bytes, dentro do limite padrão de 83):
  MAGIC(4) || chain_id_be(4) || l2_height_be(8) || l2_block_hash(32) || commitment_hash(32)
```

O tapscript com o payload completo (QTRX/QTRZ) continua igual.

### 15.5 Índice de âncoras no nó

- Um poller em segundo plano (o mesmo do Esplora) lê `/address/{addr}/txs` de cada chave de âncora e monta o `AnchorIndex`: para cada altura L2, a primeira âncora com pelo menos 6 confirmações (`MIN_L1_CONFIRMATIONS`), guardando altura L1, txid e `l2_block_hash`.
- **"Primeira"** significa a de menor `(altura L1, txid)`. Duas âncoras válidas e conflitantes no mesmo bloco L1 só acontecem com o comitê vigente assinando dois blocos na mesma altura, uma quebra de segurança ativa fora deste modelo. O desempate só precisa ser determinista.
- Âncoras com o `chain_id` errado ou mal formadas são ignoradas.
- A consulta segue a regra das rodadas BFT: nada de I/O na validação de bloco, só o índice em memória (`AnchorIndex` atualizado em segundo plano).

### 15.6 Regras no nó

1. **Sync e aplicação de bloco:** um bloco numa altura com âncora no índice precisa ter exatamente o `l2_block_hash` da âncora. Caso contrário, o bloco é recusado com o erro novo `AnchorConflict { height, anchored, actual }` e o peer que o enviou entra na graylist.
2. **Âncora que chega depois do bloco**, o caso normal ao vivo: quando o índice ganha uma âncora, o nó compara com o bloco que já tem naquela altura.
   - Se bate, nada acontece.
   - Se não bate, o nó entra em **estado de conflito de âncora**: alerta (`qtreexo.l1.anchor.conflicts`), `GET /health` com `anchor_conflict`, e para de servir sync a partir daquela altura.
   - O nó **não reverte** um bloco finalizado por conta própria. Isso só acontece com a chave de âncora vazada ou uma quebra ativa do comitê, e exige decisão do operador.
3. **Alerta de lacuna:** se a altura ancorada mais recente ficar mais de `anchoring.max_gap_blocks` atrás do topo, o nó registra aviso e métrica. É um parâmetro da gênese de monitoramento, **não de consenso**: a ancoragem é feita fora do consenso e não pode travar a produção de blocos.
4. **Nó sem acesso ao Bitcoin** (D16): sincroniza só até checkpoints confiáveis.
   - Os checkpoints vêm de `--checkpoint <altura>:<hash>` (repetível) ou de `checkpoints.json` distribuído com a release, e seguem a mesma regra de conflito.
   - Bridge e validadores de rede real precisam do Esplora, que já usam para os Peg-Ins.
   - Sem Esplora e sem checkpoint, o nó sobe com aviso explícito de "sync sem proteção contra ataque de longo alcance". Validadores com `--genesis` de rede com `anchoring.keys` recusam iniciar assim.

### 15.7 Provas de Peg-Out ancoradas

Quem paga um Peg-Out na L1 é exatamente quem um ataque de longo alcance tenta enganar. A prova passa a incluir um vínculo com uma âncora:

```text
AnchorLink {
    headers:      Vec<BlockHeader>,  // do bloco do burn (exclusive) até o bloco ancorado (inclusive)
    l1_txid:      [u8; 32],          // transação da âncora
    l1_block_height: u64,
}
```

- **Bloco ancorado:** a primeira altura ancorada maior ou igual à do burn. Com âncora a cada 4 blocos, são no máximo 4 cabeçalhos, cerca de 1 KB. Os cabeçalhos ligam o burn ao bloco ancorado por `prev_block_hash`.
- **Verificação offline** (sem Bitcoin): confere a cadeia de épocas, o quorum sobre o burn e a ligação dos cabeçalhos até o hash que a prova diz estar ancorado.
- **Verificação completa** (`verify-peg-out-proof --esplora-url`), além disso:
  - a transação existe com pelo menos 6 confirmações;
  - gasta uma chave de `anchoring.keys`;
  - o `OP_RETURN` v2 bate com rede, altura e hash;
  - é a primeira âncora autorizada daquela altura (histórico do endereço da chave).
- **Basta ancorar o bloco do burn.** O burn ligado por hash a uma âncora honesta é canônico. Uma cadeia de épocas forjada não consegue produzir um burn que seja ancestral do bloco honesto ancorado. A cadeia de épocas continua na prova porque a âncora ordena mas não valida (§15.3).
- **Prova pendente:** antes de a âncora ter 6 confirmações, `GET /l1/pegouts/{txid}/{vout}/proof` responde `202` com o motivo, e o CLI espera ou avisa. O Peg-Out na L1 já espera confirmações de qualquer forma.
- Fora da janela: o custodiante que paga deve usar a verificação completa. A offline serve para inspeção.

### 15.8 Rotação da chave de âncora

Uma chave de âncora fixa na gênese é um ponto único de falha operacional. Recomendação (D17): na R6 as chaves ficam na gênese (até 3, qualquer uma serve). A troca fica numa fase seguinte (**R7**), reaproveitando o mecanismo do `VaultUpdate`: quorum do comitê, prova de posse da chave nova e, no caminho normal, concordância de uma chave atual. As janelas também são em altura L1, e a chave antiga continua valendo para âncoras anteriores ao fim da janela.

Até lá, a recuperação de uma chave vazada é por checkpoint e nova release. O desenho final da R7 (§16) abandonou a ideia do `VaultUpdate`: a troca é uma transação Bitcoin assinada por um quorum de recuperação, porque com uma chave vazada a cadeia L2 pode estar parada.

### 15.9 Ameaças cobertas e limites

| Ameaça | Resposta |
|---|---|
| Chaves aposentadas forjam o histórico a partir de uma época antiga | qualquer âncora honesta posterior ao ponto de divergência contradiz a cadeia forjada; nó novo recusa, prova de Peg-Out forjada não liga a uma âncora |
| Âncoras falsas de terceiros | só contam transações que gastam uma chave de `anchoring.keys` |
| Chave de âncora vazada publica âncoras erradas | não cria blocos nem moedas. Âncora tardia que contradiz um bloco já aplicado: o nó alerta sem reverter. **Âncora em altura futura: quando a cadeia chega lá, todos os nós recusam o bloco honesto e a rede para** (basta uma chave). Até a R7, a recuperação é por checkpoint; com a R7, por transação de recuperação com revogação (§16) |
| Bridge para de ancorar | alerta de lacuna; as alturas sem âncora ficam protegidas pela próxima âncora |
| Reorg do Bitcoin desfaz uma âncora | só contam âncoras com 6 confirmações |
| Nó sem Bitcoin | checkpoints, ou recusa explícita para validadores de rede real |

**Limite que permanece:** quorum antigo e chave de âncora comprometidos juntos podem enganar um nó novo. A defesa operacional é destruir as chaves aposentadas (§11).

### 15.10 Performance

- O índice tem uma entrada a cada `L1_ANCHOR_INTERVAL` blocos, cerca de 80 bytes cada: 1 milhão de blocos com intervalo 4 dá uns 20 MB, persistidos na tabela `anchors`.
- O poller faz uma consulta por chave a cada ciclo, paginada a partir do último txid visto.
- Na aplicação de bloco o custo é uma busca em `BTreeMap`.

### 15.11 Fases e testes

| Fase | Conteúdo | Testes |
|---|---|---|
| R6a | `anchoring { keys, max_gap_blocks }` na gênese; `OP_RETURN` v2; `AnchorIndex` com poller e tabela `anchors`; regra no sync e na aplicação de blocos; estado de conflito; alerta de lacuna; `--checkpoint` e `checkpoints.json` | âncora de chave não autorizada ignorada; primeira âncora vence e desempate por `(altura L1, txid)`; menos de 6 confirmações não conta; **nó novo recusa cadeia forjada por chaves aposentadas depois de uma rotação** (rede em processo com L1 estático); âncora tardia em conflito liga o alerta sem reverter; validador de rede real sem Esplora nem checkpoint não inicia |
| R6b | `AnchorLink` na prova de Peg-Out; REST/gRPC com `202` enquanto pendente; `verify-peg-out-proof --esplora-url` | prova forjada com cadeia de épocas de chaves aposentadas recusada; cabeçalhos que não ligam o burn ao bloco ancorado recusados; âncora que não é a primeira da altura recusada; mutação |
| Testnet ✅ | `smoke-l1.sh`: um nó novo entra tarde e sincroniza conferindo as âncoras; a prova de Peg-Out é verificada com `--esplora-url` | `smoke-l1.sh --anchored-pegout --late-node` (fases 5 e 6); `--pegin` e `--vault-rotate` continuam passando |
| R7 | troca das chaves de âncora por transação de recuperação no Bitcoin e quarentena de âncoras prematuras (desenho na §16) | §16.12 |
| R8 | âncoras com limiar (`multi_a`, assinantes remotos) (§17) | §17.12; R8a implementada (§17.16) |

### 15.12 Implementação da R6a

- **Domínio** ([anchor.rs](src/domain/anchor.rs)):
  - `AnchoringParams { keys, max_gap_blocks }` na gênese: até 3 chaves x-only válidas e distintas; `max_gap_blocks >= 1`, padrão 4096 (o intervalo de ancoragem mais as 6 confirmações L1, cerca de 1 h na mainnet). Sem chaves, as âncoras não são exigidas.
  - `anchor_key_script`: P2TR key-path (sem árvore de scripts) da chave. É o mesmo script que o signer do Bridge gasta.
  - `AnchorIndex`: a primeira âncora por altura, pela ordem `(altura L1, txid)`, e os checkpoints, que têm precedência.
  - `DomainError::AnchorConflict { height, anchored, actual }`.
- **`OP_RETURN` v2** ([l1.rs](src/domain/l1.rs)): 80 bytes com o hash do bloco. `parse_anchor_op_return_payload` aceita `QTRX`/`QTRZ` e confere o `chain_id`. O script completo tem 83 bytes, dentro do limite de relay.
- **Poller** ([l1_settlement.rs](src/adapters/l1_settlement.rs)):
  - `refresh_anchors` lê o histórico de cada chave, do mais novo ao mais antigo, paginando por `/txs/chain/{último txid}`, e para ao chegar em alturas já varridas.
  - Conta só transações confirmadas com `topo − altura ≥ 6`, a mesma regra dos Peg-Ins. A transação precisa gastar o script da chave (o `prevout` de alguma entrada) e trazer um `OP_RETURN` v2 da rede.
  - O resultado vai para um log só de acréscimos, lido pelo nó com `anchor_records_since(cursor)`, sem I/O no ator.
  - `set_anchor_keys` com o mesmo conjunto preserva o progresso da varredura.
- **Nó** ([node_actor.rs](src/adapters/node_actor.rs)):
  - Funde as âncoras novas a cada bloco aplicado e a cada `GET /health`, e persiste a vencedora de cada altura na tabela `anchors`.
  - A conferência do hash é a primeira verificação do bloco: um bloco recusado não gasta verificação ML-DSA nem consulta L1.
  - Âncora tardia em conflito: `anchor_conflict` (altura, hashes e origem `checkpoint` ou `l1:<altura>:<txid>`), métrica `qtreexo.l1.anchor.conflicts`, `GetBlocks` servido só abaixo da altura em conflito. Não há reversão.
  - Métricas `qtreexo.l1.anchor.gap_blocks` e `qtreexo.l1.anchors.indexed`. O aviso de lacuna tem histerese: dispara uma vez por excursão e só rearma quando a lacuna cai à metade.
  - Na inicialização, confere âncoras persistidas e checkpoints contra a cadeia gravada.
- **Acréscimo ao desenho: retrocesso do sufixo não ancorado.** Recusar o bloco forjado deixava o nó novo parado no histórico errado, na altura anterior à âncora.
  - Quando chega o bloco ancorado da próxima altura e ele não estende o topo, o nó desfaz os blocos desde a última altura ancorada que bate (no máximo `MAX_UNDO_HISTORY`) e devolve `AnchoredForkRewound`. O P2P retoma o sync a partir desse peer.
  - Antes, o nó confere o quorum do bloco ancorado contra o comitê agendado para aquela altura. Assim, uma chave de âncora vazada sozinha não provoca retrocesso.
  - Um comitê forjado ainda não pode estar ativo nessa altura: a ativação leva pelo menos 16 blocos, e as âncoras vêm a cada poucos blocos.
- **P2P:**
  - `AnchorConflict` conta como falha do peer (gossip `Reject`).
  - No sync unicast, o peer vai para a blacklist do gossipsub e é desconectado.
- **CLI** ([main.rs](src/main.rs)):
  - `genesis init --anchor-key` (repetível) e `--anchor-max-gap-blocks`.
  - `start --checkpoint <h>:<hash>` (repetível) e `--checkpoints-file`. O arquivo tem `genesis_hash`, conferido contra a gênese ([checkpoint_file.rs](src/adapters/checkpoint_file.rs)).
  - Com `anchoring.keys`, o Esplora é ativado e o índice é carregado antes do primeiro bloco.
  - Se a varredura falhar, um validador sem checkpoint tenta de novo com backoff por até `--l1-startup-timeout-secs` (padrão 120) e então recusa iniciar; os demais nós sobem com aviso.
  - Motivo do backoff: na testnet Docker os validadores sobem antes do Esplora. Sem ele, a regra D16 os derrubava no boot e eles entravam em crash-loop até a política de restart do Docker resolver.
  - Se `--l1-anchor-sk` não for uma chave da gênese, o nó avisa.
- **Testnet:**
  - `genesis-l1.json` leva a chave de âncora do Bridge, com `--anchor-max-gap-blocks 32`. A lacuna natural da testnet é de ~17 blocos: intervalo 4 mais 6 blocos L1 de 5 s, contra blocos L2 de ~2 s.
  - `smoke-l1.sh` exige que os 5 nós indexem a âncora da fronteira de época sem conflito.
- **Testes** ([anchor_tests.rs](tests/anchor_tests.rs), 5 de unidade em `anchor.rs`, 2 em `checkpoint_file.rs`, casos novos em `genesis_tests`):
  - `OP_RETURN` v2;
  - varredura no Esplora simulado: chave não autorizada, menos de 6 confirmações, outra rede, mempool e paginação;
  - nó novo recusa a cadeia forjada, não retrocede com o bloco ancorado sem quorum, retrocede com o verdadeiro e sincroniza o histórico ancorado; o índice sobrevive a reinício;
  - âncora tardia liga o estado de conflito sem reverter e limita o sync servido;
  - checkpoint recusa bloco e prevalece sobre âncora;
  - validador sem Bitcoin nem checkpoint não inicia, e com checkpoint inicia.
- **Limites conhecidos:**
  - Depois de reiniciar, o poller relê o histórico inteiro dos endereços de âncora. O índice persistido evita uma janela sem proteção, mas o custo de I/O cresce com o histórico.
  - Ainda não há ferramenta para gerar `checkpoints.json` de uma release.
- **Mutação:** 20 mutantes manuais em domínio, poller, nó, CLI e arquivo de checkpoints, todos mortos. Dois sobreviveram à primeira rodada e os testes foram reforçados:
  - limite de 3 chaves: o teste usava 4 chaves com duplicata;
  - varredura que não para na altura já varrida: o mock agora conta as páginas pedidas.
- **Testnet Docker (`smoke-l1.sh --vault-rotate`):** os 5 nós indexaram as âncoras das alturas 4 e 8 sem conflito, além de Peg-In e troca de cofre. Esse estágio revelou o crash-loop de boot e o aviso de lacuna oscilando, corrigidos acima.

### 15.13 R6b: prova de Peg-Out ligada a uma âncora

Status: **implementada.** Detalha a §15.7 (D15) com as decisões D18–D22. Notas de implementação na §15.13.8.

#### 15.13.1 O que a R6b fecha

Hoje a prova de Peg-Out traz o burn, a inclusão Merkle, o quorum do comitê que assinou o bloco e a cadeia de épocas desde a gênese (R4). Isso prova que **algum** comitê legítimo, segundo a cadeia de épocas, finalizou o burn. Mas, como na §15.1, um quorum aposentado consegue montar uma cadeia de épocas válida e um burn forjado que nunca existiu na cadeia canônica. Quem paga Peg-Outs na L1 é justamente o alvo desse ataque.

A R6b liga o bloco do burn, por hash, a um bloco ancorado no Bitcoin por uma chave autorizada. Um burn forjado não consegue ser ancestral do bloco honesto ancorado.

#### 15.13.2 Formato (D18)

```rust
pub struct PegOutBurnProof {
    // ... campos atuais (receipt, burn_tx, merkle_proof, block_header, votes, committee, epoch_chain)
    pub anchor_link: Option<AnchorLink>,
}

pub struct AnchorLink {
    /// Cabeçalhos das alturas burn+1 ..= anchored_height, em ordem (vazio se o próprio bloco
    /// do burn é o ancorado). No máximo MAX_ANCHOR_LINK_HEADERS = 1024.
    pub headers: Vec<BlockHeader>,
    /// Âncora que o montador da prova usou (informativo: o verificador completo não confia
    /// nesses campos, ver D21).
    pub l1_txid: Hash256,
    pub l1_block_height: u64,
}
```

- **Conferência da ligação (offline, pura, no domínio):** `headers[0].prev_block_hash == hash(block_header)` e `headers[i].prev_block_hash == hash(headers[i-1])`. As alturas são consecutivas e o `chain_id` é o da rede. O alvo é `(altura, hash)` do último cabeçalho, ou do próprio bloco do burn se a lista estiver vazia.
- **Sem assinaturas nos cabeçalhos:** a ligação por hash basta. Quem decide que aquele hash é canônico é a âncora (ou o checkpoint), não um quorum. Isso mantém a prova pequena: com âncora a cada 4 blocos são no máximo 3 cabeçalhos, ~1 KB em postcard.
- **Limite de 1.024 cabeçalhos:** contém o tamanho da prova (~300 KB) mesmo se o Bridge ficar um tempo sem ancorar. Na prática exige `L1_ANCHOR_INTERVAL ≤ 1024`, que fica documentado. Se a primeira âncora estiver mais longe, a prova fica pendente com esse motivo.
- **Quem monta usa a primeira altura ancorada ≥ burn** (menor prova). **Quem verifica aceita qualquer altura ≥ burn**, desde que seja a âncora vencedora daquela altura. Assim uma prova antiga continua verificável mesmo que se queira ligá-la a uma âncora posterior.
- **Quebra de formato** da prova (campo novo, postcard), aceitável na fase de dev.

#### 15.13.3 Montagem no nó e API (D20)

- `get_pegout_proof` consulta o `AnchorIndex` da R6a com `first_anchor_from(burn_height)`, lê os cabeçalhos do banco e monta o `AnchorLink`. É um custo de leitura pequeno, sem I/O de L1.
- **Estados da resposta:**

| Situação | REST `GET /l1/pegouts/{txid}/{vout}/proof` | gRPC `GetPegOutProof` | CLI `peg-out-proof` |
|---|---|---|---|
| Ligada a uma âncora | `200` com `anchor_link` | `OK`, `anchored_height` preenchido | imprime a prova |
| Rede sem `anchoring.keys` (dev) | `200` sem `anchor_link` | `OK` | imprime a prova |
| Âncora ainda sem 6 confirmações, ou a primeira está a mais de 1.024 blocos | `202` com `{"status":"pending","burn_height","anchored_height","reason"}` e `Retry-After: 30` | `FAILED_PRECONDITION` com o motivo | erro com o motivo |
| Nó em `anchor_conflict` numa altura ≤ alvo | `409` | `FAILED_PRECONDITION` | erro |
| `?allow_unanchored=true` / `allow_unanchored` / `--allow-unanchored` | `200` sem `anchor_link` (inspeção) | `OK` | imprime a prova |

- O `409` evita que um nó cujo próprio histórico contradiz uma âncora entregue provas daquela faixa.
- O gRPC ganha `allow_unanchored` no request e `anchored_height` / `anchor_l1_txid` na resposta. Os bytes postcard já incluem o vínculo.

#### 15.13.4 Verificação (D19, D21)

`qtreexo verify-peg-out-proof --proof p.json --genesis genesis.json` ganha três modos:

1. **Completa: `--esplora-url <url>`.**
   - O verificador relê no Esplora o histórico das `anchoring.keys` da gênese, com o mesmo `refresh_anchors` da R6a, e monta um `AnchorIndex`.
   - A âncora **vencedora** na altura do alvo precisa ter exatamente o hash do alvo.
   - Isso cobre de uma vez: transação existente, 6 confirmações, gasto de uma chave autorizada, `OP_RETURN` v2 da rede e "primeira da altura".
   - O `l1_txid` da prova não é usado como verdade (D21). Se divergir do vencedor, o verificador só avisa, porque a prova pode ter sido montada antes de uma âncora mais antiga aparecer.
2. **Por checkpoint: `--checkpoint h:hash` / `--checkpoints-file`.** O alvo precisa coincidir com um checkpoint. Serve para quem confia na release e não tem Bitcoin.
3. **Inspeção (nenhuma das anteriores):**
   - confere só a ligação dos cabeçalhos e imprime `NOT anchored: inspection only`;
   - em rede com `anchoring.keys`, sai com erro, a menos que se passe `--allow-unanchored`;
   - em rede sem chaves, o comportamento atual se mantém.

Em todos os modos continuam valendo a cadeia de épocas e o quorum sobre o burn (a âncora ordena, não valida). A saída de sucesso passa a dizer, por exemplo, `anchored at L2 12 by L1 tx … (L1 height 845, verified via Esplora)`.

#### 15.13.5 Ameaças e limites

| Caso | Resultado |
|---|---|
| Burn forjado por quorum aposentado, cadeia de épocas válida | os cabeçalhos não chegam ao hash da âncora vencedora: recusado no modo completo e no de checkpoint |
| Prova com `l1_txid` de uma âncora não autorizada ou de outra rede | ignorado: o verificador usa só o índice que montou a partir das chaves da gênese |
| Âncora alvo não é a primeira da altura | recusado: a vencedora tem outro hash |
| Prova montada antes de a âncora confirmar | o nó responde `202`; o verificador completo recusa até haver 6 confirmações |
| Chave de âncora vazada ancora um hash falso numa altura futura | as provas de burns anteriores ligam à âncora seguinte; um burn só fica sem prova se todas as âncoras posteriores forem falsas (falha de disponibilidade). A recuperação é por checkpoint (§15.8) |
| Quorum aposentado + chave de âncora vazada juntos | continua sendo o limite da §15.9 |

Custo da verificação completa: uma leitura paginada do histórico de até 3 endereços. Num verificador de longa duração (um custodiante), essa leitura pode ser reaproveitada mantendo o `BitcoinEsploraSettlement` vivo. Para a CLI, uma leitura por execução basta.

#### 15.13.6 Testes e testnet (D22)

- **Domínio:** ligação válida com 0, 1 e N cabeçalhos; recusa de cabeçalho fora de ordem, `prev_block_hash` quebrado, altura pulada, outro `chain_id`, mais de 1.024 cabeçalhos e alvo abaixo do burn.
- **Nó:** `200` com vínculo depois do `register_anchor`; `202` antes; `409` em conflito; `allow_unanchored`; rede sem chaves sem vínculo. Mesmo conjunto no gRPC.
- **Prova forjada:** quorum aposentado montando burn e cadeia de épocas próprios, com o índice da rede honesta. O modo completo recusa (Esplora simulado com as âncoras honestas) e o modo de checkpoint também.
- **"Primeira âncora":** Esplora simulado com duas âncoras autorizadas na mesma altura; a prova ligada à perdedora é recusada.
- **CLI:** os três modos, incluindo a saída com erro sem âncora em rede ancorada.
- **Mutação**, como nas fases anteriores.
- **Testnet:** fase `[5/6]` no `smoke-l1.sh --anchored-pegout`:
  1. o validator-0 queima recompensas num Peg-Out remoto (`peg-out --rpc-url`, como no `smoke.sh --rotate`);
  2. o script espera o `202` virar `200` (a próxima âncora chega a 6 confirmações);
  3. roda `verify-peg-out-proof --esplora-url http://172.28.0.21:3002` num contêiner da rede Docker;
  4. a mesma prova sem `anchor_link`, ou com o último cabeçalho adulterado, é recusada.

  E a fase `[6/6]` (`--late-node`): um observador (`late-node`, perfil `late` do compose, porta 8086) sobe no meio da rodada, sincroniza pelo Bridge, indexa as âncoras e concorda com o bloco ancorado, sem `anchor_conflict`. O job `testnet-l1` da CI roda as duas fases.

#### 15.13.7 Fora da R6b

- Ferramenta para gerar o `checkpoints.json` de uma release.
- Troca da chave de âncora: R7 (§15.8).

#### 15.13.8 Notas de implementação

- **Domínio:** `AnchorLink::target` (`src/domain/l1.rs`) confere tamanho, `chain_id`, alturas consecutivas e encadeamento por `prev_block_hash`, e devolve `(altura, hash)` do alvo. `verify_anchor_target` (`src/domain/anchor.rs`) exige uma entrada no índice (âncora ou checkpoint) e o mesmo hash; sem entrada a prova é inválida, hash diferente é `AnchorConflict`.
- **Nó:** `get_pegout_proof` atualiza o índice antes de montar. `anchor_link_for` devolve `PegOutProofPending` (sem âncora madura, primeira âncora a mais de 1.024 blocos, ou nó ainda abaixo da altura ancorada) e `PegOutProofConflict` (conflito numa altura ≤ alvo, ou cabeçalho local com hash diferente do ancorado).
- **API:** REST `202` + `Retry-After: 30` com `PegOutProofPendingJson`, `409` em conflito; gRPC `FAILED_PRECONDITION`, `allow_unanchored = 4`, `anchored_height = 7`, `anchor_l1_txid = 8`.
- **CLI:** `peg-out-proof --allow-unanchored`; `verify-peg-out-proof --esplora-url | --checkpoint | --checkpoints-file | --allow-unanchored`. O modo Esplora usa `scan_authorized_anchors` (`src/adapters/l1_settlement.rs`), que roda o mesmo `refresh_anchors` do poller. `--esplora-url` com gênese sem `anchoring.keys` é erro.
- **Âncora no próprio bloco do burn:** a lista de cabeçalhos fica vazia e o nó compara o hash da âncora com o do bloco do burn (achado da mutação: antes a comparação era pulada nesse caso e só o `anchor_conflict` protegia).
- **Limite de 1.024:** a regra fica em `anchor_link_len` (domínio), com teste de fronteira; um teste de nó com mais de 1.024 blocos levaria ~4,5 min.
- **Testes:** `tests/pegout_anchor_tests.rs` (domínio, nó, REST, gRPC, CLI com Esplora simulado, prova forjada por quorum aposentado, âncora perdedora, conflito por checkpoint abaixo da âncora, âncora acima do topo do nó).
- **Mutação:** 19 de 21 mortos. Sobrevivem a chamada de `anchor_link_len` no nó (só uma cadeia com mais de 1.024 blocos a cobriria; a regra tem teste unitário) e a comparação final de hash, que é defesa em profundidade: `refresh_anchor_index` roda antes e já marca `anchor_conflict` quando o bloco local diverge da âncora.


## 16. R7: troca das chaves de âncora pelo Bitcoin

Status: **aprovada (D23–D32); R7a implementada (§16.13); R7b implementada (§16.14 desenho, §16.15 implementação).** Substitui a ideia inicial da §15.8 (D17, "reaproveitar o `VaultUpdate`") pelas decisões D23–D30 (§13). A análise que levou a esta versão está na §16.11.

### 16.1 O problema

As chaves de âncora (`anchoring.keys`, até 3) estão fixas na gênese:

- **Perdidas:** o Bridge para de ancorar. As alturas novas ficam sem proteção de longo alcance, e as provas de Peg-Out ficam em `202` para sempre.
- **Vazadas:** o problema é mais grave do que a §15.9 descrevia até a R6. O nó confere a âncora em **qualquer** altura, inclusive acima do topo (`AnchorIndex::check` em `apply_package`). Quem tem uma chave vazada publica âncoras com hashes falsos em alturas futuras (topo + 50, por exemplo). Depois de 6 confirmações, quando a cadeia chega nessa altura, **todos os nós recusam o bloco honesto, e a rede para.** Basta **uma** das chaves.
- **Troca planejada** (custódia nova, HSM novo): não existe.

A R7 ataca as três coisas em camadas:
- a **quarentena** (§16.6) impede que a rede ao vivo pare;
- a **transação de recuperação** (§16.4, §16.5) troca as chaves e revoga as âncoras envenenadas, inclusive para nós novos;
- a **R8** (§16.10) faz com que uma chave vazada sozinha não consiga ancorar.

### 16.2 Princípios do desenho

1. **A recuperação não pode depender de um bloco L2.** No cenário de vazamento a cadeia está parada; qualquer mecanismo que precise incluir um update num bloco fica travado junto. Por isso a troca é uma **transação Bitcoin**.
2. **O comitê não é autoridade sobre as âncoras.** A âncora existe para proteger contra um quorum aposentado (§15.1). Um quorum (atual ou aposentado) que pudesse trocar as chaves anularia essa proteção. Também não se usa `header.l1_anchor_height`, que é escrito pela L2 e pode ser forjado.
3. **Um mecanismo só** para trocas planejadas e para emergências: menos regras, menos superfície, um único código de verificação.
4. **Tudo verificável só com a gênese e o Bitcoin**, pelo nó novo e pelo `verify-peg-out-proof --esplora-url`.

### 16.3 Quorum de recuperação na gênese (D23)

```json
"anchoring": {
  "keys": ["<x-only>", "..."],
  "max_gap_blocks": 4096,
  "recovery": {
    "keys": ["<x-only>", "<x-only>", "<x-only>"],
    "threshold": 2,
    "max_revoke_l1_blocks": 4032
  }
}
```

- **Chaves frias**, guardadas offline e em custódias separadas. Elas nunca ancoram; só autorizam trocas do conjunto de âncora.
- **Script de recuperação:** P2TR com internal key NUMS (sem key-path) e uma folha `multi_a`:

  ```text
  <k1> OP_CHECKSIG <k2> OP_CHECKSIGADD <k3> OP_CHECKSIGADD <m> OP_NUMEQUAL
  ```

  O mesmo formato serve também para 1 de 1, então há um único caminho de código.
- **Limites:** 1 ≤ `threshold` ≤ n ≤ 5. Em produção a orientação é **2 de 3**, que tolera uma perda e um roubo. Em dev, 1 de 1.
- **Obrigatório quando `anchoring.keys` não é vazio.** Sem recuperação, qualquer vazamento viraria hard fork (§16.8).
- `max_revoke_l1_blocks`: padrão 4.032 (~4 semanas), faixa 144..=52.560 (§16.5).

### 16.4 A transação de recuperação (D24, D25)

Uma transação Bitcoin comum, com tudo dentro dos padrões de relay (inclusive `OP_RETURN` ≤ 80 bytes):

```text
vin:          gasta uma saída do script de recuperação vigente     (prova a autoridade)
out 0..n-1:   P2TR de cada chave quente nova (1 ≤ n ≤ 3, distintas) (já financia as chaves)
out n:        P2TR do próximo script de recuperação (o mesmo, ou um novo para trocar a recuperação)
out n+1:      OP_RETURN "QRK1" || chain_id (4, BE) || versão (1) || n (1) || revoke_from_l1 (4, BE; 0 = sem revogação)
```

- **As chaves novas vão como saídas, não dentro do `OP_RETURN`.** Três chaves não caberiam em 80 bytes. Uma saída P2TR é padrão em qualquer nó, e o índice precisa justamente do script, porque a regra da R6 é "a âncora gasta uma saída desse script". A partir da R7 o conjunto passa a ser guardado como **scripts P2TR** (os da gênese são derivados das chaves com `anchor_key_script`).
- **De quebra, a transação financia as chaves novas:** o Bridge recebe nela o primeiro UTXO para ancorar com a chave nova.
- **Regras de validade**, conferidas igualmente pelo nó e pelo verificador:
  1. tem pelo menos `MIN_L1_CONFIRMATIONS` (6);
  2. alguma entrada gasta uma saída cujo `scriptPubKey` é o script de recuperação **vigente** naquela posição da ordem L1;
  3. há exatamente um `OP_RETURN` `QRK1` deste `chain_id`, com a versão conhecida, e as saídas `0..n` são P2TR;
  4. se `revoke_from_l1 = X ≠ 0`: `h_R − max_revoke_l1_blocks ≤ X ≤ h_R`, onde `h_R` é a altura L1 da recuperação.

  Uma transação que viola qualquer regra é ignorada inteira.
- **Ordem:** as recuperações são processadas em ordem `(altura L1, txid)`, cada uma contra o script vigente naquele ponto. Como cada recuperação gasta o UTXO de recuperação vigente e devolve o troco ao próximo script, duas recuperações sobre a mesma saída são impossíveis no Bitcoin (seria gasto duplo). Para os casos de borda (vários UTXOs no mesmo script), vale a primeira em ordem L1.
- **O mesmo mecanismo serve para tudo.** Troca planejada usa `revoke_from_l1 = 0`. Emergência por perda também. Emergência por vazamento usa `revoke_from_l1 = X`, com X anterior à primeira âncora maliciosa.
- **Ferramenta:** `qtreexo anchoring recover build | sign | finalize | broadcast`.
  - `build` monta a transação a partir do conjunto novo, de X e do UTXO de recuperação (lido no Esplora).
  - `sign` assina offline com uma chave (PSBT).
  - `finalize` junta m assinaturas.
  - Na testnet, um único comando com os m arquivos de chave.

### 16.5 Épocas de chaves e revogação (D26)

Seja a recuperação `R` na altura L1 `h_R`, trocando o conjunto `S_antigo` por `S_novo`:

```text
S_antigo vale para âncoras com altura L1 < h_R      (e, com revoke_from_l1 = X, só < X)
S_novo   vale para âncoras com altura L1 > h_R
na própria altura h_R nenhuma âncora conta (sem ambiguidade dentro do bloco)
```

- **Corte seco, sem janela de convivência.** Diferente do cofre (§10.5), uma âncora é republicável: se uma âncora da chave antiga ficar em trânsito, o Bridge ancora de novo com a nova. Uma janela deixaria a chave retirada valendo justamente quando ela pode estar vazada.
- **O índice é uma função determinística** de (gênese, recuperações válidas, todas as âncoras vistas de qualquer script já autorizado) + checkpoints. Continuam valendo "a primeira âncora autorizada vence" e o desempate `(altura L1, txid)`, aplicados só às âncoras autorizadas pela época de cada uma.
- **O nó guarda as âncoras brutas com o script que gastou** (`AnchorRecord.signer`) e as recuperações (tabela nova). As duas coisas são fatos do Bitcoin e não voltam em reorg L2. A cada recuperação nova o índice é recalculado; é um evento raro, de custo O(âncoras).
- **Revogação destrava a rede:**
  - as âncoras envenenadas (altura L1 ≥ X) somem do índice;
  - o `anchor_conflict` apoiado nelas é limpo e o limite de `get_blocks_from` é retirado;
  - o bloco honesto na altura antes envenenada passa a ser aceito, e a cadeia volta a andar **sozinha, sem release**.
- **Por que limitar X (`max_revoke_l1_blocks`):**
  - Revogar âncoras honestas custa pouco no caso normal, porque a primeira âncora do conjunto novo, no topo, cobre por hash todo o histórico abaixo.
  - No pior caso, porém, quem tivesse o quorum de recuperação **e** um quorum aposentado poderia revogar todas as âncoras desde a gênese e fazer o ataque de longo alcance completo. O limite preserva as âncoras honestas mais antigas que `h_R − max_revoke_l1_blocks`, e o atacante só pode divergir do passado recente.
  - O padrão de 4.032 (~4 semanas) cobre a demora de uma cerimônia com m custodiantes. Uma semana seria apertado.
- **Latência da recuperação:** 6 confirmações (~1 h na mainnet) depois da transmissão. A rede fica parada desde a altura envenenada até lá.

### 16.6 Bridge, alerta, quarentena e superfície (D28, D31)

- **Bridge com várias chaves:** `--l1-anchor-sk` aceita uma lista separada por vírgulas (ou `QTREEXO_L1_ANCHOR_SK`).
  - Ele ancora com uma chave cujo script está no conjunto vigente.
  - Troca de chave **assim que vê `R` minerada** (1 confirmação), porque `S_novo` vale para alturas L1 > `h_R` mesmo antes de `R` amadurecer. Se `R` cair num reorg do Bitcoin, as âncoras feitas nesse meio-tempo não contam e ele ancora de novo.
  - Sem nenhuma chave do conjunto vigente, ele não ancora e alerta.
- **Alerta `anchor_ahead_of_tip`:** dispara quando uma âncora autorizada e madura aponta para uma altura acima do topo de um nó sincronizado (topo com timestamp recente).
  - O Bridge honesto nunca ancora o que não existe, então isso é **prova de uso indevido de uma chave quente**, detectada cerca de 1 h depois do uso.
  - Aparece no `/health` (`anchor_ahead_of_tip: {l2_height, l1_height, l1_txid}`) e na métrica `qtreexo.l1.anchor.ahead_of_tip`.
  - É o gatilho operacional para a cerimônia de recuperação.
- **Quarentena de âncoras prematuras (D31).** Uma âncora honesta nunca aparece antes do bloco que ela ancora. Por isso:
  - **Regra:** um nó **sincronizado** que indexa uma âncora para uma altura acima do próprio topo a marca como **prematura** (tabela própria, sobrevive a reinícios). Ela dispara o `anchor_ahead_of_tip`, mas **não é aplicada** ao aceitar blocos (`AnchorIndex::check`) nem para o retrocesso de sufixo.
  - **Nós que não estão sincronizados** (um nó novo, ou um nó voltando de uma parada) aplicam todas as âncoras, como hoje. A proteção de longo alcance continua intacta: ela existe para eles.
  - **Sincronizado ("ao vivo")** é uma avaliação local, e só vale junto com uma âncora de tempo no Bitcoin:
    - o nó está ao vivo quando a varredura inicial de âncoras terminou (`anchor_scan_ready`), o topo tem altura > 0 e o timestamp do topo está a menos de `ANCHOR_LIVE_WINDOW_SECS` = 120 s do relógio;
    - no instante em que fica ao vivo, o nó guarda a altura L1 corrente (`live_since_l1`). Ele só coloca em quarentena âncoras **mineradas depois disso** (`l1_height > live_since_l1`). Se o nó deixa de estar ao vivo, a marca é apagada e recalculada na volta;
    - **por que não basta o timestamp (correção feita na implementação):** quem alimenta um nó em sincronização com uma cadeia forjada escolhe os timestamps dos blocos. Com blocos "recentes", o nó se acharia ao vivo e colocaria em quarentena justamente as âncoras que existem para recusar essa cadeia. Com `live_since_l1`, toda âncora que já existia quando o nó ficou ao vivo continua aplicada, mesmo se chegar atrasada (Esplora lento, chave nova varrida depois de uma recuperação);
    - como é local, a quarentena **só pode relaxar uma recusa**; nunca faz um nó aceitar um bloco que não tenha o quorum do comitê vigente.
  - **Risco residual (aceito):** um nó ao vivo e eclipsado pode receber, na janela sem âncora, blocos assinados por um quorum aposentado recentemente. Para isso, o atacante precisa ao mesmo tempo:
    - do quorum aposentado nas últimas dezenas de blocos;
    - de eclipsar o nó;
    - de uma âncora forjada minerada depois de o nó ficar ao vivo.

    O risco é da mesma ordem da janela sem âncora da R6 (§15.9). A R8 (âncoras com limiar) o reduz.
  - **Por que é seguro:**
    - as âncoras honestas nunca caem em quarentena, porque nunca estão acima do topo de um nó ao vivo;
    - dois nós que discordem sobre a quarentena divergem no máximo em liveness (um nó atrasado, que o BFT tolera até f), nunca em safety, porque a âncora só recusa;
    - um quorum aposentado não ganha nada, porque o bloco seguinte ao topo de um nó ao vivo continua exigindo o quorum atual.
  - **O que continua afetado até a recuperação:**
    - nós novos param na altura envenenada;
    - os nós ao vivo, depois de passarem por ela, entram em `anchor_conflict` (a âncora contradiz um bloco que eles têm) e não servem sync a partir dali;
    - provas de Peg-Out cuja âncora seguinte seja a envenenada ficam pendentes;
    - um validador que estava desligado durante o ataque volta sem a marcação e trava na altura até a recuperação. Se mais de f ficarem assim ao mesmo tempo, a rede perde quorum: é o caso de borda que resta.
  - A recuperação com `revoke_from_l1` (§16.5) apaga a âncora prematura para todos. A marcação deixa de importar e o `anchor_conflict` é limpo.
- **REST:** `GET /anchoring` mostra o conjunto vigente, o script de recuperação vigente, as recuperações aplicadas, as âncoras em quarentena e o alerta. Métrica `qtreexo.l1.anchor.recoveries`. O espelho gRPC fica para depois (o REST cobre o operador e a CLI).
- **Nenhuma mudança no bloco ou no cabeçalho L2.** A R7 não toca o consenso de blocos.

### 16.7 Verificação externa (D29)

- O `verify-peg-out-proof --esplora-url` lê no Bitcoin, nesta ordem:
  1. o histórico do script de recuperação, a partir da gênese;
  2. as épocas de chaves;
  3. as âncoras de cada script que já foi autorizado, filtradas pela época de cada uma.

  É o mesmo código do nó, compartilhado no domínio: uma função pura `KeyEpochs` mais o leitor paginado da R6a.
- **A prova de Peg-Out não muda.** O `AnchorLink` da R6b continua igual, porque a cadeia de custódia está toda no Bitcoin e o verificador a reconstrói sozinho.
- **`qtreexo checkpoints export --rpc-url … --every N [--at h…]`** gera o `checkpoints.json` (com `genesis_hash`). Só exporta alturas com âncora autorizada madura e recusa alturas em conflito. É a base do último recurso (§16.8) e foi adiado na §15.13.7.

### 16.8 Último recurso: emenda de release (D27)

Para quando o quorum de recuperação também se perdeu (menos de m chaves) ou foi roubado:

- A release traz no `checkpoints.json` uma **emenda**:

  ```json
  "anchoring_amendment": { "from_l1_height": Y, "revoke_from_l1": X, "keys": [...], "recovery": {...} }
  ```

  Os nós a aplicam como se fosse uma recuperação sintética na altura Y. Como a emenda é confiada pela release, X não tem limite.
- **Exige ao menos um checkpoint no arquivo.** Os checkpoints têm precedência sobre as âncoras, então também passam por cima de envenenamento feito pelo próprio quorum de recuperação roubado.
- É um hard fork que **preserva o estado** (saldos, cofres, Peg-Outs). Nós que não atualizarem ficam parados no alerta de lacuna; não seguem nada errado.
- A confiança final, nesse caso, é em quem publica a release. É o mesmo de qualquer atualização de software, e só entra depois de uma falha dupla (chaves quentes e frias).

### 16.9 Ameaças e limites

| Caso | Resultado |
|---|---|
| Uma chave quente vazada envenena alturas futuras | a **rede ao vivo continua** (quarentena, §16.6); `anchor_ahead_of_tip` avisa em ~1 h; nós novos e provas da faixa esperam a recuperação com `revoke_from_l1`, que resolve sozinha após 6 confirmações. Validadores que estavam desligados durante o ataque travam até lá |
| Chaves quentes perdidas | recuperação sem revogação; o Bridge recebe a chave nova financiada pela própria transação |
| Quorum aposentado forja cadeia e tenta trocar as chaves | não tem como: a troca é uma transação Bitcoin que exige o quorum de recuperação |
| Comitê atual comprometido | não tem papel nas âncoras: não troca chaves nem destrava nada |
| Menos de m chaves de recuperação roubadas | inofensivo; trocar o script de recuperação por uma recuperação com as chaves restantes |
| Quorum de recuperação roubado sozinho | mesmo poder de uma chave quente vazada (envenenar e parar, trocar chaves) mais revogar até `max_revoke_l1_blocks`; não cria blocos nem moedas. Saída: emenda de release (§16.8) |
| Quorum de recuperação perdido | trocas param; as chaves quentes atuais continuam ancorando. Saída: emenda de release |
| Quorum de recuperação + quorum aposentado juntos | ataque de longo alcance limitado ao passado recente (`max_revoke_l1_blocks`). É o novo limite, que substitui o da §15.9 com chaves frias, com limiar e quase nunca usadas |

### 16.10 Próximo passo: R8, âncoras com limiar (D32)

> Esboço original. O desenho da R8 está na §17, que troca o MuSig2 (n-de-n) por um script `multi_a` m-de-n (§17.2).

A quarentena e a recuperação contêm o estrago de uma chave quente vazada, mas não o impedem: nós novos e provas ficam esperando a recuperação. A R8 fecha a causa: **uma chave sozinha deixa de conseguir ancorar.**

- **Chave quente agregada MuSig2 (BIP-327)**, por exemplo 2 de 3, com cada parte em uma máquina e um custodiante diferentes. O Bridge coordena; os **assinantes remotos** guardam cada parte e assinam cada âncora.
- **Sem mudança de consenso nem de verificador.** A chave agregada vira uma output key P2TR comum, e a R7 já guarda o conjunto como scripts P2TR. A R8 entra por uma transação de recuperação que nomeia a chave agregada como chave quente.
- **O que a R8 precisa construir:**
  - protocolo de assinatura entre Bridge e assinantes (MuSig2 em duas rodadas; nonces nunca reutilizados);
  - autenticação mútua (mTLS ou chave de identidade) e allowlist;
  - política de assinatura nos assinantes, que só assinam âncoras do formato `OP_RETURN` v2 desta rede, de altura L2 já finalizada e não acima do topo que eles mesmos conferem num nó próprio. Com isso, mesmo um Bridge comprometido não obtém uma âncora envenenada;
  - tolerância a um assinante fora do ar (com 2 de 3, outros dois bastam);
  - métricas e alertas de assinatura recusada.
- **Resultado:** uma chave quente vazada vira um não-evento. Envenenar exige m vazamentos simultâneos, ou o Bridge e m−1 assinantes comprometidos que ainda burlem a política deles.
- **Fora da R8:** MuSig2 para o próprio quorum de recuperação (`multi_a` com PSBT basta para uma cerimônia rara e offline).

### 16.11 Alternativas analisadas para a emergência

| Opção | Por que não |
|---|---|
| A. Troca só do comitê no consenso + checkpoint | precisa de bloco L2, que não sai com a rede parada; precisa de release de qualquer forma; e deixa no consenso uma troca hostil possível só com o comitê |
| B. Só o comitê, com atraso | precisa de bloco L2; um nó novo não distingue a troca honesta de uma forjada por quorum aposentado |
| C. Chave de recuperação aprovando um update no bloco L2 | a ideia certa no lugar errado: o update precisa de um bloco que não sai. Virou a C′ desta seção (transação no Bitcoin) |
| D. Anúncio no Bitcoin, "o primeiro vence", com quorum do comitê | o quorum é ML-DSA e não dá para conferir no Bitcoin, então o update continua precisando de bloco L2; depende de uma suposição de tempo sobre rotações |
| E. Só release (hard fork) | correta, mas cada vazamento viraria hard fork. Fica como último recurso (§16.8) |
| Troca planejada por update no bloco L2 (desenho anterior desta seção) | um segundo caminho, mais fraco, para a mesma autoridade; mudava cabeçalho, bloco e prova (`key_chain` com cabeçalhos L2) e não funciona com a rede parada |

### 16.12 Fases e testes (D30)

| Fase | Conteúdo | Testes |
|---|---|---|
| R7a | `anchoring.recovery` na gênese (obrigatória com `keys`); script `multi_a`; parser `QRK1` e regras de validade; `KeyEpochs` (domínio, puro); poller da cadeia de recuperação; `AnchorRecord.signer`; índice recalculado por época com revogação; limpeza do `anchor_conflict` revogado; **quarentena de âncoras prematuras**; Bridge com várias chaves; `anchor_ahead_of_tip`; `GET /anchoring`; CLI `anchoring recover` | troca planejada: âncora da chave nova antes de `h_R` não conta, a da antiga depois não conta, nada conta em `h_R`; recuperação que não gasta o script vigente, de outra rede, com < 6 confirmações ou X fora do limite é ignorada; ordem L1 entre recuperações; **âncora futura envenenada: a rede ao vivo continua (quarentena), um nó novo para na altura, e a recuperação com revogação o destrava** (rede em processo com L1 estático); nó em sincronização não coloca em quarentena; a marcação sobrevive a reinício; `anchor_ahead_of_tip` dispara; mutação |
| R7b | `verify-peg-out-proof --esplora-url` seguindo as épocas; `checkpoints export`; emenda de release | prova de burn posterior a uma troca verificada via Esplora simulado; âncora revogada não sustenta prova; export recusa altura em conflito; emenda sem checkpoint é recusada e com checkpoint destrava; mutação |
| Testnet | `gen-keys.sh` cria 2 conjuntos quentes e 3 chaves de recuperação (2 de 3); o minerador financia o script de recuperação; `smoke-l1.sh --anchor-recovery`: (1) troca planejada A→B com o Bridge trocando sozinho; (2) simulação de vazamento: âncora envenenada com B numa altura futura; os 5 nós **continuam produzindo blocos** e alertam; o `late-node`, iniciado nessa hora, **para** na altura envenenada; recuperação B→C com `revoke_from_l1`; (3) o `late-node` destrava e sincroniza até o topo; (4) prova de Peg-Out posterior verificada via Esplora | job `testnet-l1` cobre a fase |

Recomendação: duas rodadas, como na R6. A R7a fecha a falha operacional: a rede ao vivo não para, e a troca e o destravamento acontecem sem nova cadeia. A R7b fecha a verificação externa e o último recurso. Depois vem a R8 (§16.10).

### 16.13 Implementação da R7a

**Domínio (`src/domain/anchor_recovery.rs`, puro).**
- `RecoveryParams` com validação, folha `multi_a` e spend info (chave interna NUMS).
- `parse_recovery_tx`: payload `QRK1` de 14 B, saídas P2TR distintas e exatamente um payload.
- `KeyEpochs::from_genesis(..).with_recoveries(..)`:
  - as recuperações são ordenadas por (altura L1, txid);
  - cada uma precisa gastar o script de recuperação vigente;
  - a revogação vale se X = 0, ou se X ≤ `h_R` e `h_R` − X ≤ `max_revoke_l1_blocks`;
  - a época antiga termina em `h_R` (ou em X) e a nova começa em `h_R` + 1.
- `AnchorRecord.signer` é a chave de saída P2TR que a âncora gasta.
- `AnchorIndex` guarda todas as âncoras brutas e escolhe as vencedoras só entre as autorizadas pela época. `set_epochs` recalcula tudo.
- A quarentena é um conjunto de txids. `expected_enforced`, `latest_anchored_height` (o `anchored_height` do `/health`) e `first_anchor_from` (a âncora de uma prova de Peg-Out) ignoram as âncoras em quarentena.

**Armazenamento.**
- `anchors_v2`: chave `l1_txid || signer`.
- `anchor_recoveries`: chave txid.
- `anchor_quarantine`: chave txid. A marcação sobrevive a reinícios.

**Esplora.**
- O poller segue a cadeia de recuperação até um ponto fixo: cada recuperação madura pode apontar para um novo script, que também é varrido.
- Ele varre o histórico de **toda chave já autorizada**. É a época que decide o que conta.
- `signing_epochs` inclui as recuperações com 1 confirmação. O Bridge escolhe a chave de assinatura (`signing_keypair`) entre as configuradas.
- `scan_authorized_anchors` devolve âncoras e recuperações. O `verify-peg-out-proof --esplora-url` monta o índice com as épocas, o que adianta parte da R7b.

**Nó.**
- `refresh_anchor_index` faz, em ordem: liveness (`live_since_l1`), merge das recuperações, quarentena e alerta.
- Quando uma recuperação muda as épocas, o nó recalcula o índice, limpa o `anchor_conflict`, re-checa as alturas ancoradas ≤ topo e emite `NodeEvent::AnchorsRevised`.
- Ao receber esse evento, o P2P tira da lista negra os peers banidos por conflito de âncora e pede de novo os blocos a partir de topo + 1.
- Depois de aplicar um bloco, uma âncora em quarentena que o contradiga leva o nó ao estado de conflito. É um alerta, sem reverter nada.

**Superfície.**
- `GET /anchoring` e o `/health` (`anchor_ahead_of_tip`).
- Métricas `qtreexo.l1.anchor.recoveries` e `qtreexo.l1.anchor.ahead_of_tip`.
- Gênese: `genesis init --recovery-key ... --recovery-threshold m --max-revoke-l1-blocks N`. O arquivo grava o endereço da recuperação, que é conferido na leitura.
- CLI:
  - `qtreexo anchoring status`;
  - `anchoring recover build | sign | finalize`: pacote JSON com a tx sem assinatura, o prevout e o quorum. O `build` confere no Esplora que o script gasto é o vigente. O `finalize` monta a witness `multi_a` com exatamente m assinaturas, na ordem inversa das chaves, com push vazio para quem não assina;
  - `anchoring publish-raw`: exercício que simula uma chave vazada, só para redes de teste.

**Testes.**
- `tests/anchor_recovery_tests.rs` (rede em processo com L1 estático):
  - âncora futura envenenada: a rede ao vivo continua, o nó novo para na altura e a recuperação com revogação o destrava;
  - troca planejada nas bordas de `h_R`;
  - recuperações inválidas são ignoradas;
  - a quarentena sobrevive a reinício;
  - âncora minerada antes de o nó ficar ao vivo continua aplicada mesmo se chegar atrasada;
  - nó que não está ao vivo nunca coloca em quarentena: varredura inicial em andamento, ou topo mais antigo que a janela (`NodeConfig.anchor_live_window_secs`, configurável para o teste);
  - o bloco envenenado, com quorum válido do falsificador, não faz o nó ao vivo retroceder para o histórico forjado.
- `tests/anchor_tests.rs`: Esplora simulado seguindo a cadeia de recuperação, ignorando um `QRK1` que não gasta o script, e trocando a chave do Bridge com 1 confirmação.
- Testes unitários do pacote de recuperação: limiar exato, ordem da witness e pacote adulterado.
- `GET /anchoring` no teste REST.
- Testnet: `smoke-l1.sh --anchor-recovery`, no job `testnet-l1`. O `bitcoind` aceitou as duas transações de recuperação 2-de-3, o que valida a witness `multi_a` contra o consenso.
- Mutação: 23 de 23 mutantes mortos. Cobre épocas, revogação, índice, quarentena, liveness, retrocesso, poller e montagem da witness.

### 16.14 Desenho da R7b (aprovado com as recomendações da §16.14.7)

#### 16.14.1 O que a R7a já entregou do escopo original da R7b

- O `verify-peg-out-proof --esplora-url` já reconstrói as épocas a partir da cadeia de recuperação lida no Bitcoin (§16.7, primeira parte da D29).
- A testnet já verifica uma prova feita depois de duas recuperações.

Falta cobrir isso com testes em processo, inclusive o caso de uma âncora revogada que não pode sustentar uma prova.

A R7b fica com quatro entregas:
1. a emenda de release (D27);
2. `checkpoints export` (D29), com `checkpoints amend` para escrever a emenda;
3. a revisão do pacote de recuperação pelos custodiantes (`recover show`);
4. o espelho gRPC de `/anchoring`.

#### 16.14.2 Emenda de release (D27)

**Formato.** O `checkpoints.json` ganha uma lista opcional de emendas:

```json
{
  "genesis_hash": "<hex>",
  "checkpoints": [ { "height": 4096, "block_hash": "<hex>" } ],
  "anchoring_amendments": [
    {
      "from_l1_height": 912345,
      "revoke_from_l1": 912000,
      "keys": ["<x-only>"],
      "recovery": { "keys": ["<x-only>", "..."], "threshold": 2, "max_revoke_l1_blocks": 4032 },
      "reason": "recovery quorum compromised (incident 2027-03)"
    }
  ]
}
```

- **Por que lista, e não um objeto:** cada release acumula as emendas anteriores. Um nó novo, com a release mais recente, precisa reconstruir a mesma história que os nós antigos.
- `reason` é só informativo.
- O `genesis_hash` do arquivo já amarra a emenda à rede.

**Semântica.** A emenda é uma recuperação sintética na altura L1 Y = `from_l1_height`, com revogação a partir de X = `revoke_from_l1`, sem limite. `KeyEpochs::from_rules(genesis, amendments).with_recoveries(records)` processa os eventos em ordem de altura L1. Para cada emenda (Xᵢ, Yᵢ):
- as recuperações com altura L1 em [Xᵢ, Yᵢ] são **nulas**: um quorum de recuperação roubado pode ter instalado chaves do atacante nessa faixa;
- a época em vigor termina em Xᵢ, e nada conta entre Xᵢ e Yᵢ;
- uma nova época começa em Yᵢ + 1 com `keys`;
- o script de recuperação vigente passa a ser o de `recovery`, assim como o `max_revoke_l1_blocks`;
- as recuperações depois de Yᵢ precisam gastar o script novo. As anteriores a Xᵢ continuam valendo normalmente.

O processamento é determinístico na gênese, nas emendas e nos registros do Bitcoin, e é a mesma função para o nó e para o verificador.

**Regras do arquivo:**
- emenda **exige ao menos um checkpoint** no mesmo arquivo (D27). Os checkpoints têm precedência sobre as âncoras, então fixam o histórico honesto mesmo contra âncoras de chaves que a emenda não alcança;
- X ≤ Y, as emendas vêm em Y estritamente crescente, e `keys` e `recovery` são validados como na gênese;
- rede sem `anchoring.keys` na gênese recusa emendas: emenda não liga ancoragem numa rede que não a tinha.

**No nó:**
- a emenda vem de `--checkpoints-file` / `QTREEXO_CHECKPOINTS_FILE`, como os checkpoints. Fica na configuração e não é gravada no banco: quem define a regra é a release, e é a mesma fonte dos checkpoints;
- o `L1Settlement::set_anchoring` passa a receber `AnchoringRules { params, amendments }`. Assim o poller do Esplora também varre o script de recuperação da emenda e as chaves que ela instala;
- o Bridge assina com a chave da emenda, que precisa estar no seu `--l1-anchor-sk`;
- `GET /anchoring` lista as emendas aplicadas, com o hash de cada uma, para os operadores conferirem que rodam a mesma release;
- nó sem a emenda continua parado no alerta de lacuna ou de conflito. Ele não segue nada errado: só deixa de acompanhar (é o hard fork que preserva o estado).

**No verificador:** `verify-peg-out-proof --esplora-url --checkpoints-file` aplica as emendas do arquivo.

#### 16.14.3 `qtreexo checkpoints export` e `checkpoints amend` (D29)

```bash
qtreexo checkpoints export --rpc-url <nó> --esplora-url <url> --genesis genesis.json \
  --every 4096 [--at <h> ...] [--merge checkpoints.json] --out checkpoints.json
qtreexo checkpoints amend --file checkpoints.json --from-l1-height Y --revoke-from-l1 X \
  --anchor-key <x-only> --recovery-key ... --recovery-threshold m --reason "..."
```

- **Recomendação: duas fontes independentes.**
  - O export lê as âncoras no Bitcoin (`scan_authorized_anchors` + épocas + emendas já no arquivo) e os hashes dos blocos no nó (`GET /blocks/{h}`). Só exporta a altura se os dois concordam.
  - Assim, quem gera a release não confia sozinho no nó nem no Esplora.
- **O que entra no arquivo:**
  - só alturas com âncora autorizada madura e fora da quarentena;
  - com `--every N`, a maior altura ancorada em cada janela [kN, (k+1)N);
  - com `--at h`, a altura precisa estar ancorada, senão erro.
- **O que o export recusa:**
  - um nó em `anchor_conflict` em qualquer altura ≤ a maior altura exportada;
  - um hash do nó que difere da âncora.
- `--merge` mantém os checkpoints e as emendas de um arquivo anterior e recusa conflitos.
- **`amend`:**
  - recusa o arquivo sem checkpoint;
  - avisa quando o checkpoint mais novo é anterior à última altura ancorada antes de X, porque então ele não fixa o trecho atacado;
  - grava o arquivo validado.

#### 16.14.4 Revisão do pacote pelos custodiantes

Hoje o custodiante assina um pacote que não lê. A proposta:
- **`qtreexo anchoring recover show --package rec.json --genesis genesis.json`**, offline, mostra:
  - a rede e o chain id;
  - a saída gasta e o troco;
  - as novas chaves de âncora com os endereços;
  - o próximo quorum e o endereço dele;
  - `revoke_from_l1` e a taxa;
  - as assinaturas já presentes.

  Confere também que o script gasto é o da gênese ou o do quorum informado.
- **O `sign` imprime o mesmo resumo** no stderr antes de assinar.
- **`--expect-new-anchor-key <x-only>` (opcional) no `sign`:** recusa assinar se o pacote instalar outra chave, protegendo contra um coordenador malicioso.

#### 16.14.5 Espelho gRPC

`rpc GetAnchoring(GetAnchoringRequest) returns (AnchoringStatusMsg)`, só leitura, com os mesmos campos do `GET /anchoring`, inclusive as emendas.

#### 16.14.6 Testes

| Área | Testes |
|---|---|
| Domínio | emenda nula as recuperações em [X, Y]; recuperação depois de Y só vale se gasta o script da emenda; nada conta entre X e Y; duas emendas em sequência; X > Y, Y fora de ordem, chave inválida e emenda em rede sem ancoragem são recusados |
| Arquivo | emenda sem checkpoint recusada; `genesis_hash` errado recusado; ida e volta do JSON |
| Nó (em processo, L1 estático) | rede travada por âncora envenenada **e** quorum de recuperação perdido: nó novo para; com a release (checkpoint + emenda) ele sincroniza; o Bridge troca para a chave da emenda; `/anchoring` mostra a emenda; nó sem a release continua parado |
| Verificador | prova posterior a uma recuperação, via Esplora simulado; âncora revogada não sustenta a prova; prova verificada com emenda vinda de `--checkpoints-file` |
| Export | só alturas ancoradas e fora da quarentena; `--every` e `--at`; recusa nó em conflito e divergência entre nó e Esplora; o arquivo gerado é lido por `load_checkpoints_file`; `--merge` |
| CLI de recuperação | `show` detecta pacote adulterado; `sign --expect-new-anchor-key` recusa chave diferente |
| gRPC | `GetAnchoring` espelha o REST |
| Testnet | `smoke-l1.sh --anchor-amendment`, depois da fase de recuperação. Simula a perda do quorum (envenena com C e não recupera), gera a release com `checkpoints export` + `amend` (chave D nova), reinicia os nós com o arquivo (atualização em rolagem) e mostra que o `late-node` destrava, o Bridge ancora com D e o estado (saldos, cofres) se preserva |
| Mutação | regras da emenda, export e verificador |

#### 16.14.7 Decisões abertas (recomendação em negrito)

1. Emendas em lista ou objeto único: **lista**, acumulada a cada release.
2. Onde a emenda vive no nó: **configuração (`--checkpoints-file`), como os checkpoints**; alternativa: gravar no banco, o que deixa um erro de operador permanente.
3. Fontes do export: **Bitcoin para as âncoras e nó para os hashes, obrigatoriamente as duas**; alternativa: só o índice do nó.
4. Fase da testnet com reinício em rolagem: **sim**, no job `testnet-l1`. Acrescenta 2 a 3 minutos.
5. `recover show` e `--expect-new-anchor-key`: **sim**, porque fecha a assinatura às cegas.

#### 16.14.8 Fora da R7b

- Âncoras com limiar (R8, §16.10).
- Distribuição assinada da release, isto é, assinatura do `checkpoints.json`. É problema do processo de release, que já confia no binário.

### 16.15 Implementação da R7b

**Domínio (`src/domain/anchor_recovery.rs`, puro).**
- `AnchoringAmendment` (Y, X, chaves, quorum, `reason`) com `validate` e `hash` (BLAKE3 com contexto próprio, sem o `reason`). `validate_amendments` exige Y estritamente crescente.
- `KeyEpochs::from_rules(params, amendments)` guarda as regras (chaves da gênese, script de recuperação, `max_revoke_l1_blocks` e as emendas resolvidas em chaves de saída). `with_recoveries` reconstrói as épocas do zero a cada chamada, intercalando recuperações e emendas por altura L1:
  - recuperações em [Xᵢ, Yᵢ] de qualquer emenda são descartadas antes da ordenação;
  - a emenda corta **todas** as épocas em Xᵢ (`until_l1 = min(until_l1, Xᵢ)`), então uma emenda posterior com X anterior ao Y da anterior também anula a época dela;
  - o script de recuperação e o `max_revoke_l1_blocks` passam a ser os da emenda.
- `AnchoringRules { params, amendments }` em `domain/anchor.rs`, com `key_epochs()`. É o que o nó, o settlement, o verificador e o CLI recebem.

**Arquivo (`src/adapters/checkpoint_file.rs`).**
- `load_checkpoints_file` devolve `ReleaseFile { checkpoints, amendments }`. `checkpoints_to_json` escreve o arquivo validado.
- Regras: emenda sem checkpoint é recusada na leitura e na escrita; a rede sem `anchoring.keys` é recusada quando as regras são montadas (`key_epochs`).
- Export puro e testável: `select_export_heights` (âncoras autorizadas, fora da quarentena, em `1..=topo`; `--every`/`--at`) e `confirm_with_node` (hash do nó igual ao da âncora; recusa conflito até a maior altura). `blocking_conflict_height` ignora o alerta causado pela própria âncora em quarentena: sem isso, o export recusaria justamente o nó ao vivo que precisa gerar a release depois de um vazamento.

**Nó e settlement.** `NodeConfig.anchoring` e `L1Settlement::set_anchoring` recebem `AnchoringRules`. O poller do Esplora passa a varrer o script de recuperação e as chaves da emenda. O `main` lê as emendas do `--checkpoints-file`, valida contra a gênese e registra os hashes. `GET /anchoring` ganhou `amendments` (hash, Y, X, chaves, script de recuperação, motivo) e o `max_revoke_l1_blocks` passou a ser o do quorum vigente.

**Verificador.** `verify-peg-out-proof --esplora-url --checkpoints-file` monta as épocas com as emendas do arquivo.

**CLI.**
- `qtreexo checkpoints export` e `checkpoints amend` (`src/cli_checkpoints.rs`). `amend --file -` lê da entrada padrão e escreve na saída, para encadear com o export dentro de um container sem shell.
- `anchoring recover show` (resumo lido da própria transação: saída gasta, chaves novas com endereço, próximo quorum, troco, revogação, taxa, assinaturas; recusa rede errada e quorum desconhecido) e `recover sign --expect-new-anchor-key`. O `sign` imprime o resumo antes de assinar.
- `recover build --checkpoints-file`: usa o quorum da última emenda como padrão e o `max_revoke_l1_blocks` do quorum vigente.

**gRPC.** `GetAnchoring` → `AnchoringStatusMsg`, mapeado por `anchoring_status_to_proto` a partir do mesmo `AnchoringStatus` do REST.

**Testes.**
- Domínio: emenda anula recuperações na janela e troca o quorum; recuperação depois de Y só vale gastando o script da emenda e respeitando o limite de revogação dela; emenda posterior que revoga para dentro da anterior; validação (X > Y, chaves, quorum, Y fora de ordem ou repetido, rede sem ancoragem) e hash sem o `reason`.
- Arquivo: ida e volta, emenda sem checkpoint, X > Y; export por janela, `--at`, quarentena, conflito e divergência com o nó.
- Nó em processo: rede com âncora envenenada **e** quorum roubado (o atacante instala C): sem a release o nó novo para; com checkpoint + emenda ele sincroniza, `/anchoring` mostra a emenda, só âncoras de D contam e recuperações do script antigo são ignoradas.
- Esplora simulado: com a emenda, a recuperação na janela é nula, a âncora de A depois de X não conta, a de D conta e o Bridge assina com D.
- Verificador (binário): âncora revogada pela emenda não sustenta a prova; âncora de D sustenta.
- CLI: export/`--merge`/divergência/`amend` com e sem aviso de cobertura, arquivo sem checkpoint e Y fora de ordem; `recover show` com pacote adulterado e quorum desconhecido; `sign --expect-new-anchor-key`.
- gRPC: `GetAnchoring` igual ao `GET /anchoring`.
- Testnet: `smoke-l1.sh --anchor-amendment` (fase 6, no job `testnet-l1`), com a chave D e o quorum novo gerados pelo `gen-keys.sh` e o overlay `docker-compose.release.yml` para o reinício em rolagem.
- Mutação: 20 de 20 mutantes mortos (janela [X, Y] nas duas bordas, intercalação, corte de todas as épocas, script e limite de revogação da emenda, validação, regra do checkpoint, seleção e conferência do export, alerta da quarentena, verificador, `--expect-new-anchor-key` e aviso do `amend`). O mutante da borda X sobreviveu na primeira rodada e ganhou teste próprio.

## 17. R8: âncoras com limiar

Status: **R8a implementada (§17.16); R8b em desenho.** Revisa a D32 e propõe as D33–D40 (§17.13, §17.15). Substitui o esboço da §16.10.

### 17.1 O que a R8 fecha

Até a R7, uma única chave quente vazada envenena alturas futuras:
- a quarentena mantém a rede ao vivo;
- nós novos, provas de Peg-Out da faixa e validadores que estavam desligados esperam a recuperação (cerimônia mais 6 confirmações);
- sobra o risco residual da §16.6 (nó eclipsado + quorum aposentado + âncora forjada).

A R8 fecha a causa: **uma chave sozinha não forma uma âncora válida no Bitcoin.** Para envenenar, o atacante precisa de m chaves, ou do Bridge mais m assinantes que burlem a própria política (§17.6).

**O que não muda:** índice de âncoras, épocas, recuperação `QRK1`, quarentena, verificador externo, prova de Peg-Out, bloco e cabeçalho L2.

### 17.2 Revisão da D32: script `multi_a` em vez de MuSig2

O esboço (§16.10) falava em "MuSig2 2 de 3", mas o MuSig2 (BIP-327) é **n-de-n**: com três partes, perder uma para a âncora. Um limiar real com uma chave agregada exige FROST.

O índice confere só duas coisas (`anchor_from_tx`, `spends_output_key`):
1. a transação gasta uma saída cuja **output key** P2TR está no conjunto vigente;
2. ela traz o `OP_RETURN` v2 da rede.

Ele não olha a witness, e a validade do gasto fica com o consenso do Bitcoin. Por isso qualquer P2TR serve de "chave de âncora", inclusive um script m-de-n. A R7 já aceita isso hoje: uma recuperação pode instalar uma saída assim.

| Opção | Limiar real | Rodadas | Estado secreto por assinatura | Índice/verificador | Custo por âncora |
|---|---|---|---|---|---|
| A. MuSig2 agregado | não (n-de-n) | 2 | nonce secreto; reutilizar vaza a chave | sem mudança | igual ao atual |
| B. Três agregados MuSig2 2-de-2 nos 3 slots do conjunto | só 2 de 3 | 2 | idem | sem mudança | igual |
| C. FROST (key path) | sim | 2, mais DKG | nonces e cerimônia de DKG; biblioteca externa (k256) | sem mudança | igual |
| **D. Tapscript `multi_a` m-de-n (internal key NUMS)** | **sim, até 5** | **1** | **nenhum** | **sem mudança** | **~+70 vB** |

**Recomendação: D.**
- **É o mesmo script e o mesmo código da recuperação da R7:** `multi_a`, NUMS, witness na ordem das chaves, PSBT.
- **Uma rodada, sem estado.** O assinante recebe a transação, confere, assina (BIP-340 com aux rand) e esquece. Não há nonce para guardar, sincronizar ou reutilizar por engano depois de um crash. Some a classe de bugs mais perigosa do MuSig2/FROST.
- **Tolera assinante fora do ar** sem protocolo extra: quaisquer m servem.
- **Custo:** ~70 vB por âncora (duas assinaturas, o script e o control block), cerca de 700 sats a 10 sat/vB. A privacidade não pesa, porque a âncora é pública por definição.
- MuSig2 e FROST só ganhariam no tamanho; não compensa a complexidade nem o risco de nonce.

### 17.3 Gênese, recuperação e emenda com políticas (D33)

```json
"anchoring": {
  "signers": { "keys": ["<x-only>", "<x-only>", "<x-only>"], "threshold": 2 },
  "max_gap_blocks": 4096,
  "recovery": { "keys": ["..."], "threshold": 2, "max_revoke_l1_blocks": 4032 }
}
```

- **`anchoring.signers` substitui `anchoring.keys`** (quebra de formato, cadeia nova). O script é um P2TR com internal key NUMS e uma folha `multi_a`. O atual `recovery_script` vira um `threshold_script(keys, m)` usado pelos dois papéis.
- **Limites:** 1 ≤ m ≤ n ≤ 5, chaves distintas.
  - Recusar chave que esteja ao mesmo tempo nos assinantes e na recuperação, porque isso juntaria a chave quente e a fria.
  - Produção: 2 de 3. Dev: 1 de 1, pelo mesmo caminho de código.
- **Toda âncora passa a ser gasta pelo script path.** O Bridge fica com um único caminho de assinatura; o gasto BIP-86 por key path sai.
- **Recuperação (`QRK1`):** o formato da transação não muda. Cada saída nova continua sendo um P2TR, agora derivado de uma política `{keys, threshold}` (até 3 políticas).
  - A CLI troca `--new-anchor-key <x-only>` por `--new-anchor-signers 2:<k1>,<k2>,<k3>` (repetível).
  - `recover show` passa a mostrar a política, e `recover sign --expect-new-anchor-signers` confere a política inteira, não só a output key.
- **Emenda (`anchoring_amendments`):** `keys` vira `signers: [{keys, threshold}]`. O hash da emenda passa a cobrir as políticas.
- **O nó não precisa conhecer a política:** o índice trabalha com output keys.
  - Quem precisa dela é o Bridge, que monta a witness, e os assinantes. Eles a recebem por configuração e conferem que ela deriva uma output key do conjunto vigente.
  - O `/anchoring` mostra a política quando ela é conhecida (gênese ou emenda); para recuperações, mostra a output key.

### 17.4 Transação de âncora

As saídas continuam as mesmas: compromisso P2TR, `OP_RETURN` v2 e troco. Mudam três coisas:
- **Entrada:** gasta o UTXO do script de limiar pelo script path. A witness é `[sig_n … sig_1, script, control_block]`, com assinatura vazia para quem não assinou, na mesma ordem da recuperação.
- **Saída de compromisso:** a internal key passa a ser NUMS (hoje é a chave do Bridge, que deixa de existir). O troco volta ao mesmo script de limiar.
- **`SIGHASH_DEFAULT`:** cobre todas as entradas, os prevouts (BIP-341) e as saídas. A assinatura de um assinante não serve para nenhuma outra transação, e prevouts falsos na PSBT só produzem uma assinatura inválida no Bitcoin.
- O modo P2MR (`--l1-output-mode bip360`) recebe a mesma mudança no gasto do funding.

### 17.5 Assinante remoto: `qtreexo anchor-signer` (D34)

```text
qtreexo anchor-signer --genesis genesis.json [--checkpoints-file checkpoints.json] \
  --key-file signer.key --node-url http://meu-no:8080 --listen 0.0.0.0:7400 \
  --max-fee-sats 5000 --max-feerate 50 --token-file bridge.token
```

- **É o mesmo binário, num subcomando.** Cada assinante roda ao lado de um **nó completo próprio**, de outro operador (na prática, ao lado de validadores independentes), e confia só nele.
- **O Bridge coordena** com `--l1-anchor-signer <url>` (repetível; também por `QTREEXO_L1_ANCHOR_SIGNERS`):
  1. monta a PSBT;
  2. pede as assinaturas a todos os assinantes em paralelo;
  3. confere cada assinatura contra a chave pública da política antes de aceitá-la;
  4. espera todos responderem ou uma janela curta depois da m-ésima válida, sorteia m entre os válidos (§17.15, D40), finaliza e transmite.

  Tempo limite por rodada: 10 s. Sem m assinaturas, o Bridge não ancora nesta rodada, alerta e tenta de novo na próxima.
- **Protocolo:** REST/JSON com axum, que já está no projeto.
  - Pedido `POST /v1/sign-anchor` com `{ psbt (BIP-174, base64), commitment, epoch_proof? }`.
  - Resposta `{ key, signature }`, ou recusa com motivo tipado (`height_above_tip`, `block_hash_mismatch`, `fee_too_high`…).
  - A PSBT é o padrão, carrega os prevouts do sighash e é o mesmo formato do `recover sign`.
- **Sem estado de sessão.** O único estado persistido é a última altura assinada e o horário dela, para a regra 6 da §17.6.
- **No processo do Bridge, as chaves locais** (`--l1-anchor-sk`) viram um assinante em processo com o mesmo trait (`AnchorSigner { Local, Remote }`) e a mesma política. Dev, 1 de 1 e testes usam o mesmo código.

### 17.6 Política do assinante (D35)

É o núcleo da segurança da R8. O assinante só assina quando **todas** as regras valem:

1. **Formato.** Todas as entradas gastam saídas do script de limiar do próprio assinante. As saídas são exatamente:
   - o compromisso P2TR derivado de (NUMS, compromisso pedido);
   - o `OP_RETURN` v2 com o `chain_id` da gênese;
   - opcionalmente, um troco para o mesmo script.

   Nada mais.
2. **Taxa.** Fee ≤ `--max-fee-sats` e feerate ≤ `--max-feerate`, para que ninguém drene o saldo do script em taxas.
3. **Conteúdo, conferido no nó próprio.**
   - O nó está ao vivo (varredura de âncoras pronta e topo recente, os mesmos critérios da quarentena) e sem `anchor_conflict`.
   - `l2_height` ≤ topo do nó.
   - O compromisso pedido é **byte a byte** o que o próprio nó calcula para aquela altura: hash do bloco, raiz Utreexo e raiz dos Peg-Outs. Isso vem de um novo endpoint `GET /anchoring/commitment/{h}`, com o mesmo código que o `node_actor` usa hoje para montar a âncora.
4. **ZK (`QTRZ`).** A extensão de época confere com a prova (§17.7, D36).
5. **Conjunto vigente.** A output key da política está no conjunto vigente segundo o `/anchoring` do nó. O assinante não assina para um conjunto aposentado.
6. **Frequência.**
   - `l2_height` ≥ última altura assinada.
   - Repetir a mesma altura (RBF, ou reancoragem depois de uma recuperação que caiu num reorg) só depois de `--min-resign-secs` (padrão 600).
   - No máximo uma altura nova a cada `--min-interval-secs`.

   Isso limita o gasto de taxa por quem alcance o endpoint.

Com essas regras, **um Bridge comprometido não obtém de um assinante honesto uma âncora envenenada** (altura acima do topo ou hash diferente). Para envenenar seria preciso comprometer m assinantes, ou enganar os nós próprios de m assinantes. Cada um desses nós é um nó completo que exige o quorum do comitê vigente, e a quarentena da R7 continua por baixo como rede de proteção.

### 17.7 ZK: o assinante confere a prova de época (D36)

- **(a) Recomendada:** o Bridge envia a prova de época junto com o pedido. O assinante a verifica com o mesmo verificador que o nó usa antes de ancorar, e confere `prev_zk_utxo_root`/`new_zk_utxo_root` contra o `/zk/accumulator/{h}` do próprio nó.
  - Sem isso, um Bridge comprometido com m−1 assinantes conseguiria um `QTRZ` com raiz ZK falsa e hash de bloco correto. Esse compromisso enganaria quem confia na raiz ZK ancorada.
  - O custo é o mesmo que o nó já paga hoje, uma vez por época.
- **(b) Alternativa:** os assinantes só assinam `QTRX`. É mais simples, mas perde as âncoras ZK.

### 17.8 Autenticação Bridge → assinante (D37)

O conteúdo do pedido é público (vai para o Bitcoin) e as assinaturas se autenticam sozinhas, porque o Bridge as confere contra a chave pública. A autenticação protege só contra abuso (pedir assinaturas válidas fora de hora para gastar taxa), e a regra 6 já limita esse dano. A segurança está na política, não no canal.

- **Proposta:** token Bearer por Bridge (reaproveita o `api_guard`, com comparação em tempo constante) e TLS nativo opcional (`--tls-cert`/`--tls-key`, rustls), recomendado em produção. O Bridge aceita URLs `https://`.
- **mTLS obrigatório foi descartado:** custa uma PKI sem ganho real de segurança.

### 17.9 Onde ficam as chaves (D38)

- **Produção:** o Bridge não tem **nenhuma** chave da política; são três assinantes de operadores diferentes, 2 de 3.
  - Um Bridge comprometido sozinho não consegue nada além de parar de ancorar, o que já dispara o alerta de lacuna (`max_gap_blocks`).
- **Dev e 1 de 1:** chave local no Bridge, com o assinante em processo.
- **Misto** (o Bridge com uma chave e assinantes remotos): permitido, mas não recomendado, porque reduz o requisito para "Bridge + m−1 assinantes".

### 17.10 Observabilidade

- **Bridge:**
  - métrica `qtreexo.l1.anchor.signatures{signer, result=ok|refused|timeout|invalid}`;
  - `/health` aberto mostra só `anchoring: ok|degraded`; o detalhe por assinante (`reachable`, `threshold`) fica no `/metrics` autenticado e no log, para não publicar a disponibilidade (§17.15);
  - alerta `anchor_signers_below_threshold`.
- **Assinante:**
  - `/health` só em loopback ou com token, e métrica `qtreexo.signer.requests{result, reason}`;
  - cada recusa registrada no log com o motivo.
  - Uma recusa por `height_above_tip` ou `block_hash_mismatch` significa Bridge comprometido, ou nó próprio atrasado, e é alerta.

### 17.11 Ameaças e limites

| Caso | Resultado |
|---|---|
| Uma chave de assinante vazada | **não-evento:** sozinha não satisfaz o `multi_a`; o bitcoind recusa a transação. Troca planejada pela recuperação, sem revogação |
| Máquina de um assinante comprometida (chave + política burlada) | igual a uma chave vazada |
| Bridge comprometido | não tem chave; pede âncoras envenenadas e os assinantes recusam (e alertam); pode parar de ancorar (alerta de lacuna) ou gastar taxa até os limites da regra 6 |
| Bridge + m−1 assinantes comprometidos | o m-ésimo, honesto, recusa; nada sai |
| m assinantes comprometidos | igual a uma chave quente vazada na R7: quarentena, alerta `anchor_ahead_of_tip`, recuperação com revogação |
| Nó próprio de um assinante atrasado ou fora do ar | o assinante recusa; é só liveness, e os outros m bastam |
| Nós próprios de m assinantes enganados | exige alimentar m nós completos com blocos com quorum válido; mesma classe de ataque da §16.6, agora multiplicada por m |
| Observador lê a witness para saber quem está fora do ar | só liveness; com o sorteio, nada vaza com todos no ar e ausências curtas somem no ruído; com 3 de 5, saber de uma falha não basta para parar as âncoras (§17.15) |
| Menos de m assinantes no ar | sem âncoras novas até voltarem; alerta. Com perda definitiva de chaves, recuperação para uma política nova |

### 17.12 Fases e testes (D39)

| Fase | Conteúdo | Testes |
|---|---|---|
| R8a | `threshold_script`; gênese `anchoring.signers`; recuperação, emenda e CLI com políticas; Bridge assina pelo script path com m chaves locais (assinante em processo); compromisso com internal key NUMS; `/anchoring` e gRPC com a política; `anchoring drill` com m chaves | âncora 2-de-3 indexada; política inválida na gênese (m > n, chave repetida, chave também na recuperação) recusada; recuperação instala uma política e o Bridge passa a usá-la; `recover sign --expect-new-anchor-signers` recusa política trocada; emenda com política; mutação |
| R8b | `qtreexo anchor-signer`; política (§17.6); `GET /anchoring/commitment/{h}`; verificação da prova de época no assinante; Bridge com assinantes remotos, paralelismo e timeout; token e TLS; métricas e alertas | uma variação adulterada recusada por regra (altura acima do topo, hash, raiz, fee, feerate, saída extra, entrada de outro script, outro `chain_id`, conjunto aposentado, altura menor, reassinatura cedo demais, `QTRZ` com raiz falsa); em processo, Bridge + 3 assinantes: um fora do ar ainda ancora, dois fora não ancoram e alertam, Bridge pedindo âncora envenenada é recusado; mutação |
| Testnet | `gen-keys.sh` gera 3 chaves de assinante (2 de 3) e as políticas das recuperações; containers `anchor-signer-{0,1,2}`, cada um ligado ao REST de um validador diferente; `smoke-l1.sh --threshold-anchors`: (1) âncoras saem com 2 de 3; (2) `anchor-signer-2` parado, as âncoras continuam; (3) âncora com uma só chave: o bitcoind recusa; (4) Bridge "comprometido" pede altura futura: todos recusam, métrica sobe; (5) as fases da R7 simulam o vazamento de m chaves | job `testnet-l1` cobre a fase |

**Recomendação: duas rodadas, como na R6 e na R7.**
- A R8a já entrega a propriedade "uma chave vazada não ancora" no Bitcoin. O esforço é parecido com o da R7b: gênese, assinatura do Bridge e CLI.
- A R8b tira as chaves do Bridge e põe a política em máquinas independentes. É maior, porque traz um serviço novo.

### 17.13 Decisões (escolha em negrito)

| # | Decisão | Opções |
|---|---|---|
| D32 (revisada) | Mecanismo do limiar | **tapscript `multi_a` m-de-n com NUMS (§17.2)**; FROST; MuSig2 n-de-n — implementada (R8a) |
| D33 | Formato | **`anchoring.signers {keys, threshold}` no lugar de `anchoring.keys`; todo gasto de âncora pelo script path; políticas na recuperação e na emenda**; manter `keys` BIP-86 ao lado das políticas (dois caminhos) — implementada (R8a) |
| D34 | Assinante | **subcomando `anchor-signer`, REST/JSON + PSBT, o Bridge coordena (push), sem estado de sessão**; gRPC; o assinante puxando do Bridge — R8b |
| D35 | Política | **as seis regras da §17.6, com o compromisso conferido byte a byte no nó próprio**; só conferir altura e hash — R8b |
| D36 | ZK no assinante | **verificar a prova de época (a)**; só `QTRX` (b) — R8b |
| D37 | Autenticação | **Bearer + TLS nativo opcional**; mTLS obrigatório — R8b |
| D38 | Chaves no Bridge | **nenhuma em produção; local só em dev/1 de 1**; Bridge com uma das m — na R8a as m chaves ainda ficam no Bridge (testnet); a retirada vem com a R8b |
| D40 | Metadados (§17.15) | **coletar de todos e sortear m entre os válidos; `/health` aberto sem detalhe dos assinantes; 3 de 5 como orientação de produção**; primeiras m válidas; par preferencial fixo — R8a: sorteio entre as chaves locais e `/health` sem detalhe; coleta remota na R8b |
| D39 | Fases | **R8a (script de limiar ponta a ponta) e R8b (assinantes remotos e política)**; uma rodada só — R8a entregue |

### 17.14 Fora da R8

- MuSig2 e FROST: só ganhariam no tamanho da transação.
- HSM ou PKCS#11 nos assinantes. A chave fica atrás de um trait, pronta para isso depois.
- Custódia por limiar dos cofres (§10.9).

### 17.15 Estudo: vazamento de metadados das âncoras com limiar (D40)

Com o `multi_a`, a witness de cada âncora é pública. Esta seção mede o que ela revela, para que isso serve a um atacante, até onde dá para esconder e o que vale a pena fazer.

#### 17.15.1 O que vaza

| Dado | Onde | Novo? |
|---|---|---|
| Política (chaves e limiar) | script revelado no gasto | não: já está no `genesis.json`. Para uma política instalada por recuperação, só a output key fica on-chain até a primeira âncora |
| **Subconjunto que assinou cada âncora** | assinaturas vazias na witness | **sim** |
| **Latência relativa dos assinantes** | com "as primeiras m válidas" (§17.5), os mais rápidos aparecem sempre | **sim** |
| **Disponibilidade ao longo do tempo** | um assinante que deixa de aparecer | **sim** |
| **Disponibilidade em tempo real** | `/health` aberto com `anchor_signers` (§17.10, como estava) | **sim, e é o pior** |
| Conteúdo, taxa e troco | a transação | não: a âncora é pública e identificável pelo `OP_RETURN` |
| Chaves privadas, política dos assinantes, endereços dos assinantes | — | não vaza |

#### 17.15.2 Para que isso serve ao atacante

- **Saber quando a rede está no limite.** Com 2 de 3, um assinante fora deixa exatamente m no ar. Derrubar mais um (DoS) para as âncoras. É o uso principal: o vazamento diz **quando** atacar a liveness.
- **Mapear papéis.** Ver quem assina sempre e quem quase nunca assina indica que máquinas estão ativas e qual delas fica de reserva. A reserva tende a ser a menos vigiada.
- **Correlacionar janelas de manutenção** dos operadores.
- **Não ajuda a envenenar.** Envenenar continua exigindo m chaves ou m políticas burladas (§17.6).

O impacto é de **liveness**, não de safety. Mesmo assim importa, porque âncoras paradas ampliam a janela sem âncora (§16.6).

#### 17.15.3 Limite fundamental

Enquanto as assinaturas forem atribuíveis a uma chave, **uma ausência longa sempre aparece com o tempo**: o assinante simplesmente para de constar. Só a agregação (FROST ou MuSig2) esconde quem assinou, e ela traz de volta o estado de nonce que a §17.2 eliminou.

Por isso o objetivo realista é outro:
1. não vazar nada quando todos estão no ar;
2. esconder ausências curtas;
3. atrasar a detecção das longas;
4. tirar o valor da informação, com margem acima do limiar.

#### 17.15.4 Opções analisadas

| Opção | Todos no ar | Um assinante fora | Custo | Veredito |
|---|---|---|---|---|
| O1. Primeiras m válidas (desenho anterior da §17.5) | vaza o ranking de latência; o mais lento nunca aparece, nem é testado on-chain | visível na 1ª âncora | nenhum | descartar |
| O2. Par preferencial fixo, reserva só em falha | constante; revela qual assinante é a reserva | falha de um preferido: visível na 1ª âncora; falha da reserva: invisível | espera pelo par | inferior à O3 |
| **O3. Coletar de todos e escolher um subconjunto uniforme aleatório entre os disponíveis** | **sem padrão nem latência** | **ausência só estatística** (tabela abaixo); falhas curtas somem no ruído | espera curta de coleta | **recomendada** |
| O4. Árvore Taproot, uma folha por subconjunto | revela a folha, que é o subconjunto | igual à O3 | `C(n,m)` folhas; ganho nulo, porque as chaves já são públicas | descartar |
| O5. Híbrido: key path MuSig2 n-de-n + script path `multi_a` | indistinguível de uma assinatura simples | a mudança para o script path denuncia a falha na 1ª âncora | volta o nonce e as 2 rodadas | descartar (§17.2) |
| O6. FROST | esconde tudo | esconde tudo | DKG, nonce, biblioteca externa | descartar (§17.2) |
| **O7. Margem acima do limiar: 3 de 5** | — | **sobra 1 de folga**: saber da falha não basta para parar as âncoras | ~+34 vB por âncora | **recomendada para produção** |
| **O8. Não publicar a disponibilidade fora da cadeia** | — | — | nenhum | **obrigatória** |

**Quanto a O3 atrasa a detecção.** Com um subconjunto uniforme, a chance de um assinante não aparecer numa âncora é 1 − m/n. A chance de ele não aparecer em k âncoras seguidas, por acaso, é (1 − m/n)^k:

| Política | k = 3 | k = 5 | k = 8 |
|---|---|---|---|
| 2 de 3 | 3,7% | 0,4% | 0,02% |
| 3 de 5 | 6,4% | 1,0% | 0,07% |

- Uma ausência de poucas âncoras fica dentro do acaso. Uma ausência longa aparece depois de algo como 5 a 8 âncoras.
- O tempo real é k × `--l1-anchor-interval` × tempo de bloco L2, mais a espera de inclusão no Bitcoin.
- Na O1 e na O2, a mesma falha aparece já na 1ª âncora.

#### 17.15.5 Recomendação (D40)

1. **O3 no Bridge (muda a §17.5).**
   - O Bridge pede a todos os assinantes. Ele espera até todos responderem, ou até `--l1-anchor-signer-grace-ms` (padrão 2.000) depois da m-ésima resposta válida, dentro do timeout da rodada.
   - Ele confere **todas** as assinaturas recebidas.
   - Ele sorteia (RNG do sistema) um subconjunto de m entre os assinantes válidos. O sorteio não precisa ser reproduzível, porque não é regra de consenso.
   - Efeito colateral bom: toda rodada testa cada assinante de verdade, e a saúde de todos é medida **fora da cadeia**. Some o problema da reserva que nunca é exercitada.
2. **O8 (muda a §17.10).**
   - O `/health` aberto mostra só `anchoring: ok|degraded`, sem contagem nem identidade dos assinantes.
   - O detalhe por assinante vai para o `/metrics` (Bearer), para o log e para o gRPC autenticado.
   - O `/health` do `anchor-signer` responde só em loopback, ou com token.
   - Sem isso, a O3 não adianta nada: a disponibilidade estaria publicada em tempo real.
3. **O7 como orientação de produção: 3 de 5.**
   - Não esconde nada, mas tira o valor do vazamento: com um assinante fora, ainda falta derrubar dois para parar as âncoras, e o alerta chega antes.
   - Custa cerca de 34 vB a mais por âncora em relação ao 2 de 3. O teto `n ≤ 5` da D33 já permite.
   - O 2 de 3 continua aceito para redes menores.
4. **Fica de fora:** O4, O5 e O6. Esconder o subconjunto por completo só é possível com agregação, que custa o estado de nonce. Se um dia for preciso, o caminho é a O5 como fase opcional, sem mudar o índice.

**Testes (R8b):**
- com todos no ar, o subconjunto escolhido varia, e em muitas rodadas cada subconjunto aparece perto de 1/C(n,m) das vezes;
- com um assinante fora, o Bridge ancora sem ele e a métrica autenticada registra a falha;
- o `/health` aberto não expõe contagem nem identidade dos assinantes;
- assinantes lentos, mas dentro da janela de coleta, entram no sorteio.

### 17.16 R8a implementada

A R8a entrega a propriedade "uma chave vazada sozinha não ancora" com as chaves ainda no Bridge (D39). Os assinantes remotos ficam para a R8b.

- **Domínio (`domain/anchor_recovery.rs`, `domain/anchor.rs`):**
  - `SignerPolicy { keys, threshold }` é o script de limiar dos dois papéis. Ele gera a folha `multi_a`, o `TaprootSpendInfo` com internal key NUMS, a output key e o `script_pubkey`. O formato de texto é `m:<x-only>,<x-only>,...`.
  - `QuorumFault` (contagem, chave inválida, chave repetida, limiar) é a validação comum: 1 ≤ m ≤ n ≤ 5 (`MAX_QUORUM_KEYS`).
  - `anchoring.signers` substitui `anchoring.keys`. Uma chave não pode ser assinante e chave de recuperação ao mesmo tempo. O `address` no `genesis.json` é conferido no carregamento, como o do script de recuperação.
  - Recuperações e emendas instalam até 3 políticas (`MAX_ANCHOR_POLICIES`). O hash da emenda cobre cada política (contagem, chaves e limiar), então trocar só o limiar muda o hash.
  - `AnchoringRules::known_policies()` lista a política da gênese e as das emendas, sem repetir.
  - O índice não mudou: continua conferindo `spends_output_key` e o `OP_RETURN` v2.
- **Gasto (`adapters/threshold_spend.rs`):** sighash da folha (`SIGHASH_DEFAULT`), assinatura Schnorr com aux rand, witness `[sig_n … sig_1, script, controle]` com vazio para quem não assina, e `verify_input`, que confere o prevout, o formato da witness, o compromisso do bloco de controle e exatamente m assinaturas válidas. O pacote de recuperação usa o mesmo módulo.
- **Transação de âncora (`bitcoin_taproot.rs`):** o funding é sempre o script da política, o troco volta a ele e a saída de compromisso usa internal key NUMS. O mesmo vale para o modo P2MR.
- **Bridge (`l1_settlement.rs`):**
  - `--l1-anchor-sk` é a lista de chaves locais. As políticas vêm das regras (gênese e emendas) e de `--l1-anchor-policy` (as instaladas por recuperação; `;` separa políticas).
  - A cada âncora, `signing_plan()` escolhe uma política vigente da qual o Bridge tem pelo menos m chaves e sorteia quais m assinam (Fisher-Yates parcial com `getrandom`). É a O3 da D40 aplicada às chaves locais.
  - Sem política conhecida, a mensagem diz qual flag falta.
  - Rede sem regras de ancoragem: 1 de 1 implícito com a primeira chave.
- **Observabilidade:** `GET /anchoring` e o gRPC `GetAnchoring` (`SignerPolicyMsg`) trazem `signers`, ou seja, as políticas conhecidas por trás das output keys vigentes. Uma política instalada por recuperação aparece só como output key em `anchor_keys`. O `/health` aberto não ganhou nenhum campo de assinante.
- **CLI:**
  - `genesis init --anchor-key` (repetível) `--anchor-threshold`;
  - `anchoring address --policy` imprime o endereço a financiar;
  - `recover build --new-anchor-signers` e `recover sign --expect-new-anchor-signers` comparam a política inteira (chaves, ordem e limiar). O pacote passou para a versão 2;
  - `checkpoints amend --anchor-signers`;
  - `anchoring publish-raw --policy` (o `anchoring drill` da §17.12) monta a witness mesmo com menos de m chaves, para o exercício de rejeição no Bitcoin.
- **Testnet:**
  - `gen-keys.sh` gera os assinantes A1–A3 (2 de 3) e as políticas 1 de 1 das recuperações e da emenda (B, C, D).
  - `l1-miner.sh` confere cada endereço com o `deriveaddresses` do Bitcoin Core para `tr(NUMS,multi_a(...))`.
  - A fase 2 do `smoke-l1.sh` confere que as âncoras gastam o script 2 de 3 com exatamente 2 assinaturas e que um `publish-raw` com uma só chave é rejeitado pela validação de script do Bitcoin.
- **Desvios do desenho:** o assinante em processo é só a lista de chaves locais, sem a interface da R8b. A fase `--threshold-anchors` da §17.12 ficou reduzida às duas conferências da fase 2, que rodam em toda execução; as conferências com assinante parado e Bridge comprometido dependem da R8b.
- **Testes:** unitários do gasto `multi_a` (ordem da witness, exatamente m assinaturas, prevout, folha e bloco de controle estranhos, chave fora da política); gênese, emenda e pacote com políticas; Bridge 2 de 3 com sorteio cobrindo as 3 chaves; CLI `anchoring address` e `recover sign` recusando política trocada, reordenada ou mais fraca. Mutação: 27 mutantes no gasto, na validação das políticas e no plano de assinatura do Bridge, todos mortos.
