# Arquitetura — Qtreexo (`blockchain`)

Este documento descreve a arquitetura interna do **Qtreexo**: as camadas do código (Hexagonal + Actor), a organização dos módulos, o isolamento do estado mutável numa thread dedicada, o esquema do banco embutido **`redb`** com seu ciclo ACID por bloco e a arquitetura dos scripts pós-quânticos na L2 e do modo dual na L1. Topologia de rede, portas e fluxos entre nós estão em [TOPOLOGY.md](TOPOLOGY.md); a visão geral e o uso estão no [README.md](README.md).

---

## 1. Visão Geral (Hexagonal + Actor)

> **Por que Hexagonal + Actor?**
> Estruturas de floresta do `rustreexo` (`MemForest`/`Pollard`) utilizam `Rc`/`RefCell` (`!Send`). O `NodeActor` isola o estado mutável em uma thread dedicada e expõe um `NodeHandle: Clone + Send + Sync` sobre canais `tokio::sync::mpsc`/`oneshot`/`broadcast`, eliminando locks entre `.await` e garantindo linearizabilidade entre CLI, P2P e API RPC.

- **Domínio (`src/domain/`)**: núcleo puro e determinístico, sem I/O (não importa `tokio`, `std::fs`, `std::net`, `ports` nem `adapters`). Regras de consenso, validação *stateless*, BFT, gênese, rotação, cofres e âncoras vivem aqui e são testáveis sem rede nem disco.
- **Portas (`src/ports/`)**: *traits* pelas quais o actor e os serviços falam com o mundo externo (armazenamento, provas Utreexo, liquidação L1 e provador ZK). O domínio não depende delas.
- **Adaptadores (`src/adapters/`)**: implementações concretas das portas (`redb`, `rustreexo`, Esplora/`rust-bitcoin`, Plonky3) e as bordas de entrada (P2P `libp2p`, REST `axum`, gRPC `tonic`, CLI).
- **Composition Root (`src/main.rs`)**: monta os adaptadores conforme o modo do nó (`Bridge` ou `Validator`) e as flags, e entrega tudo ao `NodeActor`. Os subcomandos `anchoring`, `checkpoints` e `anchor-signer` ficam em `src/cli_anchoring.rs`, `src/cli_checkpoints.rs` e `src/cli_anchor_signer.rs`.

---

## 2. Estrutura do Código

```text
├── build.rs                # Geração de stubs tonic/prost + FileDescriptorSet sem protoc C++
├── proto/qtreexo.proto     # Contrato Protobuf v1 (20 RPCs) compilado via protox puro-Rust
├── benches/                # criterion: compact_zstd, pqc_validation, utreexo_proofs, zk_stark
├── fuzz/                   # cargo-fuzz (nightly isolado): wire_message, sync_codec, transaction
├── tests/                  # 22 suítes de integração (BFT em rede, L1/Esplora, âncoras R6–R8, rotação, cofres, P2P, gRPC, ZK...)
├── deploy/                 # testnet Docker (base + overlay L1 regtest + overlay de release) e unit systemd
└── src/
    ├── domain/                 # Núcleo 100% puro (zero I/O, determinístico)
    │   ├── error.rs            # DomainError tipado (thiserror)
    │   ├── crypto.rs           # ML-DSA-65 ([u8; N]), ML-KEM-768, ChaCha20-Poly1305, BLAKE3 derive_key
    │   ├── model.rs            # TxBody, InputWitness (SingleKey | MastScript), BitcoinL1Origin, PegOut, Block
    │   ├── mast.rs             # Árvores MAST P2MR L2 + Mini-Tapscript VM (Multisig, CLTV/CSV, HTLC SHA256/BLAKE3)
    │   ├── l1.rs               # PegOutReceipt, PegOutBurnProof, L2AnchorCommitment (QTRX 112B / QTRZ 224B), L1AnchorRecord
    │   ├── state.rs            # StumpValidator 100% stateless + verificação paralela via rayon
    │   ├── bft.rs              # Máquina de estados BFT pura (Propose/Prevote/Precommit, locking, equivocação)
    │   ├── genesis.rs          # Genesis (chain id, rede L1, comitê, cofre, rotação, anchoring) + genesis_hash
    │   ├── rotation.rs         # CommitteeUpdate/CommitteeSchedule e cadeia de épocas (R2–R4)
    │   ├── vault.rs            # VaultDescriptor, VaultUpdate normal/emergência, VaultSchedule em altura L1 (R5)
    │   ├── anchor.rs           # AnchoringParams (anchoring.signers + recovery)/AnchoringRules, AnchorIndex (primeira âncora autorizada vence, quarentena) e checkpoints (R6–R8)
    │   ├── anchor_recovery.rs  # SignerPolicy m-de-n (multi_a sob NUMS), recuperação QRK1, KeyEpochs (épocas das políticas de assinantes) e emendas de release (R7, R8)
    │   └── wallet.rs           # Montagem e assinatura de transferências
    ├── ports/                  # Contratos (Traits de entrada/saída)
    │   ├── storage.rs          # Trait StateRepository (commits ACID + rollback UndoData + zk_proofs/zk_epoch_proofs)
    │   ├── proof_provider.rs   # Trait ProofService (filtro O(1) + Batch Proof Cache)
    │   ├── settlement.rs       # Trait L1Settlement (observação Bitcoin L1, cofres vigiados, log de âncoras autorizadas)
    │   └── zk_prover.rs        # Trait ZkStateProver (bloco + época) & tipos do acumulador dual Poseidon2
    ├── adapters/               # Infraestrutura concreta
    │   ├── redb_store.rs       # Persistência ACID em redb (blocks, undo, forest_checkpoints, utxos, address_utxos, pegouts, l1_anchors, anchors_v2, anchor_recoveries, anchor_quarantine, committees, vaults, zk_*, meta)
    │   ├── poseidon2_accumulator.rs # Poseidon2UtxoTree (profundidade 32, tombstones, tx_io_commitment stateless, checkpoints zstd)
    │   ├── plonky3_prover.rs   # Provador Plonky3 0.8.0 (QtreexoBlockAir + integração ZkStateProver bloco/época)
    │   ├── plonky3_epoch_air.rs # QtreexoEpochStateAir (511 cols, grau 3: Poseidon2 in-circuit + Merkle 32 níveis + épocas 1..=64)
    │   ├── bridge_service.rs   # Bridge Utreexo (MemForest + filtro anti-DoS O(1) + Batch Proof Cache)
    │   ├── mempool.rs          # Mempool ordenada por fee/byte + reconstrução de CompactBlock
    │   ├── bitcoin_taproot.rs  # Motor L1 dual-mode: BIP-341 TaprootVault e BIP-360 P2mrVault (OP_2 + CB 1+32m) + transação de âncora (funding m-de-n, compromisso sob NUMS)
    │   ├── l1_settlement.rs    # BitcoinEsploraSettlement (rust-bitcoin + esplora-client, poller de Peg-Ins, âncoras e recuperações, plano de assinatura m-de-n, rodada de coleta com assinantes locais e remotos e queda para QTRX) + StaticL1Settlement
    │   ├── genesis_file.rs     # genesis.json (GenesisJson ↔ Genesis, inclusive a seção anchoring)
    │   ├── committee_file.rs   # Propostas de CommitteeUpdate em JSON (qtreexo committee)
    │   ├── vault_file.rs       # /vaults e propostas de VaultUpdate em JSON (qtreexo vault)
    │   ├── checkpoint_file.rs  # checkpoints.json (checkpoints + emendas de ancoragem) e seleção/conferência do export (R6/R7b)
    │   ├── anchor_recovery_tx.rs # Pacote de recuperação m-de-n: montagem, revisão, assinatura e witness multi_a (R7)
    │   ├── threshold_spend.rs  # Gasto m-de-n pelo script path multi_a: sighash da folha, assinatura, witness e conferência (R8)
    │   ├── anchor_signer.rs    # Assinantes de âncora (R8b): protocolo, política do assinante (6 regras), assinantes local/remoto, coleta com sorteio, servidor HTTP/TLS
    │   ├── peer_identity.rs    # Verificação da metade libp2p das provas de posse do comitê
    │   ├── node_actor.rs       # NodeActor em thread dedicada + NodeHandle (Clone + Send + Sync)
    │   ├── bft_driver.rs       # Driver assíncrono BFT (rodadas temporizadas, view-change exponencial, sync catch-up)
    │   ├── pq_tls.rs           # TLS 1.3 P2P que só aceita a troca híbrida X25519MLKEM768 (TCP e relay) + recusa de SSLKEYLOGFILE
    │   ├── p2p_network.rs      # libp2p (TLS X25519MLKEM768 + Gossipsub + sync/BuildCandidate unicast /qtreexo/<chain_id>/sync/1.0.0 + identify + Kademlia + AutoNAT + Relay/DCUtR + limites + PeerId persistente + CompactBlock + zstd)
    │   ├── rest_api.rs         # Servidor HTTP/JSON Axum (+ GET /metrics, W3C traceparent, ApiGuard)
    │   ├── grpc_api.rs         # Servidor HTTP/2 gRPC (tonic + zstd + health + reflection + ApiGuard)
    │   ├── observability.rs    # Telemetria OpenTelemetry (OTLP/gRPC Zstd + Prometheus + tracing)
    │   ├── api_guard.rs        # Autenticação Bearer em tempo constante (BLAKE3) + Rate Limiter por IP
    │   └── keystore.rs         # Keystore local Argon2id + ChaCha20-Poly1305
    ├── lib.rs
    ├── cli_anchoring.rs        # qtreexo anchoring (status, address, recover build|show|sign|finalize, publish-raw, signer-drill)
    ├── cli_checkpoints.rs      # qtreexo checkpoints (export, amend)
    ├── cli_anchor_signer.rs    # qtreexo anchor-signer (assinante remoto, R8b)
    └── main.rs                 # Composition Root CLI
```

---

## 3. Comunicação Interna e Banco de Dados (`redb`)

Diferente de bancos cliente-servidor (PostgreSQL/MySQL), o **`redb` roda embutido no mesmo processo do nó**, sem tráfego de rede e sem driver TCP.

### 3.1. Isolamento por Padrão Actor (`NodeActor` + `NodeHandle`)

Para lidar com concorrência assíncrona (`tokio`) sem locks bloqueantes e respeitar o fato de o `MemForest` (`rustreexo`) ser `!Send`, **apenas a thread dedicada `"blockchain-actor"` acessa o `RedbStore` diretamente** ([src/adapters/node_actor.rs](src/adapters/node_actor.rs)):

```mermaid
flowchart LR
    RPC["Axum Handlers (Tokio Multi-Thread)"] -- "NodeHandle (Clone+Send+Sync)" --> Ch["mpsc::channel(256) (NodeCommand + oneshot reply)"]
    GRPC["Tonic gRPC Handlers (Tokio + Server Streams)"] -- "NodeHandle" --> Ch
    P2P["libp2p Swarm + BftDriver (Tokio)"] -- "NodeHandle" --> Ch
    Poller["Esplora L1 Poller (spawn_blocking)"] -- "L1Settlement cache" --> Actor
    CLI["Comandos CLI (mine / send / balance / peg-out / peg-out-proof / anchor-l1)"] -- "NodeHandle" --> Ch

    Ch --> Actor["Thread 'blockchain-actor' (Dona exclusiva de RedbStore + Mempool + BridgeService + Poseidon2UtxoTree)"]
    Actor -- "broadcast::channel(256) (NodeEvent)" --> P2P
    Actor -- "broadcast::channel(256) (NodeEvent)" --> GRPC
    Actor -- "broadcast::channel(256) (NodeEvent)" --> ZK["ZkProverWorker (Plonky3 spawn_blocking + Semaphore(1))"]
    ZK -- "NodeHandle" --> Ch
    Actor -- "trait StateRepository (ACID)" --> Redb["RedbStore (src/adapters/redb_store.rs)"]
    Redb -- "File I/O + Lock exclusivo" --> Disk[("Arquivo .redb em disco")]
```

**Garantias desse desenho:**
1. **Linearizabilidade total**: `apply_package`, `produce_block`, `submit_transaction` e `rollback_tip` executam em ordem estrita, sem *race conditions* entre P2P e RPC.
2. **Shutdown gracioso determinístico**: `handle.shutdown().await` só retorna **após** a thread do `NodeActor` dropar o `RedbStore` e liberar o *file lock* do `redb` (evitando `DatabaseAlreadyOpen` em reinícios rápidos).
3. **Strong exception safety**: toda a validação do `StumpValidator` (`domain/state.rs`) e a pré-serialização do `RedbStore` ocorrem em memória **antes** de `commit()` — se qualquer regra falhar, nada é gravado em disco nem alterado na memória.

### 3.2. Esquema das Tabelas `redb` e Atomicidade

Definidas em [src/adapters/redb_store.rs](src/adapters/redb_store.rs):

| Tabela `redb` | Chave → Valor | Modo `Bridge` | Modo `Validator` (*Stateless*) | Uso |
| :--- | :--- | :---: | :---: | :--- |
| `blocks` | `u64 (height)` → `postcard(BlockPackage)` | Gravada | Gravada | Histórico de blocos completos com `spent_utxos` e `proof_bytes` (serve `SyncResponse` e `GET /blocks/{height}`) |
| `undo` | `u64 (height)` → `postcard(UndoData)` | Gravada (janela 128) | Gravada (janela 128) | Snapshot reversível (`prev_tip`, `prev_stump_bytes`, `spent_utxos`, `created_outpoints`) podado automaticamente (`MAX_UNDO_HISTORY = 128`) |
| `forest_checkpoints` | `u64 (height)` → `bytes(MemForest)` | Checkpoints a cada 32 blocos + shutdown | Não usada | Checkpoints periódicos auto-recuperáveis com replay rápido (< 32 blocos) em boot/rollback |
| `utxos` | `postcard(OutPoint)` → `postcard(UtxoEntry)` | **Populada** | **Vazia (0 linhas)** | Índice primário de UTXOs vivos no Bridge |
| `address_utxos` | `pk_hash (32B) \|\| txid (32B) \|\| vout_be (4B)` → `&[]` | **Populada** | **Vazia (0 linhas)** | Índice secundário B-tree para `/balance` e `send` em **$O(\log N + k)$** |
| `pegouts` | `height_be (8B) \|\| l2_txid (32B) \|\| l2_vout_be (4B)` → `postcard(PegOutReceipt)` | Gravada | Gravada | Recibos imutáveis de queima Peg-Out (permite gerar `PegOutBurnProof` e auditar saques) |
| `l1_anchors` | `u64 (l2_height)` → `postcard(L1AnchorRecord)` | Gravada sob demanda | Gravada sob demanda | Histórico de checkpoints BIP-341 Taproot / BIP-360 P2MR (`QTRX` 112 B / `QTRZ` 224 B com fallback `v1 -> v2`) ancorados no Bitcoin L1 |
| `anchors_v2` | `[u8; 64] (l1_txid ‖ signer)` → `postcard(AnchorRecord)` | Gravada quando o poller acha âncora de uma política já autorizada | Idem | Todas as âncoras L1 maduras (6+ confirmações) de toda política de assinantes já autorizada, com a output key P2TR que gastam (`signer`; com a R8, a do script `multi_a` sob NUMS). O índice em memória escolhe por altura L2 a primeira por `(altura L1, txid)` entre as autorizadas pelas épocas (R7). É fato do Bitcoin: não é removida em rollback L2 |
| `anchor_recoveries` | `[u8; 32] (txid)` → `postcard(RecoveryRecord)` | Gravada quando o poller acha transação `QRK1` madura | Idem | Transações de recuperação que trocam as políticas de assinantes (R7, R8); com a gênese e as emendas, determinam as épocas |
| `anchor_quarantine` | `[u8; 32] (txid)` → `()` | Gravada quando um nó ao vivo vê âncora acima do topo | Idem | Âncoras em quarentena (não aplicadas ao aceitar blocos); sobrevive a reinícios (R7, D31) |
| `committees` | `u32 (epoch)` → `postcard(CommitteeEpoch)` | Gravada na gênese e a cada `CommitteeUpdate` | Idem | Histórico de épocas do comitê BFT (R2/R3); a época agendada por um bloco sai no rollback dele |
| `vaults` | `u32 (seq)` → `postcard(VaultEpoch)` | Gravada na gênese e a cada `VaultUpdate` | Idem | Histórico de cofres Peg-In com janelas em altura L1 (R5); a época incluída por um bloco sai no rollback dele |
| `zk_proofs` | `u64 (height)` → `postcard(ZkBlockProof)` | Gravada sob demanda / `--zk-prover` | Gravada sob demanda / `--zk-prover` | Provas ZK-STARK `Plonky3` comprimidas com `zstd` por bloco (removidas atomicamente em reorgs) |
| `zk_state_roots` | `u64 (height)` → `postcard(ZkAccumulatorState)` | Gravada a cada bloco | `0` em operação *stateless* normal (`GET` *read-only*; gravada se `--zk-prover` ativo, ou nas alturas finais das provas de época que o nó confere para o seu `anchor-signer` e que continuam a cadeia de estados que ele conhece, R8b) | Estado verificador de **40 B** (`root` + `next_leaf_index`) da árvore Merkle `Poseidon2` de profundidade 32 |
| `zk_tree_checkpoints` | `u64 (height)` → `zstd(postcard(Poseidon2UtxoTree))` | Checkpoints a cada 32 blocos + shutdown (janela 256) | Não usada em operação *stateless* (gravada sob demanda apenas se `--zk-prover` ativo) | Snapshots esparsos comprimidos da `Poseidon2UtxoTree` para replay `< 1 ms` de épocas/reorgs |
| `zk_epoch_proofs` | `end_be (8B) \|\| start_be (8B)` → `postcard(ZkEpochProof)` | Gravada sob demanda / `--zk-epoch-blocks` | Gravada sob demanda / `--zk-epoch-blocks` | Provas ZK-STARK agregadas de época (`1..=64` blocos, Merkle in-circuit, removidas atomicamente se `end >= h`) |
| `meta` | `&str` → `bytes` (`tip`, `stump`, `genesis_hash`) | `tip`, `stump`, `genesis_hash` | `tip`, `stump`, `genesis_hash` | Ponta da cadeia, raízes Utreexo e o hash da gênese com que o banco foi criado (o nó recusa abrir sob outra gênese); o comitê fica em `committees` |

### 3.3. Ciclo de Transação ACID por Bloco

- **Aplicação (`commit_block_atomic`)**: abre **1 única transação `db.begin_write()`**, atualiza simultaneamente `blocks`, `undo`, `pegouts`, `utxos` + `address_utxos` (apenas no Bridge), `forest_checkpoints` (periódico a cada 32 blocos + shutdown no Bridge), `meta.stump` e `meta.tip`, e executa `write_txn.commit()` (seguido da atualização incremental de `zk_state_roots` / `zk_tree_checkpoints` no Bridge).
- **Rollback de Reorg (`rollback_tip_atomic`)**: em **1 única transação `db.begin_write()`**, remove `blocks[h]`, `undo[h]`, `forest_checkpoints[h]`, os recibos de `pegouts` da altura `h`, `l1_anchors[h]`, `zk_proofs[h]`, `zk_state_roots[h]`, `zk_tree_checkpoints[h]` e qualquer `zk_epoch_proofs` com `end_height >= h`, desfaz o delta em `utxos` + `address_utxos` (no Bridge), restaura `meta.tip`, `meta.stump` e reconstrói `MemForest` e `Poseidon2UtxoTree` para `h - 1`.

---

## 4. Scripts Pós-Quânticos (L2 MAST P2MR) & L1 Dual-Mode (BIP-360)

```mermaid
flowchart LR
    subgraph L2["Camada Qtreexo L2 (100% PQC Hoje — src/domain/mast.rs)"]
        TxOutMast["TxOut::mast (32B P2MR - sem chave interna)"]
        MastTree["MastTree (BLAKE3 TapLeaf / TapBranch lexicografico)"]
        CB["MastControlBlock (1 + 32*m bytes, byte 0xc1)"]
        VM["Mini-Tapscript VM (não-Turing-completa)"]
        Rayon["Verificação paralela ML-DSA-65 via rayon"]
        TxOutMast --> MastTree --> CB --> VM --> Rayon
    end

    subgraph L1["Camada Bitcoin L1 (src/adapters/bitcoin_taproot.rs)"]
        L1Tree["Árvore MAST L1 (Vault / Âncora)"]
        P2TR["TaprootP2tr (OP_1 - Mainnet/Signet hoje)"]
        P2MR["Bip360P2mr (OP_2 merkle_root bc1z... - Regtest/Softfork, trava em Mainnet)"]
        L1Tree --> P2TR
        L1Tree --> P2MR
    end
```

| Opcode L2 (`MastOp`) | Finalidade | Consumo de Witness (`MastWitnessArg`) |
| :--- | :--- | :--- |
| `CheckSig` | Gasto por chave única `ML-DSA-65` | `Sig` (`PK + Signature`) |
| `CheckMultiSig` | Multisig $k$-de-$n$ pós-quântico (índices crescentes) | $k \times$ `IndexedSig` |
| `CheckLockTimeVerify` | Timelock absoluto por altura de bloco (`CLTV`) | — |
| `CheckSequenceVerify` | Timelock relativo *stateless* (`CSV` sobre `UtxoEntry.height`) | — |
| `CheckHashLockBlake3` | Hashlock nativo BLAKE3 (HTLC L2) | `Preimage` ($\le 64$ B) |
| `CheckHashLockSha256` | Hashlock SHA-256 compatível com Bitcoin L1 `OP_SHA256` (Atomic Swaps) | `Preimage` ($\le 64$ B) |

- **Proteções & Limites Anti-DoS**: `MAX_MAST_DEPTH = 32`, `MAX_MAST_SCRIPT_OPS = 64`, `MAX_MAST_WITNESS_ARGS = 16`, `MAX_MAST_SIGS_PER_INPUT = 16` e teto global de **`MAX_INPUTS_PER_BLOCK = 4000`** verificações `ML-DSA-65` por bloco.
- **Isolamento Criptográfico**: os contextos `blake3::derive_key` separam estritamente endereços `SingleKey`, compromissos `P2MR` (`MastScript`) e queimadores `PegOutBurn` (que compartilham os mesmos 32 bytes em `TxOut.recipient_pk_hash`), enquanto `mast_signing_digest` vincula a assinatura ao `leaf_hash` exato executado (impedindo *cross-leaf replay*).

---

## 5. Documentos Relacionados

- [TOPOLOGY.md](TOPOLOGY.md): topologia da rede, portas, tópicos `gossipsub`, fluxo entre nós, firewall e testnet Docker.
- [P2P_DISCOVERY.md](P2P_DISCOVERY.md): descoberta de peers (Kademlia, identify, AutoNAT, Relay/DCUtR) e limites de conexão.
- [PROTOCOL.md](PROTOCOL.md): especificação da rotação do comitê, dos cofres de Peg-In, das âncoras L1, dos assinantes com limiar e da recuperação pelo Bitcoin, com o modelo de ameaças e as decisões D1–D40.
- [ZK_STARK_GUIDE.md](ZK_STARK_GUIDE.md): fundamentos e circuitos das provas ZK-STARK Plonky3.
