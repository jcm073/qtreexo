# ROADMAP — Qtreexo (Crate `blockchain`)

Acompanhamento de marcos técnicos da evolução do **Qtreexo** — motor UTXO pós-quântico e Bitcoin Sovereign L2.

> Legenda: `[x]` Concluído e verificado com testes | `[ ]` Planejado

---

## Etapa 1 — Domínio Criptográfico Pós-Quântico & Modelo UTXO Puro
- [x] Estrutura de Arquitetura Hexagonal (`src/domain/`, `src/ports/`, `src/adapters/`, mantendo o nome da crate `blockchain`)
- [x] Erros tipados determinísticos com `thiserror` (`DomainError`) — zero `unwrap()`/`panic!` em produção
- [x] Assinaturas **ML-DSA-65 (NIST FIPS 204)** com tipos de tamanho fixo (`[u8; 1952]` PK, `[u8; 3309]` Sig, `[u8; 32]` Seed), `ZeroizeOnDrop` e `Debug` redatado
- [x] Hashing canônico com `blake3::derive_key` e contextos de domínio isolados (`address`, `tx_id`, `wtx_id`, `tx_sighash`, `utreexo_leaf`, `block_header`, `block_vote`, `merkle_leaf`/`node`, `utreexo_stump`, `compact_short_id`)
- [x] Serialização determinística com `postcard` (e hex automático em `serde_json` via `serde_bytes_array`)
- [x] Separação estrutural `TxBody` / `Vec<InputWitness>` (chaves completas para validação *stateless* + `txid` não-maleável por construção)
- [x] Proteção contra replay cross-chain (`version: u8`, `chain_id: u32`), BIP-34 (`coinbase_height`) e sighash estilo BIP-143 (commitando `prev_value` e `prev_recipient_pk_hash`)
- [x] Árvore de Merkle sobre `wtxid` com promoção de nó ímpar (imune a CVE-2012-2459)

## Etapa 2 — Motor de Estado Stateless Utreexo, Consenso BFT & `proptest`
- [x] `StumpValidator` 100% puro e *stateless* (`src/domain/state.rs`) — validação completa de blocos sem `UTXO_TABLE` em disco
- [x] **Comitê BFT Federado** ($N \ge 4$, tolerância $f < N/3$, quórum $\ge \lfloor 2N/3 \rfloor + 1$) com `ValidatorVote` compacto por índice `u16` e proteção $O(1)$ contra voto duplicado
- [x] Verificação paralela multi-core via **`rayon`** para votos do comitê BFT e assinaturas de inputs de transações
- [x] Conservação estrita de valor com aritmética checada (`checked_add`), halving de subsídio, detecção de double-spend intra-tx/intra-bloco e gastos encadeados intra-bloco (*short-circuiting* Utreexo)
- [x] Regra de consenso Peg-In Bitcoin L1 no domínio: `BitcoinL1Origin`, **`MIN_L1_CONFIRMATIONS = 6`**, detecção de duplicata `(l1_txid, l1_vout)` e bloqueio `UnauthorizedPegInMint`
- [x] Geração de `UndoData` por bloco para suporte determinístico a reorgs
- [x] Verificação formal de invariantes com **`proptest`** (não-maleabilidade, monotonicidade de subsídio, conservação de supply e paridade `Stump` vs `MemForest`)

## Etapa 3 — Persistência ACID (`redb`), Reorgs, Bridge Anti-DoS & `NodeActor`
- [x] Definição dos contratos hexagonais em `src/ports/` (`StateRepository`, `ProofService`, `L1Settlement`)
- [x] Adaptador ACID `RedbStore` (`src/adapters/redb_store.rs`) com commit atômico único por bloco (`blocks`, `undo`, `forest_checkpoints`, `utxos`, `address_utxos` e `meta`)
- [x] Rollback atômico de reorgs (`rollback_tip_atomic`) restaurando `ChainTip`, `Stump`, `UTXO_TABLE` e `MemForest`
- [x] `BridgeService` (`src/adapters/bridge_service.rs`) com **filtro anti-DoS $O(1)$ pré-assinatura** (`known_outpoints`) e **`Batch Proof Cache`**
- [x] `Mempool` (`src/adapters/mempool.rs`) com filtro anti-DoS $O(1)$, ordenação determinística por fee rate, revalidação pós-bloco e reconstrução de `CompactBlock`
- [x] Padrão **Actor** (`NodeActor` + `NodeHandle: Clone + Send + Sync`) isolando `!Send` do `rustreexo`, com modos `NodeMode::Bridge` e `NodeMode::Validator` (0 UTXOs em disco) e shutdown gracioso
- [x] Adaptador `StaticL1Settlement` para simulação determinística de confirmações L1 em testes

## Etapa 4 — Rede P2P (`libp2p` + `CompactBlock`), API REST (`axum`), `ML-KEM-768` & Keystore CLI
- [x] Rede P2P `libp2p` (`tcp` + `noise` + `yamux` + `gossipsub` + `mdns`) com deduplicação `BLAKE3`
- [x] Compressão `zstd` em streaming com limite anti-zip-bomb (`MAX_WIRE_DECOMPRESSED_BYTES = 4 MiB`, sem pré-alocação)
- [x] **`CompactBlock` Relay** (`short_txid` de 8 bytes + `GetBlockTxs` / `BlockTxs` sob demanda) economizando >90% de banda em witnesses `ML-DSA-65`
- [x] Envelope pós-quântico **`ML-KEM-768` (FIPS 203) + `BLAKE3-KDF` (256 bits) + `ChaCha20-Poly1305` (RFC 8439)** (`PqSealedEnvelope`) reutilizado no RPC (`/tx/sealed`) e no P2P (`WireMessage::Sealed`)
- [x] Servidor HTTP/JSON **`axum`** (`/health`, `/blocks/{height}`, `/address/{pk_hash}/balance`, `/mempool`, `/tx`, `/kem/pubkey`, `/tx/sealed`)
- [x] Keystore local CLI (`wallet.key`) com **`Argon2id` (64 MiB, 3 iterações, 1 thread) + `ChaCha20-Poly1305`** e parâmetros vinculados no AAD contra ataque de downgrade
- [x] CLI completa (`keygen --out`, `start --mode bridge|validator`, `mine`, `send --wallet`, `balance`)
- [x] Validação contínua: `cargo clippy --all-targets -- -D warnings`, 25 testes de integração/propriedade nas 5 suítes (incluindo `bft_network_tests.rs`) e `cargo audit` (0 vulnerabilidades)

## Marco 0 — Hardening do Núcleo, Escalabilidade de Disco & Baseline Git
- [x] Blindagem do `.gitignore` (`*.redb`, `pql2_db*`, `*.key`) e commit baseline inicial da arquitetura Hexagonal
- [x] Limites explícitos de consenso anti-DoS (`MAX_TXS_PER_BLOCK = 2048`, `MAX_INPUTS_PER_TX = 256`, `MAX_OUTPUTS_PER_TX = 256`, `MAX_INPUTS_PER_BLOCK = 4000`)
- [x] Proteção *stateless* contra replay histórico de Peg-In entre blocos via janela monotônica `l1_anchor_height` no `BlockHeader` (`StaleOrReplayedPegInOrigin`)
- [x] Índice secundário B-tree `ADDRESS_UTXO_TABLE` para consultas `/balance` e seleção de moedas em $O(\log N + k)$
- [x] Poda automática de janela de reorg (`MAX_UNDO_HISTORY = 128`) e checkpoints periódicos auto-recuperáveis do `MemForest` (`FOREST_CHECKPOINT_INTERVAL = 32` + flush no shutdown)
- [x] Limite de memória em `pending_compact` (`MAX_PENDING_COMPACT_BLOCKS = 16`) e evicção FIFO na mempool de relay do `Validator`

## Marco 1 (Etapa 5A) — Consenso BFT Distribuído em Rede, Identidade Persistente & Sync Unicast
- [x] Motor BFT puro no domínio (`src/domain/bft.rs`): `Propose -> Prevote -> Precommit`, rotação round-robin de líder, *locking/unlocking* estilo Tendermint, catch-up $f+1$ e detecção criptográfica de equívoco (`EquivocationEvidence`)
- [x] Driver BFT assíncrono (`src/adapters/bft_driver.rs`) com rodadas temporizadas, backoff exponencial de view-change e flags CLI (`--validator-index`, `--validator-wallet`, `--block-interval-ms`, `--bft-timeout-ms`)
- [x] Identidade P2P persistente (`--p2p-key`, `load_or_generate_identity` Ed25519 com `0600`) mantendo `PeerId` estável entre reinícios
- [x] Sincronização unicast dedicada via `libp2p::request_response` (`/qtreexo/sync/1.0.0`, `zstd` + `postcard`) para `GetBlocks` e `GetBlockTxs`

## Etapa 5 — Liquidação Bitcoin L1 Real & Provas ZK-STARK
- [ ] Adaptador concreto `BitcoinL1Settlement` usando `rust-bitcoin` + `bdk_esplora` (Signet / Regtest / Mainnet) para observar depósitos Peg-In com 6+ confirmações reais
- [ ] Ancoragem periódica de checkpoints (`utreexo_root_hash` + hash do bloco L2) em transações **Taproot** no Bitcoin L1 (`bitcoin_anchor_txid`)
- [ ] Mecanismo de **Peg-Out** (saque da L2 de volta ao Bitcoin L1 com prova de queima e saída de emergência / *forced exit*)
- [x] Protocolo de consenso distribuído inter-nós para coleta automática de votos do Comitê BFT ($N \ge 4$) via P2P (proposta, pré-voto e commit de blocos em rede real)
- [ ] Integração de provas **ZK-STARK (`Plonky3`)** cobrindo a transição de estado UTXO + Utreexo (mantendo verificação `ML-DSA-65` fora da aritmetização STARK)

## Etapa 6 — Benchmarks, Observabilidade & Operação em Produção
- [ ] Suíte de benchmarks (`criterion`) medindo TPS de validação paralela `ML-DSA-65`, latência de geração de provas Utreexo e taxa de compressão `CompactBlock` + `zstd`
- [ ] Métricas Prometheus / `tracing` estruturado + rate limiting e autenticação opcional na API RPC
- [ ] Pipeline CI/CD (`cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, `cargo audit`)
- [ ] Empacotamento Docker/Systemd e testnet multi-nó (1 Bridge + 4 Validadores BFT em VMs leves)
