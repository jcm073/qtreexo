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
- [x] Rede P2P `libp2p` (`tcp` + `noise` + `yamux` + `gossipsub` + `mdns`, hoje opt-in via `--mdns`) com deduplicação `BLAKE3`
- [x] Compressão `zstd` em streaming com limite anti-zip-bomb (`MAX_WIRE_DECOMPRESSED_BYTES = 4 MiB`, sem pré-alocação)
- [x] **`CompactBlock` Relay** (`short_txid` de 8 bytes + `GetBlockTxs` / `BlockTxs` sob demanda) economizando >90% de banda em witnesses `ML-DSA-65`
- [x] Envelope pós-quântico **`ML-KEM-768` (FIPS 203) + `BLAKE3-KDF` (256 bits) + `ChaCha20-Poly1305` (RFC 8439)** (`PqSealedEnvelope`) reutilizado no RPC (`/tx/sealed`) e no P2P (`WireMessage::Sealed`)
- [x] Servidor HTTP/JSON **`axum`** (`/health`, `/blocks/{height}`, `/address/{pk_hash}/balance`, `/mempool`, `/tx`, `/kem/pubkey`, `/tx/sealed`)
- [x] Keystore local CLI (`wallet.key`) com **`Argon2id` (64 MiB, 3 iterações, 1 thread) + `ChaCha20-Poly1305`** e parâmetros vinculados no AAD contra ataque de downgrade
- [x] CLI completa (`keygen --out`, `start --mode bridge|validator`, `mine`, `send --wallet`, `balance`)
- [x] Validação contínua: `cargo clippy --all-targets -- -D warnings`, 55 testes de integração/propriedade nas 10 suítes (incluindo `bft_network_tests.rs`, `l1_settlement_tests.rs`, `mast_bip360_tests.rs`, `grpc_tests.rs`, `network_tests.rs`, `observability_tests.rs` e `zk_stark_tests.rs`) e `cargo audit` (0 vulnerabilidades)

## Marco 0 — Hardening do Núcleo, Escalabilidade de Disco & Baseline Git
- [x] Blindagem do `.gitignore` (`*.redb`, `pql2_db*`, `*.key`) e commit baseline inicial da arquitetura Hexagonal
- [x] Limites explícitos de consenso anti-DoS (`MAX_TXS_PER_BLOCK = 2048`, `MAX_INPUTS_PER_TX = 256`, `MAX_OUTPUTS_PER_TX = 256`, `MAX_INPUTS_PER_BLOCK = 4000`)
- [x] Proteção *stateless* contra replay histórico de Peg-In entre blocos via janela monotônica `l1_anchor_height` no `BlockHeader` (`StaleOrReplayedPegInOrigin`)
- [x] Índice secundário B-tree `ADDRESS_UTXO_TABLE` para consultas `/balance` e seleção de moedas em $O(\log N + k)$
- [x] Poda automática de janela de reorg (`MAX_UNDO_HISTORY = 128`) e checkpoints periódicos auto-recuperáveis do `MemForest` (`FOREST_CHECKPOINT_INTERVAL = 32` + flush no shutdown)
- [x] Limite de memória em `pending_compact` (`MAX_PENDING_COMPACT_BLOCKS = 16`) e evicção FIFO na mempool de relay do `Validator`

## Marco 1 (Etapa 5A) — Consenso BFT Distribuído em Rede, Identidade Persistente & Sync Unicast
- [x] Motor BFT puro no domínio (`src/domain/bft.rs`): `Propose -> Prevote -> Precommit`, rotação round-robin de líder, *locking/unlocking* estilo Tendermint, catch-up $f+1$ e detecção criptográfica de equívoco (`EquivocationEvidence`)
- [x] Driver BFT assíncrono (`src/adapters/bft_driver.rs`) com rodadas temporizadas, backoff exponencial de view-change e flags CLI (`--validator-wallet` — índice derivado da gênese —, `--block-interval-ms`, `--bft-timeout-ms`)
- [x] Identidade P2P persistente (`--p2p-key`, `load_or_generate_identity` Ed25519 com `0600`) mantendo `PeerId` estável entre reinícios
- [x] Sincronização unicast dedicada via `libp2p::request_response` (`/qtreexo/sync/1.0.0`, `zstd` + `postcard`) para `GetBlocks` e `GetBlockTxs`

## Marco 2 (Etapa 5B) — Liquidação Bitcoin L1 Real (`rust-bitcoin` + `esplora-client`), Ancoragem Taproot BIP-341 & Peg-Out / Forced Exit
- [x] Modelo puro de Peg-Out burn no domínio (`src/domain/l1.rs`, `model.rs`, `state.rs`): `TxOut::pegout` fora do acumulador Utreexo, `PegOutReceipt`, `PegOutBurnProof` (Merkle com promoção de nó ímpar + quórum BFT) e `L2AnchorCommitment`
- [x] Tabelas ACID `pegouts` e `l1_anchors` no `RedbStore` com rollback atômico sincronizado em reorgs
- [x] Motor Taproot BIP-341 real (`src/adapters/bitcoin_taproot.rs`): `TaprootVault` federado (`key-path`) + escape hatch unilateral BIP-112 `OP_CSV` (`144` blocos), ancoragem P2TR + `OP_RETURN`, Peg-Out cooperativo e verificadores Schnorr BIP-340
- [x] Conector L1 `BitcoinEsploraSettlement` (`src/adapters/l1_settlement.rs`) via `esplora-client` (`Signet`/`Testnet`/`Mainnet`/`Regtest`) com auto-descoberta de Peg-In (`OP_RETURN "QPI1"`), broadcast de âncoras Taproot, rotas RPC `/l1/*` e subcomandos CLI (`peg-out`, `peg-out-proof`, `anchor-l1`)

## Marco 2.5 — BIP-360 P2MR L1 Dual-Mode & L2 MAST / Mini-Tapscript Pós-Quântico
- [x] Árvores **MAST estilo BIP-360 (`P2MR`, sem chave interna)** e **Mini-Tapscript PQC** na L2 (`src/domain/mast.rs`): `MastTree`, `MastControlBlock` (`1 + 32·m` bytes com `0xc1`), `TxOut::mast`, multisig $k$-de-$n$ (`CheckMultiSig`), timelocks `CheckLockTimeVerify`/`CheckSequenceVerify`, HTLC cross-chain `CheckHashLockSha256` + `CheckHashLockBlake3` e verificação paralela em **`rayon`** (`MAX_INPUTS_PER_BLOCK = 4000` assinaturas/bloco)
- [x] L1 Dual-Mode (`TaprootP2tr` / `Bip360P2mr`) em `src/adapters/bitcoin_taproot.rs`, `l1_settlement.rs` e CLI (`--l1-output-mode p2tr|p2mr`): `P2mrVault` (`OP_2 <32B>` `bc1z...`, control blocks de 33 B), âncoras P2MR e trava automática de segurança impedindo `Bip360P2mr` em `Mainnet` antes do softfork

## Marco 3A — API gRPC Puro-Rust (`tonic` + `protox` + `tonic-health` + `tonic-reflection`)
- [x] Contrato Protobuf `qtreexo.v1.QtreexoNode` (`proto/qtreexo.proto`, 15 RPCs) compilado **100% em Rust puro** via `protox` + `tonic-prost-build` em `build.rs` (zero dependência de `protoc` C++ externo em CI/Docker)
- [x] Adaptador gRPC assíncrono (`src/adapters/grpc_api.rs`, flag `--grpc-listen`) com compressão **`zstd`**, limites anti-DoS (4 MiB inbound / 32 MiB outbound), lote `SubmitTransactionStream` e streaming reativo *zero-polling* (`SubscribeBlocks`, `SubscribeTransactions`, `SubscribePegOuts`)
- [x] Submissão privada pós-quântica sobre gRPC (`GetKemPublicKey` + `SubmitSealedTransaction`) com contexto AAD isolado (`GRPC_SEALED_TX_AAD`)
- [x] Suporte nativo a **`tonic-health`** (`grpc.health.v1.Health` para probes Kubernetes) e **`tonic-reflection` v1/v1alpha** (`FileDescriptorSet` embutido para `grpcurl`/Postman), validados em `tests/grpc_tests.rs`

## Marco 3B — Observabilidade & APM OpenTelemetry (`OTLP/gRPC Zstd` + Prometheus) & Hardening de Borda (`ApiGuard`)
- [x] Módulo central [observability.rs](src/adapters/observability.rs) unificando **Traces + Métricas + Logs estruturados (`pretty`/`json`)** via `tracing` + `opentelemetry-otlp` (`:4317`, `zstd`) e `opentelemetry-prometheus` (`GET /metrics` na API REST e listener dedicado `--metrics-listen`)
- [x] Propagação W3C `traceparent` ponta-a-ponta do REST (`axum`) e gRPC (`tonic`) até a thread dedicada `NodeActor` (`TracedCommand`) + instrumentação em `BftDriver` e `libp2p`
- [x] Guarda de borda compartilhada [api_guard.rs](src/adapters/api_guard.rs) (`--api-token` com comparação em tempo constante via `BLAKE3` + Token-Bucket por IP `--api-rate-limit-rps` / `--api-rate-limit-burst`), isentando `/health` e `grpc.health.v1.Health` e validada em `tests/observability_tests.rs`

## Marco 3C — Telemetria P2P Inter-Nó (TCP Gossipsub/Sync + UDP mDNS + Propagação Opt-In)
- [x] Propagação inter-nó de contexto W3C (`WireTraceContext`, 25 bytes) sobre TCP em `WireMessage::Traced` (Gossipsub TX/Block/BFT) e `SyncRequest::Traced` (`/qtreexo/sync/1.0.0`), controlada pela flag opt-in `--p2p-trace-propagation` (`default = false`) com rejeição anti-DoS de envelopes aninhados (`Traced(Traced(..))`) e compatibilidade mista
- [x] Métricas locais P2P sempre ativas em `QtreexoMetrics`: `qtreexo_p2p_peers_connected`, `qtreexo_p2p_messages_total`, `qtreexo_p2p_wire_bytes_total` (`encoding="compressed"|"raw"`) e `qtreexo_p2p_sync_rtt_seconds` (latência unicast de `GetBlocks`/`GetBlockTxs`), mais telemetria local de descoberta/expiração mDNS `5353/UDP` sem alterar pacotes RFC 6762
- [x] Validação multi-nó ponta-a-ponta (`Bridge ↔ Validator`) em [observability_tests.rs](tests/observability_tests.rs): propagação `gRPC -> P2P Gossipsub -> NodeActor`, fallback unicast `GetBlockTxs` sob o mesmo `trace_id`, isolamento quando opt-in está desligado e rejeição `invalid_nested_traced`

## Marco 3D — Transporte P2P QUIC-v1 Dual-Stack (`TCP + QUIC`)
- [x] Feature `"quic"` habilitada no `libp2p 0.57.1` com composição Dual-Stack em [p2p_network.rs](src/adapters/p2p_network.rs): `TCP (nodelay=true) + Noise + Yamux` (Noise trocado depois por TLS 1.3 `X25519MLKEM768`, [PROTOCOL.md §10](PROTOCOL.md)) e `QUIC-v1 (quinn + TLS 1.3)` (`keep_alive=5s`, `idle_timeout=30s`), configuráveis via `--p2p-listen` e `--p2p-quic-listen` com validação explícita de `/quic-v1`
- [x] Métrica Prometheus `qtreexo_p2p_connections_active` (`transport="tcp"|"quic"`) em [observability.rs](src/adapters/observability.rs) rastreada por `ConnectionId`, mantendo `qtreexo_p2p_peers_connected` para peers únicos e delegando **HTTP/3** para a borda (Caddy/NGINX) na Etapa 6
- [x] Testes multi-nó sobre QUIC-v1 puro e Dual-Stack: `quic_v1_compact_block_relay_and_unicast_sync`, `dual_stack_tcp_and_quic_interop_and_fallback` ([network_tests.rs](tests/network_tests.rs)) e `live_four_node_bft_consensus_over_quic_v1` ([bft_network_tests.rs](tests/bft_network_tests.rs))

## Marco 4A — Provas ZK-STARK Nativas com Plonky3 0.8.0 (AIR Contábil & Compromisso Poseidon2)
- [x] Contrato hexagonal `ZkStateProver` (`prove_block`, `verify_block`) e extrator determinístico `extract_block_zk_witness` em [zk_prover.rs](src/ports/zk_prover.rs) mantendo `src/domain/` 100% intacto
- [x] Adaptador nativo `Plonky3BlockProver` + `QtreexoBlockAir` (`BabyBear` + `Poseidon2BabyBear<16>` + `TwoAdicFriPcs` com segurança FRI ~100 bits, `zstd` e limite anti-zip-bomb de 8 MiB) em [plonky3_prover.rs](src/adapters/plonky3_prover.rs), provando decomposição booleana 64-bit, conservação exata `tx_in = tx_out + fee`, teto `coinbase <= block_subsidy + fees` e compromisso Poseidon2 de delta UTXO
- [x] Persistência ACID `zk_proofs` em [redb_store.rs](src/adapters/redb_store.rs) com limpeza automática no `rollback_tip_atomic`, worker assíncrono opt-in (`--zk-prover` em `spawn_blocking` via `spawn_zk_prover_worker`), rotas REST (`GET/POST /blocks/{height}/zk-proof`), RPCs gRPC (`GetBlockZkProof`, `VerifyBlockZkProof` — total 17 RPCs) e métricas `qtreexo_zk_*` validadas em [zk_stark_tests.rs](tests/zk_stark_tests.rs)

## Marco 4B — Fase 2 ZK-STARK (Acumulador Dual Poseidon2 + Inclusão Merkle + Épocas & Âncora L1 `QTRZ`)
- [x] Acumulador dual esparso de profundidade 32 `Poseidon2UtxoTree` ($2^{32} \approx 4,29$ bilhões de folhas, estado *stateless* de **40 bytes** `root + next_leaf_index`, *tombstones* separadas por domínio, checkpoints `zstd` e digest *stateless* `compute_stateless_epoch_io_commitment`) em [poseidon2_accumulator.rs](src/adapters/poseidon2_accumulator.rs)
- [x] AIR unificado de grau 3 `QtreexoEpochStateAir` (`NUM_EPOCH_ZK_COLS = 511` com multiplexação de registrador booleano de 64 bits e gadget `Poseidon2BabyBear<16>` in-circuit 100% safe Rust) em [plonky3_epoch_air.rs](src/adapters/plonky3_epoch_air.rs), provando inclusão, inserção, invalidação anti-*double-spend* Merkle de 32 níveis, `tx_io_commitment` in-circuit, conservação 64-bit e subsídio dinâmico por bloco em épocas contínuas de `1..=64` blocos
- [x] Tabelas ACID `zk_state_roots`, `zk_tree_checkpoints` e `zk_epoch_proofs` com limpeza atômica em reorgs e fallback retrocompatível `v1 -> v2` em `l1_anchors` ([redb_store.rs](src/adapters/redb_store.rs)), worker `--zk-epoch-blocks` ([node_actor.rs](src/adapters/node_actor.rs)), ancoragem Bitcoin L1 dual `QTRX` (112 B) / `QTRZ` (224 B Tapscript/P2MR + `OP_RETURN` compacto, verificada criptograficamente pré-âncora), rotas REST (`/zk/accumulator/{height}`, `/zk/epochs/{start}/{end}/proof`) e RPCs gRPC (`GetEpochZkProof`, `VerifyEpochZkProof` — total 19 RPCs; 20 com `GetAnchoring` na R7b)

## Marco 4C — Observabilidade End-to-End ZK-STARK (Traces OTel, Métricas & Logs dos Marcos 4A e 4B)
- [x] Propagação de contexto OpenTelemetry `REST`/`gRPC` → `NodeHandle` → `tokio::task::spawn_blocking` → `Plonky3BlockProver` (pai/filho via `span.in_scope`) e worker assíncrono via `NodeEvent::BlockCommitted { trace_ctx }` com **span link** (trace próprio do job, sem pai de longa duração); sub-spans `zk.block.*`, `zk.epoch.*`, `zk.stateless.io_commitment`, `zk.l1.pre_anchor_verify` e `zk.accumulator.*` (operações por bloco em nível `debug`)
- [x] Métricas de baixa cardinalidade (labels em conjuntos fechados `kind`, `result`, `reason`, `format`, `command`) em [observability.rs](src/adapters/observability.rs), sem alterar séries existentes: `qtreexo_zk_proofs_total`, `qtreexo_zk_verifications_total`, `qtreexo_zk_verification_duration_seconds`, `qtreexo_zk_gate_wait_seconds`, `qtreexo_zk_gate_waiters`, `qtreexo_zk_prover_inflight`, `qtreexo_zk_last_proven_height`, `qtreexo_zk_worker_lagged_total`, `qtreexo_zk_trace_rows`, `qtreexo_zk_accumulator_live_utxos` (atualizada também no rollback), `qtreexo_zk_accumulator_apply_duration_seconds`, `qtreexo_zk_checkpoint_bytes` e `qtreexo_l1_anchors_total` (`format="qtrx"|"qtrz"`), com buckets de histograma próprios
- [x] Diagnóstico de bloqueio da thread do actor: `qtreexo_actor_command_duration_seconds{command}` e span por comando (mede `build_zk_epoch_witness`, verificação pré-âncora e replay de `get_zk_state_root_at`; mover essas etapas para fora do actor fica para marco posterior)
- [x] Logs estruturados correlacionados (cache hit/miss, falhas tipadas por `reason`, replay de checkpoints, promoção `QTRZ` vs fallback `QTRX`) e fim das falhas silenciosas no worker (ramo `Lagged`)
- [x] Testes em [observability_tests.rs](tests/observability_tests.rs) (9 testes na suíte): `trace_id` preservado através de `spawn_blocking` (REST/gRPC), link do worker ao trace do commit, métricas/`reason`/`QTRZ`/rollback e teste de cardinalidade; atualização de `README.md`, `TOPOLOGY.md` e `ZK_STARK_GUIDE.md`

## Etapa 5 — Liquidação Bitcoin L1 Real & Provas ZK-STARK
- [x] Adaptador concreto `BitcoinEsploraSettlement` usando `rust-bitcoin` + `esplora-client` (Signet / Testnet / Regtest / Mainnet) para observar depósitos Peg-In com 6+ confirmações reais
- [x] Ancoragem periódica de checkpoints (`utreexo_root_hash` + `l2_block_hash` + `pegout_merkle_root`) em transações **Taproot (BIP-341)** no Bitcoin L1 (`bitcoin_anchor_txid`)
- [x] Mecanismo de **Peg-Out** (saque da L2 de volta ao Bitcoin L1 com `PegOutBurnProof` e saída de emergência / *Forced Exit* via script-path `OP_CSV`)
- [x] Protocolo de consenso distribuído inter-nós para coleta automática de votos do Comitê BFT ($N \ge 4$) via P2P (proposta, pré-voto e commit de blocos em rede real)
- [x] Integração **ZK-STARK (`Plonky3 0.8.0`) — Marco 4A** cobrindo conservação 64-bit, emissão e compromisso Poseidon2 de delta UTXO (mantendo `ML-DSA-65` fora da aritmetização STARK)
- [x] Evolução **ZK-STARK — Marco 4B**: acumulador dual `Poseidon2UtxoTree` (profundidade 32) + inclusão/inserção/*tombstone* Merkle in-circuit + `tx_io_commitment` *stateless* + agregação por épocas (`1..=64` blocos) + âncora Bitcoin L1 `QTRZ` (`P2TR`/`P2MR`)

## Etapa 6 — Benchmarks, Observabilidade & Operação em Produção
- [x] Suíte de benchmarks (`criterion`) medindo TPS de validação paralela `ML-DSA-65`, latência de geração de provas Utreexo, taxa de compressão `CompactBlock` + `zstd` e latência ZK-STARK (`Plonky3` / `Poseidon2UtxoTree`)
- [x] Métricas Prometheus / `tracing` estruturado + OpenTelemetry APM (`OTLP/gRPC Zstd`) + rate limiting e autenticação Bearer opcional nas APIs REST/gRPC
- [x] Pipeline CI/CD GitHub Actions (`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo bench --no-run`, `cargo audit` diário)
- [x] Empacotamento Docker (multi-stage, não-root) / Systemd (unit template endurecida) e testnet multi-nó (1 Bridge + 4 Validadores BFT via `docker compose`, `smoke.sh --crash` no CI) + rediscagem periódica de `--bootstrap-peer` e shutdown gracioso em `SIGTERM`

## Etapa 7 — Validação Integrada, Fuzzing & Release
- [x] Fuzzing contínuo (`cargo-fuzz` / libFuzzer, crate isolado em nightly) das superfícies de rede que recebem bytes arbitrários de peers: `decode_wire_message` (zstd + `postcard`), desempacotamento `WireMessage::Traced`, codec unicast `/qtreexo/sync/1.0.0` e `Transaction::deserialize`, com corpus semente válido (`examples/fuzz_seeds.rs`), oráculos de *roundtrip* e rodada de 60 s/alvo no CI
- [x] Testnet com Bitcoin L1 regtest (overlay `docker-compose.l1.yml`: Bitcoin Core v32.1 + Esplora `mempool/electrs` fixados por digest, RPC só por cookie) e `--zk-prover`: `smoke-l1.sh --pegin` validando Peg-In `QPI1` (6 confirmações), âncoras Taproot `QTRX`/`QTRZ` confirmadas na L1 e provas de época ZK-STARK em 5 nós, no CI (job `testnet-l1`); validadores *stateless* recebem blocos candidatos do Bridge (`--block-builder-peer`, desempate por taxas) com guardas anti-censura de Peg-In (snapshot L1 não-bloqueante, voto nil com evidência positiva, janela L1 congelada no fallback)
- [x] Pipeline de release ([`release.yml`](.github/workflows/release.yml)): tag `vX.Y.Z` (conferida contra o `Cargo.toml`) publica `ghcr.io/jcm073/qtreexo` multi-arch (`amd64`/`arm64`, runners nativos) com smoke test de `--version`, assinatura *keyless* `cosign` verificada no próprio job, atestações SBOM SPDX + proveniência SLSA e GitHub Release com os SBOMs; `workflow_dispatch` faz *dry run* sem publicar; versão única `0.2.0` entre `Cargo.toml`, `qtreexo --version` e o agent do `identify`
- [x] Primeira release pública [`v0.2.0`](https://github.com/jcm073/qtreexo/releases/tag/v0.2.0): `ghcr.io/jcm073/qtreexo:0.2.0` público (pull anônimo), assinatura `cosign` verificada de fora e SBOMs anexados
- [x] Rotação do comitê BFT on-chain (entrada/saída de validadores e troca de chaves sem nova cadeia), com a ancoragem L1 que a sustenta (R0–R8): especificação em [PROTOCOL.md](PROTOCOL.md), D1–D40 decididas e implementadas
  - [x] R0: `chain_id` no cabeçalho do bloco e em todos os digests BFT (votos nil não podem mais ser reaproveitados entre redes para forjar equivocação) e blocos com exatamente o quorum de votos (−25% de assinaturas por bloco com N = 4)
  - [x] R1: `genesis.json` (chain id, rede Bitcoin, comitê com PeerIds, cofre) como fonte única no lugar de `--committee-pk`/`--l1-vault-address`/`--validator-index`; `CommitteeEpoch` e `committee_hash` no cabeçalho e nos digests BFT; tabela `committees`; banco preso à gênese; prova de Peg-Out com a época; gênese no identify; `MAX_COMMITTEE_SIZE = 32`
  - [x] R2: `CommitteeUpdate` no bloco (amarrado por `committee_update_hash`) com aprovações de exatamente o quorum vigente (D1), piso de continuidade + limite opcional `rotation.max_member_changes_per_update` na gênese (D2), `rotation.activation_delay` na gênese (D3, padrão 64, mínimo 16), prova de posse ML-DSA + libp2p, época gravada e desfeita atomicamente com o bloco, CLI `qtreexo committee propose/pop/approve/show/submit/status` e `GET /committee`
  - [x] R3: rede acompanhando o comitê (verificação BFT por altura com horizonte `tip + activation_delay`, allowlist e builder clients seguindo os PeerIds vigentes e pendentes, desconexão de quem sai) e motor BFT trocando de índice sem reiniciar; testnet com validador reserva e `smoke.sh --rotate`
  - [x] R4: cadeia de épocas na prova de Peg-Out (cada passo com o bloco de inclusão; `from_epoch`; `verify-peg-out-proof`)
  - [x] Peg-Out remoto e e2e da R4 na testnet: `qtreexo peg-out|send --rpc-url` monta e assina a transação fora do nó (`domain::wallet`, compartilhado com o nó; UTXOs por `GET /address/{pk_hash}/balance`, chain id do próprio nó, envio por `POST /tx`); `smoke.sh --rotate` queima depois da rotação, busca a prova e a confere com `verify-peg-out-proof` só com o `genesis.json` (e recusa a mesma prova sem a cadeia)
  - [x] Saldo ciente do mempool: `GET /address/{pk_hash}/balance` com `confirmed` / `spendable` / `pending_incoming` e `spent_in_mempool` por UTXO (REST, gRPC e `balance --rpc-url`); gastos remotos seguidos usam moedas livres e o erro explica o que está preso
  - [x] R5: cofres L1 na cadeia: `VaultDescriptor` na gênese, `VaultUpdate` com caminhos normal (quorum + chave do cofre atual + posse das chaves novas) e de emergência (atraso em altura L1), `vault_update_hash` no cabeçalho, cronograma por altura L1 do depósito, `GET /vaults`, `qtreexo vault` e `smoke-l1.sh --vault-rotate`
  - [x] R6: sync e provas conferidos contra âncoras L1 ou checkpoints
    - [x] R6a: `anchoring.keys` na gênese, `OP_RETURN` v2 (80 B, com o hash do bloco), índice de âncoras autorizadas (poller Esplora + tabela `anchors`), `AnchorConflict` no sync com graylist e retrocesso do sufixo não ancorado, estado de conflito sem reversão (`/health`), alerta de lacuna, `--checkpoint`/`--checkpoints-file`, validador sem Bitcoin nem checkpoint não inicia
    - [x] R6b: `AnchorLink` na prova de Peg-Out (cabeçalhos do burn até a primeira altura ancorada, no máximo 1.024), REST `202` + `Retry-After` enquanto pendente e `409` em conflito, gRPC `FAILED_PRECONDITION`, `allow_unanchored` para inspeção, `verify-peg-out-proof --esplora-url | --checkpoint | --checkpoints-file` (em rede ancorada, prova sem vínculo é recusada)
    - [x] Testnet: `smoke-l1.sh --anchored-pegout` (Peg-Out remoto, `202` → `200`, prova verificada via Esplora dentro da rede Docker, prova sem vínculo ou adulterada recusada) e `--late-node` (observador no perfil `late` do compose sincroniza no meio da rodada conferindo as âncoras); ambos no job `testnet-l1`
  - [x] R7a: troca das chaves de âncora por transação de recuperação no Bitcoin (quorum m-de-n `multi_a` na gênese, `QRK1`, épocas de chaves com `revoke_from_l1`), Bridge com várias chaves, quarentena de âncoras acima do topo em nós ao vivo (`live_since_l1`), `GET /anchoring`, CLI `anchoring recover build|sign|finalize` e `smoke-l1.sh --anchor-recovery` — [PROTOCOL.md §6](PROTOCOL.md)
  - [x] R7b: emenda de release no `checkpoints.json` como último recurso (quorum de recuperação perdido: anula recuperações em [X, Y], instala chaves e quorum novos, exige checkpoint), `qtreexo checkpoints export` (âncoras do Bitcoin conferidas com os hashes do nó) e `amend`, `anchoring recover show` + `sign --expect-new-anchor-key` (hoje `--expect-new-anchor-signers`, R8a), `verify-peg-out-proof --checkpoints-file` com emendas, gRPC `GetAnchoring`; testnet `smoke-l1.sh --anchor-amendment` com reinício em rolagem no job `testnet-l1`
  - [x] R8: âncoras com limiar, para que uma chave quente vazada sozinha não consiga ancorar ([PROTOCOL.md §5](PROTOCOL.md))
    - [x] R8a: `anchoring.signers` (script `multi_a` m-de-n sob internal key NUMS, gasto pelo script path, 1 ≤ m ≤ n ≤ 5, sem chave em comum com a recuperação), recuperação (pacote v2) e emenda instalando políticas, Bridge com m chaves locais e sorteio do subconjunto (`--l1-anchor-policy`), `/anchoring` e gRPC com `signers`, CLI `anchoring address`, `--new-anchor-signers`, `--expect-new-anchor-signers`, `--anchor-signers`; testnet 2 de 3 com âncora de uma chave só rejeitada pelo Bitcoin ([PROTOCOL.md §5.1](PROTOCOL.md))
    - [x] R8b: assinantes remotos `qtreexo anchor-signer` (REST/JSON, sem estado de sessão) com as seis regras da [PROTOCOL.md §5.3](PROTOCOL.md) conferidas no nó próprio (`POST /anchoring/check`: topo, hash, raízes, chain id, conjunto vigente), prova de época e cadeia de estados ZK verificadas pelo nó do assinante (nó *stateless* aprende a cadeia; o Bridge reenvia as provas que faltam), Bridge sem chave coordenando a coleta de todos com espera curta e sorteio de m (D40), queda `QTRZ`→`QTRX`, rodada fora da thread do actor, token Bearer e TLS rustls com X25519MLKEM768, métricas `qtreexo_l1_anchor_signatures_total`/`signers_below_threshold`/`qtreexo_signer_requests_total`, `anchoring signer-drill`; testnet com `anchor-signer-{0,1,2}` ligados a validadores diferentes, um assinante parado e âncora envenenada recusada ([PROTOCOL.md §5.2–§5.6](PROTOCOL.md))
- [x] Transporte P2P pós-quântico: TLS 1.3 com troca híbrida `X25519MLKEM768` no TCP, no relay e no QUIC; Noise removido (sem alternativa clássica para rebaixar), grupo exigido no TCP e no relay (`PqTlsConfig`), métrica `qtreexo_p2p_secure_handshakes_total` e recusa de `SSLKEYLOGFILE` ([PROTOCOL.md §10](PROTOCOL.md))
- [x] mDNS opt-in (`--mdns` / `QTREEXO_MDNS`, `Toggle`, desligado por padrão) e `--chain-id` global (`QTREEXO_CHAIN_ID`, hex ou decimal) aplicado a transações, âncoras/Peg-Ins L1 e aos nomes P2P (`qtreexo/<chain_id>/{tx,blocks,bft}/v1`, `/qtreexo/<chain_id>/sync/1.0.0`); testnet Docker em chain id próprio `0x51545354` e teste de isolamento entre redes que compartilham um peer — fases 0–1 de [P2P_DISCOVERY.md](P2P_DISCOVERY.md)
- [x] Remoção do sync legado por gossip (tópico `sync/v1` e `WireMessage::{SyncRequest, SyncResponse, GetBlockTxs, BlockTxs}`): só disparava sem peers conectados (nunca entregava) e permitia amplificação, pois qualquer peer fazia toda a malha re-publicar até 64 blocos; o sync é exclusivamente unicast `/qtreexo/<chain_id>/sync/1.0.0`
- [x] Keystore v2 (`qtreexo/keystore/v2`): todos os metadados autenticados no AAD (KDF, parâmetros, salt, endereço, `has_kem`), conferência do endereço derivado ao abrir, faixa aceita de Argon2id (piso OWASP 19 MiB/t=2, teto 1 GiB/t=16 contra arquivo adulterado esgotar memória) e gravação atômica com `0o600`; v1 não é lido (recriar com `keygen`)
- [x] Endurecimento P2P para peers fora do comitê (pré-requisito de qualquer rede pública): `identify` com `protocol_version` escopado por chain id e desconexão de peers de outra rede, `connection_limits`, allowlist de PeerIds nos validadores, `BuildCandidate` só para PeerIds do comitê, limite de taxa por peer no sync unicast e *explicit peers* do gossipsub só para bootstraps/comitê — fase 2 de [P2P_DISCOVERY.md](P2P_DISCOVERY.md)
- [x] Descoberta de peers em WAN via Kademlia: `kad` em `/qtreexo/<chain_id>/kad/1.0.0` (`--kad`, padrão `auto` no Bridge e `off` nos validadores), `--p2p-external-addr`, filtro de endereços WAN (`--p2p-allow-private-addrs` para LAN), discagem até 8 peers de saída com diversidade /16, bootstraps como âncoras, pontuação de peers do gossipsub (colocação de IP) e teste de convergência com 15 nós — fase 3 de [P2P_DISCOVERY.md](P2P_DISCOVERY.md)
- [x] Fase 4 de [P2P_DISCOVERY.md](P2P_DISCOVERY.md) — alcançabilidade e seeds:
  - [x] `autonat` (v1): confirma o endereço externo sem `--p2p-external-addr`, colocando o kad `auto` em modo server só quando o nó é de fato alcançável; nós atrás de NAT ficam client e não se anunciam (limite por peer passou a 4 para comportar os dial-backs)
  - [x] Seeds DNS (transporte `dns`): `--bootstrap-peer` aceita `/dns4`, `/dns6` e `/dnsaddr/bootstrap.<domínio>` (TXT `dnsaddr=`), e bootstraps com `/p2p/<PeerId>` são reconhecidos como conectados mesmo pelo IP resolvido
  - [x] Métricas de conexões recusadas por `connection_limits`/allowlist (`protocol="p2p", kind="denied_*"`)
  - [x] Backoff exponencial (60 s até 1 h) no religamento de bootstraps de outra rede
  - [x] Testes: promoção a server só com dial-back confirmado, permanência como client sem servidor AutoNAT, bootstrap `/dns4`, contadores de recusa e backoff
  - [x] Circuit Relay v2 + DCUtR (hole punching), opt-in: `--p2p-relay-server` em nós alcançáveis (circuitos de 2 min / 128 KiB, ativo só com endereço externo confirmado) e `--p2p-relay` para nós atrás de NAT reservarem `/p2p-circuit`; dois nós atrás de NAT se conectam via relay e o DCUtR promove a conexão a direta ([P2P_DISCOVERY.md](P2P_DISCOVERY.md) §9)
- [x] Pontuação de peers por tópico no gossipsub: mensagens só são repassadas depois de validadas (`validate_messages` + `report_message_validation_result`); erros que são culpa certa do remetente (decodificação, tópico errado, assinatura/estrutura inválida) penalizam via P4 e levam à graylist na 3ª rejeição, erros dependentes de estado são ignorados sem penalidade ([P2P_DISCOVERY.md](P2P_DISCOVERY.md) §8)
- [x] Verificação das assinaturas BFT (proposta, voto, evidência de equivocação) contra o comitê antes do repasse no gossip: falsificações são descartadas e penalizam o remetente

## Etapa 8 — Futuro (fora do escopo da R0–R8, [PROTOCOL.md §9](PROTOCOL.md))
- [ ] Custódia dos cofres de Peg-In por limiar amarrada ao comitê (opção B da D4): agregado t-de-n (FROST/MuSig2) das chaves secp256k1 dos membros, migrado a cada rotação pelo `VaultUpdate`
- [ ] Sync rápido por checkpoint: época vigente com a cadeia de `committee_hash` desde a gênese, cada passo assinado pelo comitê anterior
- [ ] HSM/PKCS#11 nos assinantes de âncora (a chave já fica atrás de um trait)
- [ ] Assinatura do `checkpoints.json` da release
- [ ] Poda dos votos de blocos antigos já ancorados (o custo dos votos cresce linearmente com o quorum)
- [ ] Exigir `X25519MLKEM768` também no QUIC quando o `libp2p-quic` expuser a configuração TLS (hoje é preferido pelos dois lados e fixado por teste; [PROTOCOL.md §10](PROTOCOL.md))
- [ ] Autenticação pós-quântica dos pares (identidade libp2p ML-DSA), quando a libp2p suportar
- [ ] Ativação de rotação condicionada a uma âncora madura, para fechar o eclipse durante o sync com um comitê recém-aposentado ([PROTOCOL.md §7](PROTOCOL.md)); hoje é detectado por `anchor_ahead_of_tip`/`anchor_conflict`
