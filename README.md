# Qtreexo — Motor UTXO Pós-Quântico & Bitcoin Sovereign L2 em Rust

**Qtreexo** (*Quantum + Utreexo*, crate interna `blockchain`) é um motor financeiro de liquidação UTXO **ultraleve, determinístico e resistente à computação quântica**, escrito em **Rust puro (Edition 2024)**. Projetado com **Arquitetura Hexagonal + Actor**, combina assinaturas **ML-DSA-65 (NIST FIPS 204)**, encapsulamento de chaves **ML-KEM-768 (NIST FIPS 203)**, acumulador **Utreexo** (validadores 100% *stateless* em kilobytes de RAM), **Comitê BFT Federado** ($N \ge 4$, $f < N/3$) e rede P2P com **Compact Block Relay** sobre `zstd`.

---

## Principais Diferenciais Técnicos

| Dimensão | Implementação no Qtreexo (`blockchain`) |
| :--- | :--- |
| **Assinaturas Pós-Quânticas** | **ML-DSA-65 (FIPS 204)** com tipos de tamanho fixo (`[u8; 1952]` PK, `[u8; 3309]` Sig, `[u8; 32]` Seed — zero alocações extras por witness) e `ZeroizeOnDrop` |
| **Criptografia de Transporte / Envelope** | **ML-KEM-768 (FIPS 203)** + **BLAKE3-KDF (256 bits)** + **ChaCha20-Poly1305 (RFC 8439)** para submissão privada de transações (`/tx/sealed`) e envelopes P2P |
| **Hashing & Anti-Replay** | `blake3::derive_key` com contextos de domínio dedicados, `TxBody` separado de `InputWitness` (`txid` não-maleável), `wtxid`, `version`, `chain_id`, sighash estilo BIP-143 e Merkle root imune a CVE-2012-2459 |
| **Escalabilidade de Estado (Utreexo)** | **Validator Node** 100% *stateless* (`Stump` em KB, `0` registros na `UTXO_TABLE`) + **Bridge Node** (`MemForest` persistido atomicamente + filtro anti-DoS $O(1)$ pré-assinatura + `Batch Proof Cache`) |
| **Consenso & Performance** | **Protocolo BFT Distribuído ao Vivo** ($N \ge 4$, $f < N/3$, quórum $\ge \lfloor 2N/3 \rfloor + 1$): `Propose → Prevote → Precommit`, rotação *round-robin*, *locking/unlocking* estilo Tendermint, *view-change* exponencial, `EquivocationEvidence` e verificação paralela via **`rayon`** |
| **Persistência ACID & Reorgs** | **`redb`** Copy-on-Write em transação atômica única por bloco + **`UndoData`** com poda deslizante (`MAX_UNDO_HISTORY = 128`), índice **`ADDRESS_UTXO_TABLE`** ($O(\log N + k)$) e checkpoints periódicos de `MemForest` (`FOREST_CHECKPOINT_INTERVAL = 32` + flush no shutdown) |
| **Segurança Peg-In Bitcoin L1** | **`MIN_L1_CONFIRMATIONS = 6`**, anti-replay *cross-block* *stateless* via `l1_anchor_height` monotônico (`StaleOrReplayedPegInOrigin`), detecção de `(l1_txid, l1_vout)` e limites anti-DoS (`MAX_TXS_PER_BLOCK = 2048`, `MAX_INPUTS_PER_TX = 256`, `MAX_OUTPUTS_PER_TX = 256`, `MAX_INPUTS_PER_BLOCK = 4000`) |
| **Rede P2P** | **`libp2p`** (`tcp` + `noise` + `yamux` + `gossipsub` + `mdns` + `request_response` unicast `/qtreexo/sync/1.0.0`), tópico BFT `blockchain/bft/v1`, `PeerId` Ed25519 persistente (`--p2p-key`, `0o600`), **`CompactBlock` Relay** (short txids 8 B, cache limitado `MAX_PENDING_COMPACT_BLOCKS = 16`) e `zstd` streaming anti-zip-bomb (4 MiB) |
| **Keystore Local CLI** | `wallet.key` cifrado com **`Argon2id` (64 MiB, 3 iterações, 1 thread)** + **`ChaCha20-Poly1305`** (parâmetros vinculados no AAD, isolado fora do consenso) |

---

## Arquitetura (Hexagonal + Actor)

```text
src/
├── domain/                 # Núcleo 100% puro (zero I/O, determinístico)
│   ├── error.rs            # DomainError tipado (thiserror)
│   ├── crypto.rs           # ML-DSA-65 ([u8; N]), ML-KEM-768, ChaCha20-Poly1305, BLAKE3 derive_key
│   ├── model.rs            # TxBody, InputWitness, BitcoinL1Origin, BFT Block, CompactBlock, UndoData
│   ├── state.rs            # StumpValidator 100% stateless + verificação paralela via rayon
│   └── bft.rs              # Máquina de estados BFT pura (Propose/Prevote/Precommit, locking, equivocação)
├── ports/                  # Contratos (Traits de entrada/saída)
│   ├── storage.rs          # Trait StateRepository (commits ACID + rollback UndoData)
│   ├── proof_provider.rs   # Trait ProofService (filtro O(1) + Batch Proof Cache)
│   └── settlement.rs       # Trait L1Settlement (observação Bitcoin L1)
├── adapters/               # Infraestrutura concreta
│   ├── redb_store.rs       # Persistência ACID em redb (blocks, undo, forest_checkpoints, utxos, address_utxos, meta)
│   ├── bridge_service.rs   # Bridge Utreexo (MemForest + filtro anti-DoS O(1) + Batch Proof Cache)
│   ├── mempool.rs          # Mempool ordenada por fee/byte + reconstrução de CompactBlock
│   ├── l1_settlement.rs    # Adaptador L1 local (pronto para rust-bitcoin / bdk_esplora)
│   ├── node_actor.rs       # NodeActor em thread dedicada + NodeHandle (Clone + Send + Sync)
│   ├── bft_driver.rs       # Driver assíncrono BFT (rodadas temporizadas, view-change exponencial, sync catch-up)
│   ├── p2p_network.rs      # libp2p (Gossipsub + request_response unicast /qtreexo/sync/1.0.0 + PeerId persistente + CompactBlock + zstd)
│   ├── rest_api.rs         # Servidor HTTP/JSON Axum
│   └── keystore.rs         # Keystore local Argon2id + ChaCha20-Poly1305
├── lib.rs
└── main.rs                 # Composition Root CLI
```

> **Por que Hexagonal + Actor?**
> Estruturas de floresta do `rustreexo` (`MemForest`/`Pollard`) utilizam `Rc`/`RefCell` (`!Send`). O `NodeActor` isola o estado mutável em uma thread dedicada e expõe um `NodeHandle: Clone + Send + Sync` sobre canais `tokio::sync::mpsc`/`oneshot`/`broadcast`, eliminando locks entre `.await` e garantindo linearizabilidade entre CLI, P2P e API RPC.

---

## Como Executar

### Pré-requisitos
- Rust toolchain estável (Edition 2024 / `rustc >= 1.89`)
- Opcional: `cargo install cargo-audit --locked`

### 1. Gerar chaves pós-quânticas (`wallet.key` cifrado com Argon2id)
```bash
# Gera par ML-DSA-65 + ML-KEM-768 e salva cifrado em disco (64 MiB Argon2id + ChaCha20-Poly1305)
cargo run -- keygen --kem --out alice.key --password "sua-senha-forte"
cargo run -- keygen --out bob.key --password "outra-senha-forte"
```

### 2. Minerar bloco inicial em modo Bridge e consultar saldo
```bash
cargo run -- mine --db-path ./pql2_bridge.redb --reward-to <ALICE_PK_HASH_HEX>
cargo run -- balance --db-path ./pql2_bridge.redb --address <ALICE_PK_HASH_HEX>
```

### 3. Enviar fundos assinados com ML-DSA-65 usando `wallet.key`
```bash
cargo run -- send \
  --db-path ./pql2_bridge.redb \
  --wallet alice.key \
  --password "sua-senha-forte" \
  --to <BOB_PK_HASH_HEX> \
  --amount 25000 \
  --fee 500 \
  --mine-now \
  --reward-to <ALICE_PK_HASH_HEX>
```

### 4. Subir nós Bridge e Validator (*stateless*) com P2P + RPC
```bash
# Nó Bridge com P2P (PeerId persistente) + API HTTP/JSON RPC (incluindo ML-KEM-768 /tx/sealed)
cargo run -- start \
  --mode bridge \
  --db-path ./pql2_bridge.redb \
  --p2p-listen /ip4/127.0.0.1/tcp/9001 \
  --p2p-key ./bridge_p2p.key \
  --rpc-listen 127.0.0.1:8080

# Nó Validator 100% stateless (0 UTXOs em disco) conectado ao Bridge
cargo run -- start \
  --mode validator \
  --db-path ./pql2_validator.redb \
  --p2p-listen /ip4/127.0.0.1/tcp/9002 \
  --p2p-key ./validator_p2p.key \
  --bootstrap-peer /ip4/127.0.0.1/tcp/9001 \
  --rpc-listen 127.0.0.1:8081

# Nó Validator participando ao vivo do Consenso BFT Distribuído (comitê N >= 4)
cargo run -- start \
  --mode validator \
  --db-path ./pql2_val0.redb \
  --p2p-listen /ip4/127.0.0.1/tcp/9010 \
  --p2p-key ./val0_p2p.key \
  --bootstrap-peer /ip4/127.0.0.1/tcp/9001 \
  --committee-pk <PK0_HEX> --committee-pk <PK1_HEX> --committee-pk <PK2_HEX> --committee-pk <PK3_HEX> \
  --validator-index 0 \
  --validator-wallet ./val0.key \
  --validator-password "sua-senha-forte" \
  --block-interval-ms 2000 \
  --bft-timeout-ms 3000 \
  --reward-to <VAL0_PK_HASH_HEX>
```

---

## API HTTP/JSON (`axum`)

| Método & Rota | Descrição |
| :--- | :--- |
| `GET /health` | Status do nó (`mode`, `chain_id`, `height`, `tip_hash`, `utxo_count`, `mempool_size`, `committee_quorum`) |
| `GET /blocks/{height}` | Retorna o bloco e seu hash canônico |
| `GET /address/{pk_hash}/balance` | Saldo total e lista de UTXOs (em nós `bridge`) |
| `GET /mempool` | Contagem, taxas acumuladas e `txids` ordenados por fee rate |
| `POST /tx` | Submete transação (`{"tx_hex": "..."}`) para validação na mempool e propagação P2P |
| `GET /kem/pubkey` | Retorna a chave pública **ML-KEM-768** do nó (`ML-KEM-768+BLAKE3-KDF+ChaCha20Poly1305`) |
| `POST /tx/sealed` | Recebe envelope cifrado `PqSealedEnvelope` (`{"envelope_hex": "..."}`), decapsula em memória e submete a transação |

---

## Verificação, Testes e Auditoria

```bash
# Lint estrito (zero warnings)
cargo clippy --all-targets -- -D warnings

# Suíte completa: testes unitários, BFT distribuído, integração P2P/RPC e proptest (25 testes)
cargo test

# Auditoria contínua de vulnerabilidades (RustSec)
cargo audit
```

Para acompanhar o progresso completo, topologia e licença, consulte [ROADMAP.MD](ROADMAP.MD), [TOPOLOGY.md](TOPOLOGY.md) e [license.md](license.md).
