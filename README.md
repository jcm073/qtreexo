# Qtreexo — Motor UTXO Pós-Quântico & Bitcoin Sovereign L2 em Rust

**Qtreexo** (*Quantum + Utreexo*, crate interna `blockchain`) é um motor financeiro de liquidação UTXO **ultraleve, determinístico e resistente à computação quântica**, escrito em **Rust puro (Edition 2024)**. Projetado com **Arquitetura Hexagonal + Actor**, combina assinaturas **ML-DSA-65 (NIST FIPS 204)**, encapsulamento **ML-KEM-768 (NIST FIPS 203)**, árvores **MAST P2MR (estilo BIP-360)** com **Mini-Tapscript pós-quântico** na L2, acumulador **Utreexo** (validadores 100% *stateless* em kilobytes de RAM), **Comitê BFT Federado** ($N \ge 4$, $f < N/3$), rede P2P com **Compact Block Relay** sobre `zstd` e liquidação **Bitcoin L1 via Esplora** em modo dual **BIP-341 P2TR / BIP-360 P2MR**.

---

## Principais Diferenciais Técnicos

| Dimensão | Implementação no Qtreexo (`blockchain`) |
| :--- | :--- |
| **Assinaturas & Scripts Pós-Quânticos** | **ML-DSA-65 (FIPS 204)** (`[u8; 1952]` PK, `[u8; 3309]` Sig, `ZeroizeOnDrop`) + **L2 MAST P2MR (`src/domain/mast.rs`)**: `TxOut::mast` (32 B sem chave interna), Control Blocks `1 + 32·m` (`0xc1`), multisig $k$-de-$n$, `CLTV`/`CSV` *stateless* e HTLCs `SHA-256`/`BLAKE3` |
| **Criptografia de Transporte / Envelope** | **ML-KEM-768 (FIPS 203)** + **BLAKE3-KDF (256 bits)** + **ChaCha20-Poly1305 (RFC 8439)** para submissão privada de transações (HTTP `/tx/sealed`, gRPC `SubmitSealedTransaction` e envelopes P2P) com AADs isolados |
| **Hashing & Anti-Replay** | `blake3::derive_key` com contextos de domínio dedicados (separação estrita `SingleKey` / `P2MR` / `PegOutBurn`), `TxBody` separado de `InputWitness` (`txid` não-maleável), `wtxid`, sighash BIP-143 & `mast_sighash` vinculado ao `leaf_hash` e Merkle root imune a CVE-2012-2459 |
| **Escalabilidade de Estado (Utreexo)** | **Validator Node** 100% *stateless* (`Stump` em KB, `0` registros na `UTXO_TABLE`) + **Bridge Node** (`MemForest` persistido atomicamente + filtro anti-DoS $O(1)$ pré-assinatura + `Batch Proof Cache`) |
| **Consenso & Performance** | **Protocolo BFT Distribuído ao Vivo** ($N \ge 4$, $f < N/3$, quórum $\ge \lfloor 2N/3 \rfloor + 1$): `Propose → Prevote → Precommit`, rotação *round-robin*, *locking/unlocking* estilo Tendermint, *view-change* exponencial, `EquivocationEvidence` e verificação paralela via **`rayon`** |
| **Governança on-chain & Defesa de Longo Alcance** | Gênese única (`genesis.json`), rotação do comitê BFT por `CommitteeUpdate` com cadeia de épocas nas provas de Peg-Out (R2–R4), cofres Peg-In trocados na cadeia com caminhos normal e de emergência (R5), e **âncoras L1 autorizadas** (`anchoring.keys`, `OP_RETURN` v2 de 80 B): em cada altura ancorada vale a primeira âncora confirmada; sync recusa cadeia forjada com chaves aposentadas, checkpoints `--checkpoint` (R6a) |
| **Persistência ACID & Reorgs** | **`redb`** Copy-on-Write em transação atômica única por bloco + **`UndoData`** com poda deslizante (`MAX_UNDO_HISTORY = 128`), índice **`ADDRESS_UTXO_TABLE`** ($O(\log N + k)$), checkpoints periódicos de `MemForest` (`FOREST_CHECKPOINT_INTERVAL = 32`) e tabelas `pegouts` e `l1_anchors` com rollback ACID, além da tabela `anchors` (âncoras L1 autorizadas, R6) |
| **Liquidação Bitcoin L1 (Peg-In, Peg-Out, BIP-341 & BIP-360)** | **`BitcoinEsploraSettlement`** (`rust-bitcoin` + `esplora-client`), auto-descoberta de depósitos `OP_RETURN "QPI1"` com `MIN_L1_CONFIRMATIONS = 6`, anti-replay *stateless* via `l1_anchor_height`, **`TxOut::pegout`** (`MIN_PEGOUT_SATS = 546`), **`PegOutBurnProof`**, modo dual **Taproot BIP-341 (`TaprootVault`)** / **P2MR BIP-360 (`P2mrVault`, `OP_2 <32B>` `bc1z...`, `--l1-output-mode`)** com trava contra P2MR em `Mainnet`, e limites anti-DoS (`MAX_TXS_PER_BLOCK = 2048`, `MAX_INPUTS_PER_BLOCK = 4000` assinaturas/bloco) |
| **Rede P2P** | **`libp2p`** (`tcp` + `noise` + `yamux` + `gossipsub` + `request_response` unicast `/qtreexo/<chain_id>/sync/1.0.0` + `identify` + descoberta Kademlia `/qtreexo/<chain_id>/kad/1.0.0` (`--kad`) + `autonat` + bootstraps DNS/`dnsaddr` + Circuit Relay v2/DCUtR + `connection_limits` + `mdns` opt-in via `--mdns`), tópico BFT `qtreexo/<chain_id>/bft/v1`, isolamento entre redes por `--chain-id` em todos os tópicos e protocolos, `PeerId` Ed25519 persistente (`--p2p-key`, `0o600`), **`CompactBlock` Relay** (short txids 8 B, cache limitado `MAX_PENDING_COMPACT_BLOCKS = 16`) e `zstd` streaming anti-zip-bomb (4 MiB) |
| **Keystore Local CLI** | `wallet.key` cifrado com **`Argon2id` (64 MiB, 3 iterações, 1 thread)** + **`ChaCha20-Poly1305`**, formato **v2**: versão, KDF, parâmetros, salt, endereço e `has_kem` autenticados no AAD (`qtreexo/keystore/v2`), Argon2id limitado a 19 MiB–1 GiB / t 2–16, gravação atômica `0o600`; isolado fora do consenso. Keystores v1 precisam ser recriados com `keygen` |
| **Provas ZK-STARK (`Plonky3`)** | **`Plonky3 0.8.0`** (`BabyBear` + `Poseidon2` + `TwoAdicFriPcs` ~100 bits FRI): `QtreexoBlockAir` (bloco) + **`QtreexoEpochStateAir`** (épocas `1..=64` blocos com árvore Merkle sequencial `Poseidon2UtxoTree` de profundidade 32, inclusão/*tombstone* anti-*double-spend* in-circuit, `tx_io_commitment` *stateless* e estado verificador de **40 B**), worker `--zk-prover --zk-epoch-blocks 64`, ancoragem Bitcoin L1 dual `QTRX` (112 B) / `QTRZ` (224 B Tapscript/P2MR + 80 B `OP_RETURN` v2), REST e gRPC |

---

## Arquitetura (Hexagonal + Actor)

```text
├── build.rs                # Geração de stubs tonic/prost + FileDescriptorSet sem protoc C++
├── proto/qtreexo.proto     # Contrato Protobuf v1 (20 RPCs) compilado via protox puro-Rust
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
    │   ├── anchor.rs           # AnchoringParams/AnchoringRules, AnchorIndex (primeira âncora autorizada vence, quarentena) e checkpoints (R6/R7)
    │   ├── anchor_recovery.rs  # Recuperação QRK1, KeyEpochs (épocas de chaves de âncora) e emendas de release (R7a/R7b)
    │   └── wallet.rs           # Montagem e assinatura de transferências
    ├── ports/                  # Contratos (Traits de entrada/saída)
    │   ├── storage.rs          # Trait StateRepository (commits ACID + rollback UndoData + zk_proofs/zk_epoch_proofs)
    │   ├── proof_provider.rs   # Trait ProofService (filtro O(1) + Batch Proof Cache)
    │   ├── settlement.rs       # Trait L1Settlement (observação Bitcoin L1, cofres vigiados, log de âncoras autorizadas)
    │   └── zk_prover.rs        # Trait ZkStateProver (bloco + época) & tipos do acumulador dual Poseidon2
    ├── adapters/               # Infraestrutura concreta
    │   ├── redb_store.rs       # Persistência ACID em redb (blocks, undo, forest_checkpoints, utxos, address_utxos, pegouts, l1_anchors, anchors, committees, vaults, zk_*, meta)
    │   ├── poseidon2_accumulator.rs # Poseidon2UtxoTree (profundidade 32, tombstones, tx_io_commitment stateless, checkpoints zstd)
    │   ├── plonky3_prover.rs   # Provador Plonky3 0.8.0 (QtreexoBlockAir + integração ZkStateProver bloco/época)
    │   ├── plonky3_epoch_air.rs # QtreexoEpochStateAir (511 cols, grau 3: Poseidon2 in-circuit + Merkle 32 níveis + épocas 1..=64)
    │   ├── bridge_service.rs   # Bridge Utreexo (MemForest + filtro anti-DoS O(1) + Batch Proof Cache)
    │   ├── mempool.rs          # Mempool ordenada por fee/byte + reconstrução de CompactBlock
    │   ├── bitcoin_taproot.rs  # Motor L1 dual-mode: BIP-341 TaprootVault e BIP-360 P2mrVault (OP_2 + CB 1+32m) + âncoras Schnorr
    │   ├── l1_settlement.rs    # BitcoinEsploraSettlement (rust-bitcoin + esplora-client, poller de Peg-Ins e âncoras) + StaticL1Settlement
    │   ├── genesis_file.rs     # genesis.json (GenesisJson ↔ Genesis, inclusive a seção anchoring)
    │   ├── committee_file.rs   # Propostas de CommitteeUpdate em JSON (qtreexo committee)
    │   ├── vault_file.rs       # /vaults e propostas de VaultUpdate em JSON (qtreexo vault)
    │   ├── checkpoint_file.rs  # checkpoints.json (checkpoints + emendas de ancoragem) e seleção/conferência do export (R6/R7b)
    │   ├── anchor_recovery_tx.rs # Pacote de recuperação m-de-n: montagem, revisão, assinatura e witness multi_a (R7)
    │   ├── peer_identity.rs    # Verificação da metade libp2p das provas de posse do comitê
    │   ├── node_actor.rs       # NodeActor em thread dedicada + NodeHandle (Clone + Send + Sync)
    │   ├── bft_driver.rs       # Driver assíncrono BFT (rodadas temporizadas, view-change exponencial, sync catch-up)
    │   ├── p2p_network.rs      # libp2p (Gossipsub + request_response unicast /qtreexo/<chain_id>/sync/1.0.0 + PeerId persistente + CompactBlock + zstd)
    │   ├── rest_api.rs         # Servidor HTTP/JSON Axum (+ GET /metrics, W3C traceparent, ApiGuard)
    │   ├── grpc_api.rs         # Servidor HTTP/2 gRPC (tonic + zstd + health + reflection + ApiGuard)
    │   ├── observability.rs    # Telemetria OpenTelemetry (OTLP/gRPC Zstd + Prometheus + tracing)
    │   ├── api_guard.rs        # Autenticação Bearer em tempo constante (BLAKE3) + Rate Limiter por IP
    │   └── keystore.rs         # Keystore local Argon2id + ChaCha20-Poly1305
    ├── lib.rs
    ├── cli_anchoring.rs        # qtreexo anchoring (status, recover build|show|sign|finalize, publish-raw)
    ├── cli_checkpoints.rs      # qtreexo checkpoints (export, amend)
    └── main.rs                 # Composition Root CLI
```

> **Por que Hexagonal + Actor?**
> Estruturas de floresta do `rustreexo` (`MemForest`/`Pollard`) utilizam `Rc`/`RefCell` (`!Send`). O `NodeActor` isola o estado mutável em uma thread dedicada e expõe um `NodeHandle: Clone + Send + Sync` sobre canais `tokio::sync::mpsc`/`oneshot`/`broadcast`, eliminando locks entre `.await` e garantindo linearizabilidade entre CLI, P2P e API RPC.

### Arquitetura de Scripts Pós-Quânticos (L2 MAST P2MR) & L1 Dual-Mode (BIP-360)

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
# Com um nó rodando: confirmado, gastável agora, a receber e moedas presas no mempool
cargo run -- balance --rpc-url http://127.0.0.1:8080 --address <ALICE_PK_HASH_HEX>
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
# Nó Bridge com P2P + REST + gRPC + OpenTelemetry APM (OTLP Zstd) + Prometheus + ApiGuard
cargo run -- start \
  --mode bridge \
  --db-path ./pql2_bridge.redb \
  --p2p-listen /ip4/127.0.0.1/tcp/9001 \
  --p2p-quic-listen /ip4/127.0.0.1/udp/9001/quic-v1 \
  --p2p-key ./bridge_p2p.key \
  --rpc-listen 127.0.0.1:8080 \
  --grpc-listen 127.0.0.1:50051 \
  --metrics-listen 127.0.0.1:9090 \
  --otlp-endpoint http://127.0.0.1:4317 \
  --log-format json \
  --api-token "troque-este-segredo" \
  --api-rate-limit-rps 100 \
  --api-rate-limit-burst 200
# Em clusters confiáveis/staging, adicione `--p2p-trace-propagation` para correlacionar traces inter-nó via TCP
# `--chain-id 0x…` (global, env QTREEXO_CHAIN_ID; padrão 0x42545051) separa redes: todos os nós de uma rede usam o mesmo valor
#   (com `--genesis`, o chain id vem da gênese e um valor diferente é erro)
# `--mdns` (opt-in) descobre peers na mesma LAN; em WAN use `--bootstrap-peer`
# Com `--genesis`, os validadores do comitê podem pedir blocos candidatos a este Bridge; `--block-builder-client <PeerId>`
#   (repetível) acrescenta outros peers. Sem gênese nem flag, o Bridge não monta candidatos para ninguém
# Limites P2P: `--p2p-max-inbound` (padrão 32 conexões de entrada) e `--p2p-sync-rate-limit` (padrão 20 pedidos/s por peer)
# Descoberta Kademlia: `--kad auto|server|client|off` (padrão auto no Bridge, off nos validadores) e
#   `--p2p-external-addr /ip4/<ip público>/tcp/9001` para o nó se anunciar no DHT (sem ele, o AutoNAT
#   confirma o endereço sozinho quando o nó é alcançável); bootstraps aceitam `/dns4/...` e seeds `/dnsaddr/...`
#   `--p2p-relay-server` faz deste nó público um relay; um nó atrás de NAT usa `--p2p-relay <addr>/p2p/<id>`
#   e é alcançado em `<relay>/p2p-circuit/p2p/<PeerId>` (DCUtR tenta a conexão direta)
# Adicione `--zk-prover --zk-epoch-blocks 64` (opt-in) para gerar provas ZK-STARK Plonky3 por bloco e por época em background

# Nó Validator 100% stateless (0 UTXOs em disco) conectado ao Bridge
cargo run -- start \
  --mode validator \
  --db-path ./pql2_validator.redb \
  --p2p-listen /ip4/127.0.0.1/tcp/9002 \
  --p2p-key ./validator_p2p.key \
  --bootstrap-peer /ip4/127.0.0.1/tcp/9001 \
  --rpc-listen 127.0.0.1:8081

# Gênese da rede (fonte única de verdade): chain id, rede Bitcoin, comitê (chave ML-DSA + PeerId) e cofre de Peg-In.
# A ordem dos `--member` define o índice de cada validador. Todos os nós usam o MESMO arquivo.
cargo run -- --chain-id 0x51545354 genesis init --btc-network signet \
  --member <PK0_HEX>:<VAL0_PEER_ID> --member <PK1_HEX>:<VAL1_PEER_ID> \
  --member <PK2_HEX>:<VAL2_PEER_ID> --member <PK3_HEX>:<VAL3_PEER_ID> \
  --vault-internal-key <XONLY_HEX> --vault-recovery-key <XONLY_HEX> --out genesis.json
#   Cofre de Peg-In (descritor Taproot; o endereço é derivado e gravado no arquivo, nunca digitado):
#   --vault-internal-key / --vault-recovery-key  chaves x-only (caminho cooperativo / folha de Forced Exit)
#   --vault-timelock-blocks N                    CSV da folha de Forced Exit (padrão e mínimo 144)
#   --vault-grace-l1-blocks N                    janela do cofre antigo após uma troca (padrão 144)
#   --vault-emergency-delay-l1-blocks N          atraso do cofre novo no caminho de emergência (padrão 1008)
#   Rotação do comitê (regras de consenso, cobertas pelo hash da gênese; nunca flags do `start`):
#   --activation-delay N               blocos entre a inclusão de uma mudança de comitê e sua ativação (padrão 64, mín. 16)
#   --max-member-changes-per-update N  limite opcional de trocas por mudança, além do piso fixo (ver seção 4.1)
#   Produção: comitês 3f+1 (7 → f = 2, 10 → f = 3); o `genesis init` avisa quando N não é 3f+1.
cargo run -- genesis hash --genesis genesis.json   # identidade da rede (hash da codificação canônica)

# Nó Validator participando ao vivo do Consenso BFT Distribuído (comitê N >= 4)
# O índice do validador vem da posição da chave do keystore no comitê da gênese.
cargo run -- start \
  --mode validator \
  --genesis ./genesis.json \
  --db-path ./pql2_val0.redb \
  --p2p-listen /ip4/127.0.0.1/tcp/9010 \
  --p2p-key ./val0_p2p.key \
  --bootstrap-peer /ip4/127.0.0.1/tcp/9001 \
  --validator-wallet ./val0.key \
  --validator-password "sua-senha-forte" \
  --block-interval-ms 2000 \
  --bft-timeout-ms 3000 \
  --reward-to <VAL0_PK_HASH_HEX> \
  --block-builder-peer <BRIDGE_PEER_ID> \
  --p2p-allow-peer <BRIDGE_PEER_ID>  # o comitê on-chain (vigente e pendente) já é aceito; o Bridge é o peer extra

# Nó Bridge conectado ao Bitcoin L1 Signet via Esplora (auto Peg-In + ancoragem Taproot a cada 10 blocos)
cargo run -- start \
  --mode bridge \
  --db-path ./pql2_bridge.redb \
  --rpc-listen 127.0.0.1:8080 \
  --genesis ./genesis.json \
  --esplora-url https://mempool.space/signet/api \
  --l1-anchor-sk <L1_SECP256K1_32B_HEX> \
  --l1-output-mode p2tr \
  --l1-anchor-interval 10
```

### 4.1 Rotação do comitê on-chain (`qtreexo committee`)

Entrada, saída e troca de chave de validadores sem nova cadeia ([COMMITTEE_ROTATION.md](COMMITTEE_ROTATION.md)). Uma mudança de comitê é uma proposta JSON que circula entre os operadores; nenhuma chave passa pela API:

```bash
# 1. Proposta a partir do comitê mais recente do nó (membros mantêm a ordem; saídas removem, entradas vão ao fim)
qtreexo committee propose --rpc-url http://127.0.0.1:8080 \
  --add <PK_NOVO_HEX>:<PEER_ID_NOVO> --remove <PEER_ID_QUE_SAI> --valid-for 1000 --out proposta.json
# 2. Cada membro NOVO prova a posse das duas chaves (ML-DSA do keystore + identidade libp2p do nó)
qtreexo committee pop --proposal proposta.json --wallet novo.key --p2p-key novo_p2p.key --out proposta.json
# 3. Exatamente o quorum do comitê vigente aprova com a chave de consenso (um por vez, em máquinas diferentes)
qtreexo committee approve --proposal proposta.json --wallet val0.key --out proposta.json
# 4. Conferência offline e envio; o update é propagado por gossip e incluído pelo builder
qtreexo committee show --proposal proposta.json      # "ready to submit" quando completa
qtreexo committee submit --proposal proposta.json --rpc-url http://127.0.0.1:8080
qtreexo committee status --rpc-url http://127.0.0.1:8080   # épocas vigente, pendente e anteriores
```

- `--proposal -` lê da entrada padrão e, sem `--out`, a saída vai para a saída padrão (dá para encadear com `docker exec`/`ssh`).
- Token da API em `--api-token` ou `QTREEXO_API_TOKEN`; a senha do keystore em `--password` ou `QTREEXO_VALIDATOR_PASSWORD`.
- **Regras (consenso):**
  - os membros que permanecem (mesma chave) precisam formar o quorum do comitê novo, então com N = 4 só se troca 1 por vez e 4 → 7 exige passos (4 → 5 → 7);
  - o limite opcional `rotation.max_member_changes_per_update` da gênese se soma a esse piso;
  - a proposta expira em `valid_until_height`;
  - só uma mudança pendente por vez;
  - ela ativa `rotation.activation_delay` blocos depois do bloco que a inclui.
- Quem entra começa a votar e quem sai vira observador **sem reiniciar**; allowlist e builder clients seguem o comitê.
- O nó novo deve estar sincronizado antes das aprovações: rode-o como validador fora do comitê (observador) até a ativação.
- Provas de Peg-Out de blocos assinados por um comitê rotacionado levam a **cadeia de épocas**: cada passo traz o update, o cabeçalho do bloco que o incluiu e o quorum do comitê anterior sobre ele, então quem conhece só a gênese consegue verificá-las (`verify-peg-out-proof`). Limite de 64 passos por prova; use `--from-epoch` / `?from_epoch=` para partir de uma época recente.

### 4.2 Troca do cofre de Peg-In on-chain (`qtreexo vault`)

O cofre é um descritor Taproot na cadeia (chave interna + folha de Forced Exit). Trocá-lo é uma proposta JSON, como a do comitê ([COMMITTEE_ROTATION.md §10](COMMITTEE_ROTATION.md)):

```bash
# 1. Proposta a partir do estado de cofres e do comitê do nó (--emergency: sem a chave do cofre atual)
qtreexo vault propose --rpc-url http://127.0.0.1:8080 \
  --internal-key <XONLY_NOVO> --recovery-key <XONLY_RECUPERACAO> --valid-for 1000 --out cofre.json
# 2. Posse das duas chaves novas (BIP-340); segredos também por QTREEXO_VAULT_INTERNAL_SK / _RECOVERY_SK
qtreexo vault pop --proposal cofre.json --out cofre.json
# 3. Caminho normal: concordância da chave interna do cofre ATUAL (QTREEXO_VAULT_CURRENT_SK)
qtreexo vault sign-current --proposal cofre.json --out cofre.json
# 4. Exatamente o quorum do comitê vigente aprova; conferência offline e envio ao Bridge (builder)
qtreexo vault approve --proposal cofre.json --wallet val0.key --out cofre.json
qtreexo vault show --proposal cofre.json             # "ready to submit" quando completa
qtreexo vault submit --proposal cofre.json --rpc-url http://<bridge>:8080
qtreexo vault status --rpc-url http://127.0.0.1:8080          # cofres, janelas em altura L1, troca pendente
qtreexo vault deposit-address --rpc-url http://127.0.0.1:8080 # recusa se a janela do cofre fecha em < 12 blocos L1
```

- **Janelas em altura do Bitcoin**, a partir da âncora L1 `A` do bloco que inclui a troca: o cofre novo vale para depósitos a partir de `A + 1` (emergência: `A + 1 + emergency_delay_l1_blocks`); o antigo, até `A + 1 + grace_l1_blocks` (exclusive). Um Peg-In vale se o depósito pagou o cofre vigente na altura L1 em que foi confirmado.
- Na emergência o cofre antigo também fecha após a janela, e há um intervalo sem cofre (Peg-Ins pausados); `GET /vaults` mostra `deposit_address: null`.
- Depósito num cofre fechado não é cunhado: o nó registra um aviso e a métrica `qtreexo.l1.pegin.expired_vault`. A devolução e a varredura do cofre antigo para o novo são transações L1 feitas por quem guarda as chaves, fora do nó.
- Updates de cofre não são propagados por gossip: envie ao Bridge, que monta os blocos.

#### 4.3 Âncoras L1 que ordenam o histórico (R6) e checkpoints

Depois de uma rotação, as chaves que saíram do comitê continuam capazes de assinar blocos das épocas antigas. Para que um nó que entra depois não aceite uma cadeia forjada com elas, **vale, em cada altura ancorada, o bloco da primeira âncora autorizada confirmada no Bitcoin** (desenho em [COMMITTEE_ROTATION.md §15](COMMITTEE_ROTATION.md)).

```bash
# Gênese com a chave de âncora do Bridge (até 3 chaves; qualquer uma pode ancorar) e o quorum
# de recuperação m-de-n que troca essas chaves pelo Bitcoin (obrigatório com --anchor-key, R7)
qtreexo genesis init ... --anchor-key <x-only hex> --anchor-max-gap-blocks 4096 \
  --recovery-key <x-only 1> --recovery-key <x-only 2> --recovery-key <x-only 3> \
  --recovery-threshold 2 --max-revoke-l1-blocks 4032
# Nó sem acesso ao Bitcoin: checkpoints confiáveis (repetível) ou arquivo da release
qtreexo start ... --checkpoint 4096:<hash do bloco> --checkpoints-file checkpoints.json
```

- **Âncora autorizada:** a transação gasta uma saída P2TR (key-path) de uma chave de `anchoring.keys` e traz o `OP_RETURN` v2 de 80 bytes `MAGIC || chain_id || altura L2 || hash do bloco || commitment_hash`. Só contam âncoras com 6 confirmações. Empate entre duas âncoras da mesma altura: menor `(altura L1, txid)`.
- **A âncora ordena, não valida:** todo bloco continua exigindo o quorum do comitê. Uma chave de âncora vazada sozinha não cria blocos nem moedas.
- **Índice:** o poller do Esplora lê o histórico do endereço de cada chave (`/address/{addr}/txs`, paginado) e o nó persiste a âncora vencedora de cada altura (tabela `anchors`). A validação de bloco não faz I/O.
- **Sync:** um bloco que contradiz a âncora da sua altura é recusado (`AnchorConflict`) e o peer de sync vai para a graylist. Se o bloco ancorado não estende o topo local, o nó desfaz os blocos não ancorados recebidos de outro histórico e volta a sincronizar a partir do peer honesto. Antes, confere o quorum do bloco ancorado, para que uma chave de âncora vazada sozinha não provoque esse retrocesso.
- **Âncora que chega depois do bloco:** se contradiz um bloco já finalizado, o nó **não reverte**. Ele entra em estado de conflito: `GET /health` mostra `anchor_conflict`, a métrica `qtreexo.l1.anchor.conflicts` sobe e o nó para de servir sync a partir daquela altura. `anchored_height` mostra a altura ancorada mais recente.
- **Lacuna:** se a altura ancorada mais recente ficar mais de `anchoring.max_gap_blocks` atrás do topo, o nó registra um aviso (`qtreexo.l1.anchor.gap_blocks`). O aviso só volta a disparar depois que a lacuna cai à metade. É monitoramento, não consenso. O padrão, 4096, cobre o intervalo de ancoragem mais as 6 confirmações L1 (cerca de 1 h na mainnet, ~1800 blocos L2 de 2 s).
- **Checkpoints** (`--checkpoint`, `checkpoints.json` com `genesis_hash`) seguem a mesma regra e têm precedência sobre as âncoras.
- **Provas de Peg-Out ancoradas (R6b):** em rede com `anchoring.keys`, a prova leva um `AnchorLink`, ou seja, os cabeçalhos do bloco do burn até a primeira altura com âncora autorizada madura (no máximo 1.024). Sem esse vínculo, um quorum aposentado poderia forjar um burn com uma cadeia de épocas válida. Enquanto a âncora não tem 6 confirmações, `GET /l1/pegouts/{txid}/{vout}/proof` responde `202` com `Retry-After: 30` e `{"status":"pending", ...}`, e o gRPC responde `FAILED_PRECONDITION`. Se o nó estiver em `anchor_conflict` na faixa da prova, a resposta é `409`. `?allow_unanchored=true` (`--allow-unanchored`) exporta sem vínculo, só para inspeção.
- **Validador de rede com `anchoring.keys`** não inicia se a leitura das âncoras no Esplora falhar e não houver checkpoint. Antes de desistir, ele tenta de novo com backoff por até `--l1-startup-timeout-secs` (padrão 120), pois o Esplora pode estar subindo junto. Os demais nós iniciam com um aviso de sync sem proteção contra ataque de longo alcance.

#### 4.4 Troca das chaves de âncora pelo Bitcoin (R7)

Uma chave de âncora vazada consegue publicar âncoras de alturas futuras, que travariam todo nó ao chegar nelas. As chaves de âncora são trocadas por uma **transação de recuperação** no Bitcoin, assinada por um quorum m-de-n de chaves frias declarado na gênese (`anchoring.recovery`). Ela não depende de bloco L2, então funciona mesmo com a rede travada (desenho em [COMMITTEE_ROTATION.md §16](COMMITTEE_ROTATION.md)).

```bash
qtreexo anchoring status --rpc-url http://127.0.0.1:8080          # GET /anchoring
# Cerimônia: monta o pacote, cada custodiante assina, o último finaliza e transmite
qtreexo anchoring recover build --genesis genesis.json --new-anchor-key <x-only> \
  [--revoke-from-l1 <altura L1 da âncora envenenada>] --out rec.json
QTREEXO_RECOVERY_SK=<chave 1> qtreexo anchoring recover sign --package rec.json
QTREEXO_RECOVERY_SK=<chave 2> qtreexo anchoring recover sign --package rec.json
qtreexo anchoring recover finalize --package rec.json --broadcast-esplora-url <url>
```

- **Transação de recuperação:** gasta a saída do script de recuperação vigente (folha `multi_a` com chave interna NUMS, sem key path). As saídas 0..n-1 são as novas chaves de âncora (P2TR). A saída n é o próximo script de recuperação. Um `OP_RETURN` de 14 B carrega `QRK1 || chain_id || versão || n || revoke_from_l1`. Vale com 6 confirmações. O endereço do script de recuperação fica gravado no `genesis.json` e precisa ter saldo.
- **Épocas:** a chave antiga vale até a altura L1 da recuperação, exclusive. A nova vale a partir da altura seguinte. Com `revoke_from_l1 = X`, as âncoras da chave antiga a partir de X deixam de valer. X pode estar no máximo `max_revoke_l1_blocks` (padrão 4032) abaixo da recuperação. O nó recalcula o índice, limpa o `anchor_conflict` e volta a sincronizar com os peers que tinha banido.
- **Bridge com várias chaves:** `--l1-anchor-sk` / `QTREEXO_L1_ANCHOR_SK` aceita uma lista separada por vírgulas. O Bridge assina com a chave do conjunto vigente e troca assim que a recuperação é minerada (1 confirmação).
- **Quarentena:** um nó ao vivo que vê uma âncora autorizada, minerada depois de ele ficar ao vivo, apontar para uma altura acima do próprio topo, a coloca em quarentena. Uma âncora honesta nunca vem antes do bloco. A âncora em quarentena não é aplicada, então a rede ao vivo não para. O nó alerta com `anchor_ahead_of_tip` no `/health` e com a métrica `qtreexo.l1.anchor.ahead_of_tip`: é o gatilho da cerimônia. Nós que entram depois continuam aplicando a âncora até a recuperação com revogação.
- **Revisão antes de assinar (R7b):** `qtreexo anchoring recover show --package rec.json --genesis genesis.json [--checkpoints-file ...]` lê a própria transação e mostra a saída gasta, as novas chaves de âncora com os endereços, o próximo quorum, o troco, `revoke_from_l1`, a taxa e as assinaturas já presentes. Recusa um pacote de outra rede ou que gaste um quorum desconhecido (nem o da gênese, nem o de uma emenda, nem o passado em `--recovery-key`). O `sign` imprime o mesmo resumo no stderr e, com `--expect-new-anchor-key <x-only>` (repetível), recusa assinar um pacote que instale outra chave.
- **Exercício:** `qtreexo anchoring publish-raw` publica uma âncora arbitrária com uma chave dada. Use só em rede de teste.

#### 4.5 Release: checkpoints conferidos e emenda das regras de ancoragem (R7b)

Se o próprio quorum de recuperação se perde ou vaza, a última saída é uma **emenda de release**: o `checkpoints.json` da release passa a trocar as chaves de âncora e o quorum de recuperação a partir de uma altura do Bitcoin. É um hard fork que preserva o estado: todos os nós reiniciam com o arquivo novo (desenho em [COMMITTEE_ROTATION.md §16.14](COMMITTEE_ROTATION.md)).

```bash
# Checkpoints das alturas ancoradas: âncoras lidas no Bitcoin, hashes conferidos bloco a bloco no nó
qtreexo checkpoints export --rpc-url http://127.0.0.1:8080 --genesis genesis.json \
  --esplora-url <url> --every 4096 [--at <h> ...] [--merge checkpoints.json] --out checkpoints.json
# Emenda: vale a partir da altura L1 Y+1, anulando tudo (âncoras e recuperações) em [X, Y]
qtreexo checkpoints amend --file checkpoints.json --genesis genesis.json \
  --from-l1-height <Y> --revoke-from-l1 <X> --anchor-key <x-only D> \
  --recovery-key <x-only> --recovery-key <x-only> --recovery-threshold 2 --reason "..."
qtreexo start ... --checkpoints-file checkpoints.json      # em todos os nós, um de cada vez
```

- **Export com duas fontes:** as âncoras vêm do Bitcoin (com as épocas da gênese, das recuperações e das emendas já presentes no arquivo); os hashes vêm do `GET /blocks/{h}` do nó. Só entram alturas com âncora autorizada madura e fora da quarentena do nó, e só se as duas fontes concordam. `--every N` pega a maior altura ancorada de cada janela de N blocos; `--at h` exige que h esteja ancorada. O export recusa um nó em `anchor_conflict` até a maior altura exportada, exceto o alerta causado pela própria âncora em quarentena. `--merge` mantém os checkpoints e as emendas de um arquivo anterior e recusa conflitos.
- **Emenda:** é uma recuperação sintética na altura L1 Y. As recuperações mineradas em [X, Y] são nulas (um quorum roubado pode ter instalado chaves do atacante ali), toda chave de âncora deixa de valer em X, as novas chaves valem a partir de Y+1 e o quorum da emenda passa a ser o vigente: recuperações posteriores precisam gastá-lo. Emendas se acumulam em lista, em Y crescente.
- **Regras do arquivo:** uma emenda exige ao menos um checkpoint no mesmo arquivo, porque os checkpoints fixam o histórico honesto. O `amend` avisa quando o checkpoint mais novo fica abaixo da última altura ancorada antes de X. Rede sem `anchoring.keys` recusa emendas. `amend --file -` lê da entrada padrão e escreve na saída.
- **No nó:** a emenda vem só da configuração (`--checkpoints-file` / `QTREEXO_CHECKPOINTS_FILE`) e não é gravada no banco. `GET /anchoring` lista as emendas com o hash de cada uma, para os operadores conferirem que rodam a mesma release. O Bridge assina com a chave da emenda, que precisa estar no seu `--l1-anchor-sk`. Um nó sem a release continua parado no alerta, sem seguir nada errado.
- **Verificador:** `verify-peg-out-proof --esplora-url --checkpoints-file` aplica as emendas do arquivo.

### 5. Liquidação Bitcoin L1: Peg-Out, Prova de Queima & Âncora Taproot (`anchor-l1`)
```bash
# Submete transação Peg-Out burn na L2 para endereço Bitcoin destino (opcional: --forced-exit)
cargo run -- peg-out \
  --db-path ./pql2_bridge.redb \
  --wallet alice.key \
  --password "sua-senha-forte" \
  --btc-address tb1p... \
  --btc-network signet \
  --amount 60000 \
  --fee 1000 \
  --mine-now

# Peg-Out (ou `send`) remoto, com um nó já rodando: a carteira assina localmente e só a transação
# vai para a API REST de um Bridge (UTXOs por GET /address/{pk_hash}/balance, envio por POST /tx,
# chain id lido do próprio nó). A seed nunca sai da máquina; como o sighash cobre o valor de cada
# UTXO gasto, um nó que informe valores falsos só consegue invalidar a transação, não desviar
# fundos para a taxa. Senha também por QTREEXO_WALLET_PASSWORD; token por QTREEXO_API_TOKEN.
# Só entram moedas que nenhuma transação do mempool já gasta, então vários pagamentos seguidos
# antes do próximo bloco usam moedas diferentes; o troco ainda não confirmado não é gastável (não
# tem prova Utreexo até entrar num bloco) e o erro informa quanto está preso e quanto vai chegar.
cargo run -- peg-out \
  --rpc-url http://127.0.0.1:8080 \
  --wallet alice.key \
  --btc-address tb1p... \
  --btc-network signet \
  --amount 60000 \
  --fee 1000

# Exporta a prova criptográfica autossuficiente (Merkle + quórum BFT + cadeia de épocas) do Peg-Out.
# Depois de rotações do comitê, a prova leva a cadeia de épocas desde a gênese; com
# `--from-epoch N` ela parte de uma época que quem verifica já confia (prova menor).
cargo run -- peg-out-proof --db-path ./pql2_bridge.redb --txid <L2_TXID_HEX> --vout 0 > proof.json

# Verifica a prova contra o comitê da gênese (ou `--trusted-epoch epoca.json`, no formato de `GET /committee`).
# Em rede com `anchoring.keys` (R6b), confere também o vínculo do burn com a âncora vencedora:
# `--esplora-url` relê as âncoras autorizadas no Bitcoin; `--checkpoint h:hash` / `--checkpoints-file`
# servem sem Bitcoin. Sem nenhum deles a prova é recusada, salvo `--allow-unanchored` (inspeção).
cargo run -- verify-peg-out-proof --proof proof.json --genesis genesis.json --esplora-url http://127.0.0.1:3002

# Inspeciona o compromisso Taproot BIP-341 (ou BIP-360 P2MR com `--l1-output-mode p2mr`) sem transmitir
cargo run -- anchor-l1 --db-path ./pql2_bridge.redb --btc-network regtest --l1-output-mode p2mr --dry-run
```

### 6. Testnet multi-nó com Docker (1 Bridge + 4 Validadores BFT + 1 reserva)

Imagem multi-stage mínima (`Dockerfile`: binário `qtreexo` sobre `gcr.io/distroless/cc-debian12:nonroot` fixada por digest — só glibc + certificados, sem shell/gerenciador de pacotes, uid 65532; healthcheck nativo via `qtreexo healthcheck`) e testnet local em [deploy/testnet](deploy/testnet): 1 Bridge (estado completo, sem voto) + 4 Validadores *stateless* formando o comitê BFT (quórum 3/4, tolera 1 falha).

```bash
docker build -t qtreexo:local .
cd deploy/testnet
./gen-keys.sh                 # 4 keystores do comitê + 1 reserva (validator-4) + .env (comitê, senhas, token API)
docker compose up -d --wait   # REST: bridge 127.0.0.1:8080 · validadores 8081-8084 · reserva 8085 | gRPC 50051 | /metrics 9090
./smoke.sh --crash --rotate   # consenso nos 5 nós + derruba validator-3 (3/4 seguem) + catch-up ao reiniciar
                              # + rotação on-chain + Peg-Out remoto provado a partir da gênese
                              # + rotação on-chain: validator-3 sai, validator-4 entra e vota (seção 4.1)
                              # + todo gossip validado antes do repasse, sem rejeições (/metrics)
curl -s 127.0.0.1:8080/health # altura e chain id (aberto)
curl -s -H "Authorization: Bearer $(sed -n 's/^QTREEXO_API_TOKEN=//p' .env)" 127.0.0.1:8081/metrics  # Prometheus
docker compose down           # dados persistem em ./data; `rm -rf data keys .env` para resetar o comitê
```

Os nós se conectam via `--bootstrap-peer` e **rediscam a cada 15 s** os pares ainda inalcançáveis, então a ordem de inicialização e reinícios não importam (o mDNS fica desligado por padrão). A testnet usa o chain id próprio `0x51545354` ("QTST", `QTREEXO_CHAIN_ID` no `.env`), isolado da rede padrão. O `gen-keys.sh` também gera as identidades P2P de todos os nós e a gênese (`keys/genesis.json`, e `keys/genesis-l1.json` com o cofre para o overlay L1): cada validador só aceita conexões do comitê on-chain e do Bridge (`--p2p-allow-peer`), e o Bridge só monta blocos candidatos para o comitê. O `validator-4` fica fora do comitê da gênese (`activation_delay = 16`): roda como observador, sincronizando pelo Bridge, até o `--rotate` colocá-lo no lugar do `validator-3`. A senha do keystore vem de `QTREEXO_VALIDATOR_PASSWORD` (não aparece em `ps`), e `SIGTERM` (`docker stop`/`systemctl stop`) executa o shutdown gracioso. O mesmo cenário roda no CI a cada push (job `testnet`).

#### 6.1 Testnet com Bitcoin L1 regtest (`bitcoind` + Esplora) e `--zk-prover`

O overlay [`docker-compose.l1.yml`](deploy/testnet/docker-compose.l1.yml) adiciona um Bitcoin Core v32.1 em regtest, o Esplora (`mempool/electrs`, mesma API do mempool.space) e um minerador. Todas as imagens são fixadas por digest. Os 5 nós passam a seguir o topo da L1. O Bridge ancora o estado na L1 a cada `L1_ANCHOR_INTERVAL` blocos (padrão 4): uma âncora `QTRX` comum ou, na fronteira de cada época, uma `QTRZ` com a prova ZK-STARK da época (`ZK_EPOCH_BLOCKS`, padrão 8).

```bash
docker build -t qtreexo:local .
cd deploy/testnet
./gen-keys.sh                 # + chave P2P do Bridge, signer de âncora e 2 cofres de Peg-In (regtest)
docker compose -f docker-compose.yml -f docker-compose.l1.yml up -d --wait   # Esplora em 127.0.0.1:3002
./smoke-l1.sh --pegin         # topo L1 nos 5 nós, âncoras QTRX/QTRZ confirmadas e indexadas (R6), prova de época, Peg-In QPI1
./smoke-l1.sh --vault-rotate  # + troca do cofre na cadeia (cadeia nova): depósitos no cofre novo e no antigo dentro e fora da janela
./smoke-l1.sh --anchored-pegout --late-node  # prova de Peg-Out ancorada via Esplora (R6b) + nó que entra tarde (porta 8086)
./smoke-l1.sh --anchor-recovery   # troca A->B, chave B vazada (quarentena), recuperação B->C com revogação (R7)
./smoke-l1.sh --anchor-amendment  # + chave C vazada e quorum perdido: export + amend (chave D), reinício em rolagem (R7b)
./smoke-l1.sh --all           # todas as fases
docker compose -f docker-compose.yml -f docker-compose.l1.yml --profile late down   # inclui o late-node
docker compose -f docker-compose.yml -f docker-compose.l1.yml down
```

- **Minerador (`l1-miner.sh`):** cria a carteira `miner`, minera até o bloco 101, manda 20 UTXOs à chave de âncora A, 10 a cada chave reserva (B, C) e uma saída ao script de recuperação (2 de 3). Antes, confere que o endereço derivado pelo nó bate com o `deriveaddresses` do Bitcoin Core. Depois minera 1 bloco a cada 5 s.
- **Troca de cofre (`--vault-rotate`):** `qtreexo vault propose → pop → sign-current → approve` (validadores 0..2) e `submit` ao Bridge. Confere que o cofre novo e o antigo dentro da janela (`grace_l1_blocks`, 24 na gênese da testnet) cunham, que um depósito no antigo depois da janela não cunha, e que os 5 nós concordam.
- **Prova ancorada (`--anchored-pegout`):** o validator-0 queima recompensas num Peg-Out remoto. O smoke espera o `202` virar `200` com `anchor_link`, verifica a prova com `verify-peg-out-proof --esplora-url` dentro da rede Docker e confere que a mesma prova sem o vínculo, ou com um cabeçalho adulterado, é recusada.
- **Recuperação de chave de âncora (`--anchor-recovery`, R7):**
  - o quorum de recuperação troca a chave A por B e todos os nós passam a aplicar B;
  - uma âncora assinada com B é publicada para uma altura 60 blocos à frente (`publish-raw`). O Bridge e os validadores, ao vivo, a colocam em quarentena e seguem. O `late-node`, iniciado nesse momento, para na altura anterior;
  - a recuperação B→C com `revoke_from_l1` destrava o `late-node`, e o Bridge passa a ancorar com C.

  Roda antes da prova de Peg-Out, que assim atravessa as duas recuperações.
- **Nó que entra tarde (`--late-node`):** sobe o serviço `late-node` (perfil `late`, `127.0.0.1:8086`) no meio da rodada. Ele precisa sincronizar pelo Bridge, indexar as âncoras e concordar com o bloco ancorado, sem `anchor_conflict`.
- **Peg-In (`--pegin`):** o smoke pega o endereço em `GET /vaults` e envia 0,005 BTC ao cofre com um `OP_RETURN` `QPI1 || chain_id || pk_hash`. Após 6 confirmações (`MIN_L1_CONFIRMATIONS`, regra de consenso), confere que os 500000 sats foram mintados na L2.
- **Sem senha de RPC:** o `bitcoind` usa só autenticação por cookie. O `.cookie` é novo a cada start, montado somente leitura no Esplora e no minerador, e a porta RPC não é publicada no host.

**Validadores *stateless* e blocos do Bridge.** Validadores sem estado não conseguem montar blocos com Peg-Ins ou transações de usuários. Quando é a vez deles de propor, pedem um bloco candidato ao Bridge (`--block-builder-peer <PeerId do Bridge>`, obtido com `qtreexo p2p-peer-id --key <arquivo>`). O tempo de espera é `--block-builder-timeout-ms` (padrão 800 ms), limitado a 3/4 do timeout da rodada. O candidato só é aceito se:
- o pai e a altura corretos;
- a coinbase paga apenas ao proposer;
- o pacote é válido;
- nenhum Peg-In maduro da janela L1 ficou de fora.

Entre vários candidatos vence o que paga **mais taxas**, e a quantidade de transações só desempata. Sem candidato aceitável, o validador propõe um bloco próprio que **não avança** a janela L1, então nenhum depósito se perde.

**Sem chamadas de rede durante a rodada.** A conferência de Peg-Ins usa um snapshot do vault atualizado em background. Sem uma visão recente da L1, o bloco do Bridge é rejeitado. A consulta da altura L1 tem timeout de 500 ms e espera 5 s após uma falha. Os validadores ainda votam nulo numa proposta que omite um Peg-In maduro, mas só com evidência positiva de um snapshot recente. Assim, um proposer comprometido não consegue finalizar a omissão.

Todos os parâmetros L1/ZK aceitam variáveis de ambiente `QTREEXO_*`:
- `QTREEXO_GENESIS` (o cofre de Peg-In e a rede Bitcoin vêm da gênese), `QTREEXO_ESPLORA_URL`, `QTREEXO_L1_ANCHOR_SK`
- `QTREEXO_L1_ANCHOR_INTERVAL`, `QTREEXO_L1_POLL_SECS`, `QTREEXO_L1_OUTPUT_MODE`
- `QTREEXO_ZK_PROVER`, `QTREEXO_ZK_EPOCH_BLOCKS`, `QTREEXO_L1_ANCHOR_ZK_WAIT_SECS`

A chave L1 fica fora do `ps` e do `--help`. Para gerar um par de chaves L1: `qtreexo l1-keygen --btc-network regtest`. Na fronteira de época, a âncora espera até `--l1-anchor-zk-wait-secs` (padrão 120) pela prova da época, para publicar `QTRZ` em vez de `QTRX`. O CI roda esse cenário a cada push (job `testnet-l1`).

### 7. Deploy em VMs com systemd

Unit template endurecida em [deploy/systemd/qtreexo@.service](deploy/systemd/qtreexo@.service) (`ProtectSystem=strict`, sem capabilities, filtro de syscalls, `systemd-analyze security` ≈ 1.4) com exemplos [`bridge.env.example`](deploy/systemd/bridge.env.example) e [`validator.env.example`](deploy/systemd/validator.env.example):

```bash
install -Dm755 target/release/blockchain /usr/local/bin/qtreexo   # ou use a imagem da seção 8
useradd --system --user-group --home-dir /var/lib/qtreexo --shell /usr/sbin/nologin qtreexo
install -Dm640 -o root -g qtreexo deploy/systemd/validator.env.example /etc/qtreexo/validator.env  # editar
install -Dm644 deploy/systemd/qtreexo@.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now qtreexo@validator   # estado em /var/lib/qtreexo/validator
```

Portas e regras de firewall: veja [TOPOLOGY.md §5](TOPOLOGY.md).

### 8. Imagem publicada (GHCR) e releases

Cada release publica `ghcr.io/jcm073/qtreexo:<versão>` para `linux/amd64` e `linux/arm64`, com estas proteções:
- assinatura *keyless* `cosign` (Sigstore, identidade do workflow do GitHub);
- atestações SBOM (SPDX) e de proveniência SLSA embutidas na imagem;
- um GitHub Release com notas e os SBOMs anexados.

A versão é única: `Cargo.toml` = `qtreexo --version` = tag `vX.Y.Z` = tag da imagem, e o workflow falha se a tag não bater com o `Cargo.toml`. Prereleases (`vX.Y.Z-rc.1`) não movem `latest` nem `X.Y`.

```bash
docker pull ghcr.io/jcm073/qtreexo:0.2.0
cosign verify ghcr.io/jcm073/qtreexo:0.2.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/jcm073/qtreexo/.github/workflows/release.yml@refs/tags/v0.2.0
docker buildx imagetools inspect ghcr.io/jcm073/qtreexo:0.2.0 --format '{{ json .SBOM }}'        # SBOM
docker buildx imagetools inspect ghcr.io/jcm073/qtreexo:0.2.0 --format '{{ json .Provenance }}'  # proveniência
```

Para publicar uma versão:
1. Suba a `version` no `Cargo.toml` e faça o commit na `main`.
2. Rode `git tag vX.Y.Z && git push origin vX.Y.Z`.

O workflow [`release.yml`](.github/workflows/release.yml) compila cada arquitetura num runner nativo (sem QEMU), testa o `--version` da imagem, cria o manifesto multi-arch, assina, verifica a assinatura e cria o Release. Disparado manualmente (`workflow_dispatch`), ele faz um *dry run*: compila e testa as duas arquiteturas sem publicar nada.

---

## API HTTP/JSON (`axum`)

| Método & Rota | Descrição |
| :--- | :--- |
| `GET /health` | Status do nó (sempre público para probes Kubernetes/LB, mesmo com `--api-token`) |
| `GET /metrics` | Métricas Prometheus (`text/plain; version=0.0.4`); protegido por `--api-token` na porta REST ou aberto na porta interna `--metrics-listen` |
| `GET /blocks/{height}` | Retorna o bloco e seu hash canônico |
| `GET /address/{pk_hash}/balance` | Saldo em nós `bridge`: `confirmed` (moedas confirmadas), `spendable` (confirmadas e ainda não gastas por transações do mempool), `pending_incoming` (pagamentos no mempool, gastáveis após o próximo bloco) e `utxos` (`outpoint`, `entry`, `spent_in_mempool`) |
| `GET /mempool` | Contagem, taxas acumuladas e `txids` ordenados por fee rate |
| `GET /committee` | Cronograma do comitê: épocas (membros, quorum, `committee_hash`, altura de ativação), época vigente e pendente, update no pool |
| `POST /committee/updates` | Submete uma proposta de mudança de comitê completa (`qtreexo committee submit`); `409` se o comitê pai não é o mais recente do nó |
| `POST /tx` | Submete transação (`{"tx_hex": "..."}`) para validação na mempool e propagação P2P |
| `GET /kem/pubkey` | Retorna a chave pública **ML-KEM-768** do nó (`ML-KEM-768+BLAKE3-KDF+ChaCha20Poly1305`) |
| `POST /tx/sealed` | Recebe envelope cifrado `PqSealedEnvelope` (`{"envelope_hex": "..."}`), decapsula em memória e submete a transação |
| `GET /l1/pegouts` | Lista os recibos de queima Peg-Out (`PegOutReceipt`) persistidos |
| `GET /l1/pegouts/{txid}/{vout}/proof` | Exporta a prova criptográfica `PegOutBurnProof` (Merkle + quórum BFT + cadeia de épocas do comitê + `anchor_link` até a âncora L1, R6b; `?from_epoch=N` parte de uma época confiável). `202` + `Retry-After` enquanto a âncora não amadurece, `409` em conflito de âncora, `?allow_unanchored=true` para inspeção |
| `GET /l1/anchors` | Lista os registros de ancoragem Taproot L1 (`L1AnchorRecord`) persistidos |
| `GET /anchoring` | Regras de ancoragem em vigor (R7): chaves de âncora e script de recuperação vigentes, emendas de release com o hash de cada uma (R7b), recuperações aplicadas, âncoras em quarentena e `anchor_ahead_of_tip` |
| `POST /l1/anchor` | Assina e transmite âncora **BIP-341 P2TR / BIP-360 P2MR** (`--l1-output-mode`) da ponta atual via Esplora (`503` se L1 não configurada) |
| `GET /blocks/{height}/zk-proof` | Verifica e retorna a prova ZK-STARK (`Plonky3`) persistida para o bloco (`404` se inexistente) |
| `POST /blocks/{height}/zk-proof` | Gera (se `--zk-prover` estiver ativo) ou carrega do cache a prova ZK-STARK do bloco e verifica |
| `GET /zk/accumulator/{height}` | Retorna o estado *stateless* de **40 bytes** (`root` + `next_leaf_index`) do acumulador dual `Poseidon2` na altura |
| `GET /zk/epochs/{start}/{end}/proof` | Verifica e retorna a prova ZK-STARK agregada de época (`1..=64` blocos, Merkle 32 níveis in-circuit) |
| `POST /zk/epochs/{start}/{end}/proof` | Gera (se `--zk-prover` estiver ativo) ou carrega do cache e verifica a prova ZK-STARK da época `[start..=end]` |

---

## API gRPC Puro-Rust (`qtreexo.v1.QtreexoNode`)

Exposta via `--grpc-listen` ([proto/qtreexo.proto](proto/qtreexo.proto) / [src/adapters/grpc_api.rs](src/adapters/grpc_api.rs)), com payloads binários (`postcard`), compressão `zstd`, **`tonic-health`** e **`tonic-reflection`** v1/v1alpha nativos:

| Categoria | RPCs | Finalidade |
| :--- | :--- | :--- |
| **Consultas Unárias** | `GetStatus`, `GetBlock`, `GetBalance`, `GetMempool` | Telemetria da ponta, blocos/pacotes Utreexo binários, saldo e mempool |
| **Submissão & PQC** | `SubmitTransaction`, `SubmitTransactionStream`, `GetKemPublicKey`, `SubmitSealedTransaction` | Envio binário individual, lote client-streaming (até 4.096 txs) e envelope `ML-KEM-768` com `GRPC_SEALED_TX_AAD` |
| **Bitcoin L1 Bridge** | `ListPegOuts`, `GetPegOutProof`, `ListL1Anchors`, `PublishL1Anchor`, `GetAnchoring` | Auditoria de queimadores Peg-Out, provas Merkle+BFT, âncoras P2TR/P2MR e regras de ancoragem em vigor (espelho de `GET /anchoring`, com as emendas) |
| **Provas ZK-STARK (`Plonky3`)** | `GetBlockZkProof`, `VerifyBlockZkProof`, `GetEpochZkProof`, `VerifyEpochZkProof` | Geração sob demanda / consulta e verificação criptográfica de provas STARK por bloco e por época (`1..=64` blocos, Merkle `Poseidon2`) |
| **Streaming Reativo** | `SubscribeBlocks`, `SubscribeTransactions`, `SubscribePegOuts` | Push em tempo real via HTTP/2 *zero-polling* |
| **Infraestrutura Padrão** | `grpc.health.v1.Health/Check`, `grpc.reflection.v1*.ServerReflection` | Health probe Kubernetes/Envoy e introspecção imediata com `grpcurl` |

```bash
# Descobrir serviços via Server Reflection e consultar estado / healthcheck
grpcurl -plaintext 127.0.0.1:50051 list
grpcurl -plaintext -d '{"service":"qtreexo.v1.QtreexoNode"}' 127.0.0.1:50051 grpc.health.v1.Health/Check
grpcurl -plaintext 127.0.0.1:50051 qtreexo.v1.QtreexoNode/GetStatus
```

---

## Observabilidade APM (`OpenTelemetry` + `Prometheus`) & Segurança de Borda (`ApiGuard`)

- **OTLP / APM (`--otlp-endpoint`, `--otel-service-name`, `--log-format pretty|json`)**: exporta **Traces** distribuídos (com propagação **W3C `traceparent`** do HTTP/gRPC até a thread `blockchain-actor`), **Métricas** e **Logs** via OTLP/gRPC (`:4317`, compressão `zstd`), compatível com **Jaeger**, **Grafana LGTM**, **SigNoz** e **Datadog**.
- **Telemetria & Transporte P2P Dual-Stack (`--p2p-listen`, `--p2p-quic-listen`, `--p2p-trace-propagation`, padrão `false`)**: opera em **Dual-Stack (`TCP nodelay + Noise + Yamux` + `QUIC-v1 UDP` sem *Head-of-Line Blocking* para consenso BFT e sync unicast)** com fallback automático para TCP. Mantém métricas locais sempre ativas e, com `--p2p-trace-propagation`, propaga `WireTraceContext` (25B) rejeitando envelopes aninhados. HTTP/3 das APIs externas é recomendado no proxy reverso de borda (Caddy/NGINX) mantendo `axum`/`tonic` compatíveis com HTTP/1.1 e gRPC HTTP/2.
- **Prometheus (`--metrics-listen` / `GET /metrics`)**: expõe `qtreexo_chain_height`, `qtreexo_utxo_count`, `qtreexo_mempool_txs`, `qtreexo_block_commit_duration_seconds`, `qtreexo_tx_submitted_total`, `qtreexo_bft_*`, `qtreexo_l1_*`, `qtreexo_p2p_peers_connected`, `qtreexo_p2p_connections_active`, `qtreexo_p2p_messages_total`, `qtreexo_p2p_wire_bytes_total`, `qtreexo_p2p_sync_rtt_seconds`, `qtreexo_zk_prove_duration_seconds`, `qtreexo_zk_verify_duration_seconds`, `qtreexo_zk_proof_bytes`, `qtreexo_zk_epoch_prove_duration_seconds`, `qtreexo_zk_epoch_proof_bytes`, `qtreexo_zk_accumulator_leaves`, `qtreexo_zk_proofs_total`, `qtreexo_zk_verifications_total`, `qtreexo_zk_verification_duration_seconds`, `qtreexo_zk_gate_wait_seconds`, `qtreexo_zk_gate_waiters`, `qtreexo_zk_prover_inflight`, `qtreexo_zk_last_proven_height`, `qtreexo_zk_worker_lagged_total`, `qtreexo_zk_trace_rows`, `qtreexo_zk_accumulator_live_utxos`, `qtreexo_zk_accumulator_apply_duration_seconds`, `qtreexo_zk_checkpoint_bytes`, `qtreexo_l1_anchors_total` (`format=qtrx|qtrz`), `qtreexo_l1_anchor_conflicts_total`, `qtreexo_l1_anchor_gap_blocks`, `qtreexo_l1_anchors_indexed`, `qtreexo_l1_anchor_recoveries_total`, `qtreexo_l1_anchor_ahead_of_tip`, `qtreexo_actor_command_duration_seconds`, `qtreexo_api_requests_total`, `qtreexo_api_request_duration_seconds` e `qtreexo_api_rejected_total`.
- **Observabilidade ZK-STARK (Marco 4C)**: spans `zk.block.*`, `zk.epoch.*`, `zk.accumulator.*`, `zk.l1.pre_anchor_verify` propagados através de `spawn_blocking`; o worker assíncrono abre um trace próprio com *span link* para o commit do bloco; labels Prometheus em conjuntos fechados (`kind`, `result`, `reason`, `format`, `command`). Spans por bloco do acumulador ficam em nível `debug` (`RUST_LOG=blockchain=debug`).
- **Proteção de API (`--api-token`, `--api-rate-limit-rps`, `--api-rate-limit-burst`)**: verificação `Authorization: Bearer <token>` em tempo constante (`BLAKE3`) + Token-Bucket por IP (`HTTP 429` / gRPC `ResourceExhausted`), mantendo `GET /health` e `grpc.health.v1.Health` acessíveis para probes.

---

## Verificação, Testes e Auditoria

```bash
# Lint estrito (zero warnings)
cargo clippy --all-targets -- -D warnings

# Suíte completa: testes unitários, BFT distribuído (TCP e QUIC-v1), Dual-Stack, MAST/BIP-360, L1/Taproot/Esplora, gRPC, OpenTelemetry/ApiGuard, ZK-STARK (Plonky3 bloco + época Merkle), builders de bloco do Bridge, guardas anti-censura de Peg-In e proptest (68 testes)
cargo test

# Auditoria contínua de vulnerabilidades (RustSec)
cargo audit
```

### Fuzzing das superfícies de rede (`cargo-fuzz`)

Alvos libFuzzer em [fuzz/](fuzz) para tudo que recebe bytes arbitrários de peers/clientes: `wire_message` (gossip: zstd + `postcard` + `WireMessage::Traced`), `sync_codec` (`SyncCodec` unicast `/qtreexo/<chain_id>/sync/1.0.0`) e `transaction` (`POST /tx` / `SubmitTransaction`). Além de *panics*, cada alvo verifica *roundtrip* estável e a rejeição de envelopes `Traced` aninhados. O crate `fuzz/` é isolado: só ele usa nightly — o binário de produção continua em stable.

```bash
rustup toolchain install nightly --profile minimal && cargo install cargo-fuzz
cargo run --example fuzz_seeds                                   # corpus semente com mensagens válidas (stable)
cargo +nightly fuzz run --sanitizer none wire_message -- -max_total_time=300
```

No CI, o job `fuzz` roda cada alvo por 60 s (nightly fixada) e publica os *crashes* como artefato.

### Testes ponta a ponta em Docker

No CI, a cada push:
- **`testnet`:** `smoke.sh --crash --rotate`, com consenso BFT, queda de um validador, catch-up e rotação on-chain do comitê (troca do validador 3 pelo 4 com a rede no ar). Depois da rotação, o validador 0 queima parte das recompensas num Peg-Out remoto (`peg-out --rpc-url` contra o Bridge), e a prova desse burn, assinada pela época 1, precisa levar 1 passo de cadeia de épocas e passar no `verify-peg-out-proof` só com a gênese.
- **`testnet-l1`:** `smoke-l1.sh --pegin --anchor-recovery --anchor-amendment --anchored-pegout --late-node`, com Bitcoin L1 regtest, âncoras `QTRX`/`QTRZ` (indexadas por todos os nós, sem conflito), prova de época ZK, Peg-In `QPI1`, recuperação das chaves de âncora com quarentena e revogação (R7), emenda de release com reinício em rolagem (R7b), prova de Peg-Out ancorada verificada via Esplora (R6b) e um nó que entra tarde e sincroniza conferindo as âncoras.

Veja as [seções 6 e 6.1](#6-testnet-multi-nó-com-docker-1-bridge--4-validadores-bft).

Para acompanhar o progresso completo, topologia, arquitetura ZK-STARK e licença, consulte [ROADMAP.MD](ROADMAP.MD), [TOPOLOGY.md](TOPOLOGY.md), [ZK_STARK_GUIDE.md](ZK_STARK_GUIDE.md) e [license.md](license.md).
