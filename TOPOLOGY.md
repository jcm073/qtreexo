# Topologia da Rede, Portas e Comunicação com o Banco de Dados — Qtreexo (`blockchain`)

Este documento detalha a topologia distribuída do **Qtreexo** (crate `blockchain`), como os nós **Bridge** e **Validator** conversam entre si, todas as portas e protocolos utilizados e como ocorre a comunicação interna com o banco de dados ACID embutido **`redb`**. Para os fundamentos criptográficos das provas ZK-STARK (`BabyBear` + `Poseidon2` + `FRI`), consulte [ZK_STARK_GUIDE.md](ZK_STARK_GUIDE.md).

---

## 1. Topologia Geral da Rede

O sistema adota uma topologia dual inspirada em Utreexo + BFT Federado:

- **Bridge Node (`--mode bridge`)**: Mantém o acumulador Utreexo completo (`MemForest`), o acumulador dual esparso de profundidade 32 **`Poseidon2UtxoTree`**, índice $O(1)$ anti-DoS pré-assinatura, `UTXO_TABLE` para consultas de saldo, mempool completa (validando `SingleKey` + `MastScript`), observação/âncora **Bitcoin L1 via Esplora** (`p2tr` / `p2mr`), provas Utreexo + `spent_utxos` e worker opcional em background `--zk-prover --zk-epoch-blocks <1..=64>` (`spawn_zk_prover_worker` em `spawn_blocking` usando `Plonky3`) sem bloquear o `NodeActor` nem o consenso BFT.
- **Validator Node (`--mode validator`)**: Nó **100% *stateless*** que valida blocos apenas com o `Stump` Utreexo (kilobytes de RAM), executa `BftDriver` ($N \ge 4$, `Propose/Prevote/Precommit`), verifica scripts **L2 MAST P2MR** e assinaturas `ML-DSA-65` em paralelo via `rayon`, persiste recibos `pegouts`/`l1_anchors`, mantém o índice de âncoras L1 autorizadas (`anchors_v2`, R6/R7) e a cadeia de recuperação das chaves de âncora (`anchor_recoveries`, R7) lidos do Esplora e mantém `0` registros na `UTXO_TABLE`.
- **Cliente / Wallet CLI / Indexador**: Interage via API HTTP/JSON (`axum`), API **gRPC** binária HTTP/2 (`tonic` + `zstd` + `tonic-health` + `tonic-reflection`) ou diretamente sobre o banco local quando offline, utilizando `wallet.key` cifrado com `Argon2id` + `ChaCha20-Poly1305` (suportando transferências padrão, `peg-out`, `peg-out-proof` e `anchor-l1`).

```mermaid
flowchart TD
    Client["Cliente / Wallet CLI (ML-DSA-65 + ML-KEM-768)"]
    BitcoinL1["Bitcoin L1 / Esplora (Signet/Regtest/Mainnet — P2TR / BIP-360 P2MR)"]
    APM["OTLP/gRPC Collector (:4317 Zstd — Jaeger/Grafana/Datadog) + Prometheus Scraper"]

    subgraph BridgeNode["Bridge Node (--mode bridge)"]
        BRPC["Axum HTTP/JSON RPC (TCP ex: 8080 + ApiGuard)"]
        BGRPC["Tonic gRPC HTTP/2 + Zstd + Health/Reflection (TCP ex: 50051 + ApiGuard)"]
        BMET["Prometheus /metrics Listener (TCP interno ex: 9090)"]
        BP2P["libp2p Swarm Dual-Stack + BftDriver (TCP/UDP QUIC-v1 ex: 9001 + UDP mDNS 5353 opt-in)"]
        BActor["NodeActor (Thread dedicada + OTel + Poseidon2UtxoTree + Esplora L1Settlement)"]
        BZK["ZkProverWorker (Plonky3 spawn_blocking + Semaphore)"]
        BDB[("redb Embutido (bridge.redb - blocks, utxos, pegouts, l1_anchors, zk_*)")]
        BRPC -- "mpsc/oneshot + Span" --> BActor
        BGRPC <-- "mpsc/oneshot + broadcast + Span" --> BActor
        BP2P <-- "mpsc + broadcast" --> BActor
        BActor -- "broadcast (NodeEvent)" --> BZK
        BZK -- "NodeHandle (mpsc/oneshot)" --> BActor
        BActor -- "Transacao ACID in-process" --> BDB
        BMET -. "gather()" .-> BActor
    end

    subgraph ValNode1["Validator Node 1 (--mode validator - Stateless)"]
        VRPC1["Axum HTTP/JSON RPC (TCP ex: 8081)"]
        VP2P1["libp2p Swarm Dual-Stack + BftDriver (TCP/UDP QUIC-v1 ex: 9002 + UDP mDNS 5353 opt-in)"]
        VActor1["NodeActor (Thread dedicada — MAST P2MR + Stump)"]
        VDB1[("redb Embutido (val1.redb - UTXO_TABLE = 0)")]
        VRPC1 -- "mpsc/oneshot" --> VActor1
        VP2P1 <-- "mpsc + broadcast" --> VActor1
        VActor1 -- "Transacao ACID in-process" --> VDB1
    end

    subgraph ValNode2["Validator Node 2..N (--mode validator - Stateless)"]
        VP2P2["libp2p Swarm Dual-Stack + BftDriver (TCP/UDP QUIC-v1 ex: 9003 + UDP mDNS 5353 opt-in)"]
        VActor2["NodeActor (Thread dedicada)"]
        VDB2[("redb Embutido (valN.redb - UTXO_TABLE = 0)")]
        VP2P2 <-- "mpsc + broadcast" --> VActor2
        VActor2 -- "Transacao ACID in-process" --> VDB2
    end

    Client -- "HTTP/JSON (/tx, /tx/sealed, /l1/*, /zk/*)" --> BRPC
    Client -- "gRPC HTTP/2 + Zstd (QtreexoNode, Health, Reflection)" --> BGRPC
    Client -- "HTTP/JSON (GET /health, /blocks, /l1/pegouts)" --> VRPC1
    BActor -- "OTLP gRPC + Zstd (:4317 Traces/Metrics/Logs)" --> APM
    APM -- "HTTP Scrape (GET /metrics :9090)" --> BMET
    BActor <-- "HTTPS/HTTP Outbound 443/3002 (Peg-In QPI1 + Ancora QTRX/QTRZ P2TR/P2MR)" --> BitcoinL1
    BP2P <-- "Gossipsub + Request-Response Sync + BFT (QUIC-v1 UDP / TCP Noise+Yamux)" --> VP2P1
    BP2P <-- "Gossipsub + Request-Response Sync + BFT (QUIC-v1 UDP / TCP Noise+Yamux)" --> VP2P2
    VP2P1 <-- "Gossipsub + Unicast Sync /qtreexo/<chain_id>/sync/1.0.0 (QUIC-v1 UDP / TCP Noise+Yamux)" --> VP2P2
```

---

## 2. Portas, Protocolos e Tópicos de Rede

Nenhuma porta fica fixa (hardcoded) de forma rígida: todas são configuráveis via CLI em [src/main.rs](file:///home/jc/Projetos/Rust/blockchain/src/main.rs). Abaixo estão os padrões do código e a convenção recomendada para operação multi-nó:

| Serviço / Camada | Protocolo / Transporte | Porta Padrão / Configurável | Flag CLI | Finalidade |
| :--- | :--- | :--- | :--- | :--- |
| **P2P Swarm (`libp2p`)** | Dual-Stack: `QUIC-v1` (`UDP` + TLS 1.3, 1-RTT, sem HoL) + `TCP` (`nodelay=true` + `Noise` + `Yamux`) | **`9001/TCP`** (`--p2p-listen`) e **`9001/UDP`** (`--p2p-quic-listen`, `/udp/9001/quic-v1`) | `--p2p-listen` / `--p2p-quic-listen` / `--bootstrap-peer` / `--p2p-key` / `--p2p-trace-propagation` / `--chain-id` / `--p2p-allow-peer` / `--block-builder-client` / `--p2p-max-inbound` / `--p2p-sync-rate-limit` / `--kad` / `--p2p-external-addr` / `--p2p-relay-server` / `--p2p-relay` | Propagação Gossipsub (TX, `CompactBlock`, BFT `qtreexo/<chain_id>/bft/v1`) e sync unicast (`/qtreexo/<chain_id>/sync/1.0.0`), descoberta Kademlia + AutoNAT, bootstraps `/dns4`/`/dnsaddr` e Circuit Relay v2 + DCUtR para nós atrás de NAT com isolamento de streams no QUIC e fallback automático para TCP |
| **Descoberta LAN (`mDNS`)** | `UDP` Multicast (`224.0.0.251` / `ff02::fb`) | **`5353/UDP`** (padrão `libp2p::mdns`) | **Desligada por padrão**; `--mdns` (env `QTREEXO_MDNS`) | Descoberta zero-config de peers na mesma rede local (RFC 6762 puro, com telemetria/contadores apenas locais). Não atravessa roteadores: em WAN use `--bootstrap-peer` |
| **API HTTP/JSON (`axum`)** | `TCP` / `HTTP/1.1` + `JSON` | Desativada por padrão; recomendado **`8080`** (Bridge), **`8081`+** (Validators) | `--rpc-listen` / `--zk-prover` / `--zk-epoch-blocks` | Consulta de estado (`/health`, `/blocks/{height}`, `/blocks/{height}/zk-proof`, `/zk/accumulator/{height}`, `/zk/epochs/{start}/{end}/proof`, `/address/{pk}/balance`, `/mempool`), envio de txs (`/tx`, `/kem/pubkey`, `/tx/sealed`) e L1 (`/l1/pegouts`, `/l1/pegouts/{txid}/{vout}/proof`, `/l1/anchors`, `POST /l1/anchor`) e regras de ancoragem (`/anchoring`, R7, com as emendas de release da R7b) |
| **API gRPC (`tonic` + `protox`)** | `TCP` / `HTTP/2` + Protobuf + `zstd` | Desativada por padrão; recomendado **`50051`** | `--grpc-listen` / `--api-token` / `--api-rate-limit-rps` | Interface binária (`qtreexo.v1.QtreexoNode`, 20 RPCs incluindo `GetBlockZkProof`, `VerifyBlockZkProof`, `GetEpochZkProof`, `VerifyEpochZkProof` e `GetAnchoring`), **`grpc.health.v1.Health`** (isentada de token para K8s), **Reflection v1/v1alpha** e `ApiGuard` |
| **Prometheus `/metrics`** | `TCP` / `HTTP/1.1` (`text/plain`) | Desativada por padrão; recomendado **`9090`** (rede interna) | `--metrics-listen` | Exportador dedicado `opentelemetry-prometheus` expondo `qtreexo_*` sem necessidade de expor a API de clientes |
| **OpenTelemetry APM (OTLP)** | `TCP` / `HTTP/2` OTLP/gRPC + `zstd` | Desativado por padrão; recomendado **`4317/TCP`** (*outbound*) | `--otlp-endpoint` / `--otel-service-name` / `--log-format` | Envio em lote de Traces (com W3C `traceparent`; spans ZK `zk.*` atravessam `spawn_blocking` e o worker usa *span link*), Métricas e Logs estruturados para Jaeger / Grafana LGTM / Datadog |
| **Conector Bitcoin L1 (`esplora-client`)** | `HTTPS/HTTP` REST (Esplora API) + BIP-341 P2TR / BIP-360 P2MR | **`443/TCP`** (Signet/Mainnet) ou **`3002/TCP`** (Regtest local) | `--esplora-url` / `--l1-output-mode` / `--l1-anchor-sk` (rede Bitcoin e cofre vêm do `--genesis`) | Observação de depósitos Peg-In (`OP_RETURN "QPI1"`) nos cofres do cronograma, polling de altura L1 em `spawn_blocking`, broadcast de âncoras P2TR (`p2tr`) ou P2MR (`p2mr`, bloqueado em `mainnet`) e leitura das âncoras autorizadas (`/address/{chave de âncora}/txs`, paginado; R6). Com `anchoring.keys` na gênese, todo nó usa o Esplora; validadores sem acesso e sem `--checkpoint` não iniciam. As emendas de release do `--checkpoints-file` (R7b) acrescentam chaves de âncora e um script de recuperação à varredura |
| **Banco de Dados (`redb`)** | **Embutido (*in-process*, arquivo local)** | **Nenhuma porta de rede** (sem socket TCP/UDP) | `--db-path` | Persistência ACID Copy-on-Write direta em arquivo local com lock exclusivo do processo |

### Tópicos `Gossipsub` e Framing (`zstd` + `postcard`)

Definidos em [src/adapters/p2p_network.rs](file:///home/jc/Projetos/Rust/blockchain/src/adapters/p2p_network.rs). `<chain_id>` é o chain id em 8 dígitos hex (`--chain-id`, padrão `42545051`; testnet Docker `51545354`): nós de redes diferentes podem até manter uma conexão, mas não assinam os mesmos tópicos nem negociam o mesmo protocolo de sync.

| Tópico `Gossipsub` | Mensagens (`WireMessage`) | Proteção & Compressão |
| :--- | :--- | :--- |
| `qtreexo/<chain_id>/tx/v1` | `NewTransaction(Transaction)`, `Sealed(PqSealedEnvelope)` | `postcard` → `zstd` (nível 3); descompressão em streaming com teto rígido de **4 MiB** anti-zip-bomb |
| `qtreexo/<chain_id>/blocks/v1` | `CompactBlock(CompactBlock)`, `FullBlock(BlockPackage)` | `CompactBlock` envia apenas *short txids* de 8 bytes (evita retransmitir witnesses `ML-DSA-65` de 5.261 B/input, reduzindo banda em **>90%**) |
| `qtreexo/<chain_id>/bft/v1` | `Bft(BftMessage)` (`Proposal`, `Vote`, `Equivocation`) | Consenso BFT em rede (`Propose -> Prevote -> Precommit`), rotação round-robin e detecção de equívoco |
| `/qtreexo/<chain_id>/sync/1.0.0` (Unicast) | `SyncRequest::{GetBlocks, GetBlockTxs}` ↔ `SyncResponse` | `libp2p::request_response` ponto-a-ponto (`zstd` + `postcard` enquadrado com teto **4 MiB**), envelopado em `SyncRequest::Traced` (25B) se `--p2p-trace-propagation` estiver ativo |

> **Telemetria TCP vs UDP e Proteção contra Trace Flooding:**
> Quando `--p2p-trace-propagation` está habilitado (*opt-in*, `default = false`), mensagens P2P (TCP e QUIC-v1) via Gossipsub (`WireMessage::Traced`) e unicast (`/qtreexo/<chain_id>/sync/1.0.0`, `SyncRequest::Traced`) carregam um cabeçalho binário fixo de **25 bytes** (`WireTraceContext`). Nós com a flag desabilitada removem com segurança apenas 1 camada de `Traced` em redes mistas, descartam o `trace_id` remoto e **rejeitam envelopes aninhados** (`Traced(Traced(..))`). O tráfego multicast **UDP `5353` (mDNS)** nunca recebe extensão binária — eventos `Discovered`/`Expired` são apenas medidos localmente em `QtreexoMetrics` e `tracing`.

> **Sigilo Pós-Quântico na Camada de Aplicação:**
> O transporte `libp2p-noise` (TCP) usa X25519 e o `libp2p-tls` (QUIC-v1) utiliza backend clássico `ring`; portanto, cargas sensíveis continuam protegidas contra ataques *harvest-now, decrypt-later* via `WireMessage::Sealed(PqSealedEnvelope)` (no P2P), `POST /tx/sealed` (no REST) e `SubmitSealedTransaction` (no gRPC) com **ML-KEM-768 (FIPS 203) + BLAKE3-KDF (256 bits) + ChaCha20-Poly1305 (RFC 8439)**.

---

## 3. Fluxo de Conversa entre Nós (Sequência Completa)

```mermaid
sequenceDiagram
    participant C as Cliente / Wallet
    participant B as Bridge Node (RPC:8080 / P2P:9001)
    participant V as Validator Node (P2P:9002 / Stateless)
    participant L1 as Bitcoin L1 (Esplora / P2TR / P2MR)

    Note over C,B: 1. Submissao privada pos-quantica
    C->>B: GET /kem/pubkey (HTTP TCP 8080)
    B-->>C: ML-KEM-768 Public Key
    C->>B: POST /tx/sealed (PqSealedEnvelope: ML-KEM-768 + ChaCha20Poly1305)
    B->>B: Decapsula + Filtro anti-DoS O(1) + Verifica ML-DSA-65 / L2 MAST + Insere Mempool
    B-->>C: 200 OK { txid }

    Note over B,V: 2. Propagacao da transacao na rede P2P
    B->>V: Gossipsub [qtreexo/<chain_id>/tx/v1] NewTransaction (zstd)
    V->>V: Armazena tx na mempool de relay (para CompactBlock)

    Note over B,V: 3. Consenso BFT em Rede + CompactBlock Relay
    B->>V: Gossipsub [qtreexo/<chain_id>/bft/v1] BftProposal -> Prevote -> Precommit
    B->>B: Quorum >= 2N/3+1 atingido -> Commit ACID redb + CompactBlock
    B->>V: Gossipsub [qtreexo/<chain_id>/blocks/v1] CompactBlock (short_txids 8B + spent_utxos + proof_bytes)
    V->>V: Reconstroi bloco usando txs ja em cache na mempool

    alt Alguma transacao faltou na mempool do Validator
        V->>B: Unicast [/qtreexo/<chain_id>/sync/1.0.0] SyncRequest::GetBlockTxs
        B-->>V: Unicast SyncResponse::BlockTxs { block_hash, txs }
    end

    V->>V: StumpValidator stateless (rayon BFT + ML-DSA-65 + L2 MAST + Stump::modify)
    V->>V: Commit ACID no redb (UTXO_TABLE = 0 linhas; pegouts gravados)

    Note over B,V: 4. Catch-up unicast automatico se Validator estiver atrasado
    opt Altura recebida > altura local + 1
        V->>B: Unicast [/qtreexo/<chain_id>/sync/1.0.0] SyncRequest::GetBlocks { from_height, max_blocks: 64 }
        B-->>V: Unicast SyncResponse::Blocks(Vec<BlockPackage>)
        V->>V: Confere o hash de cada bloco contra o AnchorIndex (âncora L1 autorizada ou checkpoint)
        alt Bloco contradiz a âncora da altura
            V->>V: Recusa (AnchorConflict) e põe o peer na blacklist do gossipsub
        else Bloco ancorado não estende o topo local
            V->>V: Desfaz os blocos não ancorados (após conferir o quorum) e reinicia o sync pelo peer honesto
        end
    end

    Note over B,L1: 5. Liquidacao Bitcoin L1 (Peg-In QPI1, Epoca ZK-STARK QTRZ e Peg-Out)
    B->>L1: Polling Esplora (/blocks/tip/height + /address/{cofre}/utxo + /address/{chave de âncora}/txs)
    L1-->>B: Depositos Peg-In com 6+ confirmacoes (OP_RETURN QPI1)
    B->>B: Worker --zk-prover gera/verifica prova Plonky3 de epoca 1..=64 (Poseidon2UtxoTree + tx_io_commitment)
    B->>L1: POST /tx (Ancora BIP-341 P2TR ou BIP-360 P2MR OP_2 + QTRZ 224B / QTRX 112B + OP_RETURN v2 80B com hash do bloco)
    L1-->>V: Âncoras autorizadas com 6+ confirmações (todos os nós indexam; conflito tardio liga anchor_conflict no /health sem reverter)
    C->>B: GET /l1/pegouts/{txid}/{vout}/proof (PegOutBurnProof Merkle + Quorum BFT + AnchorLink)
    alt Âncora da faixa do burn ainda sem 6 confirmações
        B-->>C: 202 Accepted + Retry-After: 30 (status pending)
    else Âncora madura
        B-->>C: 200 com os cabeçalhos burn+1..=altura ancorada (≤ 1024)
    end
    C->>L1: verify-peg-out-proof --esplora-url: relê as âncoras autorizadas e exige que a vencedora tenha o hash do alvo
```

---

## 4. Comunicação Interna e Arquitetura do Banco de Dados (`redb`)

Diferente de bancos cliente-servidor (PostgreSQL/MySQL), o **`redb` roda embutido no mesmo processo do nó**, sem tráfego de rede e sem driver TCP.

### 4.1. Isolamento por Padrão Actor (`NodeActor` + `NodeHandle`)

Para lidar com concorrência assíncrona (`tokio`) sem locks bloqueantes e respeitar o fato de o `MemForest` (`rustreexo`) ser `!Send`, **apenas a thread dedicada `"blockchain-actor"` acessa o `RedbStore` diretamente** ([src/adapters/node_actor.rs](file:///home/jc/Projetos/Rust/blockchain/src/adapters/node_actor.rs)):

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

### 4.2. Esquema das Tabelas `redb` e Atomicidade

Definidas em [src/adapters/redb_store.rs](file:///home/jc/Projetos/Rust/blockchain/src/adapters/redb_store.rs):

| Tabela `redb` | Chave → Valor | Modo `Bridge` | Modo `Validator` (*Stateless*) | Uso |
| :--- | :--- | :---: | :---: | :--- |
| `blocks` | `u64 (height)` → `postcard(BlockPackage)` | Gravada | Gravada | Histórico de blocos completos com `spent_utxos` e `proof_bytes` (serve `SyncResponse` e `GET /blocks/{height}`) |
| `undo` | `u64 (height)` → `postcard(UndoData)` | Gravada (janela 128) | Gravada (janela 128) | Snapshot reversível (`prev_tip`, `prev_stump_bytes`, `spent_utxos`, `created_outpoints`) podado automaticamente (`MAX_UNDO_HISTORY = 128`) |
| `forest_checkpoints` | `u64 (height)` → `bytes(MemForest)` | Checkpoints a cada 32 blocos + shutdown | Não usada | Checkpoints periódicos auto-recuperáveis com replay rápido (< 32 blocos) em boot/rollback |
| `utxos` | `postcard(OutPoint)` → `postcard(UtxoEntry)` | **Populada** | **Vazia (0 linhas)** | Índice primário de UTXOs vivos no Bridge |
| `address_utxos` | `pk_hash (32B) \|\| txid (32B) \|\| vout_be (4B)` → `&[]` | **Populada** | **Vazia (0 linhas)** | Índice secundário B-tree para `/balance` e `send` em **$O(\log N + k)$** |
| `pegouts` | `height_be (8B) \|\| l2_txid (32B) \|\| l2_vout_be (4B)` → `postcard(PegOutReceipt)` | Gravada | Gravada | Recibos imutáveis de queima Peg-Out (permite gerar `PegOutBurnProof` e auditar saques) |
| `l1_anchors` | `u64 (l2_height)` → `postcard(L1AnchorRecord)` | Gravada sob demanda | Gravada sob demanda | Histórico de checkpoints BIP-341 Taproot / BIP-360 P2MR (`QTRX` 112 B / `QTRZ` 224 B com fallback `v1 -> v2`) ancorados no Bitcoin L1 |
| `anchors_v2` | `[u8; 64] (l1_txid ‖ signer)` → `postcard(AnchorRecord)` | Gravada quando o poller acha âncora de chave já autorizada | Idem | Todas as âncoras L1 maduras (6+ confirmações) de toda chave de âncora já autorizada, com a chave de saída P2TR que gastam (`signer`). O índice em memória escolhe por altura L2 a primeira por `(altura L1, txid)` entre as autorizadas pelas épocas de chaves (R7). É fato do Bitcoin: não é removida em rollback L2 |
| `anchor_recoveries` | `[u8; 32] (txid)` → `postcard(RecoveryRecord)` | Gravada quando o poller acha transação `QRK1` madura | Idem | Transações de recuperação que trocam as chaves de âncora (R7); com a gênese, determinam as épocas de chaves |
| `anchor_quarantine` | `[u8; 32] (txid)` → `()` | Gravada quando um nó ao vivo vê âncora acima do topo | Idem | Âncoras em quarentena (não aplicadas ao aceitar blocos); sobrevive a reinícios (R7, D31) |
| `committees` | `u32 (epoch)` → `postcard(CommitteeEpoch)` | Gravada na gênese e a cada `CommitteeUpdate` | Idem | Histórico de épocas do comitê BFT (R2/R3); a época agendada por um bloco sai no rollback dele |
| `vaults` | `u32 (seq)` → `postcard(VaultEpoch)` | Gravada na gênese e a cada `VaultUpdate` | Idem | Histórico de cofres Peg-In com janelas em altura L1 (R5); a época incluída por um bloco sai no rollback dele |
| `zk_proofs` | `u64 (height)` → `postcard(ZkBlockProof)` | Gravada sob demanda / `--zk-prover` | Gravada sob demanda / `--zk-prover` | Provas ZK-STARK `Plonky3` comprimidas com `zstd` por bloco (removidas atomicamente em reorgs) |
| `zk_state_roots` | `u64 (height)` → `postcard(ZkAccumulatorState)` | Gravada a cada bloco | `0` em operação *stateless* normal (`GET` *read-only*; gravada apenas se `--zk-prover` ativo) | Estado verificador de **40 B** (`root` + `next_leaf_index`) da árvore Merkle `Poseidon2` de profundidade 32 |
| `zk_tree_checkpoints` | `u64 (height)` → `zstd(postcard(Poseidon2UtxoTree))` | Checkpoints a cada 32 blocos + shutdown (janela 256) | Não usada em operação *stateless* (gravada sob demanda apenas se `--zk-prover` ativo) | Snapshots esparsos comprimidos da `Poseidon2UtxoTree` para replay `< 1 ms` de épocas/reorgs |
| `zk_epoch_proofs` | `end_be (8B) \|\| start_be (8B)` → `postcard(ZkEpochProof)` | Gravada sob demanda / `--zk-epoch-blocks` | Gravada sob demanda / `--zk-epoch-blocks` | Provas ZK-STARK agregadas de época (`1..=64` blocos, Merkle in-circuit, removidas atomicamente se `end >= h`) |
| `meta` | `&str` → `bytes` (`tip`, `stump`, `committee`) | `tip`, `stump`, `committee` | `tip`, `stump`, `committee` | Metadados de ponta da cadeia, raízes Utreexo e configuração do comitê BFT |

### 4.3. Ciclo de Transação ACID por Bloco

- **Aplicação (`commit_block_atomic`)**: abre **1 única transação `db.begin_write()`**, atualiza simultaneamente `blocks`, `undo`, `pegouts`, `utxos` + `address_utxos` (apenas no Bridge), `forest_checkpoints` (periódico a cada 32 blocos + shutdown no Bridge), `meta.stump` e `meta.tip`, e executa `write_txn.commit()` (seguido da atualização incremental de `zk_state_roots` / `zk_tree_checkpoints` no Bridge).
- **Rollback de Reorg (`rollback_tip_atomic`)**: em **1 única transação `db.begin_write()`**, remove `blocks[h]`, `undo[h]`, `forest_checkpoints[h]`, os recibos de `pegouts` da altura `h`, `l1_anchors[h]`, `zk_proofs[h]`, `zk_state_roots[h]`, `zk_tree_checkpoints[h]` e qualquer `zk_epoch_proofs` com `end_height >= h`, desfaz o delta em `utxos` + `address_utxos` (no Bridge), restaura `meta.tip`, `meta.stump` e reconstrói `MemForest` e `Poseidon2UtxoTree` para `h - 1`.

---

## 5. Regras de Firewall Recomendadas (Deploy Multi-Nó / VMs)

| Direção | Porta | Protocolo | Origem / Destino | Observação |
| :--- | :---: | :---: | :--- | :--- |
| **Inbound / Outbound** | `9001` (ou porta `--p2p-listen`) | TCP | Outros nós da rede (`Bridge` / `Validators`) | Comunicação `libp2p` (`Noise` + `Yamux`, fallback automático e `nodelay`) |
| **Inbound / Outbound** | `9001` (ou porta `--p2p-quic-listen`) | UDP (`quic-v1`) | Outros nós da rede (`Bridge` / `Validators`) | Transporte QUIC-v1 preferencial para BFT/sync sem HoL blocking; em Linux ajustar `sysctl`: `net.core.rmem_max=2500000` e `wmem_max=2500000` |
| **LAN apenas** | `5353` | UDP | Rede local (multicast) | Opcional; em nuvem/WAN use `--bootstrap-peer` |
| **Inbound (restrito)** | `8080` (ou porta `--rpc-listen`) | TCP | Clientes autorizados / Reverse Proxy TLS | Recomenda-se `127.0.0.1:8080` atrás de Caddy/Nginx com TLS + HTTP/3 (`443/UDP`) na borda |
| **Inbound (restrito)** | `50051` (ou porta `--grpc-listen`) | TCP (HTTP/2) | Indexadores / Wallets / Kubernetes Probes | Expor atrás de proxy HTTP/2 com mTLS ou `--api-token` + `--api-rate-limit-rps` |
| **Inbound (VPC/interno)** | `9090` (ou porta `--metrics-listen`) | TCP (HTTP/1.1) | Prometheus Scraper (interno) | Manter restrito à rede interna/VPC (nunca publicar em Ingress externo) |
| **Outbound (APM OTLP)** | `4317` | TCP (gRPC Zstd) | Collector OpenTelemetry (`--otlp-endpoint`) | Necessária apenas quando telemetria OTLP ativa |
| **Outbound (L1 Esplora)** | `443` (ou `3002` Regtest) | TCP (HTTPS/HTTP) | Servidor Esplora (`--esplora-url`) | Necessária apenas quando observação Peg-In / ancoragem L1 estiver habilitada |
| **Nenhuma** | — | — | — | `redb` é local em disco (proteger permissões do arquivo `.redb` e do `wallet.key` com `chmod 600`) |
