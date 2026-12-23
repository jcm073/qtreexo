# Topologia da Rede e Portas — Qtreexo (`blockchain`)

Este documento detalha a topologia distribuída do **Qtreexo** (crate `blockchain`), como os nós **Bridge** e **Validator** conversam entre si, e todas as portas e protocolos utilizados. A comunicação interna com o banco ACID embutido **`redb`** (actor, esquema das tabelas e ciclo ACID por bloco) está em [ARCHITECTURE.md](ARCHITECTURE.md). Para os fundamentos criptográficos das provas ZK-STARK (`BabyBear` + `Poseidon2` + `FRI`), consulte [ZK_STARK_GUIDE.md](ZK_STARK_GUIDE.md).

---

## 1. Topologia Geral da Rede

O sistema adota uma topologia dual inspirada em Utreexo + BFT Federado:

- **Bridge Node (`--mode bridge`)**: Mantém o acumulador Utreexo completo (`MemForest`), o acumulador dual esparso de profundidade 32 **`Poseidon2UtxoTree`**, índice $O(1)$ anti-DoS pré-assinatura, `UTXO_TABLE` para consultas de saldo, mempool completa (validando `SingleKey` + `MastScript`), observação/âncora **Bitcoin L1 via Esplora** (coordena o gasto m-de-n `multi_a`: pede as assinaturas aos `anchor-signer` remotos e às chaves locais de `--l1-anchor-sk`, sorteia m e transmite; compromisso `p2tr` / `p2mr`), block builder para os proposers *stateless* (`BuildCandidate`), provas Utreexo + `spent_utxos` e worker opcional em background `--zk-prover --zk-epoch-blocks <1..=64>` (`spawn_zk_prover_worker` em `spawn_blocking` usando `Plonky3`) sem bloquear o `NodeActor` nem o consenso BFT.
- **Validator Node (`--mode validator`)**: Nó **100% *stateless*** que valida blocos apenas com o `Stump` Utreexo (kilobytes de RAM), executa `BftDriver` ($N \ge 4$, `Propose/Prevote/Precommit`), verifica scripts **L2 MAST P2MR** e assinaturas `ML-DSA-65` em paralelo via `rayon`, persiste recibos `pegouts`/`l1_anchors`, mantém o índice de âncoras L1 autorizadas (`anchors_v2`, R6–R8) e a cadeia de recuperação dos assinantes de âncora (`anchor_recoveries`, R7) lidos do Esplora, responde ao `anchor-signer` do seu operador (`POST /anchoring/check`, R8b; aprende as raízes ZK das provas de época que confere) e mantém `0` registros na `UTXO_TABLE`.
- **Anchor Signer (`qtreexo anchor-signer`, R8b)**: guarda uma chave da política de assinantes de âncora, ao lado de um nó completo do mesmo operador. Recebe do Bridge a transação de âncora, confere forma, taxa e frequência, pede ao próprio nó que confirme o compromisso (e a prova de época, no `QTRZ`) e só então devolve a assinatura BIP-340. Não fala P2P nem toca o Bitcoin.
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
        BDB[("redb Embutido (bridge.redb - blocks, utxos, pegouts, l1_anchors, anchors_v2, committees, vaults, zk_*)")]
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
        VDB1[("redb Embutido (val1.redb - UTXO_TABLE = 0; anchors_v2, committees, vaults)")]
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

    Signer1["Anchor Signer do operador 1 (qtreexo anchor-signer, TCP ex: 7400, R8b)"]
    SignerN["Anchor Signers 2..n (um por operador)"]
    BActor -- "POST /v1/sign-anchor (Bearer, TLS opcional; tx + compromisso + provas de época)" --> Signer1
    BActor -- "POST /v1/sign-anchor" --> SignerN
    Signer1 -- "POST /anchoring/check (nó do próprio operador)" --> VRPC1

    Client -- "HTTP/JSON (/tx, /tx/sealed, /l1/*, /zk/*)" --> BRPC
    Client -- "gRPC HTTP/2 + Zstd (QtreexoNode, Health, Reflection)" --> BGRPC
    Client -- "HTTP/JSON (GET /health, /blocks, /l1/pegouts)" --> VRPC1
    BActor -- "OTLP gRPC + Zstd (:4317 Traces/Metrics/Logs)" --> APM
    APM -- "HTTP Scrape (GET /metrics :9090)" --> BMET
    BActor <-- "HTTPS/HTTP Outbound 443/3002 (Peg-In QPI1 + Ancora m-de-n QTRX/QTRZ P2TR/P2MR)" --> BitcoinL1
    VActor1 -- "HTTPS/HTTP Outbound 443/3002 (topo L1, Peg-Ins, âncoras autorizadas e recuperações QRK1, R6/R7)" --> BitcoinL1
    BP2P <-- "Gossipsub + Request-Response Sync + BFT (QUIC-v1 UDP / TCP TLS 1.3 X25519MLKEM768 + Yamux)" --> VP2P1
    BP2P <-- "Gossipsub + Request-Response Sync + BFT (QUIC-v1 UDP / TCP TLS 1.3 X25519MLKEM768 + Yamux)" --> VP2P2
    VP2P1 <-- "Gossipsub + Unicast Sync /qtreexo/<chain_id>/sync/1.0.0 (QUIC-v1 UDP / TCP TLS 1.3 X25519MLKEM768 + Yamux)" --> VP2P2
```

---

## 2. Portas, Protocolos e Tópicos de Rede

Nenhuma porta fica fixa (hardcoded) de forma rígida: todas são configuráveis via CLI em [src/main.rs](src/main.rs). Abaixo estão os padrões do código e a convenção recomendada para operação multi-nó:

| Serviço / Camada | Protocolo / Transporte | Porta Padrão / Configurável | Flag CLI | Finalidade |
| :--- | :--- | :--- | :--- | :--- |
| **P2P Swarm (`libp2p`)** | Dual-Stack: `QUIC-v1` (`UDP` + TLS 1.3, 1-RTT, sem HoL) + `TCP` (`nodelay=true` + TLS 1.3 + `Yamux`), troca de chaves híbrida `X25519MLKEM768` (exigida no TCP e no relay, preferida no QUIC; [PROTOCOL.md §10](PROTOCOL.md)) | **`9001/TCP`** (`--p2p-listen`) e **`9001/UDP`** (`--p2p-quic-listen`, `/udp/9001/quic-v1`) | `--p2p-listen` / `--p2p-quic-listen` / `--bootstrap-peer` / `--p2p-key` / `--p2p-trace-propagation` / `--chain-id` / `--p2p-allow-peer` / `--block-builder-client` / `--block-builder-peer` / `--block-builder-timeout-ms` / `--p2p-max-inbound` / `--p2p-sync-rate-limit` / `--kad` / `--p2p-external-addr` / `--p2p-allow-private-addrs` / `--p2p-relay-server` / `--p2p-relay` | Propagação Gossipsub (TX, `CompactBlock`, BFT `qtreexo/<chain_id>/bft/v1`) e sync unicast (`/qtreexo/<chain_id>/sync/1.0.0`, inclusive `BuildCandidate` do proposer *stateless* ao Bridge), descoberta Kademlia + AutoNAT, bootstraps `/dns4`/`/dnsaddr` e Circuit Relay v2 + DCUtR para nós atrás de NAT com isolamento de streams no QUIC e fallback automático para TCP |
| **Descoberta LAN (`mDNS`)** | `UDP` Multicast (`224.0.0.251` / `ff02::fb`) | **`5353/UDP`** (padrão `libp2p::mdns`) | **Desligada por padrão**; `--mdns` (env `QTREEXO_MDNS`) | Descoberta zero-config de peers na mesma rede local (RFC 6762 puro, com telemetria/contadores apenas locais). Não atravessa roteadores: em WAN use `--bootstrap-peer` |
| **API HTTP/JSON (`axum`)** | `TCP` / `HTTP/1.1` + `JSON` | Desativada por padrão; recomendado **`8080`** (Bridge), **`8081`+** (Validators) | `--rpc-listen` / `--zk-prover` / `--zk-epoch-blocks` | Consulta de estado (`/health`, `/blocks/{height}`, `/blocks/{height}/zk-proof`, `/zk/accumulator/{height}`, `/zk/epochs/{start}/{end}/proof`, `/address/{pk}/balance`, `/mempool`), envio de txs (`/tx`, `/kem/pubkey`, `/tx/sealed`) e L1 (`/l1/pegouts`, `/l1/pegouts/{txid}/{vout}/proof`, `/l1/anchors`, `POST /l1/anchor`) regras de ancoragem (`/anchoring`: output keys e políticas de assinantes vigentes, recuperações, quarentena e emendas, R7/R8; `POST /anchoring/check` para o `anchor-signer` do operador, R8b), comitê (`/committee`, `POST /committee/updates`) e cofres (`/vaults`, `POST /vaults/updates`) |
| **API gRPC (`tonic` + `protox`)** | `TCP` / `HTTP/2` + Protobuf + `zstd` | Desativada por padrão; recomendado **`50051`** | `--grpc-listen` / `--api-token` / `--api-rate-limit-rps` / `--api-rate-limit-burst` | Interface binária (`qtreexo.v1.QtreexoNode`, 20 RPCs incluindo `GetBlockZkProof`, `VerifyBlockZkProof`, `GetEpochZkProof`, `VerifyEpochZkProof` e `GetAnchoring`), **`grpc.health.v1.Health`** (isentada de token para K8s), **Reflection v1/v1alpha** e `ApiGuard` |
| **Prometheus `/metrics`** | `TCP` / `HTTP/1.1` (`text/plain`) | Desativada por padrão; recomendado **`9090`** (rede interna) | `--metrics-listen` | Exportador dedicado `opentelemetry-prometheus` expondo `qtreexo_*` sem necessidade de expor a API de clientes |
| **OpenTelemetry APM (OTLP)** | `TCP` / `HTTP/2` OTLP/gRPC + `zstd` | Desativado por padrão; recomendado **`4317/TCP`** (*outbound*) | `--otlp-endpoint` / `--otel-service-name` / `--log-format` | Envio em lote de Traces (com W3C `traceparent`; spans ZK `zk.*` atravessam `spawn_blocking` e o worker usa *span link*), Métricas e Logs estruturados para Jaeger / Grafana LGTM / Datadog |
| **Conector Bitcoin L1 (`esplora-client`)** | `HTTPS/HTTP` REST (Esplora API) + BIP-341 P2TR / BIP-360 P2MR | **`443/TCP`** (Signet/Mainnet) ou **`3002/TCP`** (Regtest local) | `--esplora-url` / `--l1-output-mode` / `--l1-anchor-sk` / `--l1-anchor-policy` / `--l1-anchor-interval` / `--l1-anchor-zk-wait-secs` / `--l1-poll-secs` / `--l1-startup-timeout-secs` / `--checkpoint` / `--checkpoints-file` (rede Bitcoin, cofre e assinantes vêm do `--genesis`) | Observação de depósitos Peg-In (`OP_RETURN "QPI1"`) nos cofres do cronograma, polling de altura L1 em `spawn_blocking`, broadcast de âncoras m-de-n (gasto `multi_a` pelo script path, R8) com saída de compromisso P2TR (`p2tr`) ou P2MR (`p2mr`, bloqueado em `mainnet`) e leitura das âncoras autorizadas e das recuperações `QRK1` (`/address/{endereço da política de assinantes ou do script de recuperação}/txs`, paginado; R6/R7). Com `anchoring.signers` na gênese, todo nó usa o Esplora; validadores sem acesso e sem `--checkpoint` não iniciam. As emendas de release do `--checkpoints-file` (R7b) acrescentam políticas de assinantes e um script de recuperação à varredura |
| **Anchor Signer (`anchor-signer`, R8b)** | `TCP` / `HTTP/1.1` + `JSON`, TLS opcional (rustls, X25519MLKEM768) | Recomendado **`7400/TCP`** (`--listen`, padrão `127.0.0.1:7400`), aberto só ao Bridge | `--key-file` / `--node-url` / `--node-token-file` / `--token-file` / `--tls-cert` / `--tls-key` / `--max-fee-sats` / `--max-feerate` / `--min-resign-secs` / `--min-interval-secs` / `--state-file`; no Bridge: `--l1-anchor-signer` / `--l1-anchor-signer-token` / `--l1-anchor-signer-timeout-ms` / `--l1-anchor-signer-grace-ms` | `POST /v1/sign-anchor` (Bearer) do Bridge ao assinante; o assinante chama `POST /anchoring/check` no próprio nó. `/health` e `/metrics` do assinante só em loopback ou com o token |
| **Banco de Dados (`redb`)** | **Embutido (*in-process*, arquivo local)** | **Nenhuma porta de rede** (sem socket TCP/UDP) | `--db-path` | Persistência ACID Copy-on-Write direta em arquivo local com lock exclusivo do processo |

### Tópicos `Gossipsub` e Framing (`zstd` + `postcard`)

Definidos em [src/adapters/p2p_network.rs](src/adapters/p2p_network.rs). `<chain_id>` é o chain id em 8 dígitos hex (`--chain-id`, padrão `42545051`; testnet Docker `51545354`): nós de redes diferentes podem até manter uma conexão, mas não assinam os mesmos tópicos nem negociam o mesmo protocolo de sync.

| Tópico `Gossipsub` | Mensagens (`WireMessage`) | Proteção & Compressão |
| :--- | :--- | :--- |
| `qtreexo/<chain_id>/tx/v1` | `NewTransaction(Transaction)`, `Sealed(PqSealedEnvelope)` | `postcard` → `zstd` (nível 3); descompressão em streaming com teto rígido de **4 MiB** anti-zip-bomb |
| `qtreexo/<chain_id>/blocks/v1` | `CompactBlock(CompactBlock)`, `FullBlock(BlockPackage)` | `CompactBlock` envia apenas *short txids* de 8 bytes (evita retransmitir witnesses `ML-DSA-65` de 5.261 B/input, reduzindo banda em **>90%**) |
| `qtreexo/<chain_id>/bft/v1` | `Bft(BftMessage)` (`Proposal`, `Vote`, `Equivocation`), `CommitteeUpdate` (proposta de comitê aprovada, para o pool dos builders) | Consenso BFT em rede (`Propose -> Prevote -> Precommit`), rotação round-robin e detecção de equívoco |
| `/qtreexo/<chain_id>/sync/1.0.0` (Unicast) | `SyncRequest::{GetBlocks, GetBlockTxs, BuildCandidate}` ↔ `SyncResponse::{Blocks, BlockTxs, Candidate}` | `libp2p::request_response` ponto-a-ponto (`zstd` + `postcard` enquadrado com teto **4 MiB**), envelopado em `SyncRequest::Traced` (25B) se `--p2p-trace-propagation` estiver ativo; limite de taxa por peer (`--p2p-sync-rate-limit`); `BuildCandidate` só para PeerIds do comitê e `--block-builder-client` |

> **Telemetria TCP vs UDP e Proteção contra Trace Flooding:**
> Quando `--p2p-trace-propagation` está habilitado (*opt-in*, `default = false`), mensagens P2P (TCP e QUIC-v1) via Gossipsub (`WireMessage::Traced`) e unicast (`/qtreexo/<chain_id>/sync/1.0.0`, `SyncRequest::Traced`) carregam um cabeçalho binário fixo de **25 bytes** (`WireTraceContext`). Nós com a flag desabilitada removem com segurança apenas 1 camada de `Traced` em redes mistas, descartam o `trace_id` remoto e **rejeitam envelopes aninhados** (`Traced(Traced(..))`). O tráfego multicast **UDP `5353` (mDNS)** nunca recebe extensão binária — eventos `Discovered`/`Expired` são apenas medidos localmente em `QtreexoMetrics` e `tracing`.

> **Sigilo Pós-Quântico na Camada de Aplicação:**
> Todo o transporte P2P (TCP, relay e QUIC-v1) usa TLS 1.3 com troca de chaves híbrida `X25519MLKEM768` (aws-lc-rs), sem Noise nem alternativa clássica ([PROTOCOL.md §10](PROTOCOL.md)). Isso protege cada salto contra *harvest-now, decrypt-later*; o conteúdo das transações também vai protegido de ponta a ponta até o Bridge via `WireMessage::Sealed(PqSealedEnvelope)` (no P2P), `POST /tx/sealed` (no REST) e `SubmitSealedTransaction` (no gRPC) com **ML-KEM-768 (FIPS 203) + BLAKE3-KDF (256 bits) + ChaCha20-Poly1305 (RFC 8439)**.

---

## 3. Fluxo de Conversa entre Nós (Sequência Completa)

```mermaid
sequenceDiagram
    participant C as Cliente / Wallet
    participant B as Bridge Node (RPC:8080 / P2P:9001)
    participant V as Validator Node (P2P:9002 / Stateless)
    participant S as Anchor Signers (R8b, 7400, um por operador)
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
            V->>V: Recusa (AnchorConflict) e põe o peer na blacklist do gossipsub (perdoado quando uma recuperação revisa as âncoras)
        else Bloco ancorado não estende o topo local
            V->>V: Desfaz os blocos não ancorados (após conferir o quorum) e reinicia o sync pelo peer honesto
        end
    end

    Note over B,L1: 5. Liquidacao Bitcoin L1 (Peg-In QPI1, Epoca ZK-STARK QTRZ e Peg-Out)
    B->>L1: Polling Esplora (/blocks/tip/height + /address/{cofre}/utxo + /address/{política de assinantes e script de recuperação}/txs)
    L1-->>B: Depositos Peg-In com 6+ confirmacoes (OP_RETURN QPI1)
    B->>B: Worker --zk-prover gera/verifica prova Plonky3 de epoca 1..=64 (Poseidon2UtxoTree + tx_io_commitment)
    B->>S: POST /v1/sign-anchor a todos os assinantes (tx sem assinatura + compromisso + provas de época no QTRZ)
    S->>V: POST /anchoring/check no nó do próprio operador (topo, hash, raízes, conjunto vigente, prova ZK e cadeia de estados)
    V-->>S: 200, ou 409 com o motivo (zk_state_gap: o Bridge reenvia as provas que faltam)
    S-->>B: assinatura BIP-340, ou recusa tipada (alerta se contradiz o nó: Bridge comprometido)
    B->>L1: POST /tx (Âncora: gasta a política m-de-n pelo script path multi_a com m assinaturas sorteadas entre as válidas; compromisso BIP-341 P2TR sob NUMS ou BIP-360 P2MR OP_2 + QTRZ 224B / QTRX 112B + OP_RETURN v2 80B com hash do bloco)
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

## 4. Regras de Firewall Recomendadas (Deploy Multi-Nó / VMs)

| Direção | Porta | Protocolo | Origem / Destino | Observação |
| :--- | :---: | :---: | :--- | :--- |
| **Inbound / Outbound** | `9001` (ou porta `--p2p-listen`) | TCP | Outros nós da rede (`Bridge` / `Validators`) | Comunicação `libp2p` (TLS 1.3 `X25519MLKEM768` + `Yamux`, `nodelay`) |
| **Inbound / Outbound** | `9001` (ou porta `--p2p-quic-listen`) | UDP (`quic-v1`) | Outros nós da rede (`Bridge` / `Validators`) | Transporte QUIC-v1 preferencial para BFT/sync sem HoL blocking; em Linux ajustar `sysctl`: `net.core.rmem_max=2500000` e `wmem_max=2500000` |
| **LAN apenas** | `5353` | UDP | Rede local (multicast) | Opcional; em nuvem/WAN use `--bootstrap-peer` |
| **Inbound (restrito)** | `8080` (ou porta `--rpc-listen`) | TCP | Clientes autorizados / Reverse Proxy TLS | Recomenda-se `127.0.0.1:8080` atrás de Caddy/Nginx com TLS + HTTP/3 (`443/UDP`) na borda |
| **Inbound (restrito)** | `50051` (ou porta `--grpc-listen`) | TCP (HTTP/2) | Indexadores / Wallets / Kubernetes Probes | Expor atrás de proxy HTTP/2 com mTLS ou `--api-token` + `--api-rate-limit-rps` |
| **Inbound (VPC/interno)** | `9090` (ou porta `--metrics-listen`) | TCP (HTTP/1.1) | Prometheus Scraper (interno) | Manter restrito à rede interna/VPC (nunca publicar em Ingress externo) |
| **Outbound (APM OTLP)** | `4317` | TCP (gRPC Zstd) | Collector OpenTelemetry (`--otlp-endpoint`) | Necessária apenas quando telemetria OTLP ativa |
| **Outbound (L1 Esplora)** | `443` (ou `3002` Regtest) | TCP (HTTPS/HTTP) | Servidor Esplora (`--esplora-url`) | Necessária apenas quando observação Peg-In / ancoragem L1 estiver habilitada |
| **Nenhuma** | — | — | — | `redb` é local em disco (proteger permissões do arquivo `.redb` e do `wallet.key` com `chmod 600`) |

---

## 5. Topologia da Testnet Docker ([deploy/testnet](deploy/testnet))

Rede bridge `testnet` (`172.28.0.0/24`), chain id `0x51545354`. Todos os nós escutam P2P em `9001/TCP` e `9001/UDP` (QUIC-v1) e REST em `8080` dentro da rede. Só portas de loopback do host são publicadas. A base é o [`docker-compose.yml`](deploy/testnet/docker-compose.yml); o overlay [`docker-compose.l1.yml`](deploy/testnet/docker-compose.l1.yml) acrescenta o Bitcoin regtest; o overlay [`docker-compose.release.yml`](deploy/testnet/docker-compose.release.yml) monta `./release/checkpoints.json` em todos os nós (`QTREEXO_CHECKPOINTS_FILE`, R7b).

| Serviço | IP | Porta no host (loopback) | Papel |
| :--- | :--- | :--- | :--- |
| `bridge` | `172.28.0.10` | REST `8080`, gRPC `50051`, `/metrics` `9090` | Estado completo, mempool, block builder dos validadores (`--block-builder-client` implícito pelo comitê da gênese). No overlay L1: Peg-Ins, `--zk-prover` e coordenação das âncoras: os assinantes remotos A1–A3 (`QTREEXO_L1_ANCHOR_SIGNERS`, um token por assinante), as chaves locais B, C e D (`QTREEXO_L1_ANCHOR_SK`, políticas 1 de 1 dos exercícios R7) e as políticas B e C (`QTREEXO_L1_ANCHOR_POLICY`) |
| `validator-0..3` | `172.28.0.11`–`.14` | REST `8081`–`8084` | Comitê BFT da gênese (quorum 3 de 4), *stateless*, `--block-builder-peer` = Bridge, `--p2p-allow-peer` = Bridge (o comitê on-chain já é aceito) |
| `validator-4` | `172.28.0.15` | REST `8085` | Reserva fora do comitê da gênese; entra no lugar do `validator-3` em `smoke.sh --rotate` |
| `late-node` | `172.28.0.16` | REST `8086` | Perfil `late`: observador iniciado no meio da rodada (`smoke-l1.sh --late-node`, `--anchor-recovery`, `--anchor-amendment`) |
| `bitcoind` (overlay L1) | `172.28.0.20` | — (RPC só por cookie, não publicado) | Bitcoin Core v32.1 regtest, imagem fixada por digest |
| `esplora` (overlay L1) | `172.28.0.21` | `3002` | `mempool/electrs`: API Esplora usada por todos os nós (`QTREEXO_ESPLORA_URL`) e pelo smoke |
| `anchor-signer-0..2` (overlay L1) | `172.28.0.30`–`.32` | — (porta `7400` só na rede Docker) | Assinantes remotos A1, A2 e A3 (R8b), ligados ao REST de `validator-0`, `-1` e `-2`; estado da regra 6 em `./data/anchor-signer-N` |
| `l1-miner` (overlay L1) | `172.28.0.22` | — | Carteira `miner`: confere cada endereço derivado pelo nó com o `deriveaddresses` do Bitcoin Core (`tr(NUMS,multi_a(...))`), financia os assinantes A (2 de 3), as políticas B, C, D (1 de 1) e o script de recuperação, e minera 1 bloco a cada `L1_BLOCK_SECS` (5 s) |

- **Bootstraps:** cada nó lista os demais por IP (`--bootstrap-peer`) e redisca a cada 15 s; o mDNS fica desligado.
- **Segredos:** o `gen-keys.sh` gera `.env`, `keys/` (keystores, identidades P2P, `genesis.json` e `genesis-l1.json`) e as chaves L1. Tudo é gitignored; `data/` e `release/` também. As senhas, chaves e os tokens dos assinantes (`L1_SIGNER_TOKEN_0..2`) entram por variáveis de ambiente, nunca pela linha de comando.
- **Gênese L1:** `genesis-l1.json` acrescenta o cofre de Peg-In regtest, `anchoring.signers` 2 de 3 (A1–A3) e o quorum de recuperação 2 de 3. É outra gênese: apague `./data` ao alternar entre a base e o overlay.
