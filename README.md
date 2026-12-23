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
| **Governança on-chain & Defesa de Longo Alcance** | Gênese única (`genesis.json`), rotação do comitê BFT por `CommitteeUpdate` com cadeia de épocas nas provas de Peg-Out (R2–R4), cofres Peg-In trocados na cadeia com caminhos normal e de emergência (R5), e **âncoras L1 autorizadas** (assinantes m-de-n `anchoring.signers` num script `multi_a`, `OP_RETURN` v2 de 80 B): em cada altura ancorada vale a primeira âncora confirmada; sync recusa cadeia forjada com chaves aposentadas, checkpoints `--checkpoint` (R6a) |
| **Persistência ACID & Reorgs** | **`redb`** Copy-on-Write em transação atômica única por bloco + **`UndoData`** com poda deslizante (`MAX_UNDO_HISTORY = 128`), índice **`ADDRESS_UTXO_TABLE`** ($O(\log N + k)$), checkpoints periódicos de `MemForest` (`FOREST_CHECKPOINT_INTERVAL = 32`) e tabelas `pegouts` e `l1_anchors` com rollback ACID, além de `anchors_v2`, `anchor_recoveries` e `anchor_quarantine` (âncoras L1 autorizadas, recuperações e quarentena, R6–R8; ver [ARCHITECTURE.md](ARCHITECTURE.md)) |
| **Liquidação Bitcoin L1 (Peg-In, Peg-Out, BIP-341 & BIP-360)** | **`BitcoinEsploraSettlement`** (`rust-bitcoin` + `esplora-client`), auto-descoberta de depósitos `OP_RETURN "QPI1"` com `MIN_L1_CONFIRMATIONS = 6`, anti-replay *stateless* via `l1_anchor_height`, **`TxOut::pegout`** (`MIN_PEGOUT_SATS = 546`), **`PegOutBurnProof`**, modo dual **Taproot BIP-341 (`TaprootVault`)** / **P2MR BIP-360 (`P2mrVault`, `OP_2 <32B>` `bc1z...`, `--l1-output-mode`)** com trava contra P2MR em `Mainnet`, e limites anti-DoS (`MAX_TXS_PER_BLOCK = 2048`, `MAX_INPUTS_PER_BLOCK = 4000` assinaturas/bloco) |
| **Rede P2P** | **`libp2p`** (`tcp` + `tls` 1.3 com troca híbrida `X25519MLKEM768` exigida, sem Noise ([PROTOCOL.md §10](PROTOCOL.md)) + `yamux` + `gossipsub` + `request_response` unicast `/qtreexo/<chain_id>/sync/1.0.0` + `identify` + descoberta Kademlia `/qtreexo/<chain_id>/kad/1.0.0` (`--kad`) + `autonat` + bootstraps DNS/`dnsaddr` + Circuit Relay v2/DCUtR + `connection_limits` + `mdns` opt-in via `--mdns`), tópico BFT `qtreexo/<chain_id>/bft/v1`, isolamento entre redes por `--chain-id` em todos os tópicos e protocolos, `PeerId` Ed25519 persistente (`--p2p-key`, `0o600`), **`CompactBlock` Relay** (short txids 8 B, cache limitado `MAX_PENDING_COMPACT_BLOCKS = 16`) e `zstd` streaming anti-zip-bomb (4 MiB) |
| **Keystore Local CLI** | `wallet.key` cifrado com **`Argon2id` (64 MiB, 3 iterações, 1 thread)** + **`ChaCha20-Poly1305`**, formato **v2**: versão, KDF, parâmetros, salt, endereço e `has_kem` autenticados no AAD (`qtreexo/keystore/v2`), Argon2id limitado a 19 MiB–1 GiB / t 2–16, gravação atômica `0o600`; isolado fora do consenso. Keystores v1 precisam ser recriados com `keygen` |
| **Provas ZK-STARK (`Plonky3`)** | **`Plonky3 0.8.0`** (`BabyBear` + `Poseidon2` + `TwoAdicFriPcs` ~100 bits FRI): `QtreexoBlockAir` (bloco) + **`QtreexoEpochStateAir`** (épocas `1..=64` blocos com árvore Merkle sequencial `Poseidon2UtxoTree` de profundidade 32, inclusão/*tombstone* anti-*double-spend* in-circuit, `tx_io_commitment` *stateless* e estado verificador de **40 B**), worker `--zk-prover --zk-epoch-blocks 64`, ancoragem Bitcoin L1 dual `QTRX` (112 B) / `QTRZ` (224 B Tapscript/P2MR + 80 B `OP_RETURN` v2), REST e gRPC |

---

## Arquitetura

O Qtreexo segue **Arquitetura Hexagonal + Actor**: domínio puro e determinístico em `src/domain/`, contratos em `src/ports/`, infraestrutura em `src/adapters/` e um `NodeActor` em thread dedicada como dono exclusivo do estado. A estrutura dos módulos, o modelo de concorrência, o esquema das tabelas `redb` com o ciclo ACID por bloco e a arquitetura dos scripts MAST P2MR (L2) e do modo dual BIP-341/BIP-360 (L1) estão em **[ARCHITECTURE.md](ARCHITECTURE.md)**.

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
  --l1-anchor-sk <CHAVE_1_HEX>,<CHAVE_2_HEX> \
  --l1-output-mode p2tr \
  --l1-anchor-interval 10
```

### 4.1 Rotação do comitê on-chain (`qtreexo committee`)

Entrada, saída e troca de chave de validadores sem nova cadeia ([PROTOCOL.md §2](PROTOCOL.md)). Uma mudança de comitê é uma proposta JSON que circula entre os operadores; nenhuma chave passa pela API:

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

O cofre é um descritor Taproot na cadeia (chave interna + folha de Forced Exit). Trocá-lo é uma proposta JSON, como a do comitê ([PROTOCOL.md §3](PROTOCOL.md)):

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

Depois de uma rotação, as chaves que saíram do comitê continuam capazes de assinar blocos das épocas antigas. Para que um nó que entra depois não aceite uma cadeia forjada com elas, **vale, em cada altura ancorada, o bloco da primeira âncora autorizada confirmada no Bitcoin** (regras em [PROTOCOL.md §4](PROTOCOL.md)).

```bash
# Gênese com os assinantes de âncora m-de-n (até 5 chaves, R8) e o quorum de recuperação m-de-n
# que troca esses assinantes pelo Bitcoin (obrigatório com --anchor-key, R7)
qtreexo genesis init ... --anchor-key <x-only 1> --anchor-key <x-only 2> --anchor-key <x-only 3> \
  --anchor-threshold 2 --anchor-max-gap-blocks 4096 \
  --recovery-key <x-only 1> --recovery-key <x-only 2> --recovery-key <x-only 3> \
  --recovery-threshold 2 --max-revoke-l1-blocks 4032
# Nó sem acesso ao Bitcoin: checkpoints confiáveis (repetível) ou arquivo da release
qtreexo start ... --checkpoint 4096:<hash do bloco> --checkpoints-file checkpoints.json
```

- **Âncora autorizada:** a transação gasta a saída P2TR de uma política de assinantes vigente e traz o `OP_RETURN` v2 de 80 bytes `MAGIC || chain_id || altura L2 || hash do bloco || commitment_hash`. Só contam âncoras com 6 confirmações. Empate entre duas âncoras da mesma altura: menor `(altura L1, txid)`.
- **Assinantes com limiar (R8):** `anchoring.signers` (`{"keys": [...], "threshold": m, "address": ...}`) é uma folha `multi_a` (`<k1> CHECKSIG <k2> CHECKSIGADD ... <m> NUMEQUAL`) sob a chave interna NUMS do BIP-341, sem key path. Toda âncora gasta essa folha pelo script path com exatamente m assinaturas, e o troco volta para o mesmo script. Uma chave quente vazada sozinha não ancora. `qtreexo anchoring address --policy 2:<k1>,<k2>,<k3> --btc-network <rede>` imprime o endereço a financiar, conferido pelo `genesis init`. A mesma chave não pode ser assinante e chave de recuperação.
- **A âncora ordena, não valida:** todo bloco continua exigindo o quorum do comitê. Assinantes de âncora comprometidos, sozinhos, não criam blocos nem moedas.
- **Índice:** o poller do Esplora lê o histórico do endereço de cada política de assinantes já autorizada e do script de recuperação (`/address/{addr}/txs`, paginado). O nó persiste todas as âncoras maduras (tabela `anchors_v2`) e escolhe em memória a vencedora de cada altura. A validação de bloco não faz I/O.
- **Sync:** um bloco que contradiz a âncora da sua altura é recusado (`AnchorConflict`) e o peer de sync vai para a blacklist do gossipsub (perdoado quando uma recuperação revisa as âncoras). Se o bloco ancorado não estende o topo local, o nó desfaz os blocos não ancorados recebidos de outro histórico e volta a sincronizar a partir do peer honesto. Antes, confere o quorum do bloco ancorado, para que assinantes de âncora comprometidos não provoquem sozinhos esse retrocesso.
- **Âncora que chega depois do bloco:** se contradiz um bloco já finalizado, o nó **não reverte**. Ele entra em estado de conflito: `GET /health` mostra `anchor_conflict`, a métrica `qtreexo.l1.anchor.conflicts` sobe e o nó para de servir sync a partir daquela altura. `anchored_height` mostra a altura ancorada mais recente.
- **Lacuna:** se a altura ancorada mais recente ficar mais de `anchoring.max_gap_blocks` atrás do topo, o nó registra um aviso (`qtreexo.l1.anchor.gap_blocks`). O aviso só volta a disparar depois que a lacuna cai à metade. É monitoramento, não consenso. O padrão, 4096, cobre o intervalo de ancoragem mais as 6 confirmações L1 (cerca de 1 h na mainnet, ~1800 blocos L2 de 2 s).
- **Checkpoints** (`--checkpoint`, `checkpoints.json` com `genesis_hash`) seguem a mesma regra e têm precedência sobre as âncoras.
- **Provas de Peg-Out ancoradas (R6b):** em rede com `anchoring.signers`, a prova leva um `AnchorLink`, ou seja, os cabeçalhos do bloco do burn até a primeira altura com âncora autorizada madura (no máximo 1.024). Sem esse vínculo, um quorum aposentado poderia forjar um burn com uma cadeia de épocas válida. Enquanto a âncora não tem 6 confirmações, `GET /l1/pegouts/{txid}/{vout}/proof` responde `202` com `Retry-After: 30` e `{"status":"pending", ...}`, e o gRPC responde `FAILED_PRECONDITION`. Se o nó estiver em `anchor_conflict` na faixa da prova, a resposta é `409`. `?allow_unanchored=true` (`--allow-unanchored`) exporta sem vínculo, só para inspeção.
- **Validador de rede com `anchoring.signers`** não inicia se a leitura das âncoras no Esplora falhar e não houver checkpoint. Antes de desistir, ele tenta de novo com backoff por até `--l1-startup-timeout-secs` (padrão 120), pois o Esplora pode estar subindo junto. Os demais nós iniciam com um aviso de sync sem proteção contra ataque de longo alcance.

#### 4.4 Troca dos assinantes de âncora pelo Bitcoin (R7)

Assinantes de âncora vazados (m chaves de uma política) conseguem publicar âncoras de alturas futuras, que travariam todo nó ao chegar nelas. As políticas de assinantes são trocadas por uma **transação de recuperação** no Bitcoin, assinada por um quorum m-de-n de chaves frias declarado na gênese (`anchoring.recovery`). Ela não depende de bloco L2, então funciona mesmo com a rede travada (regras em [PROTOCOL.md §6](PROTOCOL.md)).

```bash
qtreexo anchoring status --rpc-url http://127.0.0.1:8080          # GET /anchoring
# Cerimônia: monta o pacote, cada custodiante assina, o último finaliza e transmite
qtreexo anchoring recover build --genesis genesis.json --new-anchor-signers 2:<k1>,<k2>,<k3> \
  [--revoke-from-l1 <altura L1 da âncora envenenada>] --out rec.json
QTREEXO_RECOVERY_SK=<chave 1> qtreexo anchoring recover sign --package rec.json
QTREEXO_RECOVERY_SK=<chave 2> qtreexo anchoring recover sign --package rec.json
qtreexo anchoring recover finalize --package rec.json --broadcast-esplora-url <url>
```

- **Transação de recuperação:** gasta a saída do script de recuperação vigente (folha `multi_a` com chave interna NUMS, sem key path). As saídas 0..n-1 são as novas políticas de assinantes (até 3, cada uma um script `multi_a` m-de-n; pacote versão 2). A saída n é o próximo script de recuperação. Um `OP_RETURN` de 14 B carrega `QRK1 || chain_id || versão || n || revoke_from_l1`. Vale com 6 confirmações. O endereço do script de recuperação fica gravado no `genesis.json` e precisa ter saldo.
- **Épocas:** a política antiga vale até a altura L1 da recuperação, exclusive. A nova vale a partir da altura seguinte. Com `revoke_from_l1 = X`, as âncoras da política antiga a partir de X deixam de valer. X pode estar no máximo `max_revoke_l1_blocks` (padrão 4032) abaixo da recuperação. O nó recalcula o índice, limpa o `anchor_conflict` e volta a sincronizar com os peers que tinha banido.
- **Bridge com várias chaves locais (R8a; em produção, assinantes remotos, seção 4.6):** `--l1-anchor-sk` / `QTREEXO_L1_ANCHOR_SK` aceita uma lista separada por vírgulas. O Bridge conhece as políticas da gênese e das emendas; as instaladas por recuperação entram por `--l1-anchor-policy` / `QTREEXO_L1_ANCHOR_POLICY` (`m:k1,k2;m:k3`, separadas por `;`). Ele escolhe uma política vigente da qual tem pelo menos m chaves, sorteia quais m assinam a cada âncora (não revela um padrão fixo de assinantes) e troca de política assim que a recuperação é minerada (1 confirmação). `GET /anchoring` (e o gRPC `GetAnchoring`) lista em `signers` as políticas por trás das chaves vigentes; o `/health` aberto não mostra detalhes dos assinantes.
- **Quarentena:** um nó ao vivo que vê uma âncora autorizada, minerada depois de ele ficar ao vivo, apontar para uma altura acima do próprio topo, a coloca em quarentena. Uma âncora honesta nunca vem antes do bloco. A âncora em quarentena não é aplicada, então a rede ao vivo não para. O nó alerta com `anchor_ahead_of_tip` no `/health` e com a métrica `qtreexo.l1.anchor.ahead_of_tip`: é o gatilho da cerimônia. Nós que entram depois continuam aplicando a âncora até a recuperação com revogação. Os nós ao vivo continuam servindo sync quando o conflito vem só de âncoras em quarentena. Um validador que estava desligado destrava antes da recuperação com `start --quarantine-anchor <txid>` (repetível ou separado por vírgula), usando os txids de `quarantined` no `GET /anchoring` de um nó ao vivo confiável ([PROTOCOL.md §4.5](PROTOCOL.md)).
- **Revisão antes de assinar (R7b):** `qtreexo anchoring recover show --package rec.json --genesis genesis.json [--checkpoints-file ...]` lê a própria transação e mostra a saída gasta, as novas políticas de assinantes (m de n, chaves e endereço), o próximo quorum, o troco, `revoke_from_l1`, a taxa e as assinaturas já presentes. Recusa um pacote de outra rede, de versão diferente da 2 ou que gaste um quorum desconhecido (nem o da gênese, nem o de uma emenda, nem o passado em `--recovery-key`). O `sign` imprime o mesmo resumo no stderr e, com `--expect-new-anchor-signers m:<k1>,<k2>,...` (repetível), recusa assinar um pacote que instale outras políticas, outro limiar ou outra ordem de chaves.
- **Exercício:** `qtreexo anchoring publish-raw [--policy m:<chaves>]` publica uma âncora arbitrária assinada com as chaves de `--l1-anchor-sk`. Com menos de m chaves a transação é montada mesmo assim e o Bitcoin a rejeita. Use só em rede de teste.

#### 4.5 Release: checkpoints conferidos e emenda das regras de ancoragem (R7b)

Se o próprio quorum de recuperação se perde ou vaza, a última saída é uma **emenda de release**: o `checkpoints.json` da release passa a trocar as políticas de assinantes e o quorum de recuperação a partir de uma altura do Bitcoin. É um hard fork que preserva o estado: todos os nós reiniciam com o arquivo novo (regras em [PROTOCOL.md §6.6](PROTOCOL.md)).

```bash
# Checkpoints das alturas ancoradas: âncoras lidas no Bitcoin, hashes conferidos bloco a bloco no nó
qtreexo checkpoints export --rpc-url http://127.0.0.1:8080 --genesis genesis.json \
  --esplora-url <url> --every 4096 [--at <h> ...] [--merge checkpoints.json] --out checkpoints.json
# Emenda: vale a partir da altura L1 Y+1, anulando tudo (âncoras e recuperações) em [X, Y]
qtreexo checkpoints amend --file checkpoints.json --genesis genesis.json \
  --from-l1-height <Y> --revoke-from-l1 <X> --anchor-signers 2:<d1>,<d2>,<d3> \
  --recovery-key <x-only> --recovery-key <x-only> --recovery-threshold 2 --reason "..."
qtreexo start ... --checkpoints-file checkpoints.json      # em todos os nós, um de cada vez
```

- **Export com duas fontes:** as âncoras vêm do Bitcoin (com as épocas da gênese, das recuperações e das emendas já presentes no arquivo); os hashes vêm do `GET /blocks/{h}` do nó. Só entram alturas com âncora autorizada madura e fora da quarentena do nó, e só se as duas fontes concordam. `--every N` pega a maior altura ancorada de cada janela de N blocos; `--at h` exige que h esteja ancorada. O export recusa um nó em `anchor_conflict` até a maior altura exportada, exceto o alerta causado pela própria âncora em quarentena. `--merge` mantém os checkpoints e as emendas de um arquivo anterior e recusa conflitos.
- **Emenda:** é uma recuperação sintética na altura L1 Y. As recuperações mineradas em [X, Y] são nulas (um quorum roubado pode ter instalado chaves do atacante ali), toda política de assinantes deixa de valer em X, as novas (até 3, `--anchor-signers` repetível) valem a partir de Y+1 e o quorum da emenda passa a ser o vigente: recuperações posteriores precisam gastá-lo. Emendas se acumulam em lista, em Y crescente.
- **Regras do arquivo:** uma emenda exige ao menos um checkpoint no mesmo arquivo, porque os checkpoints fixam o histórico honesto. O `amend` avisa quando o checkpoint mais novo fica abaixo da última altura ancorada antes de X. Rede sem `anchoring.signers` recusa emendas. `amend --file -` lê da entrada padrão e escreve na saída.
- **No nó:** a emenda vem só da configuração (`--checkpoints-file` / `QTREEXO_CHECKPOINTS_FILE`) e não é gravada no banco. `GET /anchoring` lista as emendas com o hash de cada uma, para os operadores conferirem que rodam a mesma release. O Bridge assina com a política da emenda, com m chaves entre as locais (`--l1-anchor-sk`) e os assinantes remotos (`--l1-anchor-signer`). Um nó sem a release continua parado no alerta, sem seguir nada errado.
- **Verificador:** `verify-peg-out-proof --esplora-url --checkpoints-file` aplica as emendas do arquivo.

#### 4.6 Assinantes de âncora remotos (R8b)

Em produção o Bridge **não tem nenhuma chave de âncora**: ele monta a transação e coordena. Cada chave da política fica num `qtreexo anchor-signer` de um operador diferente, ao lado de um nó completo desse operador, e só assina quando o próprio nó confirma o conteúdo (regras em [PROTOCOL.md §5](PROTOCOL.md)).

```bash
# Assinante (um por operador), ao lado do próprio nó (Bridge ou validador)
QTREEXO_ANCHOR_SIGNER_SK=<chave> qtreexo anchor-signer --node-url http://127.0.0.1:8080 \
  --node-token-file node.token --listen 0.0.0.0:7400 --token-file bridge.token \
  [--tls-cert cert.pem --tls-key key.pem] [--max-fee-sats 5000 --max-feerate 50]
# Bridge coordenando três assinantes (2 de 3)
qtreexo start --mode bridge ... --l1-anchor-signer https://s0:7400 --l1-anchor-signer https://s1:7400 \
  --l1-anchor-signer https://s2:7400   # tokens: QTREEXO_L1_ANCHOR_SIGNER_TOKENS=t0,t1,t2
# Exercício: um "Bridge comprometido" pede uma altura futura; todo assinante honesto recusa.
# Sai com erro se algum assinar ou se nenhum responder. Nada é transmitido.
qtreexo --chain-id <id> anchoring signer-drill --signer http://s0:7400 --signer-token t0 \
  --policy 2:<k1>,<k2>,<k3> --l2-height 999999
```

- **Política do assinante ([PROTOCOL.md §5.3](PROTOCOL.md)):** só assina quando todas as regras valem.
  1. **Forma:** exatamente uma entrada, que gasta o script da política. As saídas são o compromisso (P2TR ou P2MR do compromisso pedido, valor de poeira exato), o `OP_RETURN` v2 e um troco opcional ao mesmo script. Nada mais.
  2. **Taxa:** `--max-fee-sats` e `--max-feerate` (taxa calculada com a witness de m assinaturas).
  3. **Conteúdo:** o nó próprio responde `POST /anchoring/check`. Ele confere que está ao vivo e sem `anchor_conflict`, que a altura não passa do topo, e que hash do bloco, raiz Utreexo, raiz dos Peg-Outs e chain id são, byte a byte, os que ele calcula.
  4. **ZK (`QTRZ`):** o nó verifica a prova de época (cabeçalho, compromisso de I/O sem estado e STARK) e exige que ela continue a sua cadeia de estados ZK. Um nó *stateless* aprende essa cadeia pelas próprias provas: responde `zk_state_gap` com a altura que conhece, e o Bridge reenvia as provas que faltam (até 8 por pedido). Se o `QTRZ` não junta m assinaturas, o Bridge ancora a mesma altura como `QTRX`.
  5. **Conjunto vigente:** a output key da política está no conjunto em vigor do nó.
  6. **Frequência:** nunca uma altura menor que a última assinada. A mesma altura gastando a mesma saída (RBF ou queda para `QTRX`) é assinada na hora; gastando outra saída, só depois de `--min-resign-secs` (600). No máximo uma altura nova a cada `--min-interval-secs` (60). O estado fica em `--state-file`, gravado antes de a assinatura sair.
- **Coleta e sorteio (D40):** o Bridge pede a todos ao mesmo tempo, confere cada assinatura contra a chave da política, espera todos ou `--l1-anchor-signer-grace-ms` (2000) depois da m-ésima válida, dentro de `--l1-anchor-signer-timeout-ms` (10000), e sorteia m entre as válidas. Sem m, não ancora nesta rodada, registra `anchor_signers_below_threshold` e tenta na próxima.
- **Recusas tipadas:** `409` com `{"reason": "height_above_tip" | "block_hash_mismatch" | "fee_too_high" | "zk_state_gap" | ...}`. As que contradizem o nó próprio (altura acima do topo, hash, raízes, prova ZK) saem no log do assinante como alerta: Bridge comprometido ou nó próprio atrasado.
- **Autenticação e TLS (D37):** token Bearer por assinante (`--token-file`, comparação em tempo constante) e TLS nativo opcional com rustls (`--tls-cert`/`--tls-key`, troca de chaves híbrida pós-quântica X25519MLKEM768). O Bridge aceita `https://` e confere o certificado contra as raízes públicas WebPKI; com certificado próprio, termine o TLS num proxy. O `/health` e o `/metrics` do assinante só respondem em loopback ou com o token, para não publicar a disponibilidade dos assinantes.
- **Chaves locais (D38):** `--l1-anchor-sk` continua valendo como assinante em processo, para dev e 1 de 1. Misturar chave local com assinantes remotos é permitido, mas reduz o requisito para "Bridge + m−1 assinantes".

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
# Em rede com `anchoring.signers` (R6b), confere também o vínculo do burn com a âncora vencedora:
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
./gen-keys.sh                 # + chave P2P do Bridge, 3 assinantes de âncora (2 de 3, com tokens) e 2 cofres de Peg-In (regtest)
docker compose -f docker-compose.yml -f docker-compose.l1.yml up -d --wait   # Esplora em 127.0.0.1:3002
./smoke-l1.sh --pegin         # topo L1 nos 5 nós, âncoras QTRX/QTRZ 2-de-3 dos assinantes remotos confirmadas e indexadas (R6, R8), prova de época, Peg-In QPI1
./smoke-l1.sh --vault-rotate  # + troca do cofre na cadeia (cadeia nova): depósitos no cofre novo e no antigo dentro e fora da janela
./smoke-l1.sh --anchored-pegout --late-node  # prova de Peg-Out ancorada via Esplora (R6b) + nó que entra tarde (porta 8086)
./smoke-l1.sh --anchor-recovery   # troca A (2 de 3)->B, B vazada (quarentena), recuperação B->C com revogação (R7)
./smoke-l1.sh --anchor-amendment  # + chave C vazada e quorum perdido: export + amend (assinante D), reinício em rolagem (R7b)
./smoke-l1.sh --all           # todas as fases
docker compose -f docker-compose.yml -f docker-compose.l1.yml --profile late down   # inclui o late-node
docker compose -f docker-compose.yml -f docker-compose.l1.yml down
```

- **Minerador (`l1-miner.sh`):** cria a carteira `miner`, minera até o bloco 101, manda 20 UTXOs ao script dos assinantes A (2 de 3), 10 a cada política reserva (B, C, D, 1 de 1) e uma saída ao script de recuperação (2 de 3). Antes, confere que cada endereço derivado pelo nó bate com o `deriveaddresses` do Bitcoin Core para `tr(NUMS,multi_a(...))`. Depois minera 1 bloco a cada 5 s.
- **Troca de cofre (`--vault-rotate`):** `qtreexo vault propose → pop → sign-current → approve` (validadores 0..2) e `submit` ao Bridge. Confere que o cofre novo e o antigo dentro da janela (`grace_l1_blocks`, 24 na gênese da testnet) cunham, que um depósito no antigo depois da janela não cunha, e que os 5 nós concordam.
- **Prova ancorada (`--anchored-pegout`):** o validator-0 queima recompensas num Peg-Out remoto. O smoke espera o `202` virar `200` com `anchor_link`, verifica a prova com `verify-peg-out-proof --esplora-url` dentro da rede Docker e confere que a mesma prova sem o vínculo, ou com um cabeçalho adulterado, é recusada.
- **Âncoras com limiar (sempre, R8):** cada âncora gasta o script 2 de 3 com exatamente 2 assinaturas no witness (`[sig3, sig2, sig1, script, controle]`, uma vazia), e um `publish-raw` com uma só das chaves é rejeitado pela validação de script do Bitcoin.
- **Assinantes remotos (sempre, R8b):** as chaves A1–A3 ficam nos containers `anchor-signer-{0,1,2}` (`172.28.0.30`–`.32`, porta 7400 só na rede Docker), cada um ligado ao REST de um validador diferente. O Bridge não tem nenhuma chave A. O smoke confere três coisas:
  - os três assinantes assinaram, inclusive o `QTRZ`, depois que os validadores aprenderam a cadeia ZK;
  - com `anchor-signer-2` parado, as âncoras continuam com 2 assinaturas;
  - um `anchoring signer-drill` pedindo uma altura futura é recusado (`height_above_tip`), e os assinantes registram o alerta.
- **Recuperação dos assinantes de âncora (`--anchor-recovery`, R7):**
  - o quorum de recuperação troca os assinantes A (2 de 3) pela política B (1 de 1, `--new-anchor-signers`) e todos os nós passam a aplicar B;
  - uma âncora assinada com B é publicada para uma altura 60 blocos à frente (`publish-raw`). O Bridge e os validadores, ao vivo, a colocam em quarentena e seguem. O `late-node`, iniciado nesse momento, para na altura anterior;
  - a recuperação B→C com `revoke_from_l1` destrava o `late-node`, e o Bridge passa a ancorar com C.

  Roda antes da prova de Peg-Out, que assim atravessa as duas recuperações.
- **Emenda de release (`--anchor-amendment`, R7b):** a política C vaza e o quorum de recuperação é dado como perdido. Os nós ao vivo põem a âncora envenenada em quarentena e um nó que sincroniza do zero para nela. O smoke gera a release (`checkpoints export` + `checkpoints amend --anchor-signers <D>` com um quorum novo) e a aplica nó a nó com o overlay [`docker-compose.release.yml`](deploy/testnet/docker-compose.release.yml) (`QTREEXO_CHECKPOINTS_FILE`). Confere que todos reportam o mesmo hash de emenda, que o nó parado sincroniza, que o Bridge passa a ancorar com D e que blocos e cofres ficam intactos.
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
- `QTREEXO_GENESIS` (o cofre de Peg-In, a rede Bitcoin e os assinantes de âncora vêm da gênese), `QTREEXO_ESPLORA_URL`, `QTREEXO_BTC_NETWORK`
- `QTREEXO_L1_ANCHOR_SK` (lista separada por vírgulas), `QTREEXO_L1_ANCHOR_POLICY` (políticas instaladas por recuperação, separadas por `;`)
- `QTREEXO_L1_ANCHOR_SIGNERS`, `QTREEXO_L1_ANCHOR_SIGNER_TOKENS`, `QTREEXO_L1_ANCHOR_SIGNER_TIMEOUT_MS`, `QTREEXO_L1_ANCHOR_SIGNER_GRACE_MS` (assinantes remotos, R8b)
- No `anchor-signer`: `QTREEXO_ANCHOR_SIGNER_SK`, `_NODE_URL`, `_NODE_TOKEN`, `_TOKEN`, `_LISTEN`, `_STATE_FILE`, `_MAX_FEE_SATS`, `_MAX_FEERATE`, `_MIN_RESIGN_SECS`, `_MIN_INTERVAL_SECS`
- `QTREEXO_L1_ANCHOR_INTERVAL`, `QTREEXO_L1_POLL_SECS`, `QTREEXO_L1_OUTPUT_MODE`, `QTREEXO_L1_STARTUP_TIMEOUT_SECS`, `QTREEXO_CHECKPOINTS_FILE`
- `QTREEXO_ZK_PROVER`, `QTREEXO_ZK_EPOCH_BLOCKS`, `QTREEXO_L1_ANCHOR_ZK_WAIT_SECS`

As chaves L1 ficam fora do `ps` e do `--help`. Para gerar uma chave L1: `qtreexo l1-keygen --btc-network regtest`. O `p2tr_address` que ele imprime é o endereço da chave sozinha (carteira, destino de Peg-Out); as âncoras são financiadas no endereço da política, `qtreexo anchoring address --policy m:<chaves>`. Na fronteira de época, a âncora espera até `--l1-anchor-zk-wait-secs` (padrão 120) pela prova da época, para publicar `QTRZ` em vez de `QTRX`. O CI roda esse cenário a cada push (job `testnet-l1`).

### 7. Deploy em VMs com systemd

Unit template endurecida em [deploy/systemd/qtreexo@.service](deploy/systemd/qtreexo@.service) (`ProtectSystem=strict`, sem capabilities, filtro de syscalls, `systemd-analyze security` ≈ 1.4) com exemplos [`bridge.env.example`](deploy/systemd/bridge.env.example) e [`validator.env.example`](deploy/systemd/validator.env.example):

```bash
install -Dm755 target/release/blockchain /usr/local/bin/qtreexo   # ou use a imagem da seção 8
useradd --system --user-group --home-dir /var/lib/qtreexo --shell /usr/sbin/nologin qtreexo
install -Dm640 -o root -g qtreexo deploy/systemd/validator.env.example /etc/qtreexo/validator.env  # editar
install -Dm644 deploy/systemd/qtreexo@.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now qtreexo@validator   # estado em /var/lib/qtreexo/validator
```

Portas e regras de firewall: veja [TOPOLOGY.md §4](TOPOLOGY.md).

### 8. Imagem publicada (GHCR) e releases

Cada release publica `ghcr.io/jcm073/qtreexo:<versão>` para `linux/amd64` e `linux/arm64`, com estas proteções:
- assinatura *keyless* `cosign` (Sigstore, identidade do workflow do GitHub);
- atestações SBOM (SPDX) e de proveniência SLSA embutidas na imagem;
- um GitHub Release com notas e os SBOMs anexados.

A versão é única: `Cargo.toml` = `qtreexo --version` = tag `vX.Y.Z` = tag da imagem, e o workflow falha se a tag não bater com o `Cargo.toml`. Prereleases (`vX.Y.Z-rc.1`) não movem `latest` nem `X.Y`.

```bash
docker pull ghcr.io/jcm073/qtreexo:0.4.0
cosign verify ghcr.io/jcm073/qtreexo:0.4.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/jcm073/qtreexo/.github/workflows/release.yml@refs/tags/v0.4.0
docker buildx imagetools inspect ghcr.io/jcm073/qtreexo:0.4.0 --format '{{ json .SBOM }}'        # SBOM
docker buildx imagetools inspect ghcr.io/jcm073/qtreexo:0.4.0 --format '{{ json .Provenance }}'  # proveniência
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
| `GET /l1/anchors` | Lista as âncoras L1 publicadas por este nó (`L1AnchorRecord`) |
| `POST /anchoring/check` | Regras 3–5 da política de um `anchor-signer` respondidas pelo nó dele (R8b): `200` se este nó ancoraria exatamente esse compromisso com essa política, `409` com o motivo tipado. Para `QTRZ`, verifica as provas de época enviadas e aprende a cadeia de estados ZK num nó *stateless* |
| `GET /anchoring` | Regras de ancoragem em vigor (R7, R8): output keys vigentes (`anchor_keys`), políticas conhecidas por trás delas (`signers`: m, chaves e output key), script de recuperação vigente, emendas de release com o hash de cada uma (R7b), recuperações aplicadas, âncoras em quarentena e `anchor_ahead_of_tip` |
| `GET /vaults` | Cofres de Peg-In: endereço de depósito vigente, janelas em altura L1 e troca pendente (R5) |
| `POST /vaults/updates` | Submete uma troca de cofre completa (`qtreexo vault submit`) ao pool do block builder |
| `POST /l1/anchor` | Colhe as assinaturas (m-de-n da política vigente, assinantes locais e remotos) e transmite a âncora da ponta atual, com compromisso **BIP-341 P2TR / BIP-360 P2MR** (`--l1-output-mode`), via Esplora (`503` se L1 não configurada) |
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
| **Bitcoin L1 Bridge** | `ListPegOuts`, `GetPegOutProof`, `ListL1Anchors`, `PublishL1Anchor`, `GetAnchoring` | Auditoria de queimadores Peg-Out, provas Merkle+BFT, âncoras P2TR/P2MR e regras de ancoragem em vigor (espelho de `GET /anchoring`, com as políticas `SignerPolicyMsg` e as emendas) |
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
- **Telemetria & Transporte P2P Dual-Stack (`--p2p-listen`, `--p2p-quic-listen`, `--p2p-trace-propagation`, padrão `false`)**: opera em **Dual-Stack (`TCP nodelay + TLS 1.3 X25519MLKEM768 + Yamux` + `QUIC-v1 UDP` sem *Head-of-Line Blocking* para consenso BFT e sync unicast)** com fallback automático para TCP. Mantém métricas locais sempre ativas e, com `--p2p-trace-propagation`, propaga `WireTraceContext` (25B) rejeitando envelopes aninhados. HTTP/3 das APIs externas é recomendado no proxy reverso de borda (Caddy/NGINX) mantendo `axum`/`tonic` compatíveis com HTTP/1.1 e gRPC HTTP/2.
- **Prometheus (`--metrics-listen` / `GET /metrics`)**: expõe `qtreexo_chain_height`, `qtreexo_chain_id`, `qtreexo_node_mode`, `qtreexo_utxo_count`, `qtreexo_mempool_txs`, `qtreexo_block_commit_duration_seconds`, `qtreexo_tx_submitted_total`, `qtreexo_bft_*`, `qtreexo_l1_*`, `qtreexo_p2p_peers_connected`, `qtreexo_p2p_connections_active`, `qtreexo_p2p_messages_total`, `qtreexo_p2p_wire_bytes_total`, `qtreexo_p2p_sync_rtt_seconds`, `qtreexo_p2p_compact_block_misses_total`, `qtreexo_p2p_kad_routing_table_peers`, `qtreexo_p2p_secure_handshakes_total` (`transport=tcp|relay`, `group`, `result=ok|rejected|failed`), `qtreexo_zk_prove_duration_seconds`, `qtreexo_zk_verify_duration_seconds`, `qtreexo_zk_proof_bytes`, `qtreexo_zk_epoch_prove_duration_seconds`, `qtreexo_zk_epoch_proof_bytes`, `qtreexo_zk_accumulator_leaves`, `qtreexo_zk_proofs_total`, `qtreexo_zk_verifications_total`, `qtreexo_zk_verification_duration_seconds`, `qtreexo_zk_gate_wait_seconds`, `qtreexo_zk_gate_waiters`, `qtreexo_zk_prover_inflight`, `qtreexo_zk_last_proven_height`, `qtreexo_zk_worker_lagged_total`, `qtreexo_zk_trace_rows`, `qtreexo_zk_accumulator_live_utxos`, `qtreexo_zk_accumulator_apply_duration_seconds`, `qtreexo_zk_checkpoint_bytes`, `qtreexo_l1_anchors_total` (`format=qtrx|qtrz`), `qtreexo_l1_anchor_height`, `qtreexo_l1_pegouts_committed_total`, `qtreexo_l1_pegin_expired_vault_total`, `qtreexo_l1_anchor_conflicts_total`, `qtreexo_l1_anchor_gap_blocks`, `qtreexo_l1_anchors_indexed`, `qtreexo_l1_anchor_recoveries_total`, `qtreexo_l1_anchor_ahead_of_tip`, `qtreexo_l1_anchor_signatures_total` (`signer`, `result=ok|refused|invalid|unreachable|timeout`), `qtreexo_l1_anchor_signers_valid`, `qtreexo_l1_anchor_signers_below_threshold`, `qtreexo_signer_requests_total` (no `anchor-signer`, por `result` e `reason`), `qtreexo_actor_command_duration_seconds`, `qtreexo_api_requests_total`, `qtreexo_api_request_duration_seconds` e `qtreexo_api_rejected_total`.
- **Observabilidade ZK-STARK (Marco 4C)**: spans `zk.block.*`, `zk.epoch.*`, `zk.accumulator.*`, `zk.l1.pre_anchor_verify` propagados através de `spawn_blocking`; o worker assíncrono abre um trace próprio com *span link* para o commit do bloco; labels Prometheus em conjuntos fechados (`kind`, `result`, `reason`, `format`, `command`). Spans por bloco do acumulador ficam em nível `debug` (`RUST_LOG=blockchain=debug`).
- **Proteção de API (`--api-token`, `--api-rate-limit-rps`, `--api-rate-limit-burst`)**: verificação `Authorization: Bearer <token>` em tempo constante (`BLAKE3`) + Token-Bucket por IP (`HTTP 429` / gRPC `ResourceExhausted`), mantendo `GET /health` e `grpc.health.v1.Health` acessíveis para probes.

---

## Verificação, Testes e Auditoria

```bash
# Lint estrito (zero warnings)
cargo clippy --all-targets -- -D warnings

# Suíte completa: testes unitários, BFT distribuído (TCP e QUIC-v1), Dual-Stack, MAST/BIP-360, L1/Taproot/Esplora, gRPC, OpenTelemetry/ApiGuard, ZK-STARK (Plonky3 bloco + época Merkle), builders de bloco do Bridge, guardas anti-censura de Peg-In, âncoras L1 (R6–R8), rotação, cofres, Kademlia/relay e proptest (204 testes em 23 suítes de integração + unitários)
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
- **`testnet-l1`:** `smoke-l1.sh --pegin --anchor-recovery --anchor-amendment --anchored-pegout --late-node`, com Bitcoin L1 regtest, âncoras `QTRX`/`QTRZ` (indexadas por todos os nós, sem conflito), prova de época ZK, Peg-In `QPI1`, âncoras 2 de 3 com um assinante sozinho rejeitado pelo Bitcoin (R8), assinantes remotos com um deles parado e uma âncora envenenada recusada por todos (R8b), recuperação dos assinantes de âncora com quarentena e revogação (R7), emenda de release com reinício em rolagem (R7b), prova de Peg-Out ancorada verificada via Esplora (R6b) e um nó que entra tarde e sincroniza conferindo as âncoras.

Veja as [seções 6 e 6.1](#6-testnet-multi-nó-com-docker-1-bridge--4-validadores-bft).

Para acompanhar o progresso completo, arquitetura, topologia, arquitetura ZK-STARK e licença, consulte [ROADMAP.MD](ROADMAP.MD), [ARCHITECTURE.md](ARCHITECTURE.md), [PROTOCOL.md](PROTOCOL.md) (regras de comitê, cofres e ancoragem), [TOPOLOGY.md](TOPOLOGY.md), [ZK_STARK_GUIDE.md](ZK_STARK_GUIDE.md), [CHANGELOG.md](CHANGELOG.md) e [license.md](license.md).
