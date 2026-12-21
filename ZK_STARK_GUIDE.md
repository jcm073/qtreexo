# Guia Técnico ZK-STARK do Qtreexo (Marcos 4A & 4B)

Este guia explica, de forma direta e didática, as escolhas criptográficas e os conceitos matemáticos que sustentam o subsistema de provas de validade do **Qtreexo** (`Plonky3 0.8.0`).

---

## 1. É ZK-SNARK ou ZK-STARK?

O Qtreexo utiliza **ZK-STARK** (*Zero-Knowledge Scalable Transparent Argument of Knowledge*) implementado nativamente com **`Plonky3 0.8.0`** (`p3-uni-stark`), e **não** ZK-SNARK (Groth16 / PLONK-KZG).

| Critério | ZK-SNARK Clássico (Groth16 / KZG) | **ZK-STARK no Qtreexo (`Plonky3 0.8.0`)** |
| :--- | :--- | :--- |
| **Base criptográfica** | Curvas elípticas com emparelhamento bilinear | **Apenas funções de hash (`Poseidon2`) + códigos Reed-Solomon (`FRI`)** |
| **Resistência quântica** | Quebrável pelo algoritmo de Shor | **Pós-quântica** (alinhada a `ML-DSA-65`, `ML-KEM-768` e `BIP-360 P2MR`) |
| ***Trusted Setup*** | Exige cerimônia inicial (*toxic waste*) | **100% transparente** (zero setup confiável) |
| **Tamanho da prova** | ~200–500 bytes | Maior (comprimida em `zstd`, teto anti-zip-bomb de `8 MiB`), mas **nunca vai inteira para o Bitcoin L1** |
| **Âncora no Bitcoin L1** | Direta | Ancoramos apenas o compromisso **`QTRZ`** (**224 B** Tapscript/P2MR + **80 B** `OP_RETURN` v2 com o hash do bloco e o `commitment_hash`, que cobre o `zk_proof_hash`), mantendo a prova completa na L2 (REST/gRPC) |

> **Precisão conceitual (Validade vs. Privacidade):** no Qtreexo, o STARK atua como uma **prova sucinta e transparente de validade/integridade** sobre o estado da L2 (conservação de saldos, teto de subsídio, existência de UTXOs e ausência de *double-spend*), e não como moeda anônima para ocultar valores ou endereços como no Zcash.

---

## 2. Curva Elíptica ou Campo Finito? (`BabyBear` + Extensão $\mathbb{F}_{p^4}$)

**Não há nenhuma curva elíptica no circuito ZK do Qtreexo.** Curvas como `BN254` (`alt_bn128`) ou `BLS12-381` são usadas em SNARKs baseados em emparelhamento; no projeto inteiro, a única curva elíptica existente é a `secp256k1` restrita à camada de liquidação Bitcoin L1 (onde também já suportamos `BIP-360 P2MR` sem *key-path spend*).

Em vez de curvas, o `Plonky3` opera diretamente sobre um **campo finito primo pequeno**:

| Parâmetro | `BN254` (`alt_bn128`) | `Goldilocks` | **`BabyBear` (usado no Qtreexo)** |
| :--- | :--- | :--- | :--- |
| **Tipo** | Curva elíptica (254 bits) | Campo primo (64 bits) | **Campo primo (31 bits)** |
| **Ordem ($p$)** | ~254 bits | $2^{64} - 2^{32} + 1$ | **$p = 2^{31} - 2^{27} + 1 = 2\,013\,265\,921$** |
| **Desempenho em CPU** | Aritmética multiprecisão | Nativo `u64` | **Cabe em `u32`: vetorização SIMD máxima (AVX2/AVX-512/NEON)** |
| **Suporte a FFT/NTT** | Requer raízes em campo grande | 2-adicidade $2^{32}$ | **2-adicidade $2^{27}$** (`Radix2DitParallel` de até $2^{27}$ linhas) |

- **Campo de Extensão para Desafios (`Challenge`):** como um campo de 31 bits seria pequeno demais para os desafios aleatórios do verificador (Fiat-Shamir), o Qtreexo instancia `BinomialExtensionField<BabyBear, 4>` ($\mathbb{F}_{p^4}$), elevando o espaço de desafios para $p^4 \approx (2^{31})^4 \approx 2^{124}$ (~124 bits).
  - O traço de execução roda leve em `BabyBear` de 31 bits e a solidez aleatória roda em ~124 bits.

---

## 3. Hash Aritmético `Poseidon2` (`Poseidon2BabyBear<16>`)

Hashes tradicionais (**SHA-256**, **BLAKE3**) usam operações bit-a-bit (`XOR`, rotações, `AND`), que explodem em quantidade de restrições dentro de circuitos algébricos. O **`Poseidon2`** é um hash *ZK-friendly* nativo de campos finitos, baseado apenas em somas, matrizes lineares e uma S-box algébrica $x \mapsto x^7$.

- **Parâmetros exatos no Qtreexo (`Poseidon2BabyBear<16>`):**
  - Largura do estado $t = 16$ elementos (`BabyBear`), dividida em *rate* = `8` e *capacity* = `8` (digest de `8` elementos = 32 bytes na codificação little-endian, ~248 bits de entropia algébrica).
  - Estrutura: `4` rodadas completas iniciais + `13` rodadas parciais internas + `4` rodadas completas finais.
- **Truque de grau 3 in-circuit:** calcular $x^7$ diretamente criaria polinômios de grau 7 (encarecendo o FRI). Em `QtreexoEpochStateAir`, armazenamos uma coluna auxiliar $y = x^3$ e verificamos $x^7 = y^2 \cdot x$, mantendo **todo o AIR em grau $\le 3$** ao longo de `298` colunas por permutação em 100% Rust seguro (*zero `unsafe`*).
- **Os 3 papéis do `Poseidon2` no Qtreexo:**
  1. **Motor interno do STARK:** esponja (`PaddingFreeSponge<Perm, 16, 8, 8>`), compressão Merkle (`TruncatedPermutation<Perm, 2, 8, 16>`) e transcript Fiat-Shamir (`DuplexChallenger`).
  2. **Acumulador dual de UTXOs (`Poseidon2UtxoTree`):** árvore Merkle esparsa de profundidade `32` ($2^{32} \approx 4,29 \times 10^9$ folhas) com *tombstones* separadas por domínio para gastos.
  3. **Transcript verificável (`tx_io_commitment`):** hash rolante sobre cada criação/gasto de UTXO, Peg-Out e cabeçalho da época.

> O consenso principal **continua intacto**: `txid` e cabeçalhos usam **BLAKE3**, o acumulador primário **Utreexo** usa **SHA-256**, e o `Poseidon2UtxoTree` opera como um acumulador dual sincronizado.

---

## 4. Anatomia da Pilha Plonky3 (`Trace`, `AIR`, 64-bit e `FRI`)

1. **Execution Trace (Traço de Execução):** tabela de $2^k$ linhas $\times$ $W$ colunas de elementos `BabyBear` representando passo a passo a máquina de estados da época (`239` colunas no Marco 4A; `511` colunas no Marco 4B com registrador booleano de 64 bits multiplexado).
2. **AIR (*Algebraic Intermediate Representation*):** conjunto de restrições polinomiais avaliadas pelo prover e verificador em três pontos:
   - `when_first_row`: vincula os registradores iniciais aos inputs públicos (`prev_zk_state`, `start_height`).
   - `when_transition`: garante que cada linha `local -> next` obedeça à gramática das transações, ao passo Merkle `Poseidon2` e às somas sem *overflow*.
   - `when_last_row`: obriga a última linha (após o *padding* para potência de 2) a igualar os acumuladores finais e `tx_io_commitment` aos `public_values`.
3. **Aritmética 64-bit segura em módulo 31-bit:** como $p \approx 2^{31} < 2^{64}$, somar valores em satoshis num único elemento permitiria *wrap-around* modular (inflação silenciosa). Todo valor `u64` no Qtreexo é decomposto em **4 *limbs* de 16 bits** ($0..65535$) validados por **64 colunas booleanas** ($b(b-1)=0$) e **3 bits de *carry***:
   $$65535 + 65535 + 1 = 131\,071 \ll 2\,013\,265\,921 = p$$
   Como a soma por *limb* nunca atinge o primo $p$, o *wrap-around* é matematicamente impossível. Para posições de folhas de 32 bits na árvore Merkle ($2^{32} > p$), o índice é partido em duas metades de 16 bits (`REG_POS_LO` e `REG_POS_HI`).
4. **FRI (`TwoAdicFriPcs`):** compromisso polinomial de baixa complexidade ($O(\log^2 N)$) configurado em `build_stark_config()`:
   - `log_blowup = 2` (fator de expansão Reed-Solomon $4\times$, domínio $4\times$ maior que o traço);
   - `num_queries = 42`, `log_final_poly_len = 2`, `commit_proof_of_work_bits = 8`, `query_proof_of_work_bits = 16`;
   - **Segurança FRI resultante:** $42 \times \text{log\_blowup}(2) + \text{query\_pow}(16) = \mathbf{100\text{ bits}}$ de segurança contra forjamento polinomial, usando apenas hashes `Poseidon2`.

---

## 5. Evolução: Marco 4A vs. Marco 4B

| Dimensão | Marco 4A (`QtreexoBlockAir`) | **Marco 4B (`QtreexoEpochStateAir`)** |
| :--- | :--- | :--- |
| **Escopo da prova** | **1 bloco** individual | **Época contínua de `1..=64` blocos** |
| **Dimensão do circuito** | `239` cols / `108` valores públicos | **`511` cols** / **`373` valores públicos** |
| **O que prova em circuito** | Conservação `tx_in = tx_out + fee` em 64-bit, limite `coinbase <= subsídio + fees` e delta UTXO do bloco. | Tudo do 4A **+** **inclusão Merkle de 32 níveis** de cada input na `old_root`, substituição da folha gasta por **`SPENT_TOMBSTONE`** (**anti-*double-spend* in-circuit**), inserção sequencial em `next_leaf_index`, subsídio dinâmico por altura (suporta *halving* dentro da época) e **`tx_io_commitment` in-circuit**. |
| **Estado necessário ao verificador** | Cabeçalho do bloco | Apenas **40 bytes** (`ZkAccumulatorState`: `root` 32 B + `next_leaf_index` 8 B) + `compute_stateless_epoch_io_commitment` |
| **Proteção anti-*Rogue Bridge*** | Cabeçalhos vinculados | O verificador *stateless* (`0` UTXOs em disco) recalcula `tx_io_commitment` sobre `&[BlockPackage]` em sub-milissegundo e garante que a prova cobriu exatamente as transações assinadas pelo BFT. |
| **Âncora Bitcoin L1** | `QTRX` (**112 B** Tapscript + **48 B** `OP_RETURN`) | Dual **`QTRX` (112 B)** / **`QTRZ` (224 B Tapscript/P2MR + 80 B `OP_RETURN` v2)**, com verificação criptográfica obrigatória pré-âncora |

```mermaid
flowchart LR
    B["Bridge Node (Poseidon2UtxoTree 32 niveis)"] -->|"Extrai witness de 1..=64 blocos"| E["QtreexoEpochStateAir (Plonky3 BabyBear)"]
    E -->|"Prova STARK zstd + tx_io_commitment"| V["Validator / Watchtower Stateless (40 B estado + 0 UTXOs)"]
    V -->|"verify_epoch + compute_stateless_epoch_io_commitment"| OK["Transicao L2 Validada"]
    E -->|"Compromisso QTRZ (224 B Tapscript/P2MR + 80 B OP_RETURN v2)"| L1["Bitcoin L1 (P2TR / BIP-360 P2MR)"]
```

---

## 6. O que fica deliberadamente fora do ZK-STARK?

- **Assinaturas `ML-DSA-65` e scripts MAST (`P2MR` L2):** aritmetizar verificações `ML-DSA-65` em circuito multiplicaria drasticamente o tempo de prova. No Qtreexo, autorização pós-quântica e consenso continuam no `StumpValidator` (paralelizado via `rayon`) e no Comitê BFT:
  - **BFT + `ML-DSA-65` + MAST:** garantem **quem** pode gastar e a finalidade dos blocos.
  - **Plonky3 ZK-STARK (4A + 4B):** garante matematicamente **conservação monetária 64-bit, limite de emissão, existência real dos UTXOs e ausência de *double-spend*** ancorada na L1.

---

## 7. Observabilidade (Marco 4C)

- **Traces:** `zk.block.*` e `zk.epoch.*` (`build_trace`, `stark_prove`, `compress_zstd`, `decompress_zstd`, `stark_verify`), `zk.accumulator.*`, `zk.stateless.io_commitment` e `zk.l1.pre_anchor_verify`. O contexto atravessa `spawn_blocking`; o worker assíncrono abre um trace próprio com *span link* para o commit do bloco.
- **Métricas:** `qtreexo_zk_proofs_total` / `qtreexo_zk_verifications_total` (`kind`, `result`, `reason`), fila e espera do gate, provas em execução, `qtreexo_zk_last_proven_height` (atraso = `qtreexo_chain_height` − valor), UTXOs vivos vs folhas, `qtreexo_l1_anchors_total` (`qtrx`/`qtrz`) e `qtreexo_actor_command_duration_seconds{command}` (mede o bloqueio da thread do actor).
- Labels vêm de conjuntos fechados; `height`, `trace_rows` e tamanhos ficam só em atributos de span.

## 8. Mapa Rápido no Código-Fonte

| Arquivo | Responsabilidade |
| :--- | :--- |
| [zk_prover.rs](src/ports/zk_prover.rs) | Contrato `ZkStateProver`, constantes (`ZK_UTXO_TREE_DEPTH = 32`, `MAX_ZK_EPOCH_BLOCKS = 64`), `ZkAccumulatorState` (40 B) e structs de bloco/época |
| [poseidon2_accumulator.rs](src/adapters/poseidon2_accumulator.rs) | `Poseidon2UtxoTree`, `spent_tombstone_leaf()`, codificação rate-8 `QTRX_UTXO_V1`, `compute_stateless_epoch_io_commitment()` e checkpoints `zstd` |
| [plonky3_epoch_air.rs](src/adapters/plonky3_epoch_air.rs) | `QtreexoEpochStateAir` (`511` cols, grau `<= 3`), gadget `Poseidon2BabyBear<16>` em Rust seguro e construtor de traço da época |
| [plonky3_prover.rs](src/adapters/plonky3_prover.rs) | Configuração `BabyBear` / `BinomialExtensionField<4>` / `TwoAdicFriPcs` (`100` bits FRI), `QtreexoBlockAir` (4A) e `Plonky3BlockProver` (4A + 4B) |
| [l1.rs](src/domain/l1.rs) | Serialização dual `L2AnchorCommitment` (`QTRX` 112 B / `QTRZ` 224 B + `OP_RETURN` v2 80 B) |
| [zk_stark_tests.rs](tests/zk_stark_tests.rs) | Testes de paridade `Poseidon2`, solidez polinomial do AIR, trabalhadores assíncronos, REST/gRPC, âncora `QTRZ` P2TR/P2MR e rollback |
