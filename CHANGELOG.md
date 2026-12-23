# Changelog

Mudanças relevantes por versão. O formato segue o [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e as versões seguem o [SemVer](https://semver.org/lang/pt-BR/). Antes da 1.0, cada versão *minor* pode quebrar formatos, protocolo e CLI.

## [0.4.0] - 2026-12-23

Transporte P2P pós-quântico e destravamento de validadores durante um envenenamento de âncoras.

### Quebra de compatibilidade

- **Transporte P2P só com TLS 1.3 híbrido.** O Noise saiu do TCP e do relay; nós 0.3.0 não conectam por TCP com nós novos. A rede deve subir inteira na versão nova.

### Adicionado

- **Transporte P2P pós-quântico** ([PROTOCOL.md §10](https://github.com/jcm073/qtreexo/blob/main/PROTOCOL.md)):
  - TCP e Circuit Relay v2 com `libp2p-tls` e a troca de chaves `X25519MLKEM768` exigida (`PqTlsConfig`); sessões com troca clássica são derrubadas depois do handshake;
  - QUIC com o híbrido preferido pelos dois lados, fixado por teste de regressão;
  - métrica `qtreexo_p2p_secure_handshakes_total{transport,group,result}` e aviso no log a cada recusa;
  - o nó não sobe a pilha P2P com `SSLKEYLOGFILE` definida.
- **`start --quarantine-anchor <txid>`:** um validador que estava desligado durante um envenenamento de âncoras alcança a rede sem esperar a recuperação ([PROTOCOL.md §4.5](https://github.com/jcm073/qtreexo/blob/main/PROTOCOL.md)).

### Alterado

- Um nó em `anchor_conflict` só corta o sync na primeira altura que um checkpoint ou uma âncora fora da quarentena contradiz; antes, qualquer conflito cortava, inclusive o de âncora envenenada em quarentena.
- PROTOCOL.md §7: os limites residuais foram reescritos. O do nó eclipsado durante o sync não exige chaves de âncora, como o texto anterior dizia.

## [0.3.0] - 2026-12-22

Rotação do comitê BFT na cadeia, com a custódia e a ancoragem L1 que a sustentam (R0–R8). As regras estão especificadas no [PROTOCOL.md](https://github.com/jcm073/qtreexo/blob/main/PROTOCOL.md).

### Quebra de compatibilidade

- **Cadeia nova.** O cabeçalho do bloco ganhou `chain_id`, `committee_hash`, `committee_update_hash` e `vault_update_hash`, e os digests BFT mudaram. Bancos e redes da 0.2.0 precisam ser recriados.
- **`genesis.json` obrigatório** como fonte única da rede (`start --genesis`). Saíram `--committee-pk`, `--l1-vault-address` e `--validator-index`: o índice do validador vem da chave do keystore no comitê.
- **Âncoras L1:** `OP_RETURN` v2 (80 B, com o hash do bloco). Toda âncora gasta um script de limiar `multi_a` (`anchoring.signers`) pelo script path, e `anchoring.keys` deixou de existir.
- **Prova de Peg-Out:** ganhou a cadeia de épocas e o vínculo com a âncora (`anchor_link`). O formato binário mudou.
- **Pacote de recuperação** na versão 2, com políticas de assinantes.

### Adicionado

- **Rotação do comitê (R0–R4):**
  - `CommitteeUpdate` com aprovações de exatamente o quorum vigente, piso de continuidade, atraso de ativação e prova de posse ML-DSA + libp2p;
  - rede acompanhando o comitê sem reinício;
  - cadeia de épocas na prova de Peg-Out;
  - `qtreexo committee` e `GET /committee`.
- **Cofres de Peg-In na cadeia (R5):** descritor Taproot com endereço derivado, `VaultUpdate` com caminho normal e de emergência, janelas em altura L1, `qtreexo vault` e `GET /vaults`.
- **Âncoras autorizadas (R6):**
  - a primeira âncora autorizada por altura vence no sync e nas provas;
  - estado de conflito sem reversão e checkpoints;
  - prova de Peg-Out ligada à âncora, com `202` enquanto pendente;
  - `verify-peg-out-proof --esplora-url | --checkpoint | --checkpoints-file`.
- **Recuperação pelo Bitcoin (R7):**
  - quorum frio m-de-n na gênese e transação `QRK1` com revogação;
  - quarentena de âncoras prematuras e alerta `anchor_ahead_of_tip`;
  - emenda de release no `checkpoints.json`;
  - `qtreexo checkpoints export | amend` e `anchoring recover build | show | sign | finalize`;
  - gRPC `GetAnchoring`.
- **Âncoras com limiar (R8):**
  - políticas `multi_a` m-de-n;
  - `qtreexo anchor-signer`, que só assina o que o próprio nó confirma (`POST /anchoring/check`), inclusive a prova de época ZK;
  - o Bridge coleta de todos os assinantes e sorteia m;
  - `anchoring signer-drill`;
  - TLS do assinante com troca de chaves híbrida X25519MLKEM768.
- **Carteira remota:** `send` e `peg-out` com `--rpc-url` assinam localmente e enviam só a transação. O saldo é ciente do mempool (`confirmed`, `spendable`, `pending_incoming`).
- **Testnet L1 na CI:** `smoke-l1.sh --pegin --anchor-recovery --anchor-amendment --anchored-pegout --late-node`, com três assinantes remotos.
- [PROTOCOL.md](https://github.com/jcm073/qtreexo/blob/main/PROTOCOL.md) (especificação) e [ARCHITECTURE.md](https://github.com/jcm073/qtreexo/blob/main/ARCHITECTURE.md) (estrutura do código).

### Alterado

- A rodada de ancoragem saiu da thread do actor e roda numa thread de bloqueio, sob um lock que impede duas âncoras simultâneas.
- Os grupos de concorrência da CI são separados por gatilho: a varredura agendada não cancela mais a execução de um push.

## [0.2.0]

Primeira release pública: imagem `ghcr.io/jcm073/qtreexo:0.2.0` multi-arch, assinada com cosign, com SBOM SPDX e proveniência SLSA.
