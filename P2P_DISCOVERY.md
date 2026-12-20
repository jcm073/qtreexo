# Estudo: descoberta de peers em WAN (Kademlia)

Status: **fases 0–1 implementadas** (mDNS opt-in e `--chain-id` nos nomes P2P); fases 2–4 continuam como proposta de desenho. Corresponde ao item "Descoberta de peers em WAN" da Etapa 7 do [ROADMAP](ROADMAP.MD).

## 1. Problema

Hoje um nó só conhece os peers que recebe via `--bootstrap-peer`. Eles são rediscados a cada 15 s (`DEFAULT_BOOTSTRAP_REDIAL_SECS`, `src/adapters/p2p_network.rs`). O mDNS só funciona dentro da mesma LAN, porque o multicast `224.0.0.251:5353` não passa por roteadores.

- **Comitê BFT:** como é fixo e conhecido, a lista estática é o comportamento desejado.
- **Rede pública:** cada full node ou observador fica preso à sua lista. Se todos os bootstraps caírem ou forem maliciosos, o nó fica isolado ou eclipsado, e a malha do gossipsub fica pequena e frágil.

Estado do `BlockchainBehaviour` (libp2p 0.57.1), após as fases 0–1:

| Componente | Presente | Observação |
|---|---|---|
| `gossipsub` | sim | tópicos `qtreexo/<chain_id_hex>/{tx,blocks,sync,bft}/v1` |
| `request_response` | sim | `/qtreexo/<chain_id_hex>/sync/1.0.0` |
| `mdns` | opt-in (`--mdns`, `Toggle`) | antes sempre ligado; causou interferência entre os nós de teste e a testnet Docker |
| `identify` / `kad` / `autonat` | não | |
| limites de conexão | não | `connection_limits` faz parte do libp2p sem precisar de feature |

## 2. Proposta

### 2.1 Componentes
- **`identify`** (feature `identify`): troca os listen addrs e protocolos reais. Sem ele, o Kademlia só conhece o endereço efêmero de quem discou.
- **`kad::Behaviour<MemoryStore>`** (feature `kad`): tabela de roteamento e consultas `FIND_NODE`. Usamos só a descoberta de peers; nenhum registro é guardado no DHT.
- **`connection_limits`**: limita conexões de entrada, de saída, pendentes e por peer.
- **`mdns` via `Toggle`**: passa a ser opt-in (`--mdns`, desligado por padrão).

### 2.2 Isolamento de rede (chain id nos protocolos)
Os protocolos novos levam o chain id no nome:

```
/qtreexo/<chain_id_hex>/kad/1.0.0
/qtreexo/<chain_id_hex>/id/1.0.0
```

Um nó de outra rede não negocia o protocolo, então nunca entra na tabela de roteamento. Isso resolve na raiz o tipo de problema que vimos com o mDNS.

**Lacunas encontradas (resolvidas na fase 1):**
- `DEFAULT_CHAIN_ID` (`src/domain/model.rs:10`) era uma constante sem flag. Agora `--chain-id` (global, env `QTREEXO_CHAIN_ID`, hex `0x…` ou decimal) chega a `NodeConfig`, Esplora (Peg-In `QPI1` e âncoras), telemetria e `P2pConfig`. A testnet Docker usa `0x51545354`.
- Tópicos gossipsub e protocolo de sync não incluíam o chain id. Agora: `qtreexo/<chain_id_hex>/{tx,blocks,sync,bft}/v1` (`scoped_topic`) e `/qtreexo/<chain_id_hex>/sync/1.0.0` (`sync_protocol`). O teste `different_chain_ids_share_a_connection_but_never_exchange_blocks` cobre o isolamento.

### 2.3 Papéis

| Papel | Kademlia | Conectividade |
|---|---|---|
| Validador BFT | **client** ou desligado | lista fixa `--bootstrap-peer .../p2p/<PeerId>` |
| Bridge | **server** | lista fixa para o comitê + DHT para full nodes |
| Full node / observador | **server**, se alcançável (autonat) | bootstrap + DHT |

Validadores não devem se expor ao DHT público, porque isso reduz a superfície contra DoS e eclipse. Recomendação adicional, como item próprio: **allowlist de PeerIds** para conexões de entrada nos validadores (o comitê e o Bridge).

### 2.4 Fluxo
1. Na partida, `kad.add_address(peer, addr)` para cada bootstrap com `/p2p/<PeerId>`; bootstrap sem PeerId é só discado.
2. A cada evento `identify::Event::Received`, `add_address` com os listen addrs anunciados, só para endereços públicos e protocolo `kad` suportado.
3. `kad.bootstrap()` na partida e a cada 5 min, mais `get_closest_peers(PeerId aleatório)` quando houver menos peers que o alvo.
4. Discar os peers descobertos até o alvo: cerca de 8 conexões de saída, com teto de 32 de entrada e 1 por peer.
5. O religamento dos bootstraps continua, e eles permanecem como âncoras de confiança.

### 2.5 Ameaças e mitigação

| Ameaça | Mitigação |
|---|---|
| **Eclipse** (atacante domina todos os peers do nó) | conexões de saída escolhidas pelo próprio nó; diversidade de prefixo /16 nos discados; bootstraps fixos sempre mantidos |
| **Sybil** (PeerIds são baratos) | Kademlia só descobre, nunca confere confiança; o consenso continua vindo do comitê assinado com ML-DSA-65 e da validação completa |
| **Envenenamento da tabela** (endereços falsos) | só aceitar endereços confirmados por `identify` em conexão real; descartar endereços privados/loopback em modo WAN |
| **DoS / amplificação** | `connection_limits`; limite de taxa no sync e nas consultas kad; validadores fora do DHT |
| **Mistura de redes** | chain id nos nomes de protocolo (§2.2) |

### 2.6 Complementos
- **Seeds DNS** (feature `dns`): `/dnsaddr/bootstrap.<domínio>` com registros TXT `dnsaddr=`. Trocar os bootstraps não exige mudar a configuração dos nós.
- **NAT:** `autonat` detecta se o nó é alcançável; se não for, ele roda o Kademlia em modo client e não se anuncia. `relay` + `dcutr` (hole punching) só se surgir demanda de operadores domésticos.

### 2.7 Métricas novas
- `qtreexo_p2p_kad_routing_table_peers`
- `qtreexo_p2p_kad_queries_total{kind,result}`
- `qtreexo_p2p_discovered_peers_total{source="kad"|"identify"|"mdns"|"bootstrap"}`
- `qtreexo_p2p_dial_attempts_total{result}`

## 3. Plano de testes (para a implementação)
1. **Convergência:** 15 nós em processo; cada um conhece só 1 bootstrap, em cadeia. Todos devem atingir pelo menos 4 peers e receber um bloco publicado em qualquer ponta.
2. **Isolamento:** dois grupos com chain ids diferentes, compartilhando um bootstrap, nunca trocam peers nem mensagens.
3. **Validador em modo client:** não aparece na tabela de roteamento dos outros nós.
4. **Limites:** um nó com teto de 32 conexões de entrada recusa a 33ª.
5. **Regressão:** jobs `testnet` e `testnet-l1` continuam passando, com validadores sem kad.

## 4. Fases e estimativa

| Fase | Escopo | Esforço |
|---|---|---|
| 0 ✅ | `--mdns` opt-in (`Toggle`); métricas `mdns` do Marco 3C só são emitidas com a flag | pequeno |
| 1 ✅ | `--chain-id` e chain id em tópicos e protocolos (quebra a compatibilidade de rede: requer nova testnet) | pequeno a médio |
| 2 | `identify` + `connection_limits` + allowlist opcional de PeerIds | médio |
| 3 | `kad` (server/client), bootstrap periódico, discagem até o alvo, métricas e testes 1–4 | médio a grande |
| 4 | `autonat` e seeds DNS (`dnsaddr`) | médio |

As fases 0 e 1 foram feitas primeiro por serem baratas e corrigirem problemas reais já observados (mistura de redes). As fases 2 e 3 vêm quando houver full nodes públicos fora do comitê.
