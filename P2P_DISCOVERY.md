# Estudo: descoberta de peers em WAN (Kademlia)

Status: **fases 0–4 implementadas** (mDNS opt-in, `--chain-id` nos nomes P2P, endurecimento para peers desconhecidos §5, descoberta via Kademlia §6, AutoNAT e bootstraps DNS §7), mais a pontuação de peers por tópico no gossipsub §8 e Circuit Relay v2 + DCUtR §9. Desenho revisado contra o código atual e a API do libp2p 0.57.1 (`libp2p-identify` 0.48, `libp2p-kad` 0.49). Corresponde ao item "Descoberta de peers em WAN" da Etapa 7 do [ROADMAP](ROADMAP.MD).

## 1. Problema

Hoje um nó só conhece os peers que recebe via `--bootstrap-peer`. Eles são rediscados a cada 15 s (`DEFAULT_BOOTSTRAP_REDIAL_SECS`, `src/adapters/p2p_network.rs`). O mDNS (opt-in) só funciona dentro da mesma LAN, porque o multicast `224.0.0.251:5353` não passa por roteadores.

- **Comitê BFT:** como é fixo e conhecido, a lista estática é o comportamento desejado.
- **Rede pública:** cada full node ou observador fica preso à sua lista. Se todos os bootstraps caírem ou forem maliciosos, o nó fica isolado ou eclipsado, e a malha do gossipsub fica pequena e frágil.

Estado do `BlockchainBehaviour` (libp2p 0.57.1), após as fases 0–4 e a §9:

| Componente | Presente | Observação |
|---|---|---|
| `gossipsub` | sim | tópicos `qtreexo/<chain_id_hex>/{tx,blocks,bft}/v1` |
| `request_response` | sim | `/qtreexo/<chain_id_hex>/sync/1.0.0` (`GetBlocks`, `GetBlockTxs`, `BuildCandidate`) |
| `mdns` | opt-in (`--mdns`, `Toggle`) | antes sempre ligado; causou interferência entre os nós de teste e a testnet Docker |
| `identify` | sim (fase 2) | `protocol_version` `qtreexo/<chain_id_hex>/1.0.0`; peers de outra rede são desconectados |
| `connection_limits` | sim (fase 2) | 32 entradas, 16 pendentes, 4 por peer (fase 4: inclui os dial-backs do AutoNAT) |
| `allow_block_list` | opt-in (`--p2p-allow-peer`, `Toggle`) | nos validadores: só comitê + Bridge |
| `kad` | `Toggle` (fase 3, `--kad`) | `/qtreexo/<chain_id_hex>/kad/1.0.0`; padrão `auto` no Bridge, `off` nos validadores |
| `autonat` (v1) | `Toggle` (fase 4), ligado junto com o kad | confirma o endereço externo; `auto` só vira server se alcançável |
| transporte `dns` | sim (fase 4) | bootstraps `/dns4`, `/dns6` e `/dnsaddr` |
| `relay_server` | `Toggle` (§9, `--p2p-relay-server`) | Circuit Relay v2 só em nós públicos; circuitos de 2 min / 128 KiB |
| `relay_client` + `dcutr` | sim (§9, `--p2p-relay`) | nó atrás de NAT reserva `/p2p-circuit` num relay; o DCUtR tenta a conexão direta |

### 1.1 Pressupostos que não valiam numa rede pública (resolvidos na fase 2, §5)

Estes pontos eram aceitáveis com um comitê fechado, mas precisavam mudar **antes** de abrir o Bridge ou full nodes para peers desconhecidos:

1. **Todo peer conectado vira *explicit peer* do gossipsub** (`add_explicit_peer` em `ConnectionEstablished`). Explicit peers recebem todas as mensagens fora da malha e não passam pelo controle de malha nem pela pontuação de peers. Com o Kademlia discando dezenas de peers, isso vira flooding para todos, sem defesa contra peers ruins.
2. **`BuildCandidate` é atendido para qualquer peer.** O Bridge monta no máximo um candidato por vez e responde `None` aos pedidos extras. Um peer público que dispare pedidos continuamente toma esse único slot e faz os proposers do comitê caírem no bloco de fallback, sem transações de usuário nem Peg-Ins.
3. **O sync unicast não tem limite de taxa por peer.** `GetBlocks` devolve até 64 blocos por pedido; um peer pode forçar o Bridge a servir respostas grandes repetidamente.
4. **Peers de outra rede continuam conectados.** O isolamento por chain id impede gossip e sync entre redes (teste `different_chain_ids_share_a_connection_but_never_exchange_blocks`), mas a conexão segue ocupando um slot. Com limites de conexão, peers estrangeiros poderiam lotar os slots (eclipse barato).

## 2. Proposta

### 2.1 Componentes
- **`identify`** (feature `identify`): troca os listen addrs e protocolos reais. Sem ele, o Kademlia só conhece o endereço efêmero de quem discou.
- **`kad::Behaviour<MemoryStore>`** (feature `kad`): tabela de roteamento e consultas `FIND_NODE`. Usamos só a descoberta de peers; nenhum registro é guardado no DHT.
- **`connection_limits`**: limita conexões de entrada, de saída, pendentes e por peer.
- **Pontuação de peers do gossipsub** (`Behaviour::with_peer_score`): substitui o "todo mundo é explicit peer" para peers descobertos.
- ~~**`mdns` via `Toggle`**~~: feito na fase 0.

### 2.2 Isolamento de rede (chain id)

Já implementado (fase 1): `qtreexo/<chain_id_hex>/{tx,blocks,bft}/v1` (`scoped_topic`) e `/qtreexo/<chain_id_hex>/sync/1.0.0` (`sync_protocol`), com `--chain-id` global (env `QTREEXO_CHAIN_ID`) chegando a `NodeConfig`, Esplora (Peg-In `QPI1` e âncoras), telemetria e `P2pConfig`. A testnet Docker usa `0x51545354`.

Para os componentes novos:

- **Kademlia:** o nome do protocolo é configurável (`kad::Config::new(StreamProtocol)`), então usamos `/qtreexo/<chain_id_hex>/kad/1.0.0`. Um nó de outra rede não negocia o protocolo e nunca entra na tabela de roteamento.
- **Identify:** o nome do protocolo é **fixo** no libp2p (`/ipfs/id/1.0.0` e `/ipfs/id/push/1.0.0`); não dá para escopar. O que se configura é o campo `protocol_version`, uma string informativa: usamos `qtreexo/<chain_id_hex>/1.0.0`. Ao receber `identify::Event::Received`, um peer cujo `protocol_version` for diferente, ou que não anuncie o nosso `sync_protocol`, é **desconectado** e nunca vai para o Kademlia. Isso fecha o item 4 de §1.1.

### 2.3 Papéis

| Papel | Kademlia | Conectividade |
|---|---|---|
| Validador BFT | **desligado** (`Toggle`) ou `Mode::Client` | lista fixa `--bootstrap-peer .../p2p/<PeerId>`; entrada só da allowlist |
| Bridge | **server** | lista fixa para o comitê + DHT para full nodes; `BuildCandidate` só para o comitê |
| Full node / observador | **server** se tiver endereço externo confirmado, senão client | bootstrap + DHT |

O `kad` começa em `Mode::Client` e só passa sozinho a `Mode::Server` quando o swarm tem um **endereço externo confirmado**. Até a fase 4 (`autonat`), isso exige uma flag nova `--p2p-external-addr <multiaddr>` (`swarm.add_external_address`); sem ela o nó descobre peers, mas não se anuncia.

Validadores não devem se expor ao DHT público, porque isso reduz a superfície contra DoS e eclipse. **Allowlist de PeerIds** (`--p2p-allow-peer`): nos validadores, conexões de entrada de PeerIds fora da lista (comitê + Bridge) são fechadas no `ConnectionEstablished`.

### 2.4 Fluxo
1. Na partida, `kad.add_address(peer, addr)` para cada bootstrap com `/p2p/<PeerId>`; bootstrap sem PeerId é só discado.
2. A cada `identify::Event::Received` de um peer da mesma rede (§2.2), `add_address` com os listen addrs anunciados, só para endereços públicos e se o peer anunciar o protocolo `kad`. O libp2p não faz isso sozinho.
3. `kad.bootstrap()` na partida e a cada 5 min, mais `get_closest_peers(PeerId aleatório)` quando houver menos peers que o alvo.
4. Discar os peers descobertos até o alvo: cerca de 8 conexões de saída, com teto de 32 de entrada e 1 por peer.
5. O religamento dos bootstraps continua, e eles permanecem como âncoras de confiança.
6. Gossipsub: só bootstraps, comitê e Bridge continuam como *explicit peers*; peers descobertos entram na malha normal, com pontuação.

### 2.5 Ameaças e mitigação

| Ameaça | Mitigação |
|---|---|
| **Eclipse** (atacante domina todos os peers do nó) | conexões de saída escolhidas pelo próprio nó; diversidade de prefixo /16 nos discados; bootstraps fixos sempre mantidos; peers de outra rede desconectados após o identify |
| **Sybil** (PeerIds são baratos) | Kademlia só descobre, nunca confere confiança; o consenso continua vindo do comitê assinado com ML-DSA-65 e da validação completa |
| **Envenenamento da tabela** (endereços falsos) | só aceitar endereços confirmados por `identify` em conexão real; descartar endereços privados/loopback em modo WAN |
| **DoS no Bridge** | `BuildCandidate` só para PeerIds do comitê; limite de taxa por peer no `GetBlocks`/`GetBlockTxs`; `connection_limits` |
| **Flooding no gossip** | fim do "todo peer é explicit peer"; pontuação de peers do gossipsub |
| **Amplificação** | o sync legado por gossip (que fazia a malha inteira re-publicar até 64 blocos) já foi removido; consultas kad com limite de taxa; validadores fora do DHT |
| **Mistura de redes** | chain id nos tópicos e protocolos (feito) + `protocol_version` do identify (§2.2) |

### 2.6 Complementos
- **Seeds DNS** (feature `dns`): `/dnsaddr/bootstrap.<domínio>` com registros TXT `dnsaddr=`. Trocar os bootstraps não exige mudar a configuração dos nós.
- **NAT:** `autonat` detecta se o nó é alcançável e confirma o endereço externo, o que põe o Kademlia em modo server automaticamente; se não for alcançável, ele continua client e não se anuncia. `relay` + `dcutr` (hole punching, §9) conectam dois nós atrás de NAT.

### 2.7 Métricas
Eventos de descoberta e rejeição reaproveitam o contador existente `qtreexo_p2p_messages_total{direction,protocol,kind}` em vez de criar métricas novas:
- fase 4: `protocol="p2p", kind="denied_limit"|"denied_not_allowed"|"denied_other"` (conexões recusadas pela nossa política, `direction` in/out) e `protocol="autonat", kind="public"|"private"|"unknown"`;
- já emitidos (fases 0–2): `protocol="mdns", kind="discovered"|"expired"`; `protocol="identify", kind="received"|"chain_mismatch"`; `protocol="sync_unicast", kind="rate_limited"|"build_candidate_denied"`;
- fase 3: `protocol="kad", kind="routing_updated"|"query_ok"|"query_err"` (entrada) e `kind="dial"|"dial_error"|"random_walk"` (saída), mais o gauge `qtreexo_p2p_kad_routing_table_peers`.


## 3. Plano de testes (cumprido nas fases 2–3; ver §5 e §6)
1. **Convergência:** 15 nós em processo; cada um conhece só 1 bootstrap, em cadeia. Todos devem atingir pelo menos 4 peers e receber um bloco publicado em qualquer ponta.
2. **Isolamento:** gossip e sync entre chain ids diferentes já são cobertos. Falta: dois grupos com chain ids diferentes, compartilhando um bootstrap, nunca trocam peers pelo Kademlia, e a conexão estrangeira é fechada após o identify.
3. **Validador:** com kad desligado, não aparece na tabela de roteamento dos outros nós; conexão de entrada de PeerId fora da allowlist é fechada.
4. **Limites:** um nó com teto de 32 conexões de entrada recusa a 33ª; um peer fora do comitê recebe `Candidate(None)` em `BuildCandidate` e não ocupa o slot do Bridge; pedidos de sync acima da taxa são recusados.
5. **Regressão:** jobs `testnet` e `testnet-l1` continuam passando, com validadores sem kad.

## 4. Fases e estimativa

| Fase | Escopo | Esforço |
|---|---|---|
| 0 ✅ | `--mdns` opt-in (`Toggle`); métricas `mdns` do Marco 3C só são emitidas com a flag | pequeno |
| 1 ✅ | `--chain-id` e chain id em tópicos e protocolos (quebra a compatibilidade de rede: requer nova testnet) | pequeno a médio |
| 2 ✅ | Endurecimento para peers desconhecidos (§1.1): `identify` com `protocol_version` escopado e desconexão de outra rede; `connection_limits`; allowlist de PeerIds nos validadores; `BuildCandidate` só para o comitê; limite de taxa no sync; explicit peers só para bootstraps/comitê | médio |
| 3 ✅ | `kad` (server/client), `--p2p-external-addr`, bootstrap periódico, discagem até o alvo, pontuação de peers do gossipsub, métricas e testes 1–4 | médio a grande |
| 4 ✅ | `autonat` (endereço externo automático), seeds DNS (`dnsaddr`), métricas de conexões recusadas e backoff para bootstraps de outra rede | médio |

As fases 0 e 1 foram feitas primeiro por serem baratas e corrigirem problemas reais já observados (mistura de redes). A fase 2 é pré-requisito de segurança para qualquer nó aceitar peers fora do comitê, com ou sem Kademlia: o `BuildCandidate` aberto e a falta de limite no sync já são exploráveis hoje por qualquer um que alcance a porta P2P do Bridge. A fase 3 vem quando houver full nodes públicos fora do comitê.

## 5. Fase 2 implementada

| Item | Implementação | Diferença em relação ao desenho |
|---|---|---|
| Identify escopado | `identify::Behaviour` com `protocol_version = qtreexo/<chain_id_hex>/1.0.0` (`identify_protocol_version`); no `Event::Received`, peer com versão diferente ou sem o nosso `sync_protocol` é desconectado | — |
| Limites de conexão | `connection_limits`: 32 entradas estabelecidas (`--p2p-max-inbound`), 16 pendentes, 2 por peer | 2 por peer (não 1): dois validadores que se têm como bootstrap abrem uma conexão em cada sentido |
| Allowlist | `--p2p-allow-peer` (repetível) via `allow_block_list::Behaviour<AllowedPeers>` | vale nos **dois sentidos**, não só para entradas: um validador também não completa conexões de saída com PeerIds fora da lista. Na testnet, os bootstraps dos validadores são todos do comitê/Bridge |
| `BuildCandidate` | `--block-builder-client` (repetível); pedido de PeerId fora da lista recebe `Candidate(None)` sem ocupar o slot de montagem | **fechado por padrão**: um Bridge sem `--block-builder-client` não monta candidatos para ninguém e avisa no log na partida |
| Limite de taxa no sync | token bucket por peer para `GetBlocks`/`GetBlockTxs`: `--p2p-sync-rate-limit` pedidos/s (padrão 20), rajada de 2×; excesso recebe resposta vazia | — |
| Explicit peers | só bootstraps com `/p2p/<PeerId>`, conexões de saída para um endereço de bootstrap, allowlist, clientes do builder e peers do mDNS; os demais entram na malha normal do gossipsub | — |

Testes: `different_chain_ids_are_disconnected_and_never_exchange_blocks`, `allowlist_and_inbound_limit_reject_extra_peers`, `build_candidate_is_served_only_to_block_builder_clients` e o teste de unidade do limitador de taxa. A testnet Docker passa a gerar as identidades P2P de todos os nós (`gen-keys.sh`) e usa `--p2p-allow-peer` nos validadores e `--block-builder-client` no Bridge.

As duas pendências registradas aqui (métrica de conexões recusadas e religamento a cada 15 s de um bootstrap de outra rede) foram resolvidas na fase 4 (§7).

## 6. Fase 3 implementada

| Item | Implementação | Diferença em relação ao desenho |
|---|---|---|
| Kademlia | `Toggle<kad::Behaviour<MemoryStore>>` em `/qtreexo/<chain_id_hex>/kad/1.0.0` (`kad_protocol`), `--kad off\|client\|server\|auto` (env `QTREEXO_KAD`); padrão `auto` no Bridge e `off` nos validadores | `StoreInserts::FilterBoth`: registros enviados por outros peers nunca são guardados (o DHT só serve para descoberta) |
| Endereço externo | `--p2p-external-addr` (repetível) → `swarm.add_external_address`; com endereço confirmado o modo `auto` vira server | — |
| Alimentação da tabela | bootstraps com `/p2p/<PeerId>` na partida (seguido de `bootstrap()`); `listen_addrs` do identify de peers da mesma rede que anunciam o protocolo kad | — |
| Filtro de endereços | `is_acceptable_peer_addr`: em WAN só IPs roteáveis ou DNS (descarta privados, loopback, link-local, CGNAT 100.64/10, documentação, ULA/link-local IPv6); `--p2p-allow-private-addrs` aceita todos (LAN, Docker, testes) | — |
| Bootstrap periódico | `set_periodic_bootstrap_interval(5 min)` do próprio libp2p-kad | o desenho previa um timer próprio |
| Discagem até o alvo | a cada 10 s (`discovery_interval`), disca peers da tabela até 8 de saída (`target_outbound_peers`), com no máximo um por prefixo IPv4 /16 em modo WAN; tabela insuficiente → `get_closest_peers(PeerId aleatório)` | — |
| Bootstraps como âncoras | com kad ligado, todo bootstrap sem conexão de saída é rediscado, mesmo que o nó já tenha muitos peers | — |
| Pontuação de peers do gossipsub | `with_peer_score` com os parâmetros padrão: penaliza mais de 10 peers no mesmo IP (Sybil barato) e promessas de gossip quebradas; loopback vai para a whitelist com `--p2p-allow-private-addrs` | parâmetros por tópico adicionados depois da fase 4 (§8) |
| Métricas | `protocol="kad"` no `qtreexo_p2p_messages_total` e o gauge `qtreexo_p2p_kad_routing_table_peers` | sem contadores dedicados de consultas/discagens |

Testes (`tests/kad_discovery_tests.rs`):
- 15 nós em cadeia, cada um conhecendo só o anterior, chegam a ≥4 peers cada, e um bloco do nó 0 chega ao nó 14. Com o kad desligado, o mesmo teste falha (1–2 peers por nó), o que confirma que a convergência vem do Kademlia.
- Nós em modo client ou com kad desligado não entram na tabela de ninguém; os servers se encontram pelo DHT.
- Um server de outra rede que entra por um nó desta rede é desconectado e nunca aparece nas tabelas.
- Protocolo, parsing do `--kad` e filtro de endereços WAN/LAN.

Próximos passos:

## 7. Fase 4 implementada

| Item | Implementação | Diferença em relação ao desenho |
|---|---|---|
| AutoNAT | `autonat` v1 ligado junto com o kad (validadores com kad `off` não sondam nem respondem). Uma sonda bem-sucedida gera `ExternalAddrConfirmed`, e o kad `auto` passa a server; sem confirmação o nó continua client e não se anuncia. Primeira sonda após 15 s, novas tentativas a cada 90 s; `only_global_ips` desligado com `--p2p-allow-private-addrs` | o limite por peer subiu de 2 para 4: o dial-back precisa de uma conexão nova, e com 2 a sonda do segundo nó de um par era recusada (`EstablishedPerPeer`), levando-o a se achar atrás de NAT. O teste de AutoNAT pegou isso |
| Seeds DNS | transporte `dns` do libp2p (`SwarmBuilder::with_dns`): `--bootstrap-peer` aceita `/dns4/<host>/tcp/<porta>/p2p/<id>` e `/dnsaddr/<domínio>` (registros TXT `dnsaddr=`) | testado com `/dns4/localhost`; `/dnsaddr` depende de registros TXT reais e não é exercitado no CI |
| Religamento de bootstraps DNS | um bootstrap com `/p2p/<PeerId>` conta como conectado se esse peer tiver uma conexão de saída, já que a conexão informa o IP resolvido, não o nome | — |
| Métricas de recusa | `IncomingConnectionError`/`OutgoingConnectionError` com `Denied` viram `qtreexo_p2p_messages_total{protocol="p2p",kind="denied_limit"\|"denied_not_allowed"\|"denied_other"}` | — |
| Backoff de bootstrap de outra rede | bootstrap que responde com outro chain id fica 60 s sem ser rediscado, dobrando a cada nova recusa até 1 h, com aviso no log | — |
| `relay` + `dcutr` | implementados depois (§9), opt-in | — |

Testes: `autonat_moves_auto_mode_to_server_only_when_reachability_is_confirmed` (promoção com servidor AutoNAT e permanência como client sem ele), `dns_bootstrap_address_is_resolved_and_dialed`, `foreign_network_bootstrap_is_backed_off` (sem o backoff, o teste vê 5 rediscagens em 5 s em vez de 1) e as métricas de recusa no teste de allowlist/limite. `P2pHandle::kad_server_mode()` expõe o modo atual do kad para diagnóstico.

## 8. Pontuação de peers por tópico

O gossipsub roda com `validate_messages()`: nenhuma mensagem é repassada antes de o nó validá-la e reportar o veredito com `report_message_validation_result`.

| Veredito | Quando | Efeito |
|---|---|---|
| `Accept` | transação aceita na mempool, bloco aplicado, bloco compacto aguardando transações (quem já as tem consegue aplicá-lo), mensagens BFT com assinatura válida do comitê (ou que só decodificam, se o nó não tem `--genesis`) | repassada |
| `Ignore` | erro que depende do estado local: UTXO desconhecido, altura futura ou antiga, duplicata, mempool cheia, envelope `Sealed` que não abrimos | descartada, sem penalidade |
| `Reject` | culpa certa de quem enviou: zstd/postcard inválido, `Traced` aninhado, tipo de mensagem no tópico errado (ex.: transação em `bft/v1`), assinatura ML-DSA inválida, chave ou assinatura malformada, chain id errado, limites estruturais, raiz Merkle errada, voto de validador inválido ou duplicado, proposta/voto/evidência BFT com assinatura que não confere com o comitê ou proposta fora da rotação de proponentes | descartada e penaliza o peer que a repassou (P4) |

Parâmetros por tópico (iguais em `tx`, `blocks` e `bft`):
- **P4:** peso -10 sobre o quadrado do contador, com meia-vida de cerca de 1 min. Uma ou duas rejeições são toleradas (-10, -40); a terceira (-90) passa do limite de graylist (-80), e a partir daí o nó ignora as RPCs do peer até a pontuação se recuperar.
- **P1/P2:** pequeno crédito por tempo na malha e por primeiras entregas, limitado a cerca de +10 cada. Não dá para um peer acumular crédito suficiente para absorver rejeições.
- **P3/P3b** (déficit de entregas na malha): desligados. Com tráfego baixo (poucas transações, cerca de 1 bloco/s), qualquer limiar de taxa penalizaria peers honestos.

A graylist também vale para *explicit peers* (bootstraps, allowlist): um validador com versão incompatível que gere rejeições fica visível em `qtreexo_p2p_messages_total{kind="validation_reject"}`.

Métricas: `protocol="gossipsub", kind="validation_accept"|"validation_ignore"|"validation_reject"`. `P2pHandle::gossip_peer_score(peer)` expõe a pontuação atual para diagnóstico.

Teste: `rejected_gossip_is_not_forwarded_and_graylists_the_sender` (atacante → vítima → observador). Três transações publicadas no tópico BFT levam a pontuação do atacante abaixo de -80, o observador honesto não é penalizado e nada chega a ele. Trocando o `Reject` por `Accept`, o teste falha.

Mensagens BFT: com o comitê configurado (da gênese, `--genesis`, repassado em `P2pConfig::bft_committee`), propostas, votos e evidências de equivocação têm a assinatura ML-DSA verificada antes do repasse. A proposta também precisa vir do proponente da rotação para `(altura, rodada)`. Falsificações são descartadas antes de chegar ao motor BFT (que verifica de novo) e penalizam o remetente. Teste: `forged_bft_votes_are_dropped_and_graylist_the_sender`, em que um voto assinado por um membro é repassado e três votos assinados com uma chave de fora do comitê levam o atacante à graylist sem chegar ao observador. Sem o comitê configurado, o teste falha. Nós sem `--genesis` continuam repassando mensagens BFT que decodificam.

## 9. Circuit Relay v2 + DCUtR (hole punching)

Com o Kademlia, um nó atrás de NAT já disca nós públicos sem ajuda. O relay resolve outro caso: **dois nós atrás de NAT** (por exemplo, dois operadores domésticos que se conhecem pelo PeerId) se conectarem. O relay é o ponto de encontro e o DCUtR tenta transformar a conexão retransmitida numa conexão direta.

| Peça | Flag | Comportamento |
|---|---|---|
| Servidor de relay | `--p2p-relay-server` (`QTREEXO_P2P_RELAY_SERVER`), desligado por padrão | `relay::Behaviour` com os limites padrão do libp2p: até 128 reservas (4 por peer, 1 h), 16 circuitos (4 por peer), cada um limitado a **2 min e 128 KiB**, com limite de taxa por peer e por IP. Isso basta para coordenar o hole punch, mas não para carregar tráfego de blocos. **Só fica ativo com endereço externo confirmado** (`--p2p-external-addr` ou AutoNAT com `--kad`); o `main` avisa se não houver nenhum dos dois |
| Cliente de relay | `--p2p-relay <multiaddr>/p2p/<PeerId do relay>` (repetível) | o nó reserva `/p2p-circuit` em cada relay; se a reserva cair ou o relay estiver fora do ar, o listener é reaberto a cada `bootstrap_redial_secs` |
| Discagem | `--bootstrap-peer <relay>/p2p-circuit/p2p/<PeerId do nó>` | o PeerId final é o do nó de destino (não o do relay), que vira bootstrap fixo e *explicit peer* do gossipsub |
| DCUtR | sempre ligado | ao abrir uma conexão via relay, os dois lados trocam seus endereços observados e discam ao mesmo tempo; se der certo, passam a usar a conexão direta |

O transporte do cliente de relay e o DCUtR estão sempre presentes, mas sem `--p2p-relay` nenhum circuito é reservado: um nó só aceita circuitos de entrada através de um relay em que tenha reserva.

Limites conhecidos:
- **Sem descoberta:** o Kademlia não anuncia endereços `/p2p-circuit` (nós atrás de NAT ficam em modo client e não entram nas tabelas de roteamento). Quem quer alcançar um nó atrás de NAT precisa do endereço do relay e do PeerId do nó, configurados à mão.
- **NAT simétrico:** o hole punch pode falhar. Nesse caso a conexão segue pelo relay até o limite de 2 min ou 128 KiB, e o religamento do bootstrap abre um circuito novo, sujeito ao limite de taxa do relay (30 circuitos por hora por peer). Isso serve como contingência, não como caminho permanente.
- **Validadores com allowlist** só aceitam os PeerIds listados, então não usam relays fora dela.

Métricas (`qtreexo_p2p_messages_total`):
- servidor: `protocol="relay", kind="reservation_accepted"|"reservation_denied"|"reservation_timed_out"|"circuit_accepted"|"circuit_denied"|"circuit_closed"`;
- cliente: `reservation_accepted`, `circuit_established`, `listener_closed`;
- DCUtR: `protocol="dcutr", kind="success"|"failure"`.

Conexões via relay aparecem com `transport="relay"`.

Testes (`tests/relay_tests.rs`):
- `node_reachable_through_relay_circuit_is_hole_punched_to_direct`: A reserva um circuito no relay R, B disca `R/p2p-circuit/p2p/A`, R transporta o circuito e o DCUtR converte a conexão em direta. Com `relay_server: false` em R, o teste falha.
- `relay_reservation_is_denied_by_nodes_without_relay_server`: um nó alcançável mas sem `--p2p-relay-server` nunca concede reserva, e o listener do circuito é refeito a cada tick.

Em loopback, a conexão direta funciona sem atravessar NAT de verdade, então o teste prova o protocolo e a integração, não a travessia de NATs reais.
