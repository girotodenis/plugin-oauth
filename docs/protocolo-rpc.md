# Protocolo RPC do `plugin-oauth`

Especificação do contrato público exposto pelo `plugin-oauth` sobre o
`EventBus` do NexusMod. Plugins consumidores dependem apenas do `nexusmod-api`
(`com.dsg.nexusmod.rpc.*` e `com.dsg.nexusmod.json.*`), nunca de classes
internas deste plugin.

## 1. Envelopes e modelo de dados

O transporte usa os envelopes genéricos do `nexusmod-api`:

| Envelope | Campos |
| --- | --- |
| `PluginRpcRequest` | `capability`, `action`, `correlationId`, `payload` (`JsonObject`), `timeoutMillis` |
| `PluginRpcResponse` | `capability`, `action`, `correlationId`, `success`, `payload` (`JsonObject`), `errorCode`, `errorMessage` |
| `PluginNotification` | `topic`, `payload` (`JsonObject`) |
| `PluginCapabilityChanged` | `capability`, `providerId`, `available` |

Regras:

- `payload` é sempre um **`JsonObject` imutável**
  (`com.dsg.nexusmod.json.JsonObject`), construído com `JsonObject.builder()` e
  lido com `getString`, `getObject`, `getArray`, `getBoolean`, `getNumber`,
  `contains`, `keys` ou `toJavaObject()`.
- **Não há strings JSON** nem parser/escritor textual no `EventBus`. Os
  exemplos em JSON deste documento representam apenas os campos equivalentes do
  `JsonObject`; não faça `JSON.parse`/`stringify` no consumidor.
- `correlationId` é gerado e correlacionado por `PluginRpcClient`; a resposta
  ecoa `capability`, `action` e `correlationId`.
- O `EventBus` entrega eventos de forma **síncrona na thread do publicador**.
  O plugin observa `PluginRpcRequest` com `@Observer(async = true)` e não
  bloqueia a thread chamadora; callbacks do consumidor podem rodar fora da EDT.
- Em falha, `PluginRpcResponse` tem `success=false`, `payload` vazio,
  `errorCode` preenchido e `errorMessage` opcional.

### Capability e provider

| Item | Valor |
| --- | --- |
| Capability | `oauth.session` |
| Provider id | `keycloak` |
| Notification topic | `oauth.state.changed` |

## 2. Requisição (`PluginRpcRequest.payload`)

O payload das requisições é opcional. Na prática, envie
`JsonObject.empty()` (ou `null`, que o `PluginRpcClient` normaliza para vazio).
Também é aceito:

```json
{ "providerId": "keycloak" }
```

Validação do `providerId`:

- Ausente ou payload vazio: aceito.
- Presente e igual a `"keycloak"`: aceito.
- Presente com outro valor ou tipo que não seja string: falha
  `invalid_request`.

## 3. Payloads de resposta

### 3.1 Payload de estado (`state`, `login`, `logout` e notificação)

```json
{
  "providerId": "keycloak",
  "state": "AUTHENTICATED",
  "user": {
    "subject": "a1b2c3d4-...",
    "displayName": "Maria Silva",
    "email": "maria@exemplo.com"
  }
}
```

- `providerId`: sempre `"keycloak"`.
- `state`: `UNAUTHENTICATED`, `AUTHENTICATING`, `AUTHENTICATED`, `EXPIRED` ou
  `ERROR`.
- `user`: `JsonObject` com `subject` (`sub` do `id_token`), `displayName`
  (`name`, `preferred_username`, `email` ou `subject`, nessa ordem) e `email`
  (pode ser `null` JSON), ou `null` JSON quando não há usuário autenticado.

### 3.2 Payload de token (`accessToken`, `forceRefresh`)

```json
{
  "providerId": "keycloak",
  "tokenType": "Bearer",
  "accessToken": "eyJhbGciOi...",
  "expiresAt": "2026-12-17T15:00:00Z",
  "scopes": ["openid", "profile", "email"]
}
```

- `tokenType`: tipo retornado pelo endpoint de token (padrão `Bearer`).
- `accessToken`: token de acesso atual. **Não** é incluído `refreshToken`.
- `expiresAt`: instante de expiração em **ISO-8601 UTC** (`Instant` /
  `DateTimeFormatter.ISO_INSTANT`).
- `scopes`: array de strings com os scopes retornados pelo provedor (ou os
  configurados, se o provedor não retornar `scope`).

## 4. Actions

### `state`

Retorna o estado atual da sessão sem iniciar rede.

- Requisição: `JsonObject.empty()`.
- Sucesso: payload de estado.
- Erros: apenas `invalid_request` (payload com `providerId` inválido).
- Resposta imediata no handler (respeitando a assinatura assíncrona do
  observer).

Exemplo de resposta de sucesso (forma equivalente):

```json
{
  "capability": "oauth.session",
  "action": "state",
  "success": true,
  "payload": {
    "providerId": "keycloak",
    "state": "UNAUTHENTICATED",
    "user": null
  }
}
```

### `accessToken`

Retorna um access token válido. Se o token atual estiver expirado ou dentro da
margem `refreshSkewSeconds`, realiza uma renovação **single-flight** antes de
responder (chamadas concorrentes compartilham a mesma renovação).

- Requisição: `JsonObject.empty()`.
- Sucesso: payload de token.
- Erros comuns: `not_authenticated` (sem sessão ou sem refresh token válido),
  `not_configured`, `invalid_grant`, `network_error`, `internal_error`.
- Se a renovação encontrar `invalid_grant`/`invalid_token`/
  `unauthorized_client`, a sessão é encerrada (`EXPIRED`), o arquivo persistido
  é apagado e a resposta usa `invalid_grant`.

Exemplo de sucesso:

```json
{
  "success": true,
  "payload": {
    "providerId": "keycloak",
    "tokenType": "Bearer",
    "accessToken": "eyJhbGciOi...",
    "expiresAt": "2026-12-17T15:00:00Z",
    "scopes": ["openid", "profile", "email"]
  }
}
```

Exemplo de erro:

```json
{
  "success": false,
  "payload": {},
  "errorCode": "not_authenticated",
  "errorMessage": "Nenhuma sessão OAuth ativa"
}
```

### `forceRefresh`

Força uma renovação single-flight mesmo que o access token ainda esteja dentro
da validade.

- Requisição: `JsonObject.empty()`.
- Sucesso: payload de token renovado.
- Erros comuns: `not_authenticated`, `not_configured`, `invalid_grant`,
  `network_error`, `internal_error`.
- Requer refresh token; sem ele responde `not_authenticated`.

### `login`

Inicia o fluxo Authorization Code + PKCE (`S256`) no navegador do sistema, com
callback loopback em `http://127.0.0.1:<redirectPort>/callback`.

- Requisição: `JsonObject.empty()`.
- Comportamento:
  1. valida a configuração (`not_configured` se inválida);
  2. publica notificação `oauth.state.changed` com `state=AUTHENTICATING`;
  3. faz a descoberta OIDC, abre o loopback e o navegador;
  4. aguarda o callback por até **5 minutos**;
  5. valida `state`, `nonce` e claims do `id_token`;
  6. persiste a sessão criptografada quando `rememberSession=true`;
  7. publica notificação `AUTHENTICATED` e responde.
- Sucesso: payload de estado com `state=AUTHENTICATED` e `user`.
- Erros comuns: `not_configured`, `cancelled` (cancelamento, timeout de 5 min
  ou `logout` concorrente), `network_error`, `invalid_request`,
  `internal_error`.
- Se já existir sessão autenticada e fresca, retorna o estado atual sem abrir o
  navegador. Chamadas concorrentes de `login` compartilham o mesmo fluxo.
- **Timeout:** a chamada RPC pode levar minutos. O `timeout` passado a
  `PluginRpcClient.call` é apenas do lado cliente; o campo `timeoutMillis` do
  envelope não cancela o fluxo. Use timeout amplo (ex.: 6 minutos) ou trate
  `TimeoutException`. Para cancelar um login em andamento, chame `logout`.

Exemplo de sucesso:

```json
{
  "success": true,
  "payload": {
    "providerId": "keycloak",
    "state": "AUTHENTICATED",
    "user": {
      "subject": "a1b2c3d4-...",
      "displayName": "Maria Silva",
      "email": "maria@exemplo.com"
    }
  }
}
```

### `loginPassword`

Inicia o login sem navegador usando `grant_type=password` (Resource Owner
Password Credentials / Direct Access Grants no Keycloak).

- Requisição:
  ```json
  { "username": "usuario.teste", "password": "senha" }
  ```
- Validação: `username` e `password` são obrigatórios e devem ser strings;
  ausência ou tipo inválido resulta em `invalid_request`.
- Comportamento:
  1. valida a configuração (`not_configured` se inválida);
  2. publica notificação `AUTHENTICATING`;
  3. faz a descoberta OIDC e envia `grant_type=password` ao `token_endpoint`
     com `client_id`, `client_secret` (quando configurado), `username`,
     `password` e `scope` apenas se `passwordScopes` estiver preenchido;
  4. valida o `id_token` quando retornado; caso contrário consulta o
     `userinfo_endpoint` (ou usa o username como identidade de exibição);
  5. persiste a sessão criptografada quando `rememberSession=true` e agenda a
     renovação proativa com o refresh token recebido.
- Sucesso: payload de estado com `state=AUTHENTICATED` e `user`.
- Erros comuns: `invalid_request` (credenciais ausentes), `not_configured`,
  `invalid_grant` (usuário/senha inválidos ou Direct Access Grants
  desabilitado), `network_error`, `internal_error`.
- As credenciais não são persistidas nem logadas; consumidores também não
  devem registrar o payload da requisição.

### `logout`

Encerra a sessão local de forma idempotente, cancela `login`/refresh em
andamento, limpa a persistência e tenta revogar o refresh token em background
quando o provedor expõe `revocation_endpoint` (best-effort, sem bloquear a
resposta). Não redireciona o navegador para `end_session_endpoint`.

- Requisição: `JsonObject.empty()`.
- Sucesso: payload de estado com `state=UNAUTHENTICATED` e `user=null`.
- Erros: apenas `invalid_request` (payload com `providerId` inválido).

## 5. Notificação `oauth.state.changed`

Publicada como `PluginNotification`:

- `topic`: `oauth.state.changed`
- `payload`: mesmo formato do payload de estado (`providerId`, `state`, `user`).

É emitida quando o estado público ou o usuário muda, inclusive durante o
próprio login (`AUTHENTICATING` → `AUTHENTICATED`/`ERROR`), renovação, expiração
(`EXPIRED`) e logout (`UNAUTHENTICATED`).

Assinatura com `PluginRpcClient`:

```java
client.onNotification("oauth.state.changed", payload -> {
    // payload é JsonObject; a thread é a do publicador do EventBus
    SwingUtilities.invokeLater(() -> atualizarUi(payload));
});
```

A notificação não carrega `errorMessage`; detalhes de falha ficam na resposta
RPC quando a operação foi iniciada por uma chamada.

## 6. Disponibilidade (`PluginCapabilityChanged`)

| Momento | Evento |
| --- | --- |
| Start do runtime do plugin | `PluginCapabilityChanged("oauth.session", "keycloak", true)` |
| Shutdown/descarte do plugin | `PluginCapabilityChanged("oauth.session", "keycloak", false)` |

Assinatura:

```java
client.onCapabilityChanged("oauth.session", event -> {
    boolean disponivel = "keycloak".equals(event.providerId()) && event.available();
    SwingUtilities.invokeLater(() -> mostrarFuncao(disponivel));
});
```

Como o evento pode ter sido publicado antes de o consumidor assinar, faça
também uma chamada `state` de sondagem com timeout curto ao iniciar.

## 7. Códigos de erro

| Código | Quando ocorre | Efeito na sessão |
| --- | --- | --- |
| `not_configured` | `issuerUrl`, `clientId` ou `scopes` ausentes/inválidos; porta fora de `1024`–`65535`; margem fora de `0`–`600`. | Nenhum; estado pode ir para `ERROR` em `login`/`forceRefresh`. |
| `not_authenticated` | Não há sessão ativa ou não há refresh token para renovar. | Nenhum. |
| `invalid_grant` | Refresh token rejeitado pelo provedor ou erro terminal equivalente (`invalid_token`, `unauthorized_client`). | Sessão encerrada (`EXPIRED`), arquivo persistido apagado. |
| `cancelled` | Cancelamento pelo usuário, timeout de 5 min aguardando callback, `logout`/shutdown durante login, futuro cancelado. | Cancelamento do futuro volta a `UNAUTHENTICATED`; timeout do callback ou erro `cancelled` reportado pelo provedor pode deixar `ERROR`. |
| `network_error` | Falha de rede/HTTP na descoberta ou endpoint de token; porta loopback em uso; falha ao abrir callback. | Possível estado `ERROR`/`EXPIRED`; retry com backoff para falhas transitórias de renovação. |
| `invalid_request` | `providerId` diverge/não é string; configuração inválida no fluxo; callback sem `code`; `state` divergente; erro de autorização do provedor. | Depende da operação; login tende a `ERROR`. |
| `unsupported_action` | Action desconhecida para `oauth.session`. | Nenhum. |
| `internal_error` | Erro inesperado, falha ao abrir o navegador ou erro do provedor sem código público equivalente. | Nenhum ou `ERROR` no login. |

`errorMessage` é uma mensagem legível opcional. Mensagens da UI do plugin são
sanitizadas contra tokens; consumidores não devem registrar `errorMessage`
como se fosse dado sensível nem exibir tokens.

## 8. Timeout, cancelamento e threading

- `PluginRpcClient.call(capability, action, payload, timeout)` conclui o futuro
  com `TimeoutException` se a resposta não chegar dentro do timeout. Isso não
  cancela a operação no plugin.
- `PluginRpcClient.close()` cancela assinaturas e futuros pendentes
  (`CancellationException`).
- O `EventBus` entrega de forma síncrona na thread publicadora. Não bloqueie a
  EDT nem listeners de eventos; use `whenComplete`/`handle` e
  `SwingUtilities.invokeLater` para Swing.
- O timeout recomendado para `login` é amplo (por exemplo 6 minutos); para
  `state`, `accessToken`, `forceRefresh` e `logout`, timeouts curtos/medianos
  (5–30 segundos) são suficientes, considerando a renovação de rede.

## 9. Segurança do contrato

- O payload de token não contém `refreshToken` nem `idToken`.
- O `accessToken` trafega apenas em memória pelo `EventBus`; consumidores não
  devem persistir nem logar o valor.
- Requisições de consumidores não podem fornecer tokens ou parâmetros de
  configuração; toda a configuração vem do `SettingsService` do host. A única
  exceção é `loginPassword`, que aceita `username`/`password` transientes
  apenas para o `grant_type=password`; eles não são persistidos nem logados.
- O plugin nunca registra tokens, códigos de autorização, `code_verifier`,
  senhas, `client_secret` ou conteúdo decifrado da sessão em log.

## 10. Versionamento e compatibilidade

- A capability `oauth.session`, o provider `keycloak`, as actions e os nomes de
  campos documentados aqui formam o contrato estável da versão `1.x`.
- Evoluções devem ser **aditivas**: novos campos opcionais em payloads, novas
  actions ou novos códigos de erro. Campos existentes não devem ser removidos
  nem ter semântica/tipo alterados dentro de `1.x`.
- Consumidores devem:
  - ignorar chaves desconhecidas em `JsonObject`;
  - tratar `errorCode` desconhecido como falha genérica, exibindo
    `errorMessage` quando presente;
  - validar `success` antes de ler o payload de sucesso;
  - não depender da ordem das chaves;
  - aceitar `providerId` explícito e comparar com `keycloak`;
  - não assumir que `user` é não nulo.
- Os envelopes `PluginRpcRequest`/`PluginRpcResponse`/`PluginNotification`/
  `PluginCapabilityChanged` pertencem ao `nexusmod-api` e mantêm a
  compatibilidade definida pelo host.

## 11. Exemplos de `PluginRpcResponse` (forma JSON equivalente)

Erro de action desconhecida:

```json
{
  "capability": "oauth.session",
  "action": "desconhecida",
  "success": false,
  "payload": {},
  "errorCode": "unsupported_action",
  "errorMessage": "Ação não suportada: desconhecida"
}
```

Erro de `providerId`:

```json
{
  "capability": "oauth.session",
  "action": "state",
  "success": false,
  "payload": {},
  "errorCode": "invalid_request",
  "errorMessage": "providerId não suportado: outro"
}
```

Notificação de início de login (`PluginNotification`):

```json
{
  "topic": "oauth.state.changed",
  "payload": {
    "providerId": "keycloak",
    "state": "AUTHENTICATING",
    "user": null
  }
}
```
