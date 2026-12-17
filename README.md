# plugin-oauth

Plugin **OAuth** (`oauth-plugin`) do NexusMod para autenticação **OAuth 2.0 /
OpenID Connect** com **Keycloak**. Suporta **Authorization Code + PKCE
(`S256`)** no navegador (redirect loopback fixo) e, opcionalmente,
**Resource Owner Password Credentials (`grant_type=password`)** com usuário e
senha na própria aplicação, sem navegador. A sessão é criptografada em disco.

- Repositório: https://github.com/girotodenis/plugin-oauth
- Página do plugin (GitHub Pages): https://girotodenis.github.io/plugin-oauth/
- JAR publicado: `https://girotodenis.github.io/plugin-oauth/releases/oauth-plugin-<versao>.jar`
- Documentação adicional:
  - [`docs/protocolo-rpc.md`](docs/protocolo-rpc.md) — especificação do protocolo RPC;
  - [`docs/keycloak-setup.md`](docs/keycloak-setup.md) — configuração detalhada do Keycloak;
  - [`docs/consumo.md`](docs/consumo.md) — guia para plugins consumidores.

## Decisões de arquitetura

| Tema | Decisão |
| --- | --- |
| Fluxo | `loginMode=browser`: Authorization Code + PKCE (`S256`) no navegador; `loginMode=password`: `grant_type=password` (Direct Access Grants) sem navegador |
| Provedor | Keycloak (OIDC discovery a partir de `issuerUrl`) |
| Client | Público (sem `client_secret`) ou confidencial (com `client_secret` opcional) |
| Refresh token | Sessão SSO normal (respeita *SSO Session Idle/Max* do realm) |
| Redirect | Loopback fixo em `127.0.0.1`, porta configurável (padrão `8765`) |
| Sessão | Arquivo criptografado AES-256/GCM em `app.home/secrets/oauth-session.enc`, chave derivada do dispositivo |
| Comunicação entre plugins | RPC sobre `EventBus` com payloads `JsonObject` imutáveis (`com.dsg.nexusmod.json`), sem contratos Java de domínio compartilhados e sem dependência de classes do `plugin-oauth` |
| Capability | `oauth.session`, com provider `keycloak` |
| Plugin / settings | id `oauth-plugin`, namespace de configuração `oauth-plugin` |
| UI no cabeçalho | Ponto de extensão genérico `HeaderContributionProvider` do host |

No modo padrão (`loginMode=browser`), a senha nunca passa pela aplicação: o
usuário autentica apenas no navegador do Keycloak. No modo opcional
`loginMode=password`, a UI coleta usuário e senha e os envia diretamente ao
`token_endpoint` via `grant_type=password` (Direct Access Grants); essas
credenciais não são persistidas nem logadas. O `client_secret` é opcional e
só é enviado quando configurado (clients confidenciais). Em ambos os modos o
plugin tenta abrir o navegador via comando do sistema (`xdg-open`, `gio open`,
`open`, `rundll32`) com fallback para `java.awt.Desktop`.

## Fluxo de login e renovação

```mermaid
sequenceDiagram
    actor U as Usuário
    participant UI as HeaderAuthPanel
    participant M as OAuthSessionManager
    participant D as OidcDiscovery
    participant B as Navegador do sistema
    participant L as LoopbackReceiver (127.0.0.1:8765)
    participant K as Keycloak

    U->>UI: clica em Entrar
    UI->>M: login()
    M-->>UI: estado AUTHENTICATING (notificação)
    M->>D: GET {issuer}/.well-known/openid-configuration
    D-->>M: authorization_endpoint, token_endpoint, issuer
    M->>L: abre servidor em http://127.0.0.1:8765/callback
    M->>B: abre authorization_endpoint com client_id, redirect_uri,<br/>state, nonce, code_challenge (S256)
    B->>K: usuário autentica e consente
    K-->>B: redireciona para http://127.0.0.1:8765/callback?code=...&state=...
    B->>L: GET /callback
    L-->>M: code + state
    M->>K: POST token_endpoint (grant_type=authorization_code,<br/>code, code_verifier, client_id; sem client_secret)
    K-->>M: access_token, refresh_token, id_token, expires_in
    M->>M: valida state, nonce e claims do id_token (iss, aud, exp, nonce)
    M->>M: persiste sessão criptografada (se rememberSession=true)
    M-->>UI: estado AUTHENTICATED + usuário (notificação)
    Note over M: Agenda renovação proativa em expiresAt - refreshSkewSeconds.<br/>Renovações concorrentes são single-flight via grant_type=refresh_token.<br/>Se o Keycloak responder invalid_grant, a sessão é encerrada e o arquivo apagado.
```

Estados públicos da sessão: `UNAUTHENTICATED`, `AUTHENTICATING`,
`AUTHENTICATED`, `EXPIRED` e `ERROR`.

## Fluxo RPC sobre `EventBus`

```mermaid
sequenceDiagram
    participant C as Plugin consumidor
    participant R as PluginRpcClient
    participant E as EventBus (host)
    participant O as OAuthExtension (@Observer async)
    participant H as OAuthRpcHandler
    participant M as OAuthSessionManager

    C->>R: call("oauth.session", "accessToken", JsonObject.empty(), timeout)
    R->>E: publish(PluginRpcRequest)
    E-->>O: entrega síncrona na thread publicadora
    O->>H: handle(request) em thread assíncrona
    H->>M: accessToken()
    M-->>H: CompletableFuture<SessionSnapshot>
    H->>E: publish(PluginRpcResponse com payload JsonObject)
    E-->>R: PluginRpcResponse correlacionada (capability, action, correlationId)
    R-->>C: CompletableFuture<PluginRpcResponse>
    Note over E: EventBus entrega de forma síncrona na thread do publicador.<br/>Callbacks de RPC/notificação devem agendar SwingUtilities.invokeLater.
```

O protocolo público é documentado em detalhes em
[`docs/protocolo-rpc.md`](docs/protocolo-rpc.md). Resumo:

| Item | Valor |
| --- | --- |
| Capability | `oauth.session` |
| Provider id | `keycloak` |
| Actions | `state`, `accessToken`, `forceRefresh`, `login`, `loginPassword`, `logout` |
| Notificação one-way | topic `oauth.state.changed` (`PluginNotification`) |
| Disponibilidade | `PluginCapabilityChanged("oauth.session", "keycloak", true/false)` |
| Payload de token | `JsonObject` `{"providerId","tokenType","accessToken","expiresAt","scopes"}` (`expiresAt` em ISO-8601 UTC) |
| Payload de estado | `JsonObject` `{"providerId","state","user":{subject,displayName,email}\|null}` |
| Payload de erro | `success=false`, `errorCode` e `errorMessage` |

Os payloads são **`JsonObject` imutáveis** (`com.dsg.nexusmod.json`) carregados
nos envelopes `PluginRpcRequest`, `PluginRpcResponse` e `PluginNotification`.
Não há strings JSON nem parser textual no `EventBus`; os exemplos JSON deste
documento são apenas a forma equivalente dos campos.

## Requisitos

- **Java 25+**
- **Maven 3.9+**
- NexusMod com os prompts 01 e 02 aplicados: `nexusmod-api` `1.0.0` contendo
  `com.dsg.nexusmod.json.*`, `com.dsg.nexusmod.rpc.*` e
  `HeaderContributionProvider`.
- Módulos base do NexusMod instalados no repositório Maven local
  (`~/.m2`). Na primeira vez (ou após mudanças na base):

```bash
git clone https://github.com/girotodenis/NexusMod.git
cd NexusMod
mvn -B -pl nexusmod-presentation,nexusmod-infrastructure -am install -DskipTests
```

## Build e instalação

```bash
mvn clean package
# copiar target/plugin-oauth-1.0.0.jar para <NexusMod-app>/plugins/
```

Para executar os testes (headless):

```bash
mvn test
```

O JAR é gerado em `target/plugin-oauth-<versao>.jar`. A versão tem uma única
fonte de verdade: `<version>` no `pom.xml`, filtrada em
`src/main/resources/plugin.properties`.

## Configurar o Keycloak

Passo a passo resumido; o guia detalhado, com exemplo de JSON importável, está
em [`docs/keycloak-setup.md`](docs/keycloak-setup.md).

1. Crie (ou selecione) um **Realm** no Keycloak.
2. Em **Clients → Create client**:
   - **Client type**: `OpenID Connect`;
   - **Client ID**: por exemplo `nexusmod-desktop`;
   - **Capability config**:
     - **Client authentication**: **OFF** para client público (apenas login pelo navegador) ou **ON** para client confidencial (necessário para `grant_type=password`; copie o **Client secret** para `clientSecret` nas configurações do plugin);
     - **Standard flow**: **ON** (login pelo navegador);
     - **Direct access grants**: **ON** somente se for usar `loginMode=password` (ROPC); caso contrário **OFF**;
     - **Implicit flow**, **Service accounts** e demais fluxos: **OFF**.
   - **Login settings → Valid redirect URIs**:
     `http://127.0.0.1:8765/callback`
     (ajuste a porta se alterar `redirectPort` nas configurações do plugin;
     use exatamente `127.0.0.1`, não `localhost`);
   - **Advanced → PKCE Code Challenge Method**: `S256`.
3. **Client scopes**: mantenha `openid`, `profile` e `email` como *default*
   (o plugin solicita `openid profile email` por padrão). `offline_access` é
   opcional: habilite em **Optional client scopes** apenas se quiser refresh
   tokens offline; isso muda o limite de sessão do Keycloak (veja
   [`docs/keycloak-setup.md`](docs/keycloak-setup.md)).
4. **Realm settings → Sessions / Tokens**: ajuste *SSO Session Idle*,
   *SSO Session Max* e *Access Token Lifespan* conforme a política desejada. A
   sessão do plugin respeita esses limites; quando o refresh falha com
   `invalid_grant`, o plugin encerra a sessão local de forma limpa.
5. Crie um **usuário de teste** em **Users → Add user** (com e-mail, nome e
   sobrenome), defina a senha em **Credentials** e remova ações obrigatórias
   pendentes (por exemplo, *Update Password*/*Verify Email*) para permitir o
   login direto no navegador.
6. Configure no NexusMod, em **Configurações → OAuth (Keycloak)**:
   - **Issuer URL**: `https://<keycloak>/realms/<seu-realm>` (sem
     `/.well-known/openid-configuration`);
   - **Client ID**: o mesmo `Client ID` criado acima;
   - **Client Secret**: vazio para client público, ou o secret do client confidencial;
   - **Modo de login**: `browser` (navegador/PKCE) ou `password` (usuário e senha sem navegador);
   - **Scopes**: `openid profile email`;
   - **Scopes do login por senha**: opcional; vazio usa os scopes padrão do provedor (recomendado quando o client não aceita `openid profile email` via ROPC);
   - **Porta local do callback**: `8765` (ou a porta ajustada no Keycloak).

## Configurações do plugin

As configurações ficam em **Configurações → OAuth (Keycloak)** e são
persistidas no namespace `oauth-plugin` do `SettingsService`.

| Chave | Descrição | Padrão |
| --- | --- | --- |
| `issuerUrl` | URL base do realm OIDC, por exemplo `https://keycloak.exemplo.com/realms/meu-realm`. Deve usar `http` ou `https` com host; barras finais são normalizadas. Obrigatório. | vazio |
| `clientId` | Client ID do client no Keycloak. Obrigatório. | vazio |
| `clientSecret` | Client secret opcional para clients confidenciais. Fica mascarado em `toString()` e nunca é logado. | vazio |
| `loginMode` | `browser` (Authorization Code + PKCE no navegador) ou `password` (`grant_type=password` com usuário e senha, sem navegador). | `browser` |
| `scopes` | Scopes separados por espaço, enviados na autorização e na troca de token (modo `browser`). Obrigatório. | `openid profile email` |
| `passwordScopes` | Scopes opcionais do `grant_type=password`. Vazio envia o parâmetro `scope` sem valor (usa os scopes padrão do provedor). | vazio |
| `redirectPort` | Porta local do callback loopback em `127.0.0.1` (`http://127.0.0.1:<porta>/callback`). Intervalo válido: `1024`–`65535`. | `8765` |
| `refreshSkewSeconds` | Margem, em segundos, antes de `expiresAt` para renovar o token proativamente. Intervalo válido: `0`–`600`. | `30` |
| `rememberSession` | Se `true`, persiste a sessão criptografada entre execuções; se `false`, limpa o arquivo persistido. | `true` |
| `logoutInBrowser` | Preferência booleana para encerrar também a sessão do navegador no logout. Nesta versão o logout encerra a sessão local, apaga o arquivo e revoga o refresh token em background (best-effort); o redirecionamento automático para o `end_session_endpoint` do Keycloak não é executado. | `false` |

A configuração é lida a cada operação do plugin; alterações de issuer, client,
scopes ou porta valem para o próximo login/renovação. Com
`rememberSession=true`, a sessão é gravada/atualizada em
`app.home/secrets/oauth-session.enc`; com `rememberSession=false`, o arquivo é
limpo nas operações de persistência (login/renovação).

## Protocolo RPC

O contrato público completo (estrutura dos `JsonObject`, exemplos, erros e
versionamento) está em [`docs/protocolo-rpc.md`](docs/protocolo-rpc.md).

### Actions

| Action | Payload da requisição | Sucesso (`payload`) | Erros comuns |
| --- | --- | --- | --- |
| `state` | `JsonObject.empty()` ou `{"providerId":"keycloak"}` | Payload de estado | `invalid_request` (apenas `providerId` inválido) |
| `accessToken` | `JsonObject.empty()` | Payload de token | `not_authenticated`, `not_configured`, `invalid_grant`, `network_error` |
| `forceRefresh` | `JsonObject.empty()` | Payload de token renovado | `not_authenticated`, `not_configured`, `invalid_grant`, `network_error` |
| `login` | `JsonObject.empty()` | Payload de estado (`AUTHENTICATED`) | `not_configured`, `cancelled`, `network_error`, `invalid_request`, `internal_error` |
| `loginPassword` | `{"username":"...","password":"..."}` | Payload de estado (`AUTHENTICATED`) | `not_configured`, `invalid_grant`, `network_error`, `invalid_request`, `internal_error` |
| `logout` | `JsonObject.empty()` | Payload de estado (`UNAUTHENTICATED`) | `invalid_request` (apenas `providerId` inválido) |

- Se o payload contiver `providerId`, ele deve ser a string `keycloak`; valor
  divergente ou de tipo inválido resulta em `invalid_request`.
- O payload de token **não** inclui `refreshToken`:
  `{"providerId":"keycloak","tokenType":"Bearer","accessToken":"...","expiresAt":"2026-12-17T15:00:00Z","scopes":["openid","profile","email"]}`.
- O payload de estado tem `state` em maiúsculas (`UNAUTHENTICATED`,
  `AUTHENTICATING`, `AUTHENTICATED`, `EXPIRED`, `ERROR`) e `user` como objeto
  (`{"subject","displayName","email"}`) ou `null` JSON:
  `{"providerId":"keycloak","state":"AUTHENTICATED","user":{"subject":"...","displayName":"...","email":"..."}}`.
- `accessToken` retorna o token atual e, se estiver dentro da margem
  `refreshSkewSeconds` ou expirado, faz uma renovação single-flight antes de
  responder.
- `forceRefresh` força a renovação single-flight mesmo com token ainda válido.
- `login` pode levar **até 5 minutos** (tempo de espera pelo callback no
  navegador). O `timeout` de `PluginRpcClient.call` é apenas do cliente: use
  um timeout amplo (por exemplo `Duration.ofMinutes(6)`) ou trate
  `TimeoutException`. A requisição `timeoutMillis` do envelope não cancela o
  fluxo no plugin.
- `logout` encerra a sessão local, limpa a persistência e tenta revogar o
  refresh token em background; é idempotente e também cancela um `login` em
  andamento.

### Notificações e disponibilidade

- `PluginNotification` com topic **`oauth.state.changed`** e payload igual ao
  de `state`. É publicado quando o estado ou o usuário muda (início de login,
  autenticação, renovação, erro, expiração, logout).
- `PluginCapabilityChanged` com `capability="oauth.session"`,
  `providerId="keycloak"` e `available=true` no start do plugin e
  `available=false` no shutdown/descarte.

### Códigos de erro

| `errorCode` | Semântica |
| --- | --- |
| `not_configured` | Configuração ausente/inválida (`issuerUrl`, `clientId`, `scopes`, porta ou margem de renovação). |
| `not_authenticated` | Não há sessão ativa ou a sessão expirou sem refresh token utilizável. |
| `invalid_grant` | O refresh token foi rejeitado pelo provedor (expirado, revogado ou fora do limite de SSO); a sessão local é encerrada e o arquivo apagado. |
| `cancelled` | Login cancelado pelo usuário, tempo esgotado aguardando o callback (5 min), `logout` durante o login ou shutdown do plugin. |
| `network_error` | Falha de rede/HTTP na descoberta ou no endpoint de token, ou porta loopback em uso. |
| `invalid_request` | `providerId` inválido, configuração inválida no fluxo, callback sem `code`, `state` divergente ou erro de autorização do provedor. |
| `unsupported_action` | Action desconhecida para a capability `oauth.session`. |
| `internal_error` | Falha inesperada (inclui erros do Keycloak que não têm código público equivalente). |

Em falha, o `PluginRpcResponse` tem `success=false`, `payload` vazio,
`errorCode` obrigatório e `errorMessage` opcional (sem tokens). Consumidores
devem tratar códigos desconhecidos como falha genérica usando `errorMessage`.

### Usando `PluginRpcClient`

`PluginRpcClient` faz parte do `nexusmod-api` e correlaciona requisições e
respostas automaticamente. Não é necessário parser/escritor JSON textual no
consumidor: leia o `JsonObject` com `getString`, `getObject`, `getArray`, etc.
e mapeie para um DTO próprio (ou use `toJavaObject()`).

```java
PluginRpcClient client = new PluginRpcClient(services.events());

CompletableFuture<PluginRpcResponse> future = client.call(
        "oauth.session",
        "accessToken",
        JsonObject.empty(),
        Duration.ofSeconds(30));

future.whenComplete((response, error) -> SwingUtilities.invokeLater(() -> {
    if (error != null) {
        // TimeoutException, CancellationException ou falha de publicação
        statusLabel.setText("OAuth indisponível: " + error.getClass().getSimpleName());
        return;
    }
    if (!response.success()) {
        statusLabel.setText("OAuth falhou: " + response.errorCode());
        return;
    }
    String accessToken = response.payload().getString("accessToken").orElseThrow();
    String expiresAt = response.payload().getString("expiresAt").orElseThrow();
    statusLabel.setText("Token válido até " + expiresAt);
    // use accessToken em memória; nunca logue o token
}));
```

## Exemplo de plugin consumidor (Java/Swing)

O exemplo abaixo mostra o padrão completo: dependência apenas de
`nexusmod-api`, criação de `PluginRpcClient`, chamada RPC com `JsonObject`,
mapeamento para DTO próprio, assinatura de notificação, tratamento de
`PluginCapabilityChanged`, atualização na EDT e fallback quando o
`plugin-oauth` não está instalado. O plugin consumidor **não** declara
`oauth-plugin` em `plugin.dependencies` e **não** importa classes do
`plugin-oauth`.

```java
package com.exemplo.consumidor;

import java.awt.BorderLayout;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.TimeoutException;

import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;

import org.pf4j.Extension;

import com.dsg.nexusmod.di.Inject;
import com.dsg.nexusmod.json.JsonArray;
import com.dsg.nexusmod.json.JsonObject;
import com.dsg.nexusmod.json.JsonString;
import com.dsg.nexusmod.osgi.PluginServices;
import com.dsg.nexusmod.rpc.PluginCapabilityChanged;
import com.dsg.nexusmod.rpc.PluginRpcClient;
import com.dsg.nexusmod.rpc.PluginRpcResponse;
import com.dsg.nexusmod.ui.lifecycle.OnDispose;
import com.dsg.nexusmod.ui.lifecycle.OnInit;

@Extension
public class ExemploConsumidorOAuth {

    private static final String CAPABILITY = "oauth.session";
    private static final String PROVIDER = "keycloak";
    private static final String TOPIC_ESTADO = "oauth.state.changed";

    @Inject
    private PluginServices services;

    private final JLabel status = new JLabel("OAuth indisponível");
    private final JButton atualizar = new JButton("Consultar token");
    private PluginRpcClient client;
    private volatile boolean oauthDisponivel;

    @OnInit
    void iniciar() {
        client = new PluginRpcClient(services.events());

        client.onNotification(TOPIC_ESTADO, payload ->
                SwingUtilities.invokeLater(() -> aplicarEstado(payload)));

        client.onCapabilityChanged(CAPABILITY, event ->
                SwingUtilities.invokeLater(() -> aplicarDisponibilidade(event)));

        atualizar.addActionListener(event -> consultarToken());
        consultarState(); // também detecta se o plugin já está ativo
    }

    @OnDispose
    void encerrar() {
        if (client != null) {
            client.close(); // cancela assinaturas e chamadas pendentes
            client = null;
        }
    }

    private void aplicarDisponibilidade(PluginCapabilityChanged event) {
        oauthDisponivel = PROVIDER.equals(event.providerId()) && event.available();
        atualizar.setEnabled(oauthDisponivel);
        if (!oauthDisponivel) {
            status.setText("Plugin OAuth não instalado ou desativado");
        } else {
            consultarState();
        }
    }

    private void consultarState() {
        client.call(CAPABILITY, "state", JsonObject.empty(), Duration.ofSeconds(5))
                .whenComplete((response, error) -> SwingUtilities.invokeLater(() -> {
                    if (error != null || !response.success()) {
                        aplicarIndisponivel(error, response);
                        return;
                    }
                    oauthDisponivel = true;
                    atualizar.setEnabled(true);
                    aplicarEstado(response.payload());
                }));
    }

    private void consultarToken() {
        if (!oauthDisponivel || client == null) {
            status.setText("Plugin OAuth não instalado ou desativado");
            return;
        }
        client.call(CAPABILITY, "accessToken", JsonObject.empty(), Duration.ofSeconds(30))
                .whenComplete((response, error) -> SwingUtilities.invokeLater(() -> {
                    if (error != null) {
                        if (causa(error) instanceof TimeoutException) {
                            status.setText("Sem resposta do plugin OAuth");
                        } else {
                            status.setText("Falha ao consultar token");
                        }
                        return;
                    }
                    if (!response.success()) {
                        status.setText("OAuth: " + response.errorCode());
                        return;
                    }
                    TokenOAuth token = mapearToken(response.payload());
                    status.setText("Token " + token.tokenType() + " válido até "
                            + token.expiresAt() + " (" + token.scopes().size() + " scopes)");
                    // Use token.accessToken() somente em memória.
                }));
    }

    private void aplicarIndisponivel(Throwable error, PluginRpcResponse response) {
        Throwable cause = error == null ? null : causa(error);
        if (cause instanceof TimeoutException) {
            oauthDisponivel = false;
            atualizar.setEnabled(false);
            status.setText("Plugin OAuth não instalado ou sem resposta");
        } else if (response != null) {
            status.setText("OAuth: " + response.errorCode());
        } else {
            status.setText("Falha ao consultar OAuth");
        }
    }

    private void aplicarEstado(JsonObject payload) {
        String state = payload.getString("state").orElse("UNAUTHENTICATED");
        Usuario usuario = payload.getObject("user").map(ExemploConsumidorOAuth::mapearUsuario).orElse(null);
        if ("AUTHENTICATED".equals(state) && usuario != null) {
            status.setText("Conectado como " + usuario.displayName());
            atualizar.setEnabled(true);
        } else {
            status.setText("Estado OAuth: " + state);
        }
    }

    private static TokenOAuth mapearToken(JsonObject payload) {
        String providerId = payload.getString("providerId").orElse(PROVIDER);
        if (!PROVIDER.equals(providerId)) {
            throw new IllegalArgumentException("provider inesperado: " + providerId);
        }
        String tokenType = payload.getString("tokenType").orElse("Bearer");
        String accessToken = payload.getString("accessToken")
                .orElseThrow(() -> new IllegalArgumentException("payload sem accessToken"));
        Instant expiresAt = Instant.parse(payload.getString("expiresAt")
                .orElseThrow(() -> new IllegalArgumentException("payload sem expiresAt")));
        List<String> scopes = payload.getArray("scopes")
                .map(ExemploConsumidorOAuth::lerScopes)
                .orElse(List.of());
        return new TokenOAuth(providerId, tokenType, accessToken, expiresAt, scopes);
    }

    private static List<String> lerScopes(JsonArray array) {
        return array.values().stream()
                .filter(JsonString.class::isInstance)
                .map(value -> ((JsonString) value).value())
                .toList();
    }

    private static Usuario mapearUsuario(JsonObject user) {
        return new Usuario(
                user.getString("subject").orElse(""),
                user.getString("displayName").orElse(""),
                user.getString("email").orElse(null));
    }

    private static Throwable causa(Throwable error) {
        Throwable current = error;
        while (current != null && current.getCause() != null
                && (current instanceof java.util.concurrent.CompletionException
                        || current instanceof java.util.concurrent.ExecutionException)) {
            current = current.getCause();
        }
        return current == null ? error : current;
    }

    public JPanel painel() {
        JPanel painel = new JPanel(new BorderLayout(8, 0));
        painel.add(status, BorderLayout.CENTER);
        painel.add(atualizar, BorderLayout.EAST);
        return painel;
    }

    public record TokenOAuth(String providerId, String tokenType, String accessToken,
            Instant expiresAt, List<String> scopes) {
    }

    public record Usuario(String subject, String displayName, String email) {
    }
}
```

> O exemplo usa `client.call(...)` e atualiza componentes Swing apenas dentro
> de `SwingUtilities.invokeLater`. Para um exemplo passo a passo, incluindo
> ciclo de vida e erros, veja [`docs/consumo.md`](docs/consumo.md).

### Fallback quando o plugin não está instalado

- Não declare `oauth-plugin` em `plugin.dependencies` do plugin consumidor.
  Assim o plugin carrega normalmente mesmo sem o provedor OAuth.
- Assine `PluginCapabilityChanged` para `oauth.session` e desabilite a função
  quando `available=false`.
- Faça uma chamada de sondagem (`state`) com timeout curto no início; se o
  futuro terminar com `TimeoutException`, trate como “plugin OAuth não
  instalado” e ofereça uma mensagem/ação alternativa.
- Se o `plugin-oauth` for carregado depois do consumidor, o evento
  `PluginCapabilityChanged(..., true)` reativa a função.
- Trate `response.success() == false` (por exemplo `not_authenticated`,
  `not_configured`) sem quebrar a tela; nunca faça `join()`/`get()` na EDT.

## Segurança e limites

- A chave da sessão persistida é derivada do dispositivo (ID da máquina,
  usuário do sistema e caminho absoluto de `app.home`) via
  `PBKDF2WithHmacSHA256` e usada com **AES-256/GCM**. O arquivo fica em
  `app.home/secrets/oauth-session.enc` com permissões restritas (`0600`) e
  escrita atômica.
- Essa proteção evita leitura casual e cópia do arquivo para outra máquina,
  mas **não** protege contra malware, processo comprometido ou acesso local à
  máquina do usuário autenticado.
- Tokens, códigos, senhas e `client_secret` não são gravados em log. Mensagens
  de erro exibidas na UI são sanitizadas para remover padrões de token.
- O payload com `accessToken` trafega pelo `EventBus` **em memória**; o plugin
  não persiste tokens em texto claro e consumidores não devem logar nem
  persistir o token recebido.
- No modo `browser`, o client pode ser público e usa PKCE `S256`. No modo
  `password` (ROPC/Direct Access Grants), as credenciais são enviadas apenas ao
  `token_endpoint` via HTTPS, não são persistidas nem logadas; prefira o modo
  `browser` quando possível. O logout revoga o refresh token em background
  quando o provedor oferece `revocation_endpoint` (best-effort).
- A sessão usa o refresh token normal da sessão SSO do Keycloak e respeita
  *SSO Session Idle/Max* do realm. `offline_access` não é solicitado por
  padrão.
- O `EventBus` entrega eventos de forma síncrona na thread do publicador;
  observers de RPC do host são assíncronos (`@Observer(async = true)`), mas os
  callbacks do consumidor devem agendar trabalho na EDT.

## Solução de problemas

| Sintoma | Causa provável | Solução |
| --- | --- | --- |
| `network_error` com “porta em uso” | Outra instância do NexusMod ou processo ocupando `127.0.0.1:8765`. | Feche o processo que usa a porta ou altere `redirectPort` nas configurações e atualize **Valid redirect URIs** no Keycloak. |
| Página do Keycloak com `invalid_redirect_uri` / “Invalid parameter: redirect_uri” | URI de callback divergente (host, porta, caminho ou barra). | Cadastre exatamente `http://127.0.0.1:<porta>/callback` em **Valid redirect URIs**; use `127.0.0.1`, não `localhost`. |
| Login conclui no navegador, mas o plugin aguarda até 5 min | Callback não chegou ao loopback ou porte/firewall bloqueou. | Verifique a porta local, se há outro processo usando-a e se o navegador está na mesma máquina; confira o `redirect_uri` registrado. |
| Próximo login entra direto com outro usuário / reaproveita cookie do Keycloak | Sessão SSO do navegador ainda ativa. | Faça logout no navegador ou limpe os cookies do Keycloak. A chave `logoutInBrowser` está disponível nas configurações (padrão `false`), mas nesta versão o redirecionamento automático ao `end_session_endpoint` não é executado; para encerrar a sessão de navegador, use o logout do próprio Keycloak. |
| `invalid_grant` | Refresh token expirado, revogado ou *SSO Session Idle/Max* excedido; sessão apagada. | Entre novamente. Ajuste os tempos de sessão do realm ou avalie `offline_access` (com as implicações de segurança/limite de sessão). |
| Aplicativo não abre o navegador | `Desktop` indisponível ou sem handler HTTP no sistema. | O plugin tenta `xdg-open`/`gio open`/`open`/`rundll32` antes do `Desktop`. Se ainda falhar, mude `loginMode` para `password` e use usuário e senha na aplicação. |
| `invalid_scope` no login por senha | O client não aceita os scopes enviados via Direct Access Grants. | Limpe `passwordScopes` (vazio usa os padrões do provedor) ou configure scopes válidos para o client. |
| `unauthorized_client` ou `Client not allowed for direct access grants` | **Direct access grants** desligado no client ou client público sem essa opção. | No Keycloak, habilite **Direct access grants** no client e, se ele for confidencial, preencha `clientSecret`. |
| `not_configured` | `issuerUrl`/`clientId` vazios ou configuração inválida. | Preencha **Configurações → OAuth (Keycloak)**; `issuerUrl` deve ser a URL base do realm (sem `/.well-known/...`). |
| `invalid_request` | `providerId` inválido, `state` divergente ou erro de autorização retornado pelo Keycloak. | Envie `JsonObject.empty()` no payload e confira scopes/redirect no Keycloak. |
| `timeout` em `login` | O fluxo aguarda interação no navegador (até 5 min) ou o consumidor usou timeout curto. | Use timeout amplo em `PluginRpcClient.call` (ex.: `Duration.ofMinutes(6)`) ou trate `TimeoutException` sem bloquear a EDT. Um timeout de cliente não cancela o fluxo no plugin; `logout` cancela o login em andamento. |
| Discovery falha com issuer divergente | `issuerUrl` diferente do campo `issuer` retornado pelo `.well-known/openid-configuration`. | Use a URL exata do realm, incluindo o contexto correto (ex.: `/realms/meu-realm`). |
| Cabeçalho não mostra Entrar/Sair | Plugin não instalado/ativado ou `HeaderContributionProvider` ausente no host. | Verifique se `plugin-oauth-1.0.0.jar` está em `<NexusMod-app>/plugins/` e se o NexusMod tem os prompts 01/02 aplicados. |

## Publicação (GitHub Pages)

O site do plugin (`site/index.html`, `site/plugin.xml`, `site/SHA256SUMS.txt` e
`site/releases/oauth-plugin-<versao>.jar`) é gerado pelo workflow
`.github/workflows/publicar-pages.yml` a partir de tags `v*`.

Pré-requisito no repositório: **Settings → Pages → Build and deployment →
Source: GitHub Actions**.

```bash
git tag -a v1.0.0 -m "Versão inicial: Authorization Code + PKCE (S256) com Keycloak, refresh single-flight, sessão criptografada, RPC JSON sobre EventBus e painel no cabeçalho."
git push origin main v1.0.0
```

O workflow instala o `nexusmod-api` 1.0.0 da base NexusMod, compila o JAR,
valida `plugin.version` contra a tag e gera/publica o site com
`scripts/gerar-site.py`. Para gerar o site localmente:

```bash
mvn -DskipTests package
python3 scripts/gerar-site.py --jar target/plugin-oauth-1.0.0.jar \
  --properties target/classes/plugin.properties --output site
```

## Estrutura do projeto

```text
plugin-oauth/
├── .github/workflows/publicar-pages.yml
├── pom.xml
├── README.md
├── docs/
│   ├── protocolo-rpc.md
│   ├── keycloak-setup.md
│   └── consumo.md
├── scripts/
│   └── gerar-site.py
├── site/
│   ├── plugin.xml
│   └── index.html
└── src/
    ├── main/java/com/dsg/nexusmod/oauth/...
    └── test/java/com/dsg/nexusmod/oauth/...
```
