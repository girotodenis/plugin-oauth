# Guia de consumo do `plugin-oauth` por outros plugins

Este guia mostra como um plugin do NexusMod consome a capability
`oauth.session` exposta pelo `plugin-oauth` via RPC sobre o `EventBus`.

Premissas:

- O plugin consumidor depende apenas de `com.dsg.nexusmod:nexusmod-api`
  (`1.0.0` ou compatível).
- O plugin consumidor **não** depende de `plugin-oauth` no `pom.xml`, **não**
  importa classes `com.dsg.nexusmod.oauth.*` e **não** declara
  `oauth-plugin` em `plugin.dependencies`.
- O consumidor lê e monta `JsonObject` (`com.dsg.nexusmod.json`) com getters e
  builders; não há parsing/escrita textual de JSON no RPC.
- A configuração do OAuth fica centralizada no `plugin-oauth` e na seção
  **Configurações → OAuth (Keycloak)**; o consumidor não conhece tokens nem
  segredos.

## 1. Dependência

No `pom.xml` do plugin consumidor:

```xml
<dependency>
  <groupId>com.dsg.nexusmod</groupId>
  <artifactId>nexusmod-api</artifactId>
  <version>1.0.0</version>
  <scope>provided</scope>
</dependency>
```

O `scope` deve seguir o padrão do seu plugin (em geral `provided`, pois o host
fornece a API). Não é necessário nenhum artefato extra do `plugin-oauth`.

## 2. Ciclo de vida do cliente RPC

1. Em `@OnInit`, crie `PluginRpcClient client = new PluginRpcClient(services.events());`.
2. Assine notificações e mudanças de capability.
3. Faça uma chamada `state` de sondagem para detectar o plugin já ativo.
4. Em `@OnDispose`, chame `client.close()` para cancelar assinaturas e futuros
   pendentes.

`PluginRpcClient` é thread-safe e não faz I/O nem parsing. O `EventBus` entrega
eventos de forma **síncrona na thread do publicador**; portanto callbacks de
`onNotification`, `onCapabilityChanged` e `whenComplete` podem rodar fora da
EDT. Toda manipulação de Swing deve ocorrer dentro de
`SwingUtilities.invokeLater`.

## 3. Exemplo completo

```java
package com.exemplo.consumidor;

import java.awt.BorderLayout;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;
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
    private final JButton consultar = new JButton("Consultar token");

    private PluginRpcClient client;
    private volatile boolean disponivel;

    @OnInit
    void iniciar() {
        client = new PluginRpcClient(services.events());

        client.onNotification(TOPIC_ESTADO, payload ->
                SwingUtilities.invokeLater(() -> aplicarEstado(payload)));

        client.onCapabilityChanged(CAPABILITY, event ->
                SwingUtilities.invokeLater(() -> aplicarDisponibilidade(event)));

        consultar.addActionListener(event -> solicitarToken());
        sondarPlugin();
    }

    @OnDispose
    void encerrar() {
        if (client != null) {
            client.close();
            client = null;
        }
    }

    private void sondarPlugin() {
        PluginRpcClient current = client;
        if (current == null) {
            return;
        }
        current.call(CAPABILITY, "state", JsonObject.empty(), Duration.ofSeconds(5))
                .whenComplete((response, error) -> SwingUtilities.invokeLater(() -> {
                    if (error != null) {
                        Throwable cause = causa(error);
                        if (cause instanceof TimeoutException) {
                            marcarIndisponivel("Plugin OAuth não instalado ou sem resposta");
                        } else {
                            marcarIndisponivel("Falha ao consultar OAuth");
                        }
                        return;
                    }
                    if (!response.success()) {
                        status.setText("OAuth: " + response.errorCode());
                        return;
                    }
                    disponivel = true;
                    consultar.setEnabled(true);
                    aplicarEstado(response.payload());
                }));
    }

    private void solicitarToken() {
        PluginRpcClient current = client;
        if (!disponivel || current == null) {
            return;
        }
        current.call(CAPABILITY, "accessToken", JsonObject.empty(), Duration.ofSeconds(30))
                .whenComplete((response, error) -> SwingUtilities.invokeLater(() -> {
                    if (error != null) {
                        Throwable cause = causa(error);
                        if (cause instanceof TimeoutException) {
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
                            + token.expiresAt());
                    // Usar token.accessToken() apenas em memória; nunca logar.
                }));
    }

    private void aplicarDisponibilidade(PluginCapabilityChanged event) {
        boolean ativo = PROVIDER.equals(event.providerId()) && event.available();
        disponivel = ativo;
        consultar.setEnabled(ativo);
        if (!ativo) {
            status.setText("Plugin OAuth não instalado ou desativado");
            return;
        }
        sondarPlugin();
    }

    private void marcarIndisponivel(String mensagem) {
        disponivel = false;
        consultar.setEnabled(false);
        status.setText(mensagem);
    }

    private void aplicarEstado(JsonObject payload) {
        String state = payload.getString("state").orElse("UNAUTHENTICATED");
        Usuario usuario = payload.getObject("user")
                .map(ExemploConsumidorOAuth::mapearUsuario)
                .orElse(null);
        if ("AUTHENTICATED".equals(state) && usuario != null) {
            status.setText("Conectado como " + usuario.displayName());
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
                && (current instanceof CompletionException
                        || current instanceof ExecutionException)) {
            current = current.getCause();
        }
        return current == null ? error : current;
    }

    public JPanel painel() {
        JPanel painel = new JPanel(new BorderLayout(8, 0));
        painel.add(status, BorderLayout.CENTER);
        painel.add(consultar, BorderLayout.EAST);
        return painel;
    }

    public record TokenOAuth(String providerId, String tokenType, String accessToken,
            Instant expiresAt, List<String> scopes) {
    }

    public record Usuario(String subject, String displayName, String email) {
    }
}
```

### Mapeamento alternativo com `toJavaObject()`

Os getters tipados (`getString`, `getObject`, `getArray`, ...) evitam casts.
Se preferir, `JsonObject.toJavaObject()` devolve mapas e listas imutáveis:

```java
@SuppressWarnings("unchecked")
Map<String, Object> map = (Map<String, Object>) response.payload().toJavaObject();
String accessToken = (String) map.get("accessToken");
String expiresAt = (String) map.get("expiresAt");
List<Object> scopes = (List<Object>) map.getOrDefault("scopes", List.of());
```

O resultado continua sendo dados em memória, sem parser/escritor textual de
JSON.

## 4. Tratamento de respostas e erros

Sempre verifique `response.success()` antes de acessar `payload()`:

```java
if (!response.success()) {
    // response.errorCode() é obrigatório; response.errorMessage() é opcional
    mostrarErro(response.errorCode(), response.errorMessage());
    return;
}
JsonObject payload = response.payload();
```

Códigos documentados:

| `errorCode` | O que fazer no consumidor |
| --- | --- |
| `not_configured` | Informar que o OAuth precisa ser configurado em **Configurações → OAuth (Keycloak)**. |
| `not_authenticated` | Oferecer/orientar login pelo painel do cabeçalho do host. |
| `invalid_grant` | A sessão expirou/foi revogada; orientar novo login. |
| `cancelled` | Tratar como cancelamento do usuário/timeout do fluxo (sem alarme). |
| `network_error` | Mostrar falha temporária e permitir tentar novamente. |
| `invalid_request` | Bug no payload (`providerId`) ou configuração/callback inválido; mostrar `errorMessage`. |
| `unsupported_action` | Ação não suportada pela versão instalada do provedor; degradar. |
| `internal_error` | Falha inesperada; mostrar mensagem genérica e registrar apenas o código. |

Códigos desconhecidos devem ser tratados como falha genérica usando
`errorMessage` (sem exibi-lo como dado confiável nem logar tokens).

## 5. Threading e EDT

- **Nunca** chame `.get()` ou `.join()` no `CompletableFuture` dentro da EDT.
- Use `whenComplete`/`handle` e agende toda atualização Swing com
  `SwingUtilities.invokeLater`.
- Listeners de `onNotification` e `onCapabilityChanged` executam na thread de
  quem publicou o evento no `EventBus` (frequentemente uma thread de sessão do
  plugin OAuth). Não bloqueie esses callbacks.
- `PluginRpcClient.call` lança `IllegalArgumentException`/`IllegalStateException`
  imediatamente se os argumentos forem inválidos ou o cliente já estiver
  fechado; trate no ponto da chamada quando relevante.
- Não compartilhe componentes Swing entre threads do plugin e a EDT sem
  `invokeLater`.

## 6. Timeouts

- `state`: timeout curto, por exemplo 2–5 s; usado também para sondar se o
  plugin está instalado.
- `accessToken` / `forceRefresh`: 15–30 s (pode incluir uma renovação de rede).
- `logout`: 10–30 s.
- `login`: a interação no navegador pode levar até 5 minutos. Use timeout
  amplo (ex.: `Duration.ofMinutes(6)`) ou trate `TimeoutException`. O timeout
  do cliente **não** cancela o fluxo no plugin; para cancelar, chame `logout`.

Em `whenComplete`, `TimeoutException` chega como causa (possivelmente embrulhada
em `CompletionException` se houver estágios encadeados); desembrulhe como no
exemplo.

## 7. Notificações de estado

Assine `oauth.state.changed` para refletir login, logout, expiração e
renovação sem polling:

```java
client.onNotification("oauth.state.changed", payload -> {
    String state = payload.getString("state").orElse("UNAUTHENTICATED");
    JsonObject user = payload.getObject("user").orElse(null);
    SwingUtilities.invokeLater(() -> atualizarTela(state, user));
});
```

O payload é o mesmo de `state`. Estados possíveis: `UNAUTHENTICATED`,
`AUTHENTICATING`, `AUTHENTICATED`, `EXPIRED`, `ERROR`.

## 8. Fallback quando o plugin não está instalado

O consumidor deve funcionar normalmente sem o `plugin-oauth`:

1. Não adicione `oauth-plugin` em `plugin.dependencies` do descritor.
2. Ao iniciar, faça uma chamada `state` com timeout curto; `TimeoutException`
   indica ausência de provedor (ou plugin desativado).
3. Assine `PluginCapabilityChanged` para `oauth.session`:
   - `available=true` → habilite a função e consulte `state`;
   - `available=false` → desabilite a função e mostre uma mensagem de fallback.
4. Desabilite botões que dependem de token enquanto indisponível e não
   deixe exceções não tratadas quebrarem a tela.

Exemplo de disponibilidade já no exemplo completo (`aplicarDisponibilidade` e
`sondarPlugin`). Se o plugin for carregado depois do consumidor, o evento
`PluginCapabilityChanged(..., true)` publicado no start reativa o consumidor.

## 9. Segurança no consumo

- Não logue `accessToken`, `idToken`, `refreshToken`, códigos de autorização
  nem `errorMessage` sem sanitização.
- Não persista tokens recebidos via RPC em arquivo, preferências ou banco;
  use o token apenas em memória durante a chamada/operação.
- Não tente obter refresh token: o payload de `accessToken`/`forceRefresh` não
  o expõe.
- Não duplique configurações de Keycloak no plugin consumidor; use o RPC e a
  seção de configurações do `plugin-oauth`.
- Feche o `PluginRpcClient` no descarte do plugin para não deixar assinaturas
  ativas no `EventBus`.

## 10. Checklist rápido

- [ ] Dependência apenas de `nexusmod-api`.
- [ ] `PluginRpcClient` criado em `@OnInit` e fechado em `@OnDispose`.
- [ ] `state`/`accessToken` lidos com getters de `JsonObject` e mapeados para
      DTO próprio.
- [ ] `success` verificado antes do payload.
- [ ] `JsonObject.empty()` no payload das requisições.
- [ ] `SwingUtilities.invokeLater` em todo callback que toca a UI.
- [ ] `onNotification("oauth.state.changed", ...)` e
      `onCapabilityChanged("oauth.session", ...)` assinados.
- [ ] Timeout amplo em `login` ou tratamento de `TimeoutException`.
- [ ] Fallback funcional sem o `plugin-oauth` instalado.
- [ ] Nenhum token em log, arquivo ou preferência.
