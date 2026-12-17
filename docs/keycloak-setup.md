# Configuração do Keycloak para o `plugin-oauth`

Guia passo a passo para preparar um realm e um client público do Keycloak que
funcionem com o `plugin-oauth` usando **Authorization Code + PKCE (`S256`)** e
redirect loopback em `http://127.0.0.1:8765/callback`.

O plugin usa OIDC discovery a partir de `issuerUrl`:
`GET {issuerUrl}/.well-known/openid-configuration`. Portanto **não** informe a
URL do `.well-known` nas configurações; informe a URL base do realm, por
exemplo `https://keycloak.exemplo.com/realms/nexusmod`.

## 1. Pré-requisitos

- Instância do Keycloak acessível pela máquina que executa o NexusMod (o
  navegador do sistema e a aplicação precisam alcançar o Keycloak).
- Acesso administrativo ao console do Keycloak.
- Para testes locais com HTTP em `localhost`, mantenha o Keycloak em HTTP ou
  confie no certificado; em produção use HTTPS para o issuer e para os
  endpoints OIDC.

## 2. Criar o realm

1. No console administrativo, abra o seletor de realms e clique em
   **Create realm**.
2. Informe um nome, por exemplo `nexusmod`, e salve.
3. Anote a URL do issuer: `https://<keycloak>/realms/nexusmod` (ou a URL HTTP
   usada no ambiente local).

## 3. Criar o client público

Em **Clients → Create client**:

### 3.1 General settings

| Campo | Valor |
| --- | --- |
| Client type | `OpenID Connect` |
| Client ID | `nexusmod-desktop` (ou outro identificador do seu app) |
| Name | `NexusMod Desktop` (opcional) |
| Description | `Aplicativo desktop NexusMod` (opcional) |
| Always display in UI | Opcional; útil para ver a sessão em *Sessions* |

Clique em **Next**.

### 3.2 Capability config

| Opção | Valor |
| --- | --- |
| Client authentication | **OFF** (client público, sem `client_secret`) |
| Authorization | **OFF** (o plugin não usa UMA) |
| Standard flow | **ON** (Authorization Code) |
| Direct access grants | **OFF** (ROPC desabilitado) |
| Implicit flow | **OFF** |
| Service accounts roles | **OFF** |
| OAuth 2.0 Device Authorization Grant | **OFF** |

Clique em **Next**.

### 3.3 Login settings

| Campo | Valor |
| --- | --- |
| Root URL | Vazio (não é necessário) |
| Home URL | Vazio |
| Valid redirect URIs | `http://127.0.0.1:8765/callback` |
| Valid post logout redirect URIs | Vazio (o plugin não redireciona ao `end_session_endpoint`) |
| Web origins | Vazio (o callback é um redirect de navegador, não uma chamada XHR) |

A URI de callback é montada pelo plugin como
`http://127.0.0.1:<redirectPort>/callback`. Se alterar a porta em
**Configurações → OAuth (Keycloak)**, cadastre a nova URI aqui. Use
exatamente `127.0.0.1`; não use `localhost`, pois o servidor loopback escuta
apenas no endereço IPv4 `127.0.0.1`.

Clique em **Save**.

### 3.4 Advanced: PKCE

Na aba **Advanced** (ou **Settings → Advanced settings**, conforme a versão do
Keycloak):

- **Proof Key for Code Exchange Code Challenge Method**: `S256`.

O plugin sempre gera `code_verifier` e `code_challenge` com `S256`; o
Keycloak precisa aceitar esse método. Não selecione `plain`.

### 3.5 Login por senha (`grant_type=password`, opcional)

Para permitir login sem navegador (`loginMode=password`), o client precisa
estar configurado para **Direct Access Grants**:

- **Client authentication**: **ON** se o client for confidencial (recomendado
  quando o realm exige secret) e copie o **Client secret** para a chave
  `clientSecret` do plugin;
- **Direct access grants**: **ON**;
- **Standard flow**: pode continuar **ON** para permitir alternar entre os dois
  modos pelo `loginMode`.

Se o client não aceitar `openid profile email` via Direct Access Grants,
mantenha `passwordScopes` vazio nas configurações do plugin: o parâmetro
`scope` não é enviado e o Keycloak aplica os scopes padrão do client. Quando o
`token_endpoint` não devolve `id_token` nesse modo, o plugin consulta o
`userinfo_endpoint` do discovery para obter `sub`, nome e e-mail.

## 4. Scopes

### 4.1 Scopes padrão

Na aba **Client scopes** do client:

- `openid` é obrigatório e sempre solicitado pelo plugin.
- `profile` e `email` devem estar em **Default client scopes**. Eles fornecem
  `name`, `preferred_username` e `email` usados como `displayName`/`email` do
  usuário no payload de estado.
- O plugin solicita por padrão `openid profile email` (configurável em
  `scopes`).

### 4.2 `offline_access` (opcional)

Por padrão o plugin **não** solicita `offline_access`. O refresh token usado
é o da sessão SSO normal do Keycloak e, portanto, está sujeito a
**Realm settings → Sessions → SSO Session Idle / SSO Session Max**.

Se precisar de renovação por longos períodos sem interação:

1. Em **Client scopes → Add client scope**, adicione/associe `offline_access`
   como **Optional** no client.
2. Nas configurações do plugin, inclua `offline_access` em `scopes`, por
   exemplo `openid profile email offline_access`.
3. Entenda as implicações: com `offline_access` o Keycloak emite um refresh
   token offline, que pode permanecer válido mesmo após o limite de sessão SSO
   (sujeito a *Offline Session Idle/Max*), ampliando o risco em caso de
   vazamento do arquivo de sessão. Avalie a política de segurança antes de
   habilitar.

Para a maioria dos casos, mantenha apenas `openid profile email` e ajuste os
limites de sessão do realm conforme a necessidade.

## 5. Sessões e tempos de token

Em **Realm settings → Sessions** e **Tokens**:

- **SSO Session Idle**: tempo máximo de inatividade da sessão. Se expirar, o
  refresh token deixa de ser aceito e o plugin recebe `invalid_grant`.
- **SSO Session Max**: tempo máximo absoluto da sessão SSO.
- **Access Token Lifespan**: validade do access token (padrão do Keycloak é
  curto, tipicamente 5 minutos). O plugin renova proativamente
  `refreshSkewSeconds` antes de `expiresAt` (padrão `30` segundos).
- **Refresh Token Max Reuse / Revoke Refresh Token**: com rotação de refresh
  token, o plugin usa o refresh token mais recente retornado pelo endpoint de
  token. Não reduza excessivamente os limites nem revogue sessões sem
  necessidade.

Quando o refresh falha com `invalid_grant` (por exemplo, sessão expirada,
revogada por um administrador ou refresh token já usado), o plugin encerra a
sessão local, apaga `app.home/secrets/oauth-session.enc` e muda o estado para
`EXPIRED`; o usuário precisa entrar novamente.

## 6. Usuário de teste

1. Em **Users → Add user**, informe:
   - **Username**: `usuario.teste` (ou outro);
   - **Email**: `usuario.teste@exemplo.com`;
   - **First name** e **Last name**: usados para compor a claim `name`
     (`displayName`);
   - **Email verified**: ligado.
2. Clique em **Create**.
3. Na aba **Credentials → Set password**, defina uma senha e desligue
   **Temporary**.
4. Na aba **Details → Required user actions**, remova ações pendentes como
   *Update Password* ou *Verify Email* para permitir o login direto no
   navegador.

## 7. Configurar o plugin no NexusMod

Abra **Configurações → OAuth (Keycloak)** e preencha:

| Campo | Exemplo |
| --- | --- |
| Issuer URL | `https://keycloak.exemplo.com/realms/nexusmod` |
| Client ID | `nexusmod-desktop` |
| Client Secret | vazio para client público; secret para client confidencial |
| Modo de login | `browser` ou `password` |
| Scopes | `openid profile email` |
| Scopes do login por senha | vazio (padrão do provedor) ou scopes específicos |
| Porta local do callback (loopback) | `8765` |
| Margem para renovar o token (segundos) | `30` |
| Lembrar sessão entre execuções | ligado |
| Encerrar também a sessão do navegador no logout | opcional (veja observação abaixo) |

Observação sobre **Encerrar também a sessão do navegador no logout**
(`logoutInBrowser`): a chave é persistida nas configurações, mas nesta versão o
logout do plugin encerra a sessão local, apaga a persistência e revoga o
refresh token em background; o redirecionamento automático para o
`end_session_endpoint` do Keycloak não é executado. Para encerrar a sessão do
navegador, faça logout no próprio Keycloak ou limpe os cookies do realm.

## 8. Testar o fluxo

1. Instale `plugin-oauth-1.0.1.jar` em `<NexusMod-app>/plugins/` e inicie o
   NexusMod.
2. O cabeçalho deve exibir o botão **Entrar**.
3. Com `loginMode=browser`, clique em **Entrar**, aguarde a abertura do
   navegador (`xdg-open`/`gio open`/`open`/`rundll32` com fallback para
   `java.awt.Desktop`), autentique-se com o usuário de teste e autorize. Com
   `loginMode=password`, clique em **Entrar**, informe usuário e senha no
   diálogo e aguarde a autenticação direta no `token_endpoint`.
4. No modo navegador, o navegador deve exibir “Autenticação concluída. Você
   pode fechar esta janela.”; em ambos os modos o cabeçalho deve mostrar o
   nome do usuário e o botão **Sair**.
5. Feche e reabra o NexusMod com `rememberSession=true` e verifique a
   restauração da sessão a partir do arquivo criptografado.
6. Clique em **Sair** e confirme que o cabeçalho volta a **Entrar** e que o
   arquivo de sessão foi removido.

## 9. Exemplo de JSON de realm/client importável

O trecho abaixo é um exemplo mínimo para criar o realm e o client via
**Manage realms → Create realm → Browse → Import** (ou ajustando um realm
existente). Ajuste `realm`, `clientId` e `redirectUris` para o seu ambiente.
Usuários e senhas devem ser criados pela interface (ou por sua automação de
provisionamento), evitando senhas em texto claro em arquivos versionados.

```json
{
  "realm": "nexusmod",
  "enabled": true,
  "displayName": "NexusMod",
  "clients": [
    {
      "clientId": "nexusmod-desktop",
      "name": "NexusMod Desktop",
      "enabled": true,
      "protocol": "openid-connect",
      "publicClient": true,
      "standardFlowEnabled": true,
      "implicitFlowEnabled": false,
      "directAccessGrantsEnabled": false,
      "_comment": "Para loginMode=password use publicClient=false + secret ou habilite directAccessGrantsEnabled=true conforme a política do realm.",
      "serviceAccountsEnabled": false,
      "authorizationServicesEnabled": false,
      "redirectUris": [
        "http://127.0.0.1:8765/callback"
      ],
      "webOrigins": [],
      "attributes": {
        "pkce.code.challenge.method": "S256",
        "post.logout.redirect.uris": ""
      },
      "defaultClientScopes": [
        "web-origins",
        "acr",
        "profile",
        "roles",
        "email"
      ],
      "optionalClientScopes": [
        "address",
        "phone",
        "offline_access",
        "microprofile-jwt"
      ]
    }
  ]
}
```

Observações:

- `publicClient: true` equivale a **Client authentication OFF**.
- `standardFlowEnabled: true` e `directAccessGrantsEnabled: false` habilitam
  Authorization Code e desabilitam ROPC.
- `pkce.code.challenge.method: "S256"` configura o método PKCE.
- `offline_access` aparece como scope opcional; ele só é efetivamente usado se
  for incluído em `scopes` nas configurações do plugin e associado ao client.
- Dependendo da versão do Keycloak, alguns scopes padrão podem ter nomes
  diferentes; confirme em **Client scopes** após a importação.

## 10. Problemas comuns nesta etapa

| Problema | Causa | Ação |
| --- | --- | --- |
| “Invalid parameter: redirect_uri” | URI não cadastrada exatamente como o plugin envia. | Cadastre `http://127.0.0.1:<porta>/callback` em **Valid redirect URIs**; confira porta e o uso de `127.0.0.1`. |
| “Client not enabled” / “Invalid client” | Client ID divergente ou desabilitado. | Confira `clientId` nas configurações e o estado do client. |
| `invalid_request` após o login no navegador | `state` divergente, callback sem `code` ou erro de autorização do provedor (ex.: `access_denied`). | Verifique logs do Keycloak, se o usuário não cancelou a autorização e se a URI de callback está correta. |
| `invalid_grant` ao renovar | Sessão SSO expirada/revogada ou refresh token reutilizado. | Entre novamente; ajuste *SSO Session Idle/Max* ou avalie `offline_access`. |
| Usuário sem `displayName`/`email` | Scopes `profile`/`email` ausentes ou dados do usuário incompletos. | Garanta `profile` e `email` como scopes padrão e preencha nome/sobrenome/e-mail do usuário. |
| Login reaproveita usuário anterior | Cookie de sessão SSO do navegador ainda ativo. | Faça logout no navegador/Keycloak ou limpe os cookies do realm; a flag `logoutInBrowser` não executa redirecionamento automático nesta versão. |
