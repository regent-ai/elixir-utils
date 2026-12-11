# Regent OAuth

Boruta 2.3.8 supplies authorization codes, PKCE, access tokens, refresh rotation
and revocation. This package adapts it for one site's MCP resource. Each site
keeps its existing Privy sign-in and account records. No second account store is
created. The site owns the schema, migration, routes, rate limits and supervision.

Implement `RegentOAuth`'s site callbacks: `config/0`, `repo/0`,
`current_subject/1` and `active_subject?/1`. The subject must come from the site's
verified Privy browser session, never a request field or caller-supplied header.
Configuration names one issuer origin, one exact resource URL, one scope and its
`permission`: a `{lead, detail}` row in plain words (lead at most 60 bytes,
detail at most 200), such as `{"Pairs", "an agent identity with your account"}`.
`additional_scopes` maps any further scope to its own row. The optional `never`
(at most 200 bytes) is what no connection there does, such as `"signs with your
wallets or moves money"`; set it only when it is true of every tool the site's
scopes reach. The Connect page shows one row for each scope the app asks for, in
its order, then a row led by "Never" when `never` is set, then Allow and Cancel,
and the host of the callback it returns to, never the full address. The issuer
and resource must be HTTPS in production. A loopback HTTP issuer is only for
local checks.

Call `RegentOAuth.configure(Site.OAuth)` before starting the site. The provider
starts nothing: its rows go through the site's repository and pool (`repo/0`),
whose `default_options/1` must put the site's schema on every query, as each
Regent site's repository does; `configure/1` refuses one that does not. The
provider's own reads and writes are never logged. Boruta's own (storing a code,
registering an app) log as the site's queries do, so keep production at the info
level. Every one of these queries, the provider's included, still reaches the
site repository's query telemetry with its parameters and rows (codes, token
hashes, a new app's secret), so a site's handlers on that event read its
measurements only, as the template's queue-time metric does. Never supervise
another Oban instance or any delivery loop here.
The site's migration calls `RegentOAuth.Migration.up()`. This additive
migration creates only `oauth_*` tables. A second site migration calls
`RegentOAuth.Migration.V2.up()`, which replaces every stored access and refresh
token with its SHA-256 hash; it cannot be undone, and an app connected before it
keeps working with the tokens it holds. A third calls
`RegentOAuth.Migration.V3.up()`, which only adds `oauth_client_documents` for
published identities; token exchange needs it. A fourth runs version 4:

```elixir
use Ecto.Migration
def up, do: RegentOAuth.Migration.V4.up()
```

It lifts the 255-character limit from the columns an accepted request can fill
past it: a code's `state` and callback, and an app's name, callbacks and keys
address. Allow needs it for a `state` longer than 255 characters, as OpenAI's
apps send. It changes no row and rewrites no table; each table is locked only
while its definition changes, and a machine already serving fails each query it
prepared before once per database connection, then prepares it again.

A fifth runs version 5, for workload grants (below):

```elixir
use Ecto.Migration
def up, do: RegentOAuth.Migration.V5.up()
```

It only adds: the `oauth_workload_issuers` table and a nullable `workload`
column on `oauth_tokens`. Every token check reads that column, so it runs in the
release step before a release with this version serves.

None of these migrations needs the site's address: each code and token gets the
configured issuer and resource written on it as it is issued
(`RegentOAuth.bind/1`), and a row whose values differ from the running site's
is refused. Never run Boruta's
historical rename/drop migrations over an existing site.

When a site starts offering a scope, a site migration calls
`RegentOAuth.Migration.ClientScopes.up/1` with the site's full list of scopes. It
gives every app the consent page serves the scopes it lacks and only inserts:
rows already there stay, and a scope taken out of the configuration stays on the
apps that have it. It runs in the release step, before the new release serves,
because Boruta keeps apps in memory. The consent page only reads the app, so an
app registered before a new scope is refused that scope until the migration has
run, and every token still needs the person's consent for each scope.

API routes call `RegentOAuth.Protocol.call/2` for resource metadata, server
metadata, registration, token exchange and revocation. Token, registration,
revocation and both authorize routes need the site's existing per-address rate
limiter: a signed-in person's consent may read a published identity's address. Browser routes call
`RegentOAuth.Consent.authorize/1`, `approve/1`, `connections/1` and
`revoke_connection/1`. They must run through the site's current-session and CSRF
pipeline. All credential-bearing routes disable request logging. Add `code`,
`code_verifier`, `access_token`, `refresh_token`, `client_secret`,
`client_assertion`, `assertion` and `id_token` to Phoenix's filtered parameter
names. Consent expires in ten minutes and is bound
to the account that saw it. App names are escaped and redirect URIs match exactly.

Every refusal names its reason (`RegentOAuth.Refusal`). A JSON refusal keeps its
status and `error` and adds a fixed `error_description` for the check that
refused; a refusal page or redirect is unchanged. Each refusal logs one warning
with the endpoint and the reason only, such as `oauth refused endpoint=token
reason=code_resource_missing`, never a value from the request. The token
address reads the grant type first (`grant_type`), then the resource, named
with its grant: `code_resource_missing` or `code_resource_other` for a code
exchange, `refresh_resource_other` for a refresh, which may leave the resource
out; consent keeps `resource`. A code or refresh token that
fails is answered `invalid_grant` with one description whatever the reason, and
only the warning names it: `missing_credential`, `unknown_credential`,
`other_client`, `revoked`, `expired`, `not_bound`, `inactive_subject`,
`refresh_used_within_grace`, `refresh_reuse_revoked` (the connection is
disconnected) or Boruta's own error name. A client that fails authentication is
answered `invalid_client` the same way, and only the warning names the check,
such as `assertion_audience` or `assertion_replayed`. Any refusal Boruta makes
is logged by its error name, which no reason of the provider's shares. A
failure no check expected answers 503 `temporarily_unavailable` and logs one
error with the endpoint, the exception's module and the top four code
locations, such as `oauth failed endpoint=approve exception=Elixir.MatchError
at=RegentOAuth.bind/1 (regent_oauth.ex:229), ...`, never its message or any
value.

Consent pages load the site's existing `/assets/js/app.css`, shared controls and
fonts. Set `brand: "patchbay"` for Patchbay; the template uses `brand: "platform"`.
The site's assigned light/dark theme is retained. No new script is loaded. The
browser pipeline must keep the normal shared style attribute policy for layout.

The provider never changes the site's browser policy: the consent page keeps the
site's own `form-action 'self'`. Allow and Cancel answer 200 with a short page
("Returning to the app.") whose `meta` refresh and Continue link take the
browser to the app's callback, never a 303: Chromium checks every host in a
redirect chain that follows a form POST against `form-action`, and an app's
callback may send the browser on to a host nobody knows in advance. Never
loosen the site's browser policy to make OAuth returns work. Approval still checks the exact callback, account,
scope, S256 challenge, nonce, CSRF and lifetime. A consumed or expired request
returns a readable HTTP 401 page; restart from the connecting app rather than
resubmitting the old form. Consent, the return page and redirects stay
no-store/no-referrer.

The flow supports S256 PKCE for every app and the `authorization_code` and
`refresh_token` grants. An app names itself in one of two ways. It may publish
its identity at an HTTPS address and use that address as its `client_id` (OAuth
Client ID Metadata Documents, draft -02; Claude's is
`https://claude.ai/oauth/mcp-oauth-client-metadata`), which server metadata
advertises with `client_id_metadata_document_supported: true`. Or it registers
itself (DCR) and uses the id it is given. A registered app is a public client
(`none`). A published identity is either a public client or signs its token and
revocation requests with its own key (`private_key_jwt`, below); server
metadata lists both methods for the token and revocation addresses, with the
signing algorithms RS256 and ES256.

A published identity is read only for a signed-in person's consent, never for a
signed-out visitor, with `RegentHttp.Public`: HTTPS on port 443 only, every DNS
answer must be a public address and the connection goes to the checked one, no
redirects, at most 5 KB, within five seconds. The document must name exactly
its own address as `client_id`, carry no secret and allow the code grant; only
its HTTPS callbacks on the address's own host are kept, and at least one must
remain. Its `token_endpoint_auth_method` is `none`, or `private_key_jwt` with a
`jwks_uri` on the address's own host, HTTPS on port 443 (as ChatGPT's
`https://chatgpt.com/oauth/<id>/client.json` names
`https://chatgpt.com/oauth/jwks.json`), and no `jwks` written into the document;
a `token_endpoint_auth_signing_alg` it names must be RS256 or ES256. Any other
method is refused. It is recorded as an ordinary client row carrying that
method and `jwks_uri`, so codes, tokens, refresh and Connected apps work as for
any app, and `oauth_client_documents` names the address it came from. Consent reads it again
once its cache lifetime has passed (its own `max-age`, kept between five
minutes and a day, an hour when it gives none), sending a `user-agent` that
names the site's issuer. An address that does not answer just now (no
connection, a timeout, a 429 or a 5xx) shows the person an "Unavailable" page
with a 503; any other answer that is not a valid document refuses the request.
A failed read is never stored, and `[:regent_oauth, :client_document, :read]`
reports `result: :ok | :refused | :unavailable`. The token and
revocation endpoints resolve an address only from that record and never read
it. An address never resolves to a registered client, and a recorded row's own
id is refused, so neither is taken for the other. No address is read inside a
database transaction. It does not accept password or
client-credentials grants, remote request objects, wildcard redirects, registered
apps that authenticate, or published identities that authenticate with a secret.

An app recorded with `private_key_jwt` sends
`client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`
and a `client_assertion` JWT with every token and revocation request; it may
leave out `client_id`, which the assertion's `sub` then gives
(`RegentOAuth.ClientAssertion`). A request without one, or with one that fails a
check, is answered `invalid_client` with a 401, and PKCE is still required. The
assertion is signed with RS256 or ES256 (never `none` or a shared-secret
algorithm) by the key its header's `kid` names in the app's `jwks_uri`; a set of
one key may be used without a `kid`. `iss` and `sub` are both the app's
`client_id`; `aud` is this server's issuer or its token address, as its only
value; `exp` is in the future and at most an hour away; `nbf` and `iat`, when
sent, are at most a minute ahead; and its `jti` is spent once, as an
`oauth_tokens` row of type `client_assertion` whose unique `value` (a hash of
the app and the `jti`) refuses a second use on every machine. A public client
that sends an assertion is refused too. The assertion is checked before the
token transaction and never reaches Boruta, whose own `private_key_jwt` path
(confidential clients only, a prefix match on `aud`, no `jti`, RSA only, its own
HTTP client) is not used. Keys are read by `RegentOAuth.ClientKeys` with
`RegentHttp.Public` (the same limits, at most 16 KB) only at the token and
revocation addresses, kept five minutes in Boruta's cache, and read again once
for an unknown `kid` (a rotated key), at most once a minute per address on each
machine. An address that does not answer just now makes the request a 503
`temporarily_unavailable`, and a failed read is remembered for a minute.
`[:regent_oauth, :client_keys, :read]` reports
`result: :ok | :refused | :unavailable`.

## Workload grants

An agent platform (Anthropic's Claude Platform, for one) can get a token for an
account's agents without a person's consent each time, with a Workload
Authorization Grant: the RFC 7523 JWT-bearer grant in the profile of
draft-carleton-workload-authz-grant-02. Boruta has no such grant, so the package
checks it (`RegentOAuth.WorkloadGrant`) and Boruta's token store makes and keeps
the token. Server metadata lists
`urn:ietf:params:oauth:grant-type:jwt-bearer` in `grant_types_supported` and
`authorization_grant_profiles_supported: ["urn:ietf:params:oauth:grant-profile:wag"]`.

A signed-in person first registers the platform's issuer for their own account,
on a site page behind the session and CSRF pipeline, with
`RegentOAuth.WorkloadIssuers`:

- `register(subject, issuer, name, scopes)` takes the HTTPS issuer address
  (port 443, no query or fragment, at most 255 bytes), a name of 1 to 100
  characters and a non-empty list of the site's scopes. It answers
  `{:ok, registration}` or `{:error, :subject | :issuer | :name | :scopes |
  :client_not_saved}`. Each registration gets its own Boruta client (tokens
  live five minutes, no grant of Boruta's) and a random `tenant`, which the
  person gives the platform as the `aud_tenant` its grants must carry.
- `list(subject)` answers the account's registrations, the most recent first.
- `remove(subject, id)` deletes the registration, its client and every token it
  issued, and answers `:ok` or `{:error, :not_found}`; its tokens stop
  verifying at once.

An account may register the same issuer more than once (one tenant each); a
grant matches only the registration whose `issuer` equals its `iss` and whose
`tenant` equals its `aud_tenant`. A grant without `aud_tenant` is refused.

The platform posts `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`,
`assertion`, `resource` (this site's) and optionally `scope` to the token
address, and nothing else: no `client_id` and no client authentication. The
checks, in order: the parameters, the assertion's size (at most 4 KB) and
header (an `alg` of RS256 or ES256, `typ` of `oauth-wag+jwt` as RFC 7515
compares it, no `crit`), then the registration from `iss` and `aud_tenant`
before any outbound read, then the resource, then the issuer's key, then the
signature and claims, then the scope, then issuance. The key is read with
`RegentHttp.Public` from `<issuer>/.well-known/openid-configuration`, whose
`issuer` must be identical and whose `jwks_uri` must be HTTPS on port 443
(`RegentOAuth.IssuerMetadata`, kept five minutes, a failed read a minute), then
through `RegentOAuth.ClientKeys` as for client assertions; no key location in
the assertion is ever used. The claims: `aud` is this server's issuer, alone or
as the only item of a list; `exp` in the future; `iat` at most a minute ahead
and `exp - iat` at most 300 seconds; `nbf`, when sent, not ahead; a `jti` of at
most 256 bytes, spent once as an `oauth_tokens` row of type `workload_grant`;
and a `sub` of at most 512 bytes. The scope is the requested one, else the
grant's `scope` claim, else the registration's scopes, and must sit within the
registration's scopes and within the claim when there is one.

The token is a five-minute access token and nothing else: no refresh token. Its
row's `sub` is the account that registered, `client_id` is the registration's
client and `workload` is the grant's `sub`. Issuance takes the connection's
lock and checks again that the registration exists and the account is active.

A refused grant is `invalid_grant`, and its `error_description` says who must
act: the site's administrator (`grant_unregistered`, no registration matches),
the account (`grant_inactive`) or the platform (every other check). An issuer
that does not answer just now is a 503 `temporarily_unavailable`; a refused
resource is `invalid_target`, a refused scope `invalid_scope` and an unexpected
parameter `invalid_request`. The warning names the check, such as
`oauth refused endpoint=token reason=grant_replayed`. `[:regent_oauth,
:issuer_metadata, :read]` reports `result: :ok | :refused | :unavailable`, and
`[:regent_oauth, :workload_grant, :token]` reports
`result: :issued | :refused | :unavailable`.

It makes no provider HTTP call during a database transaction. Token
exchange locks the actual credential row and commits before sending a response,
so duplicate code or refresh requests cannot race through cached authority.
A spent refresh token revokes that subject's app connection and requires new
consent. Code exchange, refresh and disconnect first take the connection's lock
(`RegentOAuth.lock_connection/2`, a transaction-scoped Postgres advisory lock on
the app and the person), so a concurrent refresh cannot escape revocation with
an unseen successor. A published identity's app is one client row for every
person, so the lock is per connection, never the client row, and a credential
that is not the app's takes no lock at all: an unknown code holds up no one. Protocol revocation verifies
the credential's client and revokes that account's connection, including rotated
successors; unknown or already-revoked credentials and a different client change
nothing. An old disconnected app cannot revoke a later fresh consent. Consent
and token calls pass only validated parameters to Boruta, never request objects
from another part of the HTTP request. The optional `ui_locales` display hint is
ignored before validation and never reaches Boruta or the saved consent; the
original query still counts toward the request size limit. Other unsupported
parameters and request objects remain rejected.

Access and refresh tokens are stored only as a lowercase hex SHA-256 hash
(`RegentOAuth.hash_token/1`); the plain tokens exist once, in the token answer the
app receives, so a reader of the database cannot use a stored row. They are read
from the database on every request, never from a cache, so a disconnect stops an
app at once. Authorization codes stay as Boruta keeps them: each lives a minute
and is spent once.

Resource servers call `RegentOAuth.verify/2` and map its verified subject to an
existing product principal. A bearer grants only the configured scope; it must
never be converted into a paired-agent or wallet actor. Keep anonymous reads
anonymous. The principal's `workload` is the grant's `sub` for a token from a
workload grant and `nil` for a person's connection; such a token is live only
while its registration exists. Subscription records retain only the token's database ID, client ID
and owner, not the bearer. Cap their lifetime at the access token's expiry and
call `RegentOAuth.live_token?/3` before each delivery. This rechecks stored scope,
issuer, audience, expiry, revocation, client policy and current account authority.
A refreshed subscription can bind a fresh access token while preserving its
cursor; an expired token cannot authorize delivery until it is refreshed.

`/oauth/connections` lists only the signed-in account's apps, the most recently
connected first, each with the day it connected (its oldest access token not yet
revoked, as `17 Nov 2026`) and its Disconnect button. Disconnect revokes
all of that account's access and refresh tokens for that client. It never grants
access by another account's client ID. A workload registration with a token not
yet revoked is listed too, by its name; Disconnect revokes its current tokens,
but only `WorkloadIssuers.remove/2` stops it issuing new ones. Native SIWA tools
keep their own boundary.

Feature flags default off. Building and local verification do not authorize
publishing, production migrations, live sign-in changes, money tests or Points.
Run `mix check` (compile and format). OAuth credentials and signing keys must never be printed or logged.
