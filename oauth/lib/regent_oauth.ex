defmodule RegentOAuth do
  @moduledoc """
  Boruta authorization-code/PKCE integration for one site's MCP resource.

  The site supplies a verified Privy subject, its existing account checks, its
  schema and the permitted scopes. Boruta owns codes, tokens, PKCE and refresh.
  An account may also trust a workload issuer (`RegentOAuth.WorkloadIssuers`),
  whose agents get five-minute tokens for it with a Workload Authorization
  Grant (`RegentOAuth.WorkloadGrant`).
  A provider instance issues for exactly one fixed resource: authorize and token
  requests must name it, and the resource server refuses any other audience.
  Opaque tokens are issuer-bound to this provider's own database schema.

  Its rows live in the site's own schema and go through the site's repository
  and pool (`repo/0`): the repository puts that schema on every query, as each
  Regent site's does in `default_options/1`, and `configure/1` refuses one that
  does not. The provider starts no repository, and its own reads and writes are
  never logged (`log: false`): they carry authorization codes and token hashes.
  """

  import Ecto.Query
  alias Boruta.Ecto.{Client, Token}

  @callback config() :: keyword()
  @callback repo() :: module()
  @callback current_subject(Plug.Conn.t()) :: String.t() | nil
  @callback active_subject?(String.t()) :: boolean()

  def site, do: Application.fetch_env!(:regent_oauth, :site)
  def repo, do: site().repo()
  def config, do: site().config()
  def enabled?, do: Keyword.get(config(), :enabled?, false)
  def resource, do: Keyword.fetch!(config(), :resource)
  def issuer, do: Keyword.fetch!(config(), :issuer)
  def scope, do: Keyword.fetch!(config(), :scope)
  def scopes, do: [scope() | Map.keys(Keyword.get(config(), :additional_scopes, %{}))]

  def valid_scopes?(value) when is_binary(value) do
    requested = String.split(value)

    requested != [] and length(requested) == length(Enum.uniq(requested)) and
      Enum.all?(requested, &(&1 in scopes()))
  end

  def valid_scopes?(_), do: false

  @doc """
  The consent page's row, `{lead, detail}` in the site's words, for each scope
  in the space-separated `value`, in its order.
  """
  def permission_rows(value) do
    rows =
      Map.put(
        Keyword.get(config(), :additional_scopes, %{}),
        scope(),
        Keyword.fetch!(config(), :permission)
      )

    value |> String.split() |> Enum.map(&Map.fetch!(rows, &1))
  end

  @doc "Configure before the site's supervision tree starts; never starts a server or migrates."
  def configure(site) do
    config = site.config()

    if Keyword.get(config, :enabled?, false) do
      issuer = URI.parse(Keyword.fetch!(config, :issuer))
      resource = URI.parse(Keyword.fetch!(config, :resource))
      local? = issuer.scheme == "http" and issuer.host in ["localhost", "127.0.0.1"]
      valid = issuer.scheme == "https" or local?

      if not (valid and is_binary(issuer.host) and issuer.path in [nil, ""] and
                is_nil(issuer.query) and is_nil(issuer.fragment) and is_nil(issuer.userinfo) and
                is_binary(resource.host) and is_nil(resource.query) and is_nil(resource.fragment) and
                is_nil(resource.userinfo) and
                (resource.scheme == "https" or
                   (local? and resource.scheme == "http" and
                      resource.host in ["localhost", "127.0.0.1"])) and
                Regex.match?(~r/\A[a-z][a-z0-9_.:-]{0,127}\z/, Keyword.fetch!(config, :scope))) do
        raise ArgumentError,
              "OAuth requires a fixed HTTPS issuer, resource and scope (loopback HTTP is local-only)"
      end
    end

    row? = fn
      {lead, detail} ->
        is_binary(lead) and byte_size(lead) in 1..60 and is_binary(detail) and
          byte_size(detail) in 1..200

      _ ->
        false
    end

    unless row?.(Keyword.get(config, :permission)),
      do: raise(ArgumentError, "OAuth permission must be a {lead, detail} row of bounded text")

    additional = Keyword.get(config, :additional_scopes, %{})

    unless is_map(additional) and
             Enum.all?(additional, fn {name, row} ->
               is_binary(name) and Regex.match?(~r/\A[a-z][a-z0-9_.:-]{0,127}\z/, name) and
                 row?.(row)
             end),
           do:
             raise(
               ArgumentError,
               "OAuth additional scopes require bounded names and {lead, detail} rows"
             )

    never = Keyword.get(config, :never)

    unless is_nil(never) or (is_binary(never) and byte_size(never) in 1..200),
      do: raise(ArgumentError, "OAuth never must be bounded text")

    prefix = site.repo().default_options(:all)[:prefix]

    unless is_binary(prefix) and prefix != "",
      do:
        raise(
          ArgumentError,
          "OAuth requires a site repository that puts the site's schema on every query"
        )

    Application.put_env(:regent_oauth, :site, site)

    Application.put_env(:boruta, Boruta.Oauth,
      repo: site.repo(),
      issuer: Keyword.fetch!(config, :issuer),
      contexts: [
        access_tokens: RegentOAuth.AccessTokens,
        resource_owners: RegentOAuth.ResourceOwners
      ],
      max_ttl: [
        authorization_code: 60,
        access_token: 3600,
        id_token: 3600,
        refresh_token: 2_592_000
      ]
    )

    :ok
  end

  @doc "The resource metadata a connected app discovers from a Bearer challenge."
  def resource_metadata do
    %{
      resource: resource(),
      authorization_servers: [issuer()],
      scopes_supported: scopes(),
      bearer_methods_supported: ["header"]
    }
  end

  @doc "The token address, which a client assertion may name as its audience."
  def token_endpoint, do: issuer() <> "/oauth/token"

  @doc """
  Discovery for the supported authorization-code + S256 PKCE flow. An app
  either publishes its identity at an HTTPS address and uses that address as
  its client id (`RegentOAuth.ClientDocuments`), or registers itself (DCR).
  A published identity may authenticate with nothing (`none`) or with an
  assertion signed by its own key (`private_key_jwt`,
  `RegentOAuth.ClientAssertion`); a registered app uses `none`. An agent of a
  registered workload issuer presents a Workload Authorization Grant
  (`RegentOAuth.WorkloadGrant`), the JWT bearer grant with the
  `urn:ietf:params:oauth:grant-profile:wag` profile.
  """
  def server_metadata do
    methods = ["none", "private_key_jwt"]
    algorithms = RegentOAuth.ClientAssertion.algorithms()

    %{
      issuer: issuer(),
      authorization_endpoint: issuer() <> "/oauth/authorize",
      token_endpoint: token_endpoint(),
      registration_endpoint: issuer() <> "/oauth/register",
      revocation_endpoint: issuer() <> "/oauth/revoke",
      response_types_supported: ["code"],
      grant_types_supported: [
        "authorization_code",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:jwt-bearer"
      ],
      authorization_grant_profiles_supported: ["urn:ietf:params:oauth:grant-profile:wag"],
      token_endpoint_auth_methods_supported: methods,
      token_endpoint_auth_signing_alg_values_supported: algorithms,
      revocation_endpoint_auth_methods_supported: methods,
      revocation_endpoint_auth_signing_alg_values_supported: algorithms,
      client_id_metadata_document_supported: true,
      code_challenge_methods_supported: ["S256"],
      scopes_supported: scopes()
    }
  end

  def challenge(required_scope \\ scope()) do
    ~s(Bearer resource_metadata="#{issuer()}/.well-known/oauth-protected-resource", scope="#{required_scope}")
  end

  @doc "Verify with Boruta, then recheck the authoritative row to defeat stale cache entries."
  def verify(bearer, expected_resource, required_scope \\ scope())

  def verify(bearer, expected_resource, required_scope)
      when is_binary(bearer) and byte_size(bearer) in 1..4096 do
    with true <- enabled?() and expected_resource == resource(),
         {:ok, _} <- Boruta.Oauth.Authorization.AccessToken.authorize(value: bearer),
         %Token{} = token <-
           repo().get_by(Token, [value: hash_token(bearer), type: "access_token"], log: false),
         true <- required_scope in String.split(token.scope),
         {:ok, workload} <- live(token) do
      {:ok, principal(token, workload)}
    else
      _ -> {:error, :unauthorized}
    end
  end

  def verify(_, _, _), do: {:error, :unauthorized}

  @doc """
  The stored form of an access or refresh token: its SHA-256 hash in lowercase
  hex. Only this is kept; the plain token reaches the client once.
  """
  def hash_token(token) when is_binary(token),
    do: :crypto.hash(:sha256, token) |> Base.encode16(case: :lower)

  @doc "Recheck delivery authority without retaining a bearer token in a subscription."
  def live_token?(id, subject, client_id) do
    enabled?() and
      case repo().get(Token, id, log: false) do
        %Token{sub: ^subject, client_id: ^client_id} = token -> match?({:ok, _}, live(token))
        _ -> false
      end
  end

  # `{:ok, workload}` for a live token, the agent it was issued to or `nil`
  # for one a person approved; otherwise `:error`.
  defp live(%Token{
         id: id,
         type: "access_token",
         revoked_at: nil,
         sub: subject,
         expires_at: expires_at,
         scope: granted,
         client_id: client_id
       })
       when is_binary(subject) and is_integer(expires_at) do
    with {:ok, workload} <- bound_workload(id),
         true <-
           expires_at > System.system_time(:second) and valid_scopes?(granted) and
             site().active_subject?(subject) and issuing_client?(workload, client_id, subject) do
      {:ok, workload}
    else
      _ -> :error
    end
  end

  defp live(_), do: :error

  # A person's token is live only under a public PKCE client; an agent's only
  # while the workload issuer registration it was issued under remains.
  defp issuing_client?(nil, client_id, _subject),
    do: public_client?(repo().get(Client, client_id, log: false))

  defp issuing_client?(workload, client_id, subject) when is_binary(workload),
    do: RegentOAuth.WorkloadIssuers.registered?(client_id, subject)

  @doc """
  Write this provider's issuer and resource on the stored code or token `id`,
  as it is issued. Boruta's rows carry neither, so each issue writes them here.
  """
  def bind(id) do
    {1, _} =
      repo().update_all(
        from(t in "oauth_tokens", where: t.id == type(^id, :binary_id)),
        [set: [oauth_issuer: issuer(), mcp_resource: resource()]],
        log: false
      )

    :ok
  end

  @doc "`bind/1` for the authorization code Boruta has just stored."
  def bind_code(code) when is_binary(code) do
    repo().one!(from(t in Token, where: t.type == "code" and t.value == ^code, select: t.id),
      log: false
    )
    |> bind()
  end

  @doc "Check the issuer and audience written on the code or token at issuance."
  def bound?(id), do: match?({:ok, _workload}, bound_workload(id))

  # The `workload` of a code or token bound to this provider, `nil` unless an
  # agent's grant issued it; `:error` when it is not bound here.
  defp bound_workload(id) do
    query =
      from(t in "oauth_tokens",
        where:
          t.id == type(^id, :binary_id) and t.oauth_issuer == ^issuer() and
            t.mcp_resource == ^resource(),
        select: t.workload
      )

    case repo().all(query, log: false) do
      [workload] -> {:ok, workload}
      [] -> :error
    end
  end

  defp public_client?(%Client{confidential: false, pkce: true, supported_grant_types: types}) do
    "authorization_code" in types and
      Enum.all?(types, &(&1 in ["authorization_code", "refresh_token", "revoke"]))
  end

  defp public_client?(_), do: false

  defp principal(token, workload) do
    %{
      token_id: token.id,
      subject: token.sub,
      workload: workload,
      client_id: token.client_id,
      expires_at: DateTime.from_unix!(token.expires_at),
      resource: resource(),
      issuer: issuer(),
      scopes: String.split(token.scope)
    }
  end

  @doc """
  Only public client metadata for the authenticated subject's connected apps,
  each with when it connected: the issue of its oldest access token not yet
  revoked. A disconnect revokes them all, so connecting again starts anew. The
  most recently connected app comes first.
  """
  def connected_clients(subject) do
    repo().all(
      from(c in Client,
        join: t in Token,
        on: t.client_id == c.id,
        where: t.sub == ^subject and t.type == "access_token" and is_nil(t.revoked_at),
        group_by: [c.id, c.name],
        order_by: [desc: min(t.inserted_at), asc: c.id],
        select: %{id: c.id, name: c.name, connected_at: min(t.inserted_at)}
      ),
      log: false
    )
  end

  @doc """
  Takes the lock of one person's connection to one app until the transaction
  ends. Code exchange, refresh and disconnect take it first, so they run one at
  a time for that connection and never wait on another person's: a published
  identity's app is one client row for every person.
  """
  def lock_connection(subject, client_id) when is_binary(subject) and is_binary(client_id) do
    repo().query!(
      "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
      ["regent_oauth:connection:" <> client_id <> ":" <> subject],
      log: false
    )

    :ok
  end

  @doc "Revoke this person's app connection, including all access and refresh tokens."
  def revoke_client(subject, client_id) do
    repo().transaction(fn ->
      # Token issuance takes this same lock. A concurrent refresh cannot commit
      # an unseen successor after disconnect has scanned its tokens.
      :ok = lock_connection(subject, client_id)

      mine = from(t in Token, where: t.sub == ^subject and t.client_id == ^client_id)
      tokens = repo().all(mine, log: false)
      now = DateTime.utc_now()
      repo().update_all(mine, [set: [revoked_at: now, refresh_token_revoked_at: now]], log: false)

      # Boruta caches authorization codes; access tokens are never cached
      # (`RegentOAuth.AccessTokens`). The database check remains decisive.
      tokens
      |> Enum.filter(&(&1.type == "code"))
      |> Enum.each(fn token ->
        token |> Boruta.Ecto.OauthMapper.to_oauth_schema() |> Boruta.Ecto.TokenStore.invalidate()
      end)

      :ok
    end)
  end
end
