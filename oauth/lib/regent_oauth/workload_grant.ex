defmodule RegentOAuth.WorkloadGrant do
  @moduledoc """
  The Workload Authorization Grant at the token address
  (draft-carleton-workload-authz-grant-02, a profile of RFC 7523's JWT bearer
  grant): an agent of a registered workload issuer
  (`RegentOAuth.WorkloadIssuers`) presents a grant its issuer signed and
  receives a five-minute access token for the registration's account, with no
  refresh token. Boruta 2.3.8 has no JWT bearer grant, so this is the one grant
  the package checks itself; the token is still made and stored by Boruta's
  token store (`RegentOAuth.AccessTokens`).

  The request is a form POST with no client authentication and only these
  parameters: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`,
  `assertion`, `resource` and, optionally, `scope`. It is checked in this
  order, so nothing is read from the network before a registration matches:

    1. the parameters and the assertion's size (`invalid_request`);
    2. the assertion's header: `alg` RS256 or ES256, `typ` `oauth-wag+jwt`
       compared as RFC 7515 section 4.1.9 says, no `crit`, and `kid` a string
       when sent; key locations in it (`jku`, `jwk`, `x5u`, `x5c`) are never
       used;
    3. the registration its unverified `iss` and `aud_tenant` name;
    4. the resource, which must be this server's (`invalid_target`);
    5. the issuer's key (`RegentOAuth.IssuerMetadata`), outside any
       transaction: an issuer that does not answer just now makes the request
       a 503 `temporarily_unavailable`;
    6. the signature and claims (`verify/4`);
    7. the scope: the request's, else the grant's, else the registration's,
       within both the registration's and the grant's (`invalid_scope`);
    8. then one transaction, under the connection's lock
       (`RegentOAuth.lock_connection/2`): the registration is still there,
       its account is active, the `jti` is spent once for this registration
       (`RegentOAuth.ClientAssertion.spend/4`) and the token is made, with the
       grant's `sub` written on it as its `workload`.

  Every other refusal is `invalid_grant`, whose description says who must act
  (section 7): this site's administrator when no registration matches or its
  account is not active, otherwise the platform that signed the grant. The
  warning (`RegentOAuth.Refusal`) names the check; the assertion, the token
  and the request are never logged. `[:regent_oauth, :workload_grant, :token]`
  reports `result: :issued | :refused | :unavailable`.
  """

  import Ecto.Query
  import RegentOAuth.Refusal, only: [check: 2]
  alias RegentOAuth.{AccessTokens, ClientAssertion, IssuerMetadata, Protocol, Refusal}
  alias RegentOAuth.WorkloadIssuers

  @keys ~w(grant_type assertion resource scope)
  @typ "application/oauth-wag+jwt"
  @skew 60
  @max_lifetime 300

  @doc "Answers one token request carrying a Workload Authorization Grant."
  def token(conn) do
    params = conn.body_params
    assertion = params["assertion"]

    with :ok <- check(Map.keys(params) -- @keys == [], :unexpected_parameter),
         :ok <- check(byte_size(Jason.encode!(params)) <= 8192, :too_large),
         :ok <- check(is_binary(assertion) and byte_size(assertion) in 1..4096, :grant_assertion),
         {:ok, alg, kid} <- header(assertion),
         {:ok, issuer} <- registration(assertion),
         :ok <- check(params["resource"] == RegentOAuth.resource(), :grant_resource),
         {:ok, key} <- key(issuer.issuer, kid, alg),
         {:ok, grant} <-
           verify(assertion, key, expected(issuer), System.system_time(:second)),
         {:ok, scope} <- scope(params["scope"], grant.scope, issuer.scopes),
         {:ok, token} <- issue(issuer, grant, scope) do
      :telemetry.execute([:regent_oauth, :workload_grant, :token], %{count: 1}, %{
        result: :issued
      })

      Protocol.json(conn, 200, %{
        access_token: token.value,
        token_type: "Bearer",
        expires_in: token.expires_at - System.system_time(:second),
        scope: token.scope
      })
    else
      {:error, reason} -> refuse(conn, reason)
    end
  end

  @doc """
  Checks a grant against a key of the registration it matched, with no
  database or network: `{:ok, %{workload: sub, jti: jti, exp: exp, scope:
  scope}}`, where `scope` is the grant's or `nil`, or `{:error, reason}`
  naming the check that refused (`RegentOAuth.Refusal`).

  `expected` holds the registration's `issuer` and `tenant` and this server's
  issuer as `audience`; `now` is the time in Unix seconds. The signature is
  checked only under `key`, whatever the header names. Then `iss` and
  `aud_tenant` must be the registration's, `aud` this server's issuer alone (a
  string or a list of one), `exp` in the future, `iat` and `nbf` (when sent) at
  most a minute ahead, `exp` at most five minutes after `iat`, `jti` 1 to 256
  bytes and `sub` 1 to 512 bytes. Further claims are allowed and not used.
  """
  def verify(assertion, key, %{issuer: _, tenant: _, audience: _} = expected, now) do
    with {:ok, alg, _kid} <- header(assertion),
         {:ok, claims} <- signed(assertion, alg, key),
         do: claims(claims, expected, now)
  end

  defp header(assertion) do
    case Joken.peek_header(assertion) do
      {:ok, %{"alg" => alg} = header} ->
        with :ok <- check(alg in ClientAssertion.algorithms(), :grant_alg),
             :ok <- check(typ?(header["typ"]), :grant_typ),
             :ok <- check(not Map.has_key?(header, "crit"), :grant_crit),
             :ok <- check(is_nil(header["kid"]) or is_binary(header["kid"]), :grant_kid),
             do: {:ok, alg, header["kid"]}

      _ ->
        {:error, :grant_header}
    end
  end

  # RFC 7515 section 4.1.9: a media type, compared without regard to case, with
  # "application/" understood before a value that has no "/".
  defp typ?(typ) when is_binary(typ) do
    typ = String.downcase(typ)
    if String.contains?(typ, "/"), do: typ == @typ, else: "application/" <> typ == @typ
  end

  defp typ?(_typ), do: false

  # Read without checking the signature, only to find the registration: the
  # same `iss` and `aud_tenant` are checked again once it is verified.
  defp registration(assertion) do
    with {:ok, %{} = claims} <- peek_claims(assertion),
         :ok <- check(is_binary(claims["iss"]), :grant_issuer),
         :ok <- check(is_binary(claims["aud_tenant"]), :grant_tenant_missing) do
      case WorkloadIssuers.match(claims["iss"], claims["aud_tenant"]) do
        %WorkloadIssuers.Issuer{} = issuer -> {:ok, issuer}
        nil -> {:error, :grant_unregistered}
      end
    end
  end

  defp peek_claims(assertion) do
    case Joken.peek_claims(assertion) do
      {:ok, %{} = claims} -> {:ok, claims}
      _ -> {:error, :grant_claims}
    end
  end

  defp key(issuer, kid, alg) do
    case IssuerMetadata.key(issuer, kid, alg) do
      {:ok, key} -> {:ok, key}
      :unavailable -> {:error, :issuer_unavailable}
      :error -> {:error, :grant_key}
    end
  end

  defp expected(issuer),
    do: %{issuer: issuer.issuer, tenant: issuer.tenant, audience: RegentOAuth.issuer()}

  defp signed(assertion, alg, key) do
    case Joken.verify(assertion, Joken.Signer.create(alg, key)) do
      {:ok, %{} = claims} -> {:ok, claims}
      _ -> {:error, :grant_signature}
    end
  end

  defp claims(claims, %{issuer: issuer, tenant: tenant, audience: audience}, now) do
    exp = claims["exp"]
    iat = claims["iat"]
    jti = claims["jti"]
    sub = claims["sub"]

    with :ok <- check(claims["iss"] == issuer, :grant_issuer),
         :ok <- check(Map.has_key?(claims, "aud_tenant"), :grant_tenant_missing),
         :ok <- check(claims["aud_tenant"] == tenant, :grant_tenant),
         :ok <- check(claims["aud"] in [audience, [audience]], :grant_audience),
         :ok <- check(is_number(exp) and exp > now, :grant_expiry),
         :ok <- check(is_number(iat) and iat <= now + @skew, :grant_iat),
         :ok <- check(not_ahead?(claims["nbf"], now), :grant_nbf),
         :ok <- check(exp - iat <= @max_lifetime, :grant_lifetime),
         :ok <- check(is_binary(jti) and byte_size(jti) in 1..256, :grant_jti),
         :ok <- check(is_binary(sub) and byte_size(sub) in 1..512, :grant_subject),
         :ok <- check(is_nil(claims["scope"]) or is_binary(claims["scope"]), :grant_scope_claim),
         do: {:ok, %{workload: sub, jti: jti, exp: trunc(exp), scope: claims["scope"]}}
  end

  defp not_ahead?(nil, _now), do: true
  defp not_ahead?(time, now) when is_number(time), do: time <= now + @skew
  defp not_ahead?(_time, _now), do: false

  # The request's scope, else the grant's, else the registration's; granted
  # only when within the registration's and, when the grant names one, the
  # grant's.
  defp scope(requested, asserted, registered) do
    scope = requested || asserted || Enum.join(registered, " ")

    with :ok <- check(RegentOAuth.valid_scopes?(scope), :grant_scope),
         names = String.split(scope),
         :ok <-
           check(
             names -- registered == [] and
               (is_nil(asserted) or names -- String.split(asserted) == []),
             :grant_scope
           ),
         do: {:ok, Enum.join(names, " ")}
  end

  # Local database work only: every outside read is done.
  defp issue(issuer, grant, scope) do
    %{subject: subject, client_id: client_id} = issuer

    RegentOAuth.repo().transaction(fn ->
      :ok = RegentOAuth.lock_connection(subject, client_id)

      with :ok <- check(WorkloadIssuers.registered?(client_id, subject), :grant_unregistered),
           :ok <- check(RegentOAuth.site().active_subject?(subject), :grant_inactive),
           :ok <-
             check(
               ClientAssertion.spend("workload_grant", client_id, grant.jti, grant.exp) == :ok,
               :grant_replayed
             ) do
        %Boruta.Oauth.Client{} = client = Boruta.Config.clients().get_client(client_id)

        {:ok, token} =
          AccessTokens.create(
            %{
              client: client,
              sub: subject,
              scope: scope,
              resource_owner: %Boruta.Oauth.ResourceOwner{sub: subject}
            },
            refresh_token: false
          )

        {1, _} =
          RegentOAuth.repo().update_all(
            from(t in "oauth_tokens",
              where: t.type == "access_token" and t.value == ^RegentOAuth.hash_token(token.value)
            ),
            [set: [workload: grant.workload]],
            log: false
          )

        token
      else
        {:error, reason} -> RegentOAuth.repo().rollback(reason)
      end
    end)
  end

  defp refuse(conn, reason) do
    {status, error, described} = answer(reason)

    :telemetry.execute([:regent_oauth, :workload_grant, :token], %{count: 1}, %{
      result: if(status == 503, do: :unavailable, else: :refused)
    })

    Refusal.answer(conn, :token, status, error, reason, described)
  end

  defp answer(reason) when reason in [:unexpected_parameter, :too_large, :grant_assertion],
    do: {400, "invalid_request", reason}

  defp answer(:grant_resource), do: {400, "invalid_target", :grant_resource}
  defp answer(:grant_scope), do: {400, "invalid_scope", :grant_scope}
  defp answer(:issuer_unavailable), do: {503, "temporarily_unavailable", :issuer_unavailable}

  defp answer(reason) when reason in [:grant_unregistered, :grant_tenant_missing],
    do: {400, "invalid_grant", :grant_unregistered}

  defp answer(:grant_inactive), do: {400, "invalid_grant", :grant_inactive}
  defp answer(_reason), do: {400, "invalid_grant", :grant_invalid}
end
