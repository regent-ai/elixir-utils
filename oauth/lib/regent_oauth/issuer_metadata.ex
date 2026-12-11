defmodule RegentOAuth.IssuerMetadata do
  @moduledoc """
  The signing keys of a registered workload issuer
  (`RegentOAuth.WorkloadIssuers`), found through the metadata it publishes
  under its own address (draft-carleton-workload-authz-grant-02 section 6.1,
  OpenID Connect Discovery 1.0 section 4): `<issuer>/.well-known/openid-configuration`.

  The document is used only when its `issuer` is identical to the
  registration's (RFC 8414 section 3.3) and its `jwks_uri` is an HTTPS address
  on the default port; that set is then read by `RegentOAuth.ClientKeys`.
  Keys are never taken from a grant (`jku`, `jwk`, `x5u`, `x5c`) or entered
  directly.

  The document is read with `RegentHttp.Public`, as an app's keys are: public
  addresses only, no redirects, at most 16 KB, within five seconds. Its key
  address is kept for five minutes in Boruta's cache; an address that does not
  answer, or answers with a document that cannot be used, is not read again
  for a minute. Nothing is retried. Only the token address reads it, and only
  for a grant that matched a registration.
  """

  @max_bytes 16_384
  @keep_ms 300_000
  @floor_ms 60_000

  @doc """
  The key `kid` names among `issuer`'s signing keys, usable to verify `alg`:
  `{:ok, %JOSE.JWK{}}`, `:unavailable` when the issuer's addresses do not
  answer just now, or `:error`.
  """
  def key(issuer, kid, alg) do
    with {:ok, keys} <- jwks_uri(issuer), do: RegentOAuth.ClientKeys.key(keys, kid, alg)
  end

  defp jwks_uri(issuer) do
    case cache().get({__MODULE__, issuer}) do
      {:ok, {:jwks_uri, keys}} -> {:ok, keys}
      {:ok, nil} -> read(issuer)
      {:ok, failed} -> failed
    end
  end

  defp read(issuer) do
    case fetch(issuer) do
      {:ok, keys} ->
        :ok = cache().put({__MODULE__, issuer}, {:jwks_uri, keys}, ttl: @keep_ms)
        {:ok, keys}

      failed ->
        {:ok, _} = cache().put_new({__MODULE__, issuer}, failed, ttl: @floor_ms)
        failed
    end
  end

  defp fetch(issuer) do
    url = String.trim_trailing(issuer, "/") <> "/.well-known/openid-configuration"

    headers = [
      {"accept", "application/json"},
      {"user-agent", "RegentOAuth (+#{RegentOAuth.issuer()})"}
    ]

    result =
      case RegentHttp.Public.get(url, max_bytes: @max_bytes, headers: headers) do
        {:error, reason} when reason in [:timeout, :connection_error, :dns_error] -> :unavailable
        {:ok, %{status: status}} when status == 429 or status >= 500 -> :unavailable
        {:ok, %{status: 200, body: body}} -> parse(body, issuer)
        _refused -> :error
      end

    :telemetry.execute([:regent_oauth, :issuer_metadata, :read], %{count: 1}, %{
      result: outcome(result)
    })

    result
  end

  defp outcome({:ok, _keys}), do: :ok
  defp outcome(:unavailable), do: :unavailable
  defp outcome(:error), do: :refused

  defp parse(body, issuer) do
    with {:ok, %{"issuer" => ^issuer, "jwks_uri" => keys}} when is_binary(keys) <-
           Jason.decode(body),
         true <-
           RegentHttp.Public.valid_url?(keys) and
             match?(%URI{scheme: "https", port: 443}, URI.parse(keys)) do
      {:ok, keys}
    else
      _ -> :error
    end
  end

  defp cache, do: Boruta.Config.cache_backend()
end
