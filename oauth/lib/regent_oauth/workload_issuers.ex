defmodule RegentOAuth.WorkloadIssuers do
  @moduledoc """
  The workload issuers an account trusts: each issues Workload Authorization
  Grants (draft-carleton-workload-authz-grant-02) that act for that account at
  the token address (`RegentOAuth.WorkloadGrant`), as Claude Managed Agents'
  `https://identity.anthropic.com/issuers/iss_...` does for the agents of one
  organization. A registration is the draft's Workload Identity Provider
  registration (section 6), made by the site for a signed-in account.

  A grant matches a registration only when its `iss` is the registration's
  `issuer` and its `aud_tenant` is the registration's `tenant`, both compared
  as exact strings. The tenant is a random value made here, which the issuer's
  owner sets as `aud_tenant` on their side (section 6.3): an issuer's address
  is not secret, so without it anyone could register another customer's
  issuer under their own account. A grant without `aud_tenant` matches none.

  Each registration has its own client row, which no consent, callback or
  Boruta grant can use, so its tokens, the connection lock
  (`RegentOAuth.lock_connection/2`) and Disconnect work per registration. Its
  tokens live five minutes and are never refreshed.

  The site decides who may call these functions.
  """

  import Ecto.Query
  import RegentOAuth.Refusal, only: [check: 2]
  alias Boruta.Ecto.Client

  @token_ttl 300

  defmodule Issuer do
    @moduledoc """
    One registration: `issuer`, the `tenant` its grants carry as `aud_tenant`,
    the account `subject` they act for, its `client_id`, its display `name` and
    the `scopes` it may be granted.
    """
    use Ecto.Schema

    @primary_key {:id, Ecto.UUID, autogenerate: true}
    schema "oauth_workload_issuers" do
      field(:issuer, :string)
      field(:tenant, :string)
      field(:subject, :string)
      field(:client_id, Ecto.UUID)
      field(:name, :string)
      field(:scopes, {:array, :string})
      timestamps(type: :utc_datetime_usec)
    end
  end

  @doc """
  Trusts `issuer` for the account `subject`: `{:ok, %Issuer{}}`, whose
  `tenant` the issuer's owner sets as `aud_tenant`, or `{:error, reason}`
  naming the argument refused (`:subject`, `:issuer`, `:name`, `:scopes`) or
  `:client_not_saved`.

  `issuer` is the issuer's exact address: HTTPS on the default port with no
  query or fragment, at most 255 bytes. `name` is 1 to 100 characters, for
  display only. `scopes` is a list of this site's scopes, each once.
  """
  def register(subject, issuer, name, scopes) do
    with :ok <- check(is_binary(subject) and byte_size(subject) in 1..255, :subject),
         :ok <- check(issuer?(issuer), :issuer),
         :ok <- check(name?(name), :name),
         :ok <- check(scopes?(scopes), :scopes) do
      RegentOAuth.repo().transaction(fn ->
        client =
          case Boruta.Ecto.Admin.Clients.create_client(client(name)) do
            {:ok, client} -> client
            {:error, _changeset} -> RegentOAuth.repo().rollback(:client_not_saved)
          end

        RegentOAuth.repo().insert!(
          %Issuer{
            issuer: issuer,
            tenant: Base.url_encode64(:crypto.strong_rand_bytes(32), padding: false),
            subject: subject,
            client_id: client.id,
            name: name,
            scopes: scopes
          },
          log: false
        )
      end)
    end
  end

  @doc "The account `subject`'s registrations, the most recent first."
  def list(subject) when is_binary(subject) do
    RegentOAuth.repo().all(
      from(i in Issuer, where: i.subject == ^subject, order_by: [desc: i.inserted_at, asc: i.id]),
      log: false
    )
  end

  @doc """
  Removes the account `subject`'s registration `id` with its client row and
  every token issued under it, so none verifies again: `:ok`, or
  `{:error, :not_found}` when the account has no such registration.
  """
  def remove(subject, id) when is_binary(subject) do
    with {:ok, id} <- Ecto.UUID.cast(id),
         %Issuer{client_id: client_id} <-
           RegentOAuth.repo().get_by(Issuer, [id: id, subject: subject], log: false) do
      {:ok, :ok} =
        RegentOAuth.repo().transaction(fn ->
          # Token issuance takes this same lock and checks the registration
          # under it, so no token is issued after the removal commits.
          :ok = RegentOAuth.lock_connection(subject, client_id)
          RegentOAuth.repo().delete_all(from(c in Client, where: c.id == ^client_id), log: false)
          :ok
        end)

      :ok = Boruta.Ecto.Clients.invalidate(%Boruta.Oauth.Client{id: client_id})
    else
      _ -> {:error, :not_found}
    end
  end

  @doc false
  # The registration a grant names by its `iss` and `aud_tenant`. The tenant
  # is unique, so a grant matches at most one (section 6.1).
  def match(issuer, tenant) when is_binary(issuer) and is_binary(tenant),
    do: RegentOAuth.repo().get_by(Issuer, [issuer: issuer, tenant: tenant], log: false)

  @doc false
  # Whether a registration still issues under `client_id` for `subject`.
  def registered?(client_id, subject) do
    RegentOAuth.repo().exists?(
      from(i in Issuer, where: i.client_id == ^client_id and i.subject == ^subject),
      log: false
    )
  end

  # draft-carleton-workload-authz-grant-02 section 5.1: an https URL with no
  # query or fragment, as RFC 8414's issuer. Only the default port, as for
  # every address this package reads.
  defp issuer?(issuer) do
    is_binary(issuer) and byte_size(issuer) <= 255 and RegentHttp.Public.valid_url?(issuer) and
      match?(%URI{scheme: "https", query: nil, fragment: nil, port: 443}, URI.parse(issuer))
  end

  defp name?(name) do
    is_binary(name) and String.valid?(name) and String.length(name) in 1..100 and
      not Regex.match?(~r/[\x00-\x1f\x7f]/, name)
  end

  defp scopes?([_ | _] = scopes),
    do: scopes == Enum.uniq(scopes) and Enum.all?(scopes, &(&1 in RegentOAuth.scopes()))

  defp scopes?(_scopes), do: false

  # Tokens under it are issued by `RegentOAuth.WorkloadGrant` alone: no grant
  # Boruta knows, no callback, no client authentication and no PKCE, so neither
  # consent nor Boruta's token flow can use it.
  defp client(name) do
    %{
      name: name,
      redirect_uris: [],
      confidential: false,
      pkce: false,
      supported_grant_types: [],
      token_endpoint_auth_methods: [],
      access_token_ttl: @token_ttl
    }
  end
end
