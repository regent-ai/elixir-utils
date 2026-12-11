defmodule RegentOAuth.Migration.V5 do
  @moduledoc """
  Version 5 of the provider's schema: workload issuers
  (`RegentOAuth.WorkloadIssuers`) and the agent each token was issued to.
  Called by the owning site's migration after version 4:

      def up, do: RegentOAuth.Migration.V5.up()

  `oauth_workload_issuers` holds one row for each issuer an account trusts:
  the issuer's exact address, the `tenant` value its grants must carry as
  `aud_tenant`, the account the grants act for, the client row its tokens are
  issued under, a display name and the scopes it may be granted. `tenant` and
  `client_id` are unique, and `issuer` is indexed for the match at the token
  address. Deleting the client row deletes the issuer's row with it.

  `oauth_tokens` gains `workload`, the agent a token was issued to (the
  grant's `sub`), empty for a token a person approved. Every token check reads
  it, so this runs before a release with this version serves.

  It only adds a table, its indexes and a column with no default; no existing
  row changes and no table is rewritten. Adding the column locks
  `oauth_tokens` for a moment while its definition changes.
  """
  use Ecto.Migration

  def up do
    create table(:oauth_workload_issuers, primary_key: false) do
      add(:id, :uuid, primary_key: true)
      add(:issuer, :string, null: false)
      add(:tenant, :string, null: false)
      add(:subject, :string, null: false)

      add(:client_id, references(:oauth_clients, type: :uuid, on_delete: :delete_all),
        null: false
      )

      add(:name, :text, null: false)
      add(:scopes, {:array, :varchar}, null: false)
      timestamps(type: :utc_datetime_usec)
    end

    create(unique_index(:oauth_workload_issuers, [:tenant]))
    create(unique_index(:oauth_workload_issuers, [:client_id]))
    create(index(:oauth_workload_issuers, [:issuer]))

    alter table(:oauth_tokens) do
      add(:workload, :text)
    end
  end
end
