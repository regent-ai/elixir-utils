defmodule Siwa.AlgorithmPolicy do
  @moduledoc """
  SIWA v3 monotonic authentication policy, explicit algorithm versioning,
  deprecation/retirement lifecycle (`deprecated_after` / `retired_after`), and
  downgrade-rejection invariants.

  Policy levels are strictly ordered:

      :ecc_only < :hybrid_both < :pq_only

  Never accepts "either ECC or ML-DSA-65": once enrolled in `:hybrid_both`,
  both signatures are mandatory; once upgraded to `:pq_only`, ECC-only
  requests and weaker policy downgrades fail closed.
  """

  @policy_ranks %{
    ecc_only: 0,
    hybrid_both: 1,
    pq_only: 2
  }

  @default_registry %{
    "evm-eip191" => %{
      alg_version: "evm-eip191@v2",
      status: :active,
      deprecated_after: nil,
      retired_after: nil
    },
    "mldsa65" => %{
      alg_version: "mldsa65@v1",
      status: :active,
      deprecated_after: nil,
      retired_after: nil
    }
  }

  @v3_refusals [
    {:pq_signature_required, 401, "pq_signature_required",
     "agent or site policy requires a valid ML-DSA-65 co-signature (sig2)"},
    {:pq_signature_invalid, 401, "pq_signature_invalid",
     "ML-DSA-65 signature (sig2) or x-siwa-pq-key-id did not verify"},
    {:pq_algorithm_unsupported, 401, "pq_algorithm_unsupported",
     "unrecognized or malformed post-quantum algorithm or key"},
    {:ecc_policy_retired, 401, "ecc_policy_retired",
     "policy requires pq_only; classical ECC-only authentication is retired"},
    {:algorithm_deprecated_retired, 401, "algorithm_deprecated_retired",
     "algorithm has passed its retired_after sunset timestamp"},
    {:algorithm_downgrade_refused, 401, "algorithm_downgrade_refused",
     "request attempted to downgrade below the enrolled policy or algorithm version"}
  ]

  @type policy :: :ecc_only | :hybrid_both | :pq_only
  @type alg_entry :: %{
          required(:alg_version) => String.t(),
          required(:status) => :active | :deprecated | :retired,
          required(:deprecated_after) => DateTime.t() | nil,
          required(:retired_after) => DateTime.t() | nil
        }

  @doc "Default SIWA v3 algorithm lifecycle registry."
  @spec default_registry() :: %{String.t() => alg_entry()}
  def default_registry, do: @default_registry

  @doc "Returns the SIWA v3 refusal tuples (`{reason, status, code, message}`)."
  @spec refusals() :: [{atom(), pos_integer(), String.t(), String.t()}]
  def refusals, do: @v3_refusals

  @doc "Looks up `{status, code, message}` for a SIWA v3 refusal reason, or `nil`."
  @spec refusal(atom()) :: {pos_integer(), String.t(), String.t()} | nil
  def refusal(reason) do
    case List.keyfind(@v3_refusals, reason, 0) do
      {_reason, status, code, message} -> {status, code, message}
      nil -> nil
    end
  end

  @doc "Parses a policy atom or string (`\"ecc_only\" | \"hybrid_both\" | \"pq_only\"`)."
  @spec parse_policy(term()) :: {:ok, policy()} | {:error, :pq_algorithm_unsupported}
  def parse_policy(policy) when policy in [:ecc_only, :hybrid_both, :pq_only], do: {:ok, policy}
  def parse_policy("ecc_only"), do: {:ok, :ecc_only}
  def parse_policy("hybrid_both"), do: {:ok, :hybrid_both}
  def parse_policy("pq_only"), do: {:ok, :pq_only}
  def parse_policy(_other), do: {:error, :pq_algorithm_unsupported}

  @doc """
  Computes the effective policy for a request as `max(agent_policy, site_min_policy)`
  under `:ecc_only < :hybrid_both < :pq_only`.
  """
  @spec effective_policy(policy(), policy()) :: policy()
  def effective_policy(agent_policy, site_min_policy)
      when is_map_key(@policy_ranks, agent_policy) and
             is_map_key(@policy_ranks, site_min_policy) do
    if @policy_ranks[agent_policy] >= @policy_ranks[site_min_policy],
      do: agent_policy,
      else: site_min_policy
  end

  @doc """
  Enforces the monotonic policy invariant: once an agent has reached
  `high_water_policy`, any presented policy tier strictly below it fails closed
  with `{:error, :algorithm_downgrade_refused}`.
  """
  @spec check_policy_downgrade(policy(), policy()) ::
          :ok | {:error, :algorithm_downgrade_refused}
  def check_policy_downgrade(presented_policy, high_water_policy)
      when is_map_key(@policy_ranks, presented_policy) and
             is_map_key(@policy_ranks, high_water_policy) do
    if @policy_ranks[presented_policy] < @policy_ranks[high_water_policy],
      do: {:error, :algorithm_downgrade_refused},
      else: :ok
  end

  @doc """
  Enforces monotonic algorithm version progression (`alg@vN`): if a credential
  already recorded `high_water_version` for the same algorithm family, any
  strictly lower version number is refused as `:algorithm_downgrade_refused`.
  """
  @spec check_version_downgrade(String.t() | nil, String.t() | nil) ::
          :ok | {:error, :algorithm_downgrade_refused | :pq_algorithm_unsupported}
  def check_version_downgrade(_presented, nil), do: :ok
  def check_version_downgrade(nil, _high_water), do: :ok

  def check_version_downgrade(presented, high_water)
      when is_binary(presented) and is_binary(high_water) do
    with {:ok, {p_alg, p_ver}} <- parse_alg_version(presented),
         {:ok, {h_alg, h_ver}} <- parse_alg_version(high_water) do
      if p_alg == h_alg and p_ver < h_ver,
        do: {:error, :algorithm_downgrade_refused},
        else: :ok
    end
  end

  @doc """
  Evaluates an algorithm against the registry at timestamp `now`:

  - Returns `:ok` when active and before `deprecated_after`.
  - Returns `{:warn, header_value}` (`X-SIWA-Alg-Deprecated` header value) when
    `status == :deprecated` or `now >= deprecated_after` (and before `retired_after`).
  - Returns `{:error, :algorithm_deprecated_retired}` when `status == :retired`
    or `now >= retired_after`.
  - Returns `{:error, :pq_algorithm_unsupported}` for unknown algorithms.
  """
  @spec evaluate_algorithm(String.t(), DateTime.t(), %{String.t() => alg_entry()}) ::
          :ok
          | {:warn, String.t()}
          | {:error, :algorithm_deprecated_retired | :pq_algorithm_unsupported}
  def evaluate_algorithm(alg, %DateTime{} = now, registry \\ @default_registry)
      when is_binary(alg) and is_map(registry) do
    case Map.fetch(registry, alg) do
      :error ->
        {:error, :pq_algorithm_unsupported}

      {:ok, entry} ->
        evaluate_entry(alg, entry, now)
    end
  end

  defp evaluate_entry(alg, entry, now) do
    retired_at = parse_datetime(Map.get(entry, :retired_after))
    deprecated_at = parse_datetime(Map.get(entry, :deprecated_after))
    status = Map.get(entry, :status, :active)

    cond do
      status == :retired or past_or_equal?(now, retired_at) ->
        {:error, :algorithm_deprecated_retired}

      status == :deprecated or past_or_equal?(now, deprecated_at) ->
        {:warn, format_deprecation_header(alg, retired_at)}

      true ->
        :ok
    end
  end

  defp format_deprecation_header(alg, nil), do: "#{alg}; status=deprecated"

  defp format_deprecation_header(alg, %DateTime{} = retired_at),
    do: "#{alg}; retired_after=#{DateTime.to_iso8601(retired_at)}"

  defp past_or_equal?(_now, nil), do: false
  defp past_or_equal?(now, cutoff), do: DateTime.compare(now, cutoff) in [:eq, :gt]

  defp parse_datetime(nil), do: nil
  defp parse_datetime(%DateTime{} = dt), do: dt

  defp parse_datetime(iso) when is_binary(iso) do
    case DateTime.from_iso8601(iso) do
      {:ok, dt, _offset} -> dt
      _ -> nil
    end
  end

  defp parse_alg_version(str) do
    case Regex.run(~r/\A([a-z0-9\-]+)@v([1-9][0-9]*)\z/, str) do
      [_, alg, num] -> {:ok, {alg, String.to_integer(num)}}
      _ -> {:error, :pq_algorithm_unsupported}
    end
  end
end
