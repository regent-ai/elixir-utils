defmodule Siwa.ContractV3 do
  @moduledoc """
  SIWA v3 hybrid post-quantum HTTP signature contract definition.

  Extends `Siwa.Contract` (v2) additively with:
  - dual RFC 9421 signature labels (`sig1` classical `evm-eip191` and `sig2`
    FIPS 204 `mldsa65`),
  - `x-siwa-pq-key-id` covered component,
  - explicit `alg` parameter and algorithm registry (`alg_version`,
    `deprecated_after`, `retired_after`), and
  - fail-closed SIWA v3 refusal codes (`Siwa.AlgorithmPolicy.refusals/0`).

  Kept separate from `Siwa.Contract` (v2) during Stage 1 so existing v2 callers
  and `siwa/contract/contract.json` remain byte-for-byte compatible until Stage
  2/3 cutover.
  """

  alias Siwa.{AlgorithmPolicy, Contract}

  @version 3
  @classical_label "sig1"
  @pq_label "sig2"
  @pq_key_id_header "x-siwa-pq-key-id"
  @deprecation_warning_header "x-siwa-alg-deprecated"
  @max_combined_header_bytes 16_384

  def version, do: @version
  def classical_label, do: @classical_label
  def pq_label, do: @pq_label
  def pq_key_id_header, do: @pq_key_id_header
  def deprecation_warning_header, do: @deprecation_warning_header
  def max_combined_header_bytes, do: @max_combined_header_bytes

  @doc "Covered components for hybrid or PQ-only requests (adds `x-siwa-pq-key-id`)."
  def components do
    Contract.components() ++ [{@pq_key_id_header, "pq_key_id"}]
  end

  @doc "All headers forwarded from sites to `siwa-server` under SIWA v3."
  def forwarded_headers do
    Contract.forwarded_headers() ++ [@pq_key_id_header]
  end

  @doc "Looks up `{status, code, message}` across both v2 and v3 refusal codes."
  def refusal(reason) do
    Contract.refusal(reason) || AlgorithmPolicy.refusal(reason)
  end

  @doc "Canonical JSON representation of the SIWA v3 contract."
  def json(registry \\ AlgorithmPolicy.default_registry()) do
    algorithms =
      registry
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(fn {alg, entry} ->
        {alg,
         Jason.OrderedObject.new(
           alg_version: entry.alg_version,
           status: Atom.to_string(entry.status),
           deprecated_after: format_dt(entry.deprecated_after),
           retired_after: format_dt(entry.retired_after)
         )}
      end)
      |> Jason.OrderedObject.new()

    v3_refusals =
      Enum.map(AlgorithmPolicy.refusals(), fn {reason, status, code, message} ->
        Jason.OrderedObject.new(
          reason: Atom.to_string(reason),
          status: status,
          code: code,
          message: message
        )
      end)

    Jason.OrderedObject.new(
      version: @version,
      labels: [@classical_label, @pq_label],
      signature_header: Contract.signature_header(),
      signature_input_header: Contract.signature_input_header(),
      pq_key_id_header: @pq_key_id_header,
      deprecation_warning_header: @deprecation_warning_header,
      max_combined_header_bytes: @max_combined_header_bytes,
      components:
        Enum.map(components(), fn {name, from} ->
          Jason.OrderedObject.new(name: name, from: from)
        end),
      body:
        Jason.OrderedObject.new(
          component: Contract.body_component(),
          algorithm: Contract.body_algorithm()
        ),
      params:
        Enum.map(Contract.params() ++ [{"alg", "alg"}], fn {name, from} ->
          Jason.OrderedObject.new(name: name, from: from)
        end),
      policies: ["ecc_only", "hybrid_both", "pq_only"],
      algorithms: algorithms,
      lifetime_seconds: Contract.lifetime_seconds(),
      forwarded_headers: forwarded_headers(),
      v3_refusals: v3_refusals
    )
    |> Jason.encode!(pretty: true)
    |> Kernel.<>("\n")
  end

  @doc "Lowercase hex SHA-256 of the SIWA v3 contract JSON."
  def id(registry \\ AlgorithmPolicy.default_registry()) do
    :crypto.hash(:sha256, json(registry)) |> Base.encode16(case: :lower)
  end

  defp format_dt(nil), do: nil
  defp format_dt(%DateTime{} = dt), do: DateTime.to_iso8601(dt)
end
