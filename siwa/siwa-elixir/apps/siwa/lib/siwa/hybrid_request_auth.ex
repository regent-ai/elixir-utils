defmodule Siwa.HybridRequestAuth do
  @moduledoc """
  SIWA v3 RFC 9421 multi-signature (`sig1` + `sig2`) request signer and
  verifier implementing hybrid `ECC + ML-DSA-65` and `ML-DSA-65`-only
  authentication with explicit algorithm expiry and downgrade rejection.

  - In `:hybrid_both` mode, **both** `sig1` (`evm-eip191`) **and** `sig2`
    (`mldsa65`) must verify over the exact same canonical signature base
    (including `x-siwa-pq-key-id`, identical `created`, `expires`, and `nonce`).
  - In `:pq_only` mode, `sig2` (`mldsa65`) alone is accepted and classical
    `ecc_only` requests fail closed with `:ecc_policy_retired`.
  - Algorithm deprecation (`deprecated_after`) returns warning headers
    (`x-siwa-alg-deprecated`); retirement (`retired_after`) fails closed with
    `:algorithm_deprecated_retired`.
  - Monotonic downgrade attempts below the enrolled policy tier or recorded
    `alg_version` fail closed with `:algorithm_downgrade_refused`.
  """

  alias Siwa.{AlgorithmPolicy, Contract, ContractV3, PostQuantum, RequestAuth, WalletSignature}

  @default_tolerance_seconds 300
  @sig_header Contract.signature_header()
  @sig_input_header Contract.signature_input_header()
  @pq_key_id_header ContractV3.pq_key_id_header()
  @receipt_header Contract.header_for("receipt")
  @key_id_header Contract.header_for("key_id")
  @timestamp_header Contract.header_for("created")
  @wallet_header Contract.header_for("wallet_address")
  @chain_header Contract.header_for("chain_id")
  @body_component Contract.body_component()

  @doc """
  Signs an HTTP request under SIWA v3 policy `:hybrid_both` or `:pq_only`.

  Options:
  - `:policy` (`:hybrid_both` default, or `:pq_only`)
  - `:ecc_signer` (required when `policy == :hybrid_both`, e.g. `Siwa.LocalSigner`)
  - `:pq_private_key` (required, raw native OTP `ML-DSA-65` private key)
  - `:pq_key_id` (required, `"mldsa65:<sha256>"`)
  - `:created_at`, `:expires_at`, `:expires_in_seconds`, `:nonce`
  """
  @spec sign_request(map(), map(), keyword()) :: {:ok, map()} | {:error, atom()}
  def sign_request(
        request,
        %{receipt: receipt, key_id: key_id, wallet_address: wallet_address, chain_id: chain_id},
        opts
      ) do
    request = RequestAuth.normalize_request(request)
    policy = Keyword.get(opts, :policy, :hybrid_both)

    with {:ok, policy} <- AlgorithmPolicy.parse_policy(policy),
         true <- policy in [:hybrid_both, :pq_only] || {:error, :pq_algorithm_unsupported},
         {:ok, pq_key_id} <- fetch_binary(opts, :pq_key_id, :pq_signature_invalid),
         {:ok, pq_priv} <- fetch_binary(opts, :pq_private_key, :pq_signature_invalid),
         :ok <- ensure_authority(request.authority),
         {:ok, created, expires} <- signing_window(opts),
         nonce <- Keyword.get_lazy(opts, :nonce, &random_nonce/0),
         unsigned <-
           build_unsigned_headers(
             request,
             receipt,
             key_id,
             wallet_address,
             chain_id,
             pq_key_id,
             created
           ),
         components <- covered_components(unsigned),
         {:ok, sig_input, sig_header} <-
           build_signatures(
             policy,
             request,
             unsigned,
             components,
             %{
               created: created,
               expires: expires,
               nonce: nonce,
               key_id: key_id,
               pq_key_id: pq_key_id
             },
             opts,
             pq_priv
           ) do
      headers =
        request.headers
        |> Map.merge(unsigned)
        |> Map.put(@sig_input_header, sig_input)
        |> Map.put(@sig_header, sig_header)

      {:ok, Map.put(request, :headers, headers)}
    end
  end

  @doc """
  Verifies a SIWA v3 signed request against explicit agent/site policies,
  algorithm expiry schedules, and monotonic downgrade invariants.

  Options:
  - `:agent_policy` (`:ecc_only | :hybrid_both | :pq_only`, default `:ecc_only`)
  - `:site_min_policy` (`:ecc_only | :hybrid_both | :pq_only`, default `:ecc_only`)
  - `:high_water_policy` (optional enrolled policy floor for downgrade detection)
  - `:high_water_alg_versions` (optional map `%{"mldsa65" => "mldsa65@v1"}`)
  - `:pq_public_key` (raw 1,952-byte `ML-DSA-65` public key bound to `pq_key_id`)
  - `:expected_pq_key_id` (optional expected `x-siwa-pq-key-id`)
  - `:expected_key_id` (optional expected classical `sig1` `keyid`; always bound to `x-agent-key-id`)
  - `:expected_wallet` (required for `:ecc_only` / `:hybrid_both`)
  - `:expected_chain_id` (optional chain binding check)
  - `:audience` (optional audience bound into the replay key; falls back to `@authority`)
  - `:body_digest` (optional verified body digest bound into the replay key)
  - `:authorities` (list of allowed `@authority` hosts)
  - `:registry` (algorithm deprecation/retirement schedule, defaults to `AlgorithmPolicy.default_registry/0`)
  - `:now` (`DateTime.t()`, defaults to `DateTime.utc_now()`)
  - `:replay_store` (optional `fun/2` or module implementing `consume/2`)
  - `:chain_rpcs` (optional smart-wallet RPC config)
  """
  @spec verify_request(map(), keyword()) :: {:ok, map()} | {:error, atom()}
  def verify_request(request, opts \\ []) do
    request = RequestAuth.normalize_request(request)
    now = Keyword.get_lazy(opts, :now, &DateTime.utc_now/0)
    registry = Keyword.get(opts, :registry, AlgorithmPolicy.default_registry())

    with {:ok, agent_policy} <-
           AlgorithmPolicy.parse_policy(Keyword.get(opts, :agent_policy, :ecc_only)),
         {:ok, site_min_policy} <-
           AlgorithmPolicy.parse_policy(Keyword.get(opts, :site_min_policy, :ecc_only)),
         effective <- AlgorithmPolicy.effective_policy(agent_policy, site_min_policy),
         :ok <- ensure_allowed_authority(request.authority, Keyword.get(opts, :authorities, [])),
         :ok <- check_header_size_budget(request.headers),
         {:ok, inputs} <- parse_signature_inputs(Map.get(request.headers, @sig_input_header)),
         {:ok, sigs} <- parse_signatures(Map.get(request.headers, @sig_header)),
         {:ok, presented_policy} <- classify_presented_policy(inputs, sigs),
         :ok <- enforce_policy_and_downgrade(presented_policy, effective, opts),
         {:ok, warnings} <- evaluate_algorithms(inputs, now, registry, opts),
         :ok <- verify_body_digest(request),
         {:ok, verification} <-
           verify_for_policy(effective, request, inputs, sigs, now, opts),
         :ok <- consume_hybrid_replay(request, inputs, opts) do
      {:ok,
       Map.merge(verification, %{
         effective_policy: effective,
         presented_policy: presented_policy,
         warnings: warnings
       })}
    end
  end

  # --- Signing helpers ---

  defp build_signatures(:hybrid_both, request, unsigned, components, meta, opts, pq_priv) do
    with {:ok, ecc_signer} <- fetch_opt(opts, :ecc_signer, :signature_invalid),
         sig1_params <- format_params(components, meta, meta.key_id, "evm-eip191"),
         sig2_params <- format_params(components, meta, meta.pq_key_id, "mldsa65"),
         base1 <- build_signing_base(request, unsigned, components, sig1_params),
         base2 <- build_signing_base(request, unsigned, components, sig2_params),
         {:ok, "0x" <> ecc_hex} <- signer_module(ecc_signer).sign_message(ecc_signer, base1),
         {:ok, ecc_bytes} <- Base.decode16(ecc_hex, case: :mixed),
         {:ok, pq_bytes} <- PostQuantum.sign(base2, pq_priv) do
      sig_input = "sig1=#{sig1_params}, sig2=#{sig2_params}"
      sig_header = "sig1=:#{Base.encode64(ecc_bytes)}:, sig2=:#{Base.encode64(pq_bytes)}:"
      {:ok, sig_input, sig_header}
    else
      :error -> {:error, :signature_invalid}
      {:error, reason} -> {:error, reason}
    end
  end

  defp build_signatures(:pq_only, request, unsigned, components, meta, _opts, pq_priv) do
    sig2_params = format_params(components, meta, meta.pq_key_id, "mldsa65")
    base2 = build_signing_base(request, unsigned, components, sig2_params)

    with {:ok, pq_bytes} <- PostQuantum.sign(base2, pq_priv) do
      {:ok, "sig2=#{sig2_params}", "sig2=:#{Base.encode64(pq_bytes)}:"}
    end
  end

  defp build_unsigned_headers(
         request,
         receipt,
         key_id,
         wallet_address,
         chain_id,
         pq_key_id,
         created
       ) do
    base = %{
      @receipt_header => receipt,
      @key_id_header => key_id,
      @timestamp_header => Integer.to_string(created),
      @wallet_header => wallet_address,
      @chain_header => Integer.to_string(chain_id),
      @pq_key_id_header => pq_key_id
    }

    case request.body do
      body when is_binary(body) and byte_size(body) > 0 ->
        Map.put(base, @body_component, RequestAuth.content_digest_for_body(body))

      _ ->
        base
    end
  end

  defp covered_components(headers) do
    base = Enum.map(ContractV3.components(), &elem(&1, 0))
    if Map.has_key?(headers, @body_component), do: base ++ [@body_component], else: base
  end

  defp format_params(components, meta, keyid, alg) do
    comps = Enum.map_join(components, " ", &~s("#{&1}"))

    "(#{comps});created=#{meta.created};expires=#{meta.expires};nonce=\"#{meta.nonce}\";keyid=\"#{keyid}\";alg=\"#{alg}\""
  end

  defp build_signing_base(request, headers, components, sig_params) do
    lines =
      Enum.map(components, fn component ->
        value =
          case component do
            "@method" -> String.downcase(request.method)
            "@path" -> request.path
            "@authority" -> request.authority
            header -> Map.fetch!(headers, header)
          end

        ~s("#{component}": #{value})
      end)

    Enum.join(lines ++ [~s("@signature-params": #{sig_params})], "\n")
  end

  # --- Verification helpers ---

  defp classify_presented_policy(inputs, sigs) do
    has_sig1 = Map.has_key?(inputs, "sig1") and Map.has_key?(sigs, "sig1")
    has_sig2 = Map.has_key?(inputs, "sig2") and Map.has_key?(sigs, "sig2")

    cond do
      has_sig1 and has_sig2 -> {:ok, :hybrid_both}
      has_sig2 and not has_sig1 -> {:ok, :pq_only}
      has_sig1 and not has_sig2 -> {:ok, :ecc_only}
      true -> {:error, :invalid_signature_header}
    end
  end

  defp enforce_policy_and_downgrade(presented, effective, opts) do
    high_water = Keyword.get(opts, :high_water_policy)

    cond do
      not is_nil(high_water) and
          AlgorithmPolicy.check_policy_downgrade(presented, high_water) != :ok ->
        {:error, :algorithm_downgrade_refused}

      effective == :pq_only and presented == :ecc_only ->
        {:error, :ecc_policy_retired}

      effective == :pq_only and presented != :pq_only ->
        {:error, :ecc_policy_retired}

      effective == :hybrid_both and presented == :ecc_only ->
        {:error, :pq_signature_required}

      effective == :hybrid_both and presented != :hybrid_both ->
        {:error, :signature_invalid}

      true ->
        :ok
    end
  end

  defp evaluate_algorithms(inputs, now, registry, opts) do
    high_water_versions = Keyword.get(opts, :high_water_alg_versions, %{})

    Enum.reduce_while(inputs, {:ok, []}, fn {_label, parsed}, {:ok, warnings} ->
      alg = parsed.alg || "evm-eip191"

      with :ok <- check_alg_version(alg, registry, high_water_versions),
           eval <- AlgorithmPolicy.evaluate_algorithm(alg, now, registry) do
        case eval do
          :ok -> {:cont, {:ok, warnings}}
          {:warn, header_val} -> {:cont, {:ok, warnings ++ [header_val]}}
          {:error, reason} -> {:halt, {:error, reason}}
        end
      else
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
  end

  defp check_alg_version(alg, registry, high_water_versions) do
    presented_version =
      case Map.get(registry, alg) do
        %{alg_version: v} -> v
        _ -> nil
      end

    AlgorithmPolicy.check_version_downgrade(presented_version, Map.get(high_water_versions, alg))
  end

  defp verify_for_policy(:hybrid_both, request, inputs, sigs, now, opts) do
    with {:ok, sig1} <- Map.fetch(inputs, "sig1"),
         {:ok, sig2} <- Map.fetch(inputs, "sig2"),
         :ok <- ensure_shared_binding(sig1, sig2),
         :ok <- ensure_window(sig1, request.headers, now, opts),
         :ok <- ensure_v3_components(sig1.components, request),
         :ok <- verify_pq_part(request, sig2, Map.fetch!(sigs, "sig2"), opts),
         {:ok, ecc_method} <- verify_ecc_part(request, sig1, Map.fetch!(sigs, "sig1"), opts) do
      {:ok,
       %{
         verified_algs: ["evm-eip191", "mldsa65"],
         ecc_method: ecc_method,
         pq_key_id: Map.get(request.headers, @pq_key_id_header)
       }}
    else
      :error -> {:error, :pq_signature_required}
      {:error, reason} -> {:error, reason}
    end
  end

  defp verify_for_policy(:pq_only, request, inputs, sigs, now, opts) do
    with {:ok, sig2} <- Map.fetch(inputs, "sig2"),
         :ok <- ensure_window(sig2, request.headers, now, opts),
         :ok <- ensure_v3_components(sig2.components, request),
         :ok <- verify_pq_part(request, sig2, Map.fetch!(sigs, "sig2"), opts) do
      {:ok,
       %{
         verified_algs: ["mldsa65"],
         ecc_method: nil,
         pq_key_id: Map.get(request.headers, @pq_key_id_header)
       }}
    else
      :error -> {:error, :pq_signature_required}
      {:error, reason} -> {:error, reason}
    end
  end

  defp verify_for_policy(:ecc_only, request, inputs, sigs, now, opts) do
    with {:ok, sig1} <- Map.fetch(inputs, "sig1"),
         :ok <- ensure_window(sig1, request.headers, now, opts),
         {:ok, ecc_method} <- verify_ecc_part(request, sig1, Map.fetch!(sigs, "sig1"), opts) do
      {:ok, %{verified_algs: ["evm-eip191"], ecc_method: ecc_method, pq_key_id: nil}}
    else
      :error -> {:error, :invalid_signature_header}
      {:error, reason} -> {:error, reason}
    end
  end

  defp verify_pq_part(request, sig2, sig2_bytes, opts) do
    header_pq_id = Map.get(request.headers, @pq_key_id_header)
    expected_pq_id = Keyword.get(opts, :expected_pq_key_id)

    with {:ok, pub} <- fetch_binary(opts, :pq_public_key, :pq_signature_invalid),
         :ok <- PostQuantum.validate_public_key(pub),
         derived_id <- PostQuantum.key_id(pub),
         true <- sig2.alg == "mldsa65" || {:error, :pq_algorithm_unsupported},
         true <- header_pq_id == derived_id || {:error, :pq_signature_invalid},
         true <- sig2.keyid == derived_id || {:error, :pq_signature_invalid},
         true <-
           (is_nil(expected_pq_id) or expected_pq_id == derived_id) ||
             {:error, :pq_signature_invalid},
         base <- build_signing_base(request, request.headers, sig2.components, sig2.raw_params) do
      PostQuantum.verify(base, sig2_bytes, pub)
    end
  end

  defp verify_ecc_part(request, sig1, sig1_bytes, opts) do
    with {:ok, wallet} <- fetch_binary(opts, :expected_wallet, :signature_invalid),
         :ok <- ensure_sig1_key_id(sig1, request.headers, opts),
         true <- (sig1.alg || "evm-eip191") == "evm-eip191" || {:error, :pq_algorithm_unsupported},
         base <- build_signing_base(request, request.headers, sig1.components, sig1.raw_params),
         hex_sig <- "0x" <> Base.encode16(sig1_bytes, case: :lower) do
      chain_id = Keyword.get(opts, :expected_chain_id)
      rpc = opts |> Keyword.get(:chain_rpcs, %{}) |> Map.get(chain_id, [])

      if rpc == [] do
        case WalletSignature.verify_key(wallet, base, hex_sig) do
          :ok -> {:ok, :eoa_recovery}
          {:error, :signature_invalid} -> {:error, :signature_invalid}
        end
      else
        case WalletSignature.verify(wallet, base, hex_sig, rpc) do
          {:ok, method} -> {:ok, method}
          {:error, :signature_invalid} -> {:error, :signature_invalid}
          {:error, {:lookup_failed, _}} -> {:error, :signature_lookup_failed}
        end
      end
    end
  end

  defp ensure_sig1_key_id(sig1, headers, opts) do
    header_key_id = Map.get(headers, @key_id_header)
    expected_key_id = Keyword.get(opts, :expected_key_id)

    cond do
      not is_binary(header_key_id) or header_key_id == "" ->
        {:error, :signature_key_id_mismatch}

      sig1.keyid != header_key_id ->
        {:error, :signature_key_id_mismatch}

      is_binary(expected_key_id) and sig1.keyid != expected_key_id ->
        {:error, :signature_key_id_mismatch}

      true ->
        :ok
    end
  end

  defp ensure_shared_binding(sig1, sig2) do
    if sig1.components == sig2.components and
         sig1.created == sig2.created and
         sig1.expires == sig2.expires and
         sig1.nonce == sig2.nonce do
      :ok
    else
      {:error, :invalid_signature_input}
    end
  end

  defp ensure_v3_components(components, request) do
    expected = covered_components(request.headers)
    if components == expected, do: :ok, else: {:error, :missing_covered_components}
  end

  defp ensure_window(parsed, headers, now, opts) do
    now_s = DateTime.to_unix(now, :second)
    tol = Keyword.get(opts, :signature_tolerance_seconds, @default_tolerance_seconds)

    with ts when is_binary(ts) <- Map.get(headers, @timestamp_header),
         {header_ts, ""} <- Integer.parse(String.trim(ts)) do
      cond do
        header_ts != parsed.created -> {:error, :timestamp_mismatch}
        parsed.expires - parsed.created > tol -> {:error, :request_lifetime_too_long}
        parsed.created > now_s + tol -> {:error, :request_not_yet_valid}
        parsed.created < now_s - tol -> {:error, :request_too_old}
        parsed.expires <= now_s -> {:error, :request_expired}
        true -> :ok
      end
    else
      _ -> {:error, :invalid_timestamp}
    end
  end

  defp verify_body_digest(%{body: body, headers: headers})
       when is_binary(body) and byte_size(body) > 0 do
    expected = RequestAuth.content_digest_for_body(body)

    if Map.get(headers, @body_component) == expected,
      do: :ok,
      else: {:error, :content_digest_mismatch}
  end

  defp verify_body_digest(_request), do: :ok

  defp consume_hybrid_replay(request, inputs, opts) do
    case Keyword.get(opts, :replay_store) do
      nil ->
        :ok

      store ->
        primary = Map.get(inputs, "sig2") || Map.fetch!(inputs, "sig1")

        wallet =
          (Keyword.get(opts, :expected_wallet) || Map.get(request.headers, @wallet_header) || "")
          |> String.downcase()

        chain_id = replay_chain_id(request.headers, opts)
        aud = Keyword.get(opts, :audience) || request.authority || ""
        body_digest = replay_body_digest(request, opts)

        hash_input =
          Jason.encode!([
            "siwa_v3",
            wallet,
            chain_id,
            aud,
            primary.nonce,
            String.upcase(request.method),
            request.path,
            body_digest
          ])

        key = "h1:" <> (:crypto.hash(:sha256, hash_input) |> Base.encode16(case: :lower))

        case store do
          fun when is_function(fun, 2) -> fun.(key, primary.expires)
          mod when is_atom(mod) -> mod.consume(key, primary.expires)
        end
    end
  end

  defp replay_chain_id(headers, opts) do
    case Keyword.get(opts, :expected_chain_id) do
      id when is_integer(id) ->
        id

      _ ->
        raw = Map.get(headers, @chain_header, "")

        case Integer.parse(String.trim(raw)) do
          {id, ""} -> id
          _ -> raw
        end
    end
  end

  defp replay_body_digest(request, opts) do
    raw = Keyword.get(opts, :body_digest) || Map.get(request.headers, @body_component)

    if raw in [nil, "", RequestAuth.content_digest_for_body("")],
      do: "",
      else: raw
  end

  # --- RFC 9421 dictionary parsing ---

  defp parse_signature_inputs(header) when is_binary(header) do
    header
    |> String.split(",", trim: true)
    |> Enum.reduce_while({:ok, %{}}, fn item, {:ok, acc} ->
      case parse_single_input(String.trim(item)) do
        {:ok, label, parsed} when not is_map_key(acc, label) ->
          {:cont, {:ok, Map.put(acc, label, parsed)}}

        _ ->
          {:halt, {:error, :invalid_signature_input}}
      end
    end)
  end

  defp parse_signature_inputs(_), do: {:error, :invalid_signature_input}

  defp parse_single_input(item) do
    regex = ~r/\A(?<label>sig[12])=(?<raw>\((?<components>[^)]+)\)(?<params>(?:;.+)*))\z/

    with %{"label" => label, "raw" => raw, "components" => comps_blob, "params" => params_blob} <-
           Regex.named_captures(regex, item),
         {:ok, components} <- parse_components(comps_blob),
         {:ok, params} <- parse_params(params_blob) do
      {:ok, label,
       %{
         components: components,
         created: params.created,
         expires: params.expires,
         nonce: params.nonce,
         keyid: params.keyid,
         alg: params.alg,
         raw_params: raw
       }}
    else
      _ -> {:error, :invalid_signature_input}
    end
  end

  defp parse_components(blob) do
    tokens = String.split(blob, ~r/\s+/, trim: true)

    if tokens != [] and
         Enum.all?(tokens, &(String.starts_with?(&1, "\"") and String.ends_with?(&1, "\""))) do
      {:ok, Enum.map(tokens, &String.trim(&1, "\""))}
    else
      {:error, :invalid_signature_input}
    end
  end

  defp parse_params(blob) do
    entries =
      blob
      |> String.split(";", trim: true)
      |> Enum.reduce_while({:ok, %{}}, fn part, {:ok, acc} ->
        case String.split(part, "=", parts: 2) do
          [k, v] when not is_map_key(acc, k) ->
            {:cont, {:ok, Map.put(acc, k, String.trim(v, "\""))}}

          _ ->
            {:halt, {:error, :invalid_signature_input}}
        end
      end)

    with {:ok, map} <- entries,
         {created, ""} <- Integer.parse(Map.get(map, "created", "")),
         {expires, ""} <- Integer.parse(Map.get(map, "expires", "")),
         true <- created > 0 and expires > created,
         nonce when is_binary(nonce) and nonce != "" <- Map.get(map, "nonce"),
         keyid when is_binary(keyid) and keyid != "" <- Map.get(map, "keyid") do
      {:ok,
       %{
         created: created,
         expires: expires,
         nonce: nonce,
         keyid: keyid,
         alg: Map.get(map, "alg")
       }}
    else
      _ -> {:error, :invalid_signature_input}
    end
  end

  defp parse_signatures(header) when is_binary(header) do
    header
    |> String.split(",", trim: true)
    |> Enum.reduce_while({:ok, %{}}, fn item, {:ok, acc} ->
      case Regex.named_captures(
             ~r/\A(?<label>sig[12])=:(?<payload>[A-Za-z0-9+\/=]+):\z/,
             String.trim(item)
           ) do
        %{"label" => label, "payload" => payload} when not is_map_key(acc, label) ->
          case Base.decode64(payload) do
            {:ok, bytes} when byte_size(bytes) > 0 ->
              {:cont, {:ok, Map.put(acc, label, bytes)}}

            _ ->
              {:halt, {:error, :invalid_signature_header}}
          end

        _ ->
          {:halt, {:error, :invalid_signature_header}}
      end
    end)
  end

  defp parse_signatures(_), do: {:error, :invalid_signature_header}

  defp check_header_size_budget(headers) do
    forwarded = [@body_component | ContractV3.forwarded_headers()]

    total_bytes =
      Enum.reduce(forwarded, 0, fn name, acc ->
        case Map.get(headers, name) do
          val when is_binary(val) -> acc + byte_size(val)
          _ -> acc
        end
      end)

    if total_bytes <= ContractV3.max_combined_header_bytes() do
      :ok
    else
      {:error, :invalid_signature_header}
    end
  end

  defp ensure_authority(authority) when is_binary(authority) and authority != "", do: :ok
  defp ensure_authority(_), do: {:error, :authority_required}

  defp ensure_allowed_authority(_authority, []), do: :ok

  defp ensure_allowed_authority(authority, authorities) do
    if is_binary(authority) and authority in authorities,
      do: :ok,
      else: {:error, :authority_mismatch}
  end

  defp signing_window(opts) do
    created =
      case Keyword.get(opts, :created_at) do
        %DateTime{} = dt -> DateTime.to_unix(dt, :second)
        int when is_integer(int) and int > 0 -> int
        nil -> DateTime.utc_now() |> DateTime.to_unix(:second)
      end

    expires =
      case Keyword.get(opts, :expires_at) do
        %DateTime{} = dt -> DateTime.to_unix(dt, :second)
        int when is_integer(int) and int > created -> int
        nil -> created + Keyword.get(opts, :expires_in_seconds, Contract.lifetime_seconds())
      end

    {:ok, created, expires}
  end

  defp random_nonce do
    nonce = 16 |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false)
    "sig-nonce-" <> binary_part(nonce, 0, 16)
  end

  defp fetch_binary(opts, key, error) do
    case Keyword.get(opts, key) do
      val when is_binary(val) and byte_size(val) > 0 -> {:ok, val}
      _ -> {:error, error}
    end
  end

  defp fetch_opt(opts, key, error) do
    case Keyword.fetch(opts, key) do
      {:ok, val} when not is_nil(val) -> {:ok, val}
      _ -> {:error, error}
    end
  end

  defp signer_module(%module{}), do: module
end
