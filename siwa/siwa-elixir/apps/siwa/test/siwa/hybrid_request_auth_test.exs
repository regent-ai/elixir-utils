defmodule Siwa.HybridRequestAuthTest do
  use ExUnit.Case, async: true

  alias Siwa.{HybridRequestAuth, LocalSigner, PostQuantum}

  @secp256k1_n 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

  defp setup_identity do
    {:ok, signer} = LocalSigner.new()
    {:ok, pq} = PostQuantum.generate_keypair()

    session = %{
      receipt: "test.receipt.token",
      key_id: signer.address,
      wallet_address: signer.address,
      chain_id: 8453
    }

    {signer, pq, session}
  end

  defp start_replay_store do
    {:ok, agent} = Agent.start_link(fn -> MapSet.new() end)

    fn key, _expires ->
      Agent.get_and_update(agent, fn seen ->
        if MapSet.member?(seen, key) do
          {{:error, :request_replayed}, seen}
        else
          {:ok, MapSet.put(seen, key)}
        end
      end)
    end
  end

  defp mutate_sig1_bytes(headers, fun) do
    [sig1_part, sig2_part] = String.split(headers["x-siwa-signature"], ", ", parts: 2)
    "sig1=:" <> rest = sig1_part
    raw_sig1 = rest |> String.trim_trailing(":") |> Base.decode64!()
    mutated = fun.(raw_sig1)
    new_sig1 = "sig1=:" <> Base.encode64(mutated) <> ":"
    Map.put(headers, "x-siwa-signature", "#{new_sig1}, #{sig2_part}")
  end

  test "blocks hybrid_both replay even when sig1 v-byte is flipped between 27/0 or 28/1" do
    if PostQuantum.supported?() do
      {signer, pq, session} = setup_identity()
      replay_store = start_replay_store()

      {:ok, req} =
        HybridRequestAuth.sign_request(
          %{method: "POST", path: "/api/action", authority: "api.regents.sh", body: ~s({"ok":1})},
          session,
          policy: :hybrid_both,
          ecc_signer: signer,
          pq_private_key: pq.private_key,
          pq_key_id: pq.pq_key_id
        )

      verify_opts = [
        agent_policy: :hybrid_both,
        high_water_policy: :hybrid_both,
        pq_public_key: pq.public_key,
        expected_pq_key_id: pq.pq_key_id,
        expected_key_id: signer.address,
        expected_wallet: signer.address,
        expected_chain_id: 8453,
        audience: "regents",
        authorities: ["api.regents.sh"],
        replay_store: replay_store
      ]

      assert {:ok, verified} = HybridRequestAuth.verify_request(req, verify_opts)
      assert verified.effective_policy == :hybrid_both

      # Flip v from 27->0 or 28->1 (still cryptographically valid under EIP-191)
      # Must STILL be blocked by canonical replay key!
      flipped_v_headers =
        mutate_sig1_bytes(req.headers, fn <<r_s::binary-size(64), v>> ->
          alt_v = if v >= 27, do: v - 27, else: v + 27
          r_s <> <<alt_v>>
        end)

      assert {:error, :request_replayed} ==
               HybridRequestAuth.verify_request(
                 %{req | headers: flipped_v_headers},
                 verify_opts
               )
    end
  end

  test "rejects EIP-155 v-byte (27->35 / 28->36) and high-s malleable sig1 on hybrid_both" do
    if PostQuantum.supported?() do
      {signer, pq, session} = setup_identity()
      replay_store = start_replay_store()

      {:ok, req} =
        HybridRequestAuth.sign_request(
          %{method: "GET", path: "/api/hello", authority: "api.regents.sh"},
          session,
          policy: :hybrid_both,
          ecc_signer: signer,
          pq_private_key: pq.private_key,
          pq_key_id: pq.pq_key_id
        )

      verify_opts = [
        agent_policy: :hybrid_both,
        high_water_policy: :hybrid_both,
        pq_public_key: pq.public_key,
        expected_pq_key_id: pq.pq_key_id,
        expected_key_id: signer.address,
        expected_wallet: signer.address,
        expected_chain_id: 8453,
        authorities: ["api.regents.sh"],
        replay_store: replay_store
      ]

      eip155_v_headers =
        mutate_sig1_bytes(req.headers, fn <<r_s::binary-size(64), v>> ->
          rec_id = if v >= 27, do: v - 27, else: v
          r_s <> <<35 + rec_id>>
        end)

      assert {:error, :signature_invalid} ==
               HybridRequestAuth.verify_request(
                 %{req | headers: eip155_v_headers},
                 verify_opts
               )

      high_s_headers =
        mutate_sig1_bytes(req.headers, fn <<r::unsigned-big-256, s::unsigned-big-256, v>> ->
          high_s = @secp256k1_n - s
          flipped_v = if v == 27, do: 28, else: 27
          <<r::unsigned-big-256, high_s::unsigned-big-256, flipped_v>>
        end)

      assert {:error, :signature_invalid} ==
               HybridRequestAuth.verify_request(
                 %{req | headers: high_s_headers},
                 verify_opts
               )

      # Original untouched request still succeeds (failed mutations did not consume replay slot)
      assert {:ok, _} = HybridRequestAuth.verify_request(req, verify_opts)
    end
  end

  test "enforces expires - created <= tolerance inside HybridRequestAuth" do
    if PostQuantum.supported?() do
      {signer, pq, session} = setup_identity()
      now = DateTime.utc_now() |> DateTime.truncate(:second)
      created = DateTime.to_unix(now, :second)

      {:ok, req} =
        HybridRequestAuth.sign_request(
          %{method: "GET", path: "/api/hello", authority: "api.regents.sh"},
          session,
          policy: :hybrid_both,
          ecc_signer: signer,
          pq_private_key: pq.private_key,
          pq_key_id: pq.pq_key_id,
          created_at: created,
          expires_at: created + 301
        )

      assert {:error, :request_lifetime_too_long} ==
               HybridRequestAuth.verify_request(
                 req,
                 agent_policy: :hybrid_both,
                 high_water_policy: :hybrid_both,
                 pq_public_key: pq.public_key,
                 expected_pq_key_id: pq.pq_key_id,
                 expected_key_id: signer.address,
                 expected_wallet: signer.address,
                 expected_chain_id: 8453,
                 authorities: ["api.regents.sh"],
                 now: now,
                 signature_tolerance_seconds: 300
               )
    end
  end

  test "enforces sig1.keyid matches expected_key_id and x-agent-key-id" do
    if PostQuantum.supported?() do
      {signer, pq, session} = setup_identity()

      {:ok, req} =
        HybridRequestAuth.sign_request(
          %{method: "GET", path: "/api/hello", authority: "api.regents.sh"},
          session,
          policy: :hybrid_both,
          ecc_signer: signer,
          pq_private_key: pq.private_key,
          pq_key_id: pq.pq_key_id
        )

      assert {:error, :signature_key_id_mismatch} ==
               HybridRequestAuth.verify_request(
                 req,
                 agent_policy: :hybrid_both,
                 high_water_policy: :hybrid_both,
                 pq_public_key: pq.public_key,
                 expected_pq_key_id: pq.pq_key_id,
                 expected_key_id: "0x000000000000000000000000000000000000dead",
                 expected_wallet: signer.address,
                 expected_chain_id: 8453,
                 authorities: ["api.regents.sh"]
               )
    end
  end
end
