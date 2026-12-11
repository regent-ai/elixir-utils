defmodule Siwa.EvmPersonalSignTest do
  use ExUnit.Case, async: true

  alias Siwa.EvmPersonalSign

  @secp256k1_n 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

  defp generate_wallet do
    priv = :crypto.strong_rand_bytes(32)
    {:ok, <<4, _::binary-size(64)>> = pub} = ExSecp256k1.create_public_key(priv)
    addr = EvmPersonalSign.public_key_to_address(pub)
    {"0x" <> Base.encode16(priv, case: :lower), addr}
  end

  test "accepts canonical low-s signatures with v in [0, 1, 27, 28]" do
    {priv, addr} = generate_wallet()
    msg = "siwa-canonical-signature-test"

    assert {:ok, sig} = EvmPersonalSign.sign_personal_signature(priv, msg)
    assert :ok == EvmPersonalSign.verify_personal_signature(msg, sig, addr)

    # Also verify canonical v in [0, 1] maps to the same recovery id
    {:ok, <<r_s::binary-size(64), v>>} = EvmPersonalSign.signature_bytes(sig)
    assert v in [27, 28]
    alt_sig = "0x" <> Base.encode16(r_s <> <<v - 27>>, case: :lower)
    assert :ok == EvmPersonalSign.verify_personal_signature(msg, alt_sig, addr)
  end

  test "rejects EIP-155 and non-canonical v values (v >= 35 or outside [0, 1, 27, 28])" do
    {priv, addr} = generate_wallet()
    msg = "siwa-v-malleability-test"

    assert {:ok, sig} = EvmPersonalSign.sign_personal_signature(priv, msg)
    {:ok, <<r_s::binary-size(64), v>>} = EvmPersonalSign.signature_bytes(sig)
    rec_id = v - 27

    for bad_v <- [2, 26, 29, 35 + rec_id, 37 + rec_id, 100 + rec_id, 255] do
      mutated = "0x" <> Base.encode16(r_s <> <<bad_v>>, case: :lower)

      assert {:error, :invalid_recovery_id} ==
               EvmPersonalSign.verify_personal_signature(msg, mutated, addr)
    end
  end

  test "rejects EIP-2 high-s malleable ECDSA signatures" do
    {priv, addr} = generate_wallet()
    msg = "siwa-high-s-malleability-test"

    assert {:ok, sig} = EvmPersonalSign.sign_personal_signature(priv, msg)

    {:ok, <<r::unsigned-big-256, s::unsigned-big-256, v>>} =
      EvmPersonalSign.signature_bytes(sig)

    high_s = @secp256k1_n - s
    flipped_v = if v == 27, do: 28, else: 27

    malleable_bytes = <<r::unsigned-big-256, high_s::unsigned-big-256, flipped_v>>
    malleable_sig = "0x" <> Base.encode16(malleable_bytes, case: :lower)

    assert {:error, :invalid_signature} == EvmPersonalSign.compact_signature(malleable_sig)

    assert {:error, :invalid_signature} ==
             EvmPersonalSign.verify_personal_signature(msg, malleable_sig, addr)
  end

  test "rejects zero r or s" do
    zero_r = "0x" <> Base.encode16(<<0::256, 1::256, 27>>, case: :lower)
    zero_s = "0x" <> Base.encode16(<<1::256, 0::256, 27>>, case: :lower)

    assert {:error, :invalid_signature} == EvmPersonalSign.compact_signature(zero_r)
    assert {:error, :invalid_signature} == EvmPersonalSign.compact_signature(zero_s)
  end
end
