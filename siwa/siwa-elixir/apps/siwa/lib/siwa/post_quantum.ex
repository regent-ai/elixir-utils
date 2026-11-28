defmodule Siwa.PostQuantum do
  @moduledoc """
  Native Erlang/OTP 28.1+ (OpenSSL 3.5+) FIPS 204 `ML-DSA-65` signing and
  verification for SIWA v3 hybrid post-quantum agent credentials.

  Uses OTP's built-in `:crypto` implementation exclusively—zero external
  `liboqs` NIFs or C extensions.
  """

  @algorithm :mldsa65
  @algorithm_name "mldsa65"
  @public_key_bytes 1_952
  @signature_bytes 3_309
  @enrollment_domain_prefix "siwa-v3-enroll\n"

  @type keypair :: %{
          algorithm: String.t(),
          pq_key_id: String.t(),
          public_key: binary(),
          private_key: binary()
        }

  @doc "True when the running OTP `:crypto` NIF supports native FIPS 204 `ML-DSA-65`."
  @spec supported?() :: boolean()
  def supported?, do: @algorithm in :crypto.supports(:public_keys)

  @doc "Canonical SIWA algorithm name for FIPS 204 ML-DSA-65."
  @spec algorithm_name() :: String.t()
  def algorithm_name, do: @algorithm_name

  @doc "Expected raw public key size in bytes for ML-DSA-65 (1,952 bytes)."
  @spec public_key_bytes() :: pos_integer()
  def public_key_bytes, do: @public_key_bytes

  @doc "Expected raw signature size in bytes for ML-DSA-65 (3,309 bytes)."
  @spec signature_bytes() :: pos_integer()
  def signature_bytes, do: @signature_bytes

  @doc """
  Generates a fresh FIPS 204 `ML-DSA-65` keypair and derives its canonical
  `pq_key_id` (`"mldsa65:" <> lowercase_sha256_hex(public_key)`).
  """
  @spec generate_keypair() :: {:ok, keypair()} | {:error, :pq_algorithm_unsupported}
  def generate_keypair do
    if supported?() do
      {public_key, private_key} = :crypto.generate_key(@algorithm, [])

      {:ok,
       %{
         algorithm: @algorithm_name,
         pq_key_id: key_id(public_key),
         public_key: public_key,
         private_key: private_key
       }}
    else
      {:error, :pq_algorithm_unsupported}
    end
  end

  @doc """
  Derives the canonical `pq_key_id` from a raw 1,952-byte `ML-DSA-65` public key.
  """
  @spec key_id(binary()) :: String.t()
  def key_id(public_key)
      when is_binary(public_key) and byte_size(public_key) == @public_key_bytes do
    digest = :crypto.hash(:sha256, public_key) |> Base.encode16(case: :lower)
    "#{@algorithm_name}:#{digest}"
  end

  @doc "Validates that a raw public key binary matches exact `ML-DSA-65` length."
  @spec validate_public_key(term()) :: :ok | {:error, :pq_algorithm_unsupported}
  def validate_public_key(public_key)
      when is_binary(public_key) and byte_size(public_key) == @public_key_bytes,
      do: :ok

  def validate_public_key(_other), do: {:error, :pq_algorithm_unsupported}

  @doc "Signs an arbitrary binary `message` with a native `ML-DSA-65` private key."
  @spec sign(binary(), binary()) ::
          {:ok, binary()} | {:error, :pq_algorithm_unsupported | :pq_signature_invalid}
  def sign(message, private_key) when is_binary(message) and is_binary(private_key) do
    if supported?() do
      signature = :crypto.sign(@algorithm, :none, message, private_key)

      if byte_size(signature) == @signature_bytes,
        do: {:ok, signature},
        else: {:error, :pq_signature_invalid}
    else
      {:error, :pq_algorithm_unsupported}
    end
  rescue
    _ -> {:error, :pq_signature_invalid}
  end

  def sign(_message, _private_key), do: {:error, :pq_signature_invalid}

  @doc """
  Verifies a raw 3,309-byte `ML-DSA-65` `signature` over `message` against a
  raw 1,952-byte `public_key`. Fails closed on any length mismatch or runtime
  incompatibility.
  """
  @spec verify(binary(), binary(), binary()) ::
          :ok | {:error, :pq_algorithm_unsupported | :pq_signature_invalid}
  def verify(message, signature, public_key)
      when is_binary(message) and is_binary(signature) and is_binary(public_key) do
    cond do
      not supported?() ->
        {:error, :pq_algorithm_unsupported}

      byte_size(public_key) != @public_key_bytes ->
        {:error, :pq_algorithm_unsupported}

      byte_size(signature) != @signature_bytes ->
        {:error, :pq_signature_invalid}

      :crypto.verify(@algorithm, :none, message, signature, public_key) ->
        :ok

      true ->
        {:error, :pq_signature_invalid}
    end
  rescue
    _ -> {:error, :pq_signature_invalid}
  end

  def verify(_message, _signature, _public_key), do: {:error, :pq_signature_invalid}

  @doc """
  Signs a domain-separated SIWA v3 enrollment challenge
  (`"siwa-v3-enroll\\n" <> challenge_message`) for dual Proof-of-Possession.
  """
  @spec sign_enrollment(String.t(), binary()) ::
          {:ok, binary()} | {:error, :pq_algorithm_unsupported | :pq_signature_invalid}
  def sign_enrollment(challenge_message, private_key) when is_binary(challenge_message) do
    sign(@enrollment_domain_prefix <> challenge_message, private_key)
  end

  @doc """
  Verifies a domain-separated SIWA v3 enrollment Proof-of-Possession signature.
  """
  @spec verify_enrollment(String.t(), binary(), binary()) ::
          :ok | {:error, :pq_algorithm_unsupported | :pq_signature_invalid}
  def verify_enrollment(challenge_message, signature, public_key)
      when is_binary(challenge_message) do
    verify(@enrollment_domain_prefix <> challenge_message, signature, public_key)
  end
end
