defmodule Siwa.WalletSignatureTest do
  use ExUnit.Case, async: true

  alias Siwa.WalletSignature

  @multicall3 "0xca11bde05977b3631167028862be2a173976ca11"
  @erc6492_suffix :binary.copy(<<0x64, 0x92>>, 16)
  @is_valid_signature binary_part(ExKeccak.hash_256("isValidSignature(bytes32,bytes)"), 0, 4)
  @erc1271_magic @is_valid_signature <> <<0::224>>
  @wallet "0x1111111111111111111111111111111111111111"
  @factory "0x2222222222222222222222222222222222222222"

  defp word(v), do: <<v::256>>

  defp dynamic_bytes(value) do
    padding = rem(32 - rem(byte_size(value), 32), 32)
    word(byte_size(value)) <> value <> <<0::size(padding * 8)>>
  end

  defp build_erc6492_sig(factory_hex, factory_calldata, inner_sig) do
    factory_bytes =
      factory_hex
      |> String.trim_leading("0x")
      |> Base.decode16!(case: :mixed)

    encoded_calldata = dynamic_bytes(factory_calldata)
    encoded_inner = dynamic_bytes(inner_sig)
    calldata_offset = 96
    inner_offset = 96 + byte_size(encoded_calldata)

    wrapped =
      <<0::96>> <>
        factory_bytes <>
        word(calldata_offset) <>
        word(inner_offset) <>
        encoded_calldata <>
        encoded_inner

    "0x" <> Base.encode16(wrapped <> @erc6492_suffix, case: :lower)
  end

  # Encodes aggregate3 result array `Result[]` where the last item is `{true, @erc1271_magic}`.
  defp aggregate3_ok_result(count) do
    tuple = word(1) <> word(64) <> dynamic_bytes(@erc1271_magic)
    tuples = List.duplicate(tuple, count)

    {offsets, _} =
      Enum.map_reduce(tuples, 32 * count, fn item, acc -> {word(acc), acc + byte_size(item)} end)

    raw = IO.iodata_to_binary([word(32), word(count), offsets, tuples])
    "0x" <> Base.encode16(raw, case: :lower)
  end

  # Minimal local HTTP JSON-RPC stub server capturing every JSON-RPC call.
  defp start_rpc_stub(handler) do
    {:ok, listen} =
      :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true, ip: {127, 0, 0, 1}])

    {:ok, port} = :inet.port(listen)
    {:ok, log_agent} = Agent.start_link(fn -> [] end)

    pid =
      spawn_link(fn ->
        accept_loop(listen, handler, log_agent)
      end)

    on_exit(fn ->
      Process.exit(pid, :kill)
      :gen_tcp.close(listen)
    end)

    {"http://127.0.0.1:#{port}", log_agent}
  end

  defp accept_loop(listen, handler, log_agent) do
    case :gen_tcp.accept(listen) do
      {:ok, sock} ->
        handle_conn(sock, handler, log_agent)
        accept_loop(listen, handler, log_agent)

      {:error, _} ->
        :ok
    end
  end

  defp handle_conn(sock, handler, log_agent) do
    case read_http_request(sock, "") do
      {:ok, body} ->
        req = Jason.decode!(body)
        Agent.update(log_agent, fn calls -> calls ++ [req] end)
        result = handler.(req["method"], req["params"])
        resp_body = Jason.encode!(%{"jsonrpc" => "2.0", "id" => req["id"], "result" => result})

        http_resp =
          "HTTP/1.1 200 OK\r\n" <>
            "content-type: application/json\r\n" <>
            "content-length: #{byte_size(resp_body)}\r\n" <>
            "connection: close\r\n\r\n" <>
            resp_body

        :gen_tcp.send(sock, http_resp)

      :error ->
        :ok
    end

    :gen_tcp.close(sock)
  end

  defp read_http_request(sock, buf) do
    case :binary.split(buf, "\r\n\r\n") do
      [headers, rest] ->
        content_length = parse_content_length(headers)
        read_exact(sock, rest, content_length)

      [_incomplete] ->
        case :gen_tcp.recv(sock, 0, 2_000) do
          {:ok, chunk} -> read_http_request(sock, buf <> chunk)
          {:error, _} -> :error
        end
    end
  end

  defp read_exact(_sock, buf, target) when byte_size(buf) >= target do
    {:ok, binary_part(buf, 0, target)}
  end

  defp read_exact(sock, buf, target) do
    case :gen_tcp.recv(sock, 0, 2_000) do
      {:ok, chunk} -> read_exact(sock, buf <> chunk, target)
      {:error, _} -> :error
    end
  end

  defp parse_content_length(headers) do
    headers
    |> String.split("\r\n")
    |> Enum.find_value(0, fn line ->
      case String.split(line, ":", parts: 2) do
        [k, v] ->
          if String.downcase(String.trim(k)) == "content-length",
            do: String.to_integer(String.trim(v)),
            else: nil

        _ ->
          nil
      end
    end)
  end

  test "rejects ERC-6492 signature when factory == Multicall3 without making any RPC call" do
    {rpc_url, calls} = start_rpc_stub(fn _method, _params -> flunk("unexpected RPC call") end)

    for factory <- [@multicall3, String.upcase(@multicall3) |> String.replace_prefix("0X", "0x")] do
      sig = build_erc6492_sig(factory, <<0xDE, 0xAD, 0xBE, 0xEF>>, <<1, 2, 3, 4>>)

      assert {:error, :signature_invalid} ==
               WalletSignature.verify(@wallet, "hello", sig, rpc_url: rpc_url)
    end

    assert Agent.get(calls, & &1) == []
  end

  test "does NOT execute ERC-6492 factory when eth_getCode reports deployed bytecode and caps eth_call gas" do
    factory_calldata = <<0xFA, 0xC7, 0x00, 0x01, 0xDE, 0xAD, 0xBE, 0xEF>>

    {rpc_url, calls} =
      start_rpc_stub(fn
        "eth_getCode", [_addr, "latest"] -> "0x6080604052"
        "eth_call", [_call, "latest"] -> aggregate3_ok_result(1)
      end)

    sig = build_erc6492_sig(@factory, factory_calldata, <<0xAA, 0xBB, 0xCC, 0xDD>>)

    assert {:ok, :erc1271} ==
             WalletSignature.verify(@wallet, "hello deployed", sig, rpc_url: rpc_url)

    recorded = Agent.get(calls, & &1)
    assert length(recorded) == 2

    [get_code_req, eth_call_req] = recorded
    assert get_code_req["method"] == "eth_getCode"
    assert get_code_req["params"] == [@wallet, "latest"]

    assert eth_call_req["method"] == "eth_call"
    [call_obj, "latest"] = eth_call_req["params"]
    assert call_obj["to"] == @multicall3
    assert call_obj["gas"] == "0x1e8480"

    # Factory address and factory calldata must NOT appear in aggregate3 calldata
    refute String.contains?(call_obj["data"], String.trim_leading(@factory, "0x"))
    refute String.contains?(call_obj["data"], Base.encode16(factory_calldata, case: :lower))
    assert String.contains?(call_obj["data"], String.trim_leading(@wallet, "0x"))
  end

  test "executes ERC-6492 factory when eth_getCode returns 0x and includes gas cap" do
    factory_calldata = <<0xFA, 0xC7, 0x00, 0x02>>

    {rpc_url, calls} =
      start_rpc_stub(fn
        "eth_getCode", [_addr, "latest"] -> "0x"
        "eth_call", [_call, "latest"] -> aggregate3_ok_result(2)
      end)

    sig = build_erc6492_sig(@factory, factory_calldata, <<0xAA, 0xBB>>)

    assert {:ok, :erc6492} ==
             WalletSignature.verify(@wallet, "hello counterfact", sig, rpc_url: rpc_url)

    [get_code_req, eth_call_req] = Agent.get(calls, & &1)
    assert get_code_req["method"] == "eth_getCode"
    [call_obj, "latest"] = eth_call_req["params"]
    assert call_obj["gas"] == "0x1e8480"
    assert String.contains?(call_obj["data"], String.trim_leading(@factory, "0x"))
    assert String.contains?(call_obj["data"], Base.encode16(factory_calldata, case: :lower))
  end

  test "deployed ERC-1271 eth_call includes explicit gas cap" do
    {rpc_url, calls} =
      start_rpc_stub(fn
        "eth_call", [_call, "latest"] -> aggregate3_ok_result(1)
      end)

    # Non-65-byte smart wallet signature skips EOA recovery and goes straight to ERC-1271
    smart_sig = "0x" <> Base.encode16(:binary.copy(<<0x11>>, 80), case: :lower)

    assert {:ok, :erc1271} ==
             WalletSignature.verify(@wallet, "hello 1271", smart_sig, rpc_url: rpc_url)

    [eth_call_req] = Agent.get(calls, & &1)
    assert eth_call_req["method"] == "eth_call"
    [call_obj, "latest"] = eth_call_req["params"]
    assert call_obj["to"] == @multicall3
    assert call_obj["gas"] == "0x1e8480"
  end
end
