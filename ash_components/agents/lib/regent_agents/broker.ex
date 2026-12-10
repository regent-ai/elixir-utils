defmodule RegentAgents.Broker do
  @moduledoc """
  Sends a signed agent request to the SIWA service to be verified, for this
  site's audience, from `config :regent_agents, siwa: [url: ..., audience: ...]`.

  Sends `authorization: Bearer <key>` when `:server_key` is configured under
  `:siwa` or `SIWA_SERVER_KEY` is set in the environment.
  """
  @behaviour Siwa.AgentAuthPlug.Client

  @impl true
  def verify_http_request(payload, audience: audience) do
    Siwa.AgentAuthPlug.BrokerClient.verify_http_request(payload,
      http: __MODULE__,
      base_url: Keyword.fetch!(config(), :url),
      audience: audience,
      server_key: server_key(),
      connect_timeout_ms: 2_000,
      receive_timeout_ms: 5_000
    )
  end

  @doc "This site's SIWA audience."
  @spec audience() :: String.t()
  def audience, do: Keyword.fetch!(config(), :audience)

  # Every request to the SIWA service goes through here. Verification spends
  # replay state and the activity read carries this site's key, so neither
  # retries nor follows a redirect.
  @doc false
  def request(options) do
    options
    |> Keyword.merge(Application.get_env(:regent_agents, :req_options, []))
    |> Keyword.merge(retry: false, redirect: false)
    |> Req.request()
  end

  defp config, do: Application.fetch_env!(:regent_agents, :siwa)

  defp server_key do
    case Keyword.get(config(), :server_key) || System.get_env("SIWA_SERVER_KEY") do
      key when is_binary(key) ->
        case String.trim(key) do
          "" -> nil
          trimmed -> trimmed
        end

      _missing ->
        nil
    end
  end
end
