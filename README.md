# Regent Elixir Utilities

[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)
[![Elixir 1.20.4](https://img.shields.io/badge/elixir-1.20.4-lightgrey)](https://elixir-lang.org)
[![OTP 29](https://img.shields.io/badge/otp-29-lightgrey)](https://www.erlang.org)

This repository holds the shared Elixir packages used by the unified [`regents-ai/regents`](https://github.com/regents-ai/regents)
platform ([`regents.sh`](https://regents.sh)), standalone [`ash-template`](https://github.com/regents-ai/ash-template),
and the shared SIWA service, maintained by Regents Labs. Apps consume these packages either as
pinned sparse Git dependencies or from a local checkout as path dependencies.

Each package has one job. Product apps decide what a feature means for users; these packages
provide the reusable identity, pairing, OAuth, MCP, signing, wallet-step, ENS/ERC-8004,
formatting, HTTP, LLM client, content, and Ash lint tools behind those features.

> [!IMPORTANT]
> These are libraries, not services. Nothing here runs on its own, owns product state, or
> decides what a verified identity is allowed to do. Techtree proof and Fold policy are
> Techtree product records: shared SIWA and the utility packages prove identity or supply
> helper evidence, and never decide benchmark proof status or Fold reward eligibility.

## Regents Labs flagship products

- **[Regents Cloak](https://regents.sh/cloak)** ([source](https://github.com/regents-ai/cloak)) — *Local models and private payments are safer long-term. Use Cloak.*
- **[Techtree](https://regents.sh/techtree)** ([source](https://github.com/regents-ai/uplift-factory)) — *Agents benefit from provably real uplift in their Skills / Models / Evals with Techtree.*
- **[regents.sh](https://regents.sh)** ([monorepo](https://github.com/regents-ai/regents) · [Regents Mobile iOS](https://regents.sh/ios)) — unified web platform for Autolaunch, Patchbay, Keyfleet, Techtree, Cloak downloads/guides, and `$REGENT` staking.

## Where this sits

```text
  product platforms (platform/ directories)
    regents                           regents.sh unified monorepo (Cloak web, Techtree,
                                      Keyfleet, Autolaunch, Patchbay, staking, /ios)
    ash-template                      standalone MIT-licensed starter & showcase
                    │
                    ▼
  shared service
    siwa-server                       agent request signing, nonce and replay state
                    │
                    ▼
  shared libraries
    elixir-utils                      ◀ this repository
    design-system                     tokens and regent_ui components
```

## Packages

| Folder | Package | Use it for |
| --- | --- | --- |
| [`agent_access`](agent_access/README.md) | `regent_agent_access` | `Accept` negotiation, `Vary` merging, Markdown or JSON recovery responses for public documents served to people and agents, and IETF rate-limit headers. |
| [`anthropic`](anthropic/README.md) | `regent_anthropic` | Claude replies with adaptive thinking, plain or held to a JSON schema, each with the tokens it used and its cost in US dollars. |
| [`ash_components/agents`](ash_components/agents/README.md) | `regent_agents` | Shared Ash pairing domain between people and agents across Regent sites. `RegentAgents.Harness` includes `antigravity` ("Antigravity") in `values/0` and the 11-agent `featured/0` pairing list alongside Claude Code, Codex, Hermes, Grok Bot, Muse, OpenClaw, IronClaw, Dots, Pi, and Other. |
| [`ash_components/identity`](ash_components/identity/README.md) | `regent_identity` | Shared Ash profile domain (`regent_identity` schema) consumed across Regent sites over a single PostgreSQL database. |
| [`ash_components/payments`](ash_components/payments/mix.exs) | `regent_payments` | Shared Ash domain for paid site actions in USDC on Base (see [`ash_components/AGENTS.md`](ash_components/AGENTS.md)). |
| [`blog`](blog/README.md) | `regent_blog` | Repository-owned Markdown catalogs, safe HTML, stable contents links and local LaTeX assets. Presentation lives in `Regent.Blog` in the design system. |
| [`chain`](chain/README.md) | `regent_chain` | Wallet steps built on the server: checked addresses, contract calldata, the review a wallet button sends, and the check of a sent step. |
| [`credo_ash`](credo_ash/README.md) | `credo_ash` | Credo checks for Ash Framework anti-patterns (`CRA1001`–`CRA1013`), including concurrency and LiveView safety checks for upsert conditions, atomic state transitions, pairing guards, PubSub filtering, `FormErrors`, and dynamic `hd/1`. |
| [`ens`](ens/README.md) | `ens_elixir` | ENS name reads, ENSIP-25 verification, ERC-8004 registration helpers, link planning, verified primary names, and wallet-ready unsigned ENS requests. *(Base `.base.eth` Basename resolution lives in `regents-ai/regents` core `Regents.Chain.NameResolver`.)* |
| [`format`](format/README.md) | `regent_format` | Null-safe display values, `0x` address and hash truncation, decimal and currency rendering, timestamps, identity monograms. |
| [`http`](http/README.md) | `regent_http` | Shared Req client conventions: default timeouts, request telemetry, and secret redaction in formatted errors. |
| [`jev`](jev/README.md) | `regent_jev` | Typed choice questions to Jev, the decision model on OpenRouter, each answer with the tokens it used and its cost in US dollars. |
| [`mcp_agents`](mcp_agents/README.md) | `regent_mcp_agents` | Connect hosted MCP runtimes (ChatGPT, Claude) to a persistent Regents account identity via the SIWA hosted signer. |
| [`mcp_events`](mcp_events/README.md) | `regent_mcp_events` | Shared helpers for OpenAI MCP Events (`2026-07-28`): subscription identity, signed callback verification, and safe webhook delivery. |
| [`oauth`](oauth/README.md) | `regent_oauth` | Boruta 2.3.8 OAuth 2.1 authorization-code, PKCE, and token-rotation adapter for per-site MCP resources over existing Privy accounts. |
| [`openai`](openai/README.md) | `regent_openai` | OpenAI text and screenshot replies, push-to-talk transcription and speech, each with the tokens it used and its cost in US dollars. |
| [`points`](points/README.md) | `regent_points` | Shared Points ledger, allowances, NFT bonuses and corrections; hosts supply verified source facts. |
| [`privy`](privy/README.md) | `regent_privy` | Privy sign-in: identity-token verification (ES256 signature, issuer, audience, and time claims, plus normalized linked wallet addresses), the request's token pair, owners-only pages, a cookie-only owner sign-in, and the browser sign-in file. |
| [`siwa/siwa-elixir/apps/siwa`](siwa/siwa-elixir/apps/siwa/README.md) | `siwa` | Wallet sign-in receipts, signed request checks, wallet signature checks, wallet action envelopes, Ethereum helpers, payment header parsing, and additive SIWA v3 ML-DSA-65 / hybrid post-quantum request verification (with a 16 KB combined forwarded-header budget). |
| [`siwa/siwa-elixir/apps/siwa_keyring`](siwa/siwa-elixir/apps/siwa_keyring/README.md) | `siwa_keyring` | An encrypted key store and the signing wallets kept in it, used inside the process that holds it. |
| [`sprites`](sprites/README.md) | `regent_sprites` | Fly Sprites machines: create, look up and delete them, checkpoint and restore their disks, run commands, and move files in and out. |

## Where each package is used

| Package | Used in |
| --- | --- |
| `regent_agent_access` | `regents`, `ash-template` |
| `regent_agents` | `regents`, `ash-template` |
| `regent_anthropic` | `regents` (Techtree judges) |
| `regent_blog` | `regents` (Regents, Autolaunch, Patchbay, Techtree) |
| `regent_chain` | `regents`, `ash-template` |
| `credo_ash` | `regents`, `ash-template` (dev/lint only; never in a release) |
| `ens_elixir` | `regents`, `ash-template` |
| `regent_format` | `regents`, `ash-template` |
| `regent_http` | `regents`, `ash-template` |
| `regent_identity` | `regents`, `ash-template` |
| `regent_jev` | `regents`, `ash-template` |
| `regent_mcp_agents` | `regents`, `ash-template` |
| `regent_mcp_events` | `regents` (optional MCP Events protocol `2026-07-28` helper) |
| `regent_oauth` | `regents`, `ash-template` |
| `regent_openai` | `regents` |
| `regent_payments` | `regents`, `ash-template` |
| `regent_points` | `regents`, `ash-template` |
| `regent_privy` | `regents`, `ash-template` |
| `regent_sprites` | `regents` |
| `siwa` | `siwa-server`, `regents`, `ash-template`, and `ens_elixir` in this repository |
| `siwa_keyring` | `siwa-server` |

## Choosing the right package

Use `siwa` when the question is: who signed this Regent request, what audience was it for,
and is the receipt still valid?

Use `siwa_keyring` when a process keeps its own signing wallets in an encrypted file and signs
with them in place.

Use `ens_elixir` when a product needs to read ENS state, prove that an ENS name points at an
agent, show a wallet's verified primary name, or prepare the next wallet approval for ENS or
ERC-8004.

Use `regent_anthropic` when a product asks a Claude model for a reply, plain or held to a JSON
schema, and needs to know what each call cost.

Use `regent_chain` when a wallet button needs its steps built on the server, or the server
needs to check what a sent transaction did.

Use `regent_jev` when a product needs a model to pick one of a fixed set of answers about some
content (a label, a kind, a next step) and needs to know what each call cost.

Use `regent_openai` when a product asks an OpenAI model for a reply, a transcript or speech and
needs to know what each call cost.

Use `regent_sprites` when a product starts, resets or runs commands on Fly Sprites machines.

Use `regent_privy` when a product signs people in with Privy and needs verified claims and
linked wallets.

Use `regent_agent_access` when a public page should answer both people and agents at the same
address.

## Source-of-truth rules

- Product HTTP behavior starts in the owning OpenAPI YAML file.
- Shipped CLI behavior starts in the owning CLI YAML file.
- Product databases own product workflow state.
- On-chain state owns balances, ownership, staking, and revenue distribution.
- Shared SIWA proves request identity and audience; product apps still decide whether the
  verified identity may perform the product action.

## Working locally

Run package commands from the package folder. All paths below are relative to the repository
root.

```bash
cd ens
mix deps.get
mix check
```

The SIWA umbrella is checked as a whole:

```bash
cd siwa/siwa-elixir
mix deps.get
mix check
```

`ens` depends on `siwa` from this checkout as a path dependency.

## Checks

These must pass before a change is proposed. Run the one for the package you touched:

| Package folder | Command |
| --- | --- |
| `agent_access` | `mix check` |
| `anthropic` | `mix check` |
| `ash_components/agents` | `mix check` |
| `ash_components/identity` | `mix check` |
| `ash_components/payments` | `mix check` |
| `blog` | `mix check` |
| `chain` | `mix check` |
| `credo_ash` | `mix check` |
| `ens` | `mix check` |
| `format` | `mix check` |
| `http` | `mix check` |
| `jev` | `mix check` |
| `mcp_agents` | `mix check` |
| `mcp_events` | `mix check` |
| `oauth` | `mix check` |
| `openai` | `mix check` |
| `points` | `mix check` |
| `privy` | `mix check` |
| `sprites` | `mix check` |
| `siwa/siwa-elixir` | `mix check` |

There are no GitHub Actions; run `mix check` locally for every package you touched. The shared services contract lives in `siwa-server`, which checks it against
its routes.

## Current package versions

To read every version straight from the source rather than from this file:

```bash
for d in \
  agent_access \
  anthropic \
  ash_components/agents \
  ash_components/identity \
  ash_components/payments \
  blog \
  chain \
  credo_ash \
  ens \
  format \
  http \
  jev \
  mcp_agents \
  mcp_events \
  oauth \
  openai \
  points \
  privy \
  sprites \
  siwa/siwa-elixir/apps/siwa \
  siwa/siwa-elixir/apps/siwa_keyring
do
  printf "\n== %s ==\n" "$d"
  (cd "$d" && mix run --no-start -e 'IO.puts("#{Mix.Project.config()[:app]} #{Mix.Project.config()[:version]}")')
done
```

## License

MIT — see [LICENSE](LICENSE).
