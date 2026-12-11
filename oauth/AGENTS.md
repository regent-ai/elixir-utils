# Regent OAuth

Follow ../AGENTS.md and the workspace regent-workflow, ash-stack and elixir-stack.
This package adapts Boruta's OAuth protocol; it must not implement its own grants,
PKCE, token rotation or job queues, except the Workload Authorization Grant
profile of RFC 7523 (draft-carleton-workload-authz-grant-02), checked in
RegentOAuth.WorkloadGrant, whose tokens Boruta's token store still makes and
stores. Sites own Privy login, account authorization,
consent pages, their database schema and supervision. Run mix check here.
Never log tokens, codes, client secrets, assertions, request bodies or query
strings.
