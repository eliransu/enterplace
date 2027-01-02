# Changelog

Every change to Enterplace that a user or operator can see, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).
The open source crates and the enterprise features in `enterprise/` (commercial license) share one version number and
one repository. How a release is made: RELEASING.md.

## [Unreleased]

### Added

- MartLLM in the provider catalog (`preset: martllm`), with the key pasted in Add a provider. Picking it fills in
  `deepseek/deepseek-v4-pro`, `deepseek/deepseek-v4-flash`, `moonshotai/kimi-k3.1-pro` and `z-ai/glm-5.3`.
- AI API (aiapi.network) in the provider catalog (`preset: aiapi-network`), with the key pasted in Add a provider.
  Picking it fills in `deepseek-v4.1-flash` and `gpt-6.1-terra`.

## [1.0.4] - 2026-12-24

### Added

- A request for a model no provider serves gets the nearest model name in its `unknown_model` refusal, within two
  edits (`Did you mean "gpt-4o-mini"?`), only one the caller's rule and key allow (#24).
- Opper in the provider catalog (`preset: opper`), with the key pasted in Add a provider. Picking it fills in
  `claude-sonnet-5-5`, `gpt-6.2-sol`, `claude-haiku-5-5` and `gemini-3.8-flash`. Contributed by Felix Wunderlich.

### Security

- serde_json 1.0.157, for RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659. The gateway parses request
  bodies with it; 0650 lets a deeply nested body overflow the stack. Upgrade if callers you do not trust reach the
  gateway.

## [1.0.3] - 2026-11-29

### Added

- A provider can keep no key of Enterplace's: `auth: caller`, or **Whose key: Each caller's own key** in the console.
  Each request sends the caller's own key from `x-enterplace-provider-key`; one without it is refused with
  `caller_provider_key_missing` (401) and never sent.

## [1.0.2] - 2026-11-28

### Changed

- Callers' own provider keys are allowed by default: a request with `x-enterplace-provider-key` is sent to the
  provider with the caller's key, its spend recorded as caller-paid. A rule that must use the gateway's key only says
  `caller_provider_key: refused`.

### Fixed

- A provider key pasted with its scheme (`Bearer sk-...`) is kept without it, so the provider gets the key, not
  `Bearer Bearer sk-...` (OpenRouter answered "Missing Authentication header").
- The connection test of an OpenRouter provider checks its key (`GET /key`): its model list answers anyone, so the
  test passed with a wrong key.

## [1.0.1] - 2026-11-27

### Added

- A router's model name is priced as the vendor's model: `anthropic/claude-opus-5.5` on OpenRouter costs what
  `claude-opus-5-5` costs, from the built-in price list. A budgeted rule no longer refuses such a provider for want of
  a price.
- The rule form sets whether callers may pay with their own provider key (`caller_provider_key`: refused, allowed, or
  allowed and counted in budgets), sent in `x-enterplace-provider-key` beside their Enterplace key.
- A refusal a gateway admin can fix now says how, with the values filled in: `fix: { steps, console, docs }` beside
  the code, and the same steps at the end of the message. The console link opens the dialog that fixes it on this
  gateway: Add a provider with the model filled in (`unknown_model`, `wrong_route`, `login_needed`), the rule with the
  model added (`model_not_allowed`), Add a rule for the team (`no_rule`), Allow for the caller (`awaiting_approval`,
  `caller_blocked`), the MCP server's Access for the team (`tool_not_allowed`, `mcp_access_denied`), and the limit
  (`budget_exceeded`, `rate_limited`, `parallel_limited`, `key_budget_exceeded`). Existing fields are unchanged.
- The refusal codes page has a "Fix on the gateway" list for each of those codes: the console page, the button, the
  field and the value, then retry the call.
- Every "Copy for your agent" prompt tells the agent what to do with a refusal: pass the gateway steps on to you word
  for word with the link, wait until you say they are done, then retry the same call, without changing the app.
- TypeSafe in the provider catalog: Jev decision models (`jev-latest`, `jev-preview`) with the key pasted in Add a
  provider. Jev's own API (`POST /v1/systemone`) is reached as sent through `/passthrough/typesafe/v1/systemone`.
- The rule form sets the provider APIs a rule reaches as sent (`passthrough:`), one line per provider, so an endpoint
  Enterplace has no route of its own for is allowed from the console.

## [0.5.0] - 2026-11-27

### Added

- Guardrail API keys from the console: the guardrail form takes the vendor's key (Lasso, Lakera, OpenAI moderation and
  the rest), seals it in the store under the master key as `guardrail-<name>`, and the policy names it with
  `credential:`. No environment variable is needed; `key_env` still works.
- Groups: create, rename and delete a group, and add or remove people, from the console. A rename moves the group's
  keys and every policy entry that names it. Works with keys in the keys file, Postgres or the Cloudflare store
  (`move_keys`, one step, all or none). Each change is an audit admin record.
- MCP tool catalog: the gateway lists each server's tools, and the console switches each one on or off
  (`disabled_tools:`, refused with `tool_disabled`).
- MCP access by group, person or app: `access:` on an `mcp:` server, granted and revoked from the console. A server
  without it follows the rules' `tools:` as before; with it, a caller outside the list is refused with
  `mcp_access_denied`.
- MCP server health: up or down, when its tools were last listed, the last error, and a Test button.

### Changed

- The console's New and pending is now Access requests.
- Users lists people and their person tokens only; service keys have their own Service keys page under Apps and agents.
- Coding agents has its own Logs page, and each Logs page shows only its own callers: people, or service keys
  (`/console/api/requests?of=coding` or `of=apps`).
- MCP has its own sidebar group.
- Cloudflare: the Worker's store gains `move_keys`. Deploy the Worker of the same version with the image.

## [0.4.0] - 2026-11-26

### Added

- New callers: `new_callers:` in the policy decides what happens the first time a key, person token or sign-in no
  admin has reviewed sends a request: `allow` lets it through and lists it, `hold` refuses it with
  `awaiting_approval` until an admin allows it, `block` refuses it with `caller_blocked`. The console's New and
  pending page lists new callers and the models no provider serves, with Allow, Block and Add a provider; a decision
  works on every gateway within 2 seconds. The sidebar and Overview show what waits, and the `new_caller` alert says
  when one arrives. `enterplace start` writes `mode: allow`.
- Refusals for a model no provider serves (`unknown_model`, `wrong_route`, `login_needed`) name the console page that
  fixes them.
- Health shows the version each gateway runs, the newest release whose SHA256SUMS the release key signed, and its
  changes. Update (admins) records an `update` in the audit log and shows the exact steps for this deployment (Helm,
  Cloudflare, Docker Compose, ECS, Cloud Run, Container Apps, Homebrew or the binary) with Copy and "Copy for your
  agent", then each gateway's progress from its heartbeat, and Roll back (an audit `rollback`). An update more than
  one minor version ahead is held back, since that version could not share the store with the running one or come
  back from it. The release list is read only while Health is open; `ENTERPLACE_UPDATE_CHECK=off` turns it off.
- The Helm chart sets `ENTERPLACE_HELM_RELEASE` and `ENTERPLACE_HELM_NAMESPACE`, for the exact `helm upgrade` on Health.

### Changed

- Upgrading: from 0.2.x, update to 0.3.x first; two versions share one store only one minor version apart. 0.3.x
  refuses a policy with `new_callers:`, so take it out of the policy before rolling back to 0.3.x.

## [0.3.0] - 2026-11-26

### Added

- Coding agent controls: `coding_agents:` in the policy (organization wide, overridden per rule) allows or blocks
  `--dangerously-skip-permissions`, auto mode and browser use (Claude in Chrome and browser MCP servers). The device
  agent writes them into Claude Code's managed settings; the gateway refuses a request offering browser tools with
  `browser_not_allowed`, or strips them with `tool_action: strip`. Set on the console's Coding agents page.
- Console: every create flow has "Copy for your agent": a new key, person token or service key (a prompt with the key
  and the steps for the person's coding tools, Claude Code on their own login, or the app's code), and Rules,
  Aliases and MCP servers.
- Console: Guardrails has its own page, under Security.

### Changed

- Console: the sidebar is grouped by use case. Coding agents: Getting started, Users, Groups, Policies. Apps and
  agents: Getting started, Policies, Logs, MCP tools. Security: Guardrails, Kill switches and audit. The policy file
  and its versions are under Settings. Old links still open.
- Console: teams, people, apps and tags are picked from a searchable list in the rule, limit and kill switch forms.
  "Create" adds a new one; a new person or app opens Issue a key in place and comes back with it picked.
- Console: Add a provider takes models as chips (Enter or a pasted list), one key field (an environment variable
  only when asked for), and keeps its buttons in view.

## [0.2.0] - 2026-11-26

### Changed

- Person tokens: the console gives only `ANTHROPIC_BASE_URL` and the `x-enterplace-user` header, so the person keeps
  their own Claude login. The OpenAI, Codex and Gemini lines are no longer given for a person token.
- Stop traffic refuses a person, team or key it has never seen, instead of reporting a stop that stops nobody.
- A limit on a team that has no keys, no traffic and is not in the policy is refused unless it is created on purpose
  ("Create team"). Teams are picked from a list in every key dialog and limit form.
- Every policy save from the console (rules, limits, guardrails, prices, providers, MCP servers, the editor and
  "Put this back") shows its diff against the version in force, what it removes and a dry run of the last 24 hours,
  and is saved only on Apply.
- A new guardrail tries for 7 days by default; "Block now" and "Enforce now" enforce it at once, with a confirm.
- Usage CSV rounds money to 2 decimals and names unnamed traffic "UNNAMED".

### Added

- Keyless providers (the demo model, AWS) can be added from the console with no master key. Providers and Health
  show one status per provider from a real connection test, with Test connection.
- "Most output tokens per request" per model on Models and prices.
- Requests and the Audit log open each record in a side panel with Copy. Provider errors read in plain words.
  Unnamed requests that were let through show as "Allowed, unnamed", with their own filter.
- Overview: "Spend this month", unnamed requests split into refused and let through, MCP servers marked
  "Added, not reached yet" until their tools are listed.
- Teams: "Set budget" on each team. Edit key lists every limit that applies to the key.
- Page not found for an unknown console address.

### Fixed

- Show-once key dialogs no longer close on Escape or a click outside.
- Turning names off asks first; turning them on does not.
- The console no longer scrolls sideways on a phone.
- Usage and Spend show the same budget list; refusal notes say which requests were refused and how to fix them.
- Policy file terms are replaced with plain words across the console.
- Buttons, fields, tables, tabs, dialogs and page changes have consistent hover, pressed, focus, loading and motion
  states; motion is off when the system asks for reduced motion.

## [0.1.0] - 2026-11-25

### Saved is not in force

- Each gateway's heartbeat names the policy version it runs and a newer one it refused, with the reason
  (`enterplace_replicas.policy_version`, `refused_version`, `refused`; a new `enterplace_ha` migration, and the same
  columns on the Cloudflare store). The console's Versions page shows "In force on N of M gateways" under each version
  and "Refused by" each gateway with its reason; a live version no gateway runs is tagged "Saved, in force nowhere".
- A console save waits up to 5 seconds for the heartbeats and says "Saved; in force on N of M gateways", or names
  the gateway that refused it and why. It no longer says "Every gateway uses it" for a version no gateway runs.
- With the policy in its file, a console save waits for the gateway to reload the file and says whether it runs it,
  or that it refused it, with the reason.

### Versions, put back and prices for a policy kept in its file

- Versions lists each policy the gateway loaded from its file, read from the audit chain (each console save records
  the whole text first), with who saved it, its diff, and each text the gateway refused with the reason.
- "Put this back" writes an earlier version over the file through the same checked save as every edit, recorded as
  `rollback_policy`.
- Prices are editable in file mode: adding a model or changing a price rewrites the file through the same checked save.

### People import from a list

- People has **Import a list**: pasted CSV or a file, one `name,team[,budget[,kind]]` per line. Every line is checked
  first and each wrong one is shown with what to fix; nothing is issued while one is wrong. Then the keys and person
  tokens are shown once, with one "Copy all" and a CSV download of name, team and key. The import is one `import_keys`
  record in the audit log with the count. "Copy for your agent" hands it to a coding agent.
- `enterplace key import <people.csv> [--out <file>]` does the same on the gateway's machine and writes the keys once
  to a file readable by its owner only.

### Stopped gateways fold away

- Deployments folds a gateway with no heartbeat for over an hour behind "Show stopped gateways (N)" and tags it
  `stopped` (`stopped` in the console API). The store still forgets it a day after its last heartbeat.

### Catalog providers start with models

- Picking a hosted provider from the catalog on Providers now fills in its current models (flagship and a cheaper one,
  from each provider's own model list): 83 providers beyond OpenAI, Anthropic and Gemini, Groq among them
  (`catalog::DEFAULT_MODELS`). Local servers, and providers whose model IDs could not be confirmed, start empty.

### Turn on enforcement from the banner

- The observe-mode banner's "Turn on enforcement" opens the enforcement confirmation on the page it is clicked on,
  the same dialog the Mode switch now shows before enforcing.

### Copy for your agent on Providers and Prices

- Providers and Prices have "Copy for your agent": the gateway URL, the policy path, the YAML to add, `enterplace check`,
  how to verify and the docs page. The provider prompt has the human set the key variable or paste the key on the
  page; it never asks for the key.

### The dry run replays limits

- A policy dry run (Policy, Edit, "Dry run", and `POST /admin/policy/dry-run`) replays the draft's budgets, tokens per
  day and requests per hour and per day over the window, from each request's tokens and cost, so a new
  `rate: { tpd }` cap lists who it would have refused under "Now refused" with the limit (`limit` in the admin API).
  The note states the approximation: counting starts at the window, and per-minute, sliding, key and session limits
  are not replayed.

### Every request is named by default

- `enterplace start` writes the `claude-subscriptions` provider with `identity: required` (it wrote `optional`), so a
  subscription request that names no person is refused with `person_needed` instead of being recorded as `unknown`.
  The console's Coding agents step writes the same.
- `enterplace start` makes a person token for whoever runs it (the OS user name, or `admin`) and prints it once, with
  the two lines for Claude Code: `export ANTHROPIC_BASE_URL=...` and
  `export ANTHROPIC_CUSTOM_HEADERS="x-enterplace-user: enterplace_u_..."`. Paste them and run `claude`: the first
  request arrives named. A second start in the same folder makes no new token.
- A company can allow unnamed requests while it rolls out tokens: `PUT /console/api/policy/identity` with
  `{"required": false}` (the console's Coding agents page) sets `identity: optional` on every passthrough provider,
  `{"required": true}` sets `identity: required`. The change is checked as `enterplace check` checks a file, audited
  as `set_identity` with the admin's name, and used within 2 seconds. Unnamed requests show as the person `unknown`.
- `GET /console/api/me` carries `"names": {"required": bool, "passthrough": bool}`, so every console page can warn
  while unnamed requests are allowed.

### Codex on every translated provider

- Codex CLI 0.166.0 now works, with its default config, on models reached through Responses to chat translation
  (Anthropic, Bedrock InvokeModel and Converse, Vertex AI, Gemini, Cohere, watsonx.ai). Before, every request was
  refused as `untranslatable` for `client_metadata`, and with the default `multi_agent` feature for its `namespace`
  tool.
- The Responses translation draws one line for fields with no chat equivalent: those that only label, cache or store
  the request on OpenAI's side (`client_metadata`, `metadata`, `store`, `prompt_cache_key`, `prompt_cache_retention`,
  `prompt_cache_options`, `stream_options`, `max_tool_calls`, `include` items for encrypted reasoning, echoed inputs
  or OpenAI-run tools) are dropped, and each one dropped is listed in the decision record as `dropped_on_translation`.
  Fields that change the answer (`truncation: auto`, `top_logprobs`, `include: message.output_text.logprobs`,
  `context_management`, `moderation` and the rest) are refused by name with the fix.
- A `namespace` tool becomes one function tool per tool inside it, named `<namespace>__<name>`; calls come back,
  whole or streamed, with the client's `namespace` and `name`, and namespaced calls handed back in `input` are
  flattened again. Other tool types are still refused by name.
- Bedrock Converse accepts a function tool's `strict: false` (OpenAI's default, sent by Codex on every tool) instead of
  refusing it.

### enterplace import litellm

- Carries `cohere/` and `cohere_chat/` models (kind `cohere`), Bedrock models other than Claude and
  `bedrock/converse/` (kind `bedrock_converse`), every budget duration Enterplace counts (`7d` a calendar week, `30m`,
  `6h`, `14d`, `3mo`, seconds in whole minutes), a key's `rpm_limit` and `max_parallel_requests` (`enterplace key new`
  gains `--rpm`), a team's `rpm_limit`, `tpm_limit` and `max_parallel_requests` in its `limits:` entry,
  `latency-based-routing` and `cost-based-routing`, `fallbacks` as the alias's `fallbacks` list (another API too), a
  deployment's `rpm`, `tpm` and `max_parallel_requests` on alias deployments, and `timeout` (per deployment, router or
  `request_timeout`) as `timeouts.total_ms`.
- Reports the rest with the current fix: each `guardrails:` entry with its Enterplace guardrail type, `stream_timeout`,
  `default_fallbacks`, and `redis_*` pointing at the store.
- migrate/comparison: the LiteLLM (v1.109.1) and Bifrost (v2.5.1) cells re-read from their public docs on 2026-11-15.

### Enterprise checklist: migrations as a step, an admin address, mutual TLS

- `enterplace store migrate [--policy <file>]` creates or updates every table of the store and stops. `enterplace serve
--no-migrate` changes no table and refuses to start on a schema that is behind, naming the command. For clusters
  that forbid schema changes from serving pods. Helm: `migrations.job.enabled` runs it as a pre-install and
  pre-upgrade Job and starts the pods with `--no-migrate`.
- `admin_listen:` in the policy, or `enterplace serve --admin-listen <host:port>`, serves the console, the admin API and
  `/metrics` on an address of their own. The address callers use then serves the model routes alone and answers
  `404 not_on_this_listener` to `/console`, `/admin` and `/metrics`. Helm: `admin.enabled` adds the port and a
  Service `<release>-admin` the Ingress never routes to, and `networkPolicy.adminFrom` says who reaches it.
- Mutual TLS toward callers: `tls: { client_ca_file, require }` makes Enterplace ask for a client certificate and verify
  it in the handshake. A key with `cert: <name>` works only on a connection that presented the certificate with that
  subject common name or subject alternative name, on every route that takes a key and at console sign-in. New
  refusal code: `cert_required` (403). Model route records carry `client_cert`.
- Mutual TLS toward providers: `client_cert_file`, `client_key_file` and `ca_file` on a provider present Enterplace's own
  certificate to a private endpoint and trust its CA.
- Console sign-in lockout: five failed admin key or password sign-ins within 15 minutes lock out their source
  address (and, for password sign-in, the account) for 30 minutes: `429`, `Retry-After`, code `sign_in_locked`.
  With a store the count is shared by every replica (new table `enterplace_sign_in_failures`, core migration 8). The
  failure that locks is recorded as `console_sign_in_locked`.
- Identity from an authenticating proxy (enterprise, license feature `auth_proxy`): `identity_headers: { user,
groups, team }` names the headers in which a proxy listed in `trusted_proxies` says who the caller is. A keyless
  request on the model routes is then that person's, and the console signs them in with the role their groups give
  through `sso_values`. Headers from any other address are ignored; a header sent twice is refused with
  `identity_invalid`. Records carry `auth: identity_headers`.
- Device MCP decisions per organization (enterprise, `devices`): an admin kept to one organization approves or
  blocks an MCP server for that organization's devices alone, and its decision wins over the install's there. Only
  an admin of the whole install decides for every device; a role kept to teams alone gets `403 outside_role`.
  `GET /console/devices/mcp` adds `scope` and, for an admin of the whole install, `orgs`. Decisions made before
  stay the install's. Enterprise migration `devices` 7.
- `enterplace diagnose [--out bundle.tar.gz]` writes a support bundle: version, the policy with secrets redacted, the
  keys counted, store and audit chain health, refusal codes of the last 24 hours, a `/metrics` snapshot and, in
  Enterplace Enterprise, the license status. It changes nothing and holds no key, password, token or license.
- `tls: { cert_file, key_file }` in the policy stands in for `--tls-cert` and `--tls-key`.
- The enterprise binary's `serve` takes every flag of the open source one. It ignored `--tls-cert` and `--tls-key`
  before and served plain HTTP; it now serves HTTPS with them, and refuses a flag it does not know.

### Docs: runbooks and guides

- Runbooks: Codex on Amazon Bedrock (integrations/codex-on-bedrock) and Claude Code on Bedrock and Vertex AI
  (integrations/claude-code-on-bedrock-and-vertex), each in Anthropic or OpenAI format and in the cloud's own.
  `scripts/cloud_agents_check.py` runs the installed `codex` and `claude` against a local Enterplace and a mock of the
  cloud endpoints. Known gap it shows: Codex CLI 0.166.0 sends `client_metadata`, which the Responses to chat
  translation refuses with `untranslatable`, so Codex reaches Bedrock only through Bedrock's own Responses endpoint.
- Identity provider guides: Zitadel, Auth0 and Ping Identity (PingOne) for OpenID Connect and SAML 2.0, and AWS IAM
  Identity Center for SAML 2.0 (it offers no OpenID Connect sign-in to an application of your own). Written from each
  vendor's public documentation and not run against a live tenant; each page says so.
- SDK and framework guides, each with a snippet: Pydantic AI, the LiteLLM SDK as a client, the OpenAI Agents SDK, the
  Claude Agent SDK, the Vercel AI SDK, LlamaIndex, CrewAI, AutoGen, n8n and Dify. `scripts/sdk_check.py` (with
  `scripts/sdk_check.mjs` for `--js`) runs seven of them against a local Enterplace and a mock provider; CrewAI, n8n
  and Dify are marked not run. `scripts/langchain_check.py` is importable, so the new check shares its mock and gateway.
- OWASP mappings (governance/owasp): the Top 10 for LLM Applications 2025, the Top 10 for Agentic Applications 2026
  and the agentic threats T1 to T17, each item marked addressed, partly or not covered, with the limit stated.
- One-click deploys gain a Railway section: the image and Railway Postgres from the CLI or dashboard, with no button
  until the template is published (deploy/railway/README.md). Marked not run.
- "Coming from LiteLLM" and "Coming from Bifrost" (migrate/from-litellm, migrate/from-bifrost, same addresses): each
  gains a concept mapping table and a "What differs" section, and the rows that had gone stale now name key pools,
  organizations, week and custom budget periods, a key's `rpm`, the semantic cache, fallbacks across APIs, secret
  manager references and body capture. Known gap: the `enterplace import litellm` report still words some of these as
  missing; the page says which.

### License

- The open source part is now under the MIT License, as LiteLLM's is. The root `LICENSE` says at the top that
  `enterprise/` is under `enterprise/LICENSE` and everything else is MIT. The enterprise license itself is unchanged.

### Codex on a ChatGPT subscription

- `auth: passthrough` is allowed on a provider of kind `openai` (url `https://chatgpt.com/backend-api/codex`), so Codex
  signed in with ChatGPT is governed with no OpenAI key. Codex's `session-id` header tells sessions apart when no
  person is named. The refusals name Codex's fix: `requires_openai_auth = true` and `http_headers` with `x-enterplace-user`.

### Console: simpler, from the approved design

- The nav has Start here and three groups (Activity, Access, Tools). Teams opens under People, the three MCP pages
  are one item with tabs between them, and Provider credentials is called Providers.
- Page titles and figures are smaller (28px titles, 44px figures, three figures at most), and each page opens with
  one line instead of a paragraph.
- Observe mode is one line at the top of every page instead of two different banners on two pages.
- Start here: the step in front shows what to do and one status line. "Turns done when", "Then you see" and "What
  you are seeing" are gone, and the person token is an optional "Add your name to the requests".
- Requests: a Tokens column, the time opens the request, and the Proof column is gone: only a row that does not
  prove says so.
- Audit log: a kill switch reads "Traffic stopped for ... since ... by ...: reason" with a Restore traffic button,
  recorded as `clear_kill` like `enterplace unkill`. Verify chain sits under the records.
- Start here leads with a live strip once requests arrive: the tools seen, the lime gate, the providers, how many
  requests in the last 10 minutes and how many were refused, and the newest three. The page redraws as a request
  arrives and its disc crosses the gate once: lime when it passed, flame and held at the gate when it was refused.
- With no MCP server in the policy, MCP tools, approvals and sessions say what fills them and open the Start here
  step for it, instead of "No call is waiting".
- The rest of the console review: verdicts in words everywhere ("Allowed", "Refused: unknown key", "Admin: signed
  in"); the time opens a record and IDs show only in its sheet; Requests shows Person, Team, Model and a date range
  with labels and folds the other filters; a request's sheet is a title in words and six facts, with Details and
  Proof folded; Analytics draws one chart with a metric switch and four breakdown tabs; Spend at $0 is one empty
  state; People has Restore traffic on a stopped person and Revoke moved to the key's page; key forms use one
  date picker and one hint; the sign-in page says admin-only once and confirms a sign-out; Models and Policy in file
  mode offer nothing that edits; the sidebar stays in place on scroll; scrollbars follow the theme; table text is
  13px; tab rows wrap on phones; placeholders read "e.g. ...".
- Empty pages say one line and offer one button. An empty Requests page tells Claude desktop app users that its Code
  tab ignores the base URL.

### Fixed, found by running Claude Code and Codex through Enterplace

- `tpd` on a rule with no other limit was never applied: every request passed. It holds now, for subscription
  traffic too.
- The demo model answers Claude Code (`/v1/messages`), as the quickstart says, instead of refusing it with
  `wrong_route`.
- The demo model's streamed Responses answer opens its output item and text part before the text, so Codex shows the
  text instead of logging `OutputTextDelta without active item` and printing nothing.
- `enterplace --help` from the image's binary lists every command, `start` included, and exits 0.
- The `tpd` refusal and the kill switch refusal no longer say UTC twice.
- Claude Code in auto mode on a chat provider (`accept_messages`) gets one answer per prompt instead of three
  `untranslatable` refusals first. Its `safeguards` field is dropped on purpose (`SAFE_TO_DROP`): Claude Code then
  runs its classifier itself, and the working and home folders the field carries never reach the provider.

### First run, made shorter

- `enterplace help` (and `enterplace` alone) opens with `enterplace start`, the one command a newcomer runs. It was the 23rd of 35.
- `enterplace kill`, `enterplace unkill` and the other admin commands take the admin key from `ENTERPLACE_KEY` too, the name
  `enterplace start` prints it under. With only `ENTERPLACE_ADMIN_KEY` read, the first `enterplace kill` after a first run failed.
- The console's Codex settings and its curl name a model this install serves (the demo model on a fresh install).
  Codex left to its default model, and the curl's `gpt-5-mini`, were refused with `unknown_model`.
- The website and docs moved to enterplace.dev and docs.enterplace.dev. The old eliran.me
  addresses keep serving the same pages, so saved install commands and links in installed binaries still work.
- `enterplace stop` stops the gateway that serves from the folder (or `--dir`), so a gateway started in another
  terminal, or left running, no longer needs its process number.
- `enterplace start` checks the port before it writes anything. On a taken port it used to write a policy and an admin
  key, fail to listen without showing the key, and leave the next start saying the key "was shown".
- The console's Copy for your agent prompt for Claude Code holds no placeholder. With no person token made it is one
  line (`ANTHROPIC_BASE_URL`) and tells the agent that no token is needed; an agent given `<person token>` stopped
  and asked three questions. The step's own lines show the header line only once a token exists.
- The Requests, Analytics, Audit log and Spend pages show records as they arrive: they redraw in place within 2
  seconds, with no reload, and mark the rows that are new.
- Docs: the Claude Code guide says that the Claude desktop app's Code tab sets `ANTHROPIC_BASE_URL` itself, so
  subscription passthrough works from a terminal and VS Code and not from that app.
- Docs: the quickstart is the first page of the sidebar and shows a first request with its answer; every tool guide
  says how to get a gateway and a key in one line and that `enterplace-demo` works with no provider key; the pages that
  said Claude Team and Enterprise seats cannot go through a gateway now describe subscription passthrough; guides
  no longer say the Responses route reaches `openai` providers only or that `/v1/completions` is not served.

### Claude Code on Claude subscriptions, with no API key

- Provider `auth: passthrough` (kind `anthropic`): each caller's own login, such as the OAuth token Claude Code sends
  from a Claude Pro, Max, Team or Enterprise login, goes to the provider unchanged with `anthropic-beta` and the rest of
  Claude Code's headers. The provider holds no key. The login is taken off the request before any check and is never
  stored, logged, recorded, hashed into a record, cached, or sent to a guardrail webhook, plugin or trace. A login never
  reaches a keyed provider (`login_not_accepted`) and an Enterplace key never reaches a passthrough one (`login_needed`),
  fallbacks included. A passthrough and a keyed provider may list the same model: the request's credential picks.
- Person tokens: `enterplace_u_...`, free, sent in `x-enterplace-user` through Claude Code's `ANTHROPIC_CUSTOM_HEADERS`. They
  name the person and team for rules, records, guardrails, kill switches and limits, and reach no model on their own
  (`person_token_only`). Made by `enterplace key new --identity-only`, the console's Start here, or any Enterplace key of the
  person (`enterplace login`, whose env file now sets `ANTHROPIC_CUSTOM_HEADERS` and unsets `ANTHROPIC_API_KEY` on a gateway
  with passthrough). The device agent writes the header into each person's Claude Code settings from their login.
- `identity: optional` records a passthrough request without `x-enterplace-user` as the person `unknown` (team `unknown`),
  told apart by Claude Code's session ID; a kill switch can stop `unknown`. `identity: required` (the default) refuses it
  with `person_needed`. Subscription refusals are 403, never 401, which Claude Code reads as an expired login.
- Subscription traffic is recorded with tokens and an API-equivalent cost estimate (`"cost_basis":
"api_equivalent_estimate"`, `"auth": "passthrough"`), shown as `~$x (est.)` in the console. Dollar budgets do not
  count it unless the rule sets `budget_basis: api_equivalent`.
- `tpd`: tokens per calendar day (UTC), in a rule's `rate:` or a `limits:` entry, per person, team or any scope.
- `enterplace start` writes the `claude-subscriptions` passthrough provider (`models: ["claude-*"]`, `identity: optional`),
  so Claude Code on a subscription works with no key at all. `ENTERPLACE_ANTHROPIC_BASE_URL` points it elsewhere.
- Start here: Coding agents asks "How does your team pay for Claude Code?", Claude subscriptions first. Its steps: turn
  on subscriptions (one click), point Claude Code at Enterplace (a person token, the two shell lines or managed settings for
  MDM), which turns done when that person's first subscription request arrives, a second person, and `enterplace login`.
  Anthropic API keys keep the earlier steps.
- Every Start here step has **Copy for your agent**: a prompt for Claude Code, Codex or Cursor with the goal, the exact
  values, the commands, how to verify, and the docs page as Markdown. Admin keys never go into a prompt.
- Docs: every page is also served as Markdown (`<page>.md` and `<page>/index.md`), with `/llms.txt` and
  `/llms-full.txt`, and each page has Copy page, Open in Claude and Open in ChatGPT under its title. New page
  Governance, Subscriptions; Claude Code, Claude Team and the quickstart lead with subscriptions.
- Website: the home page's **Set up with your agent** copies a prompt that installs Enterplace, runs `enterplace start` and
  points Claude Code at it on the person's own subscription, with the docs as Markdown.

### First run in under two minutes, no provider key needed

- `enterplace start` needs no provider key. It writes an observe-mode policy with the demo model (`preset: demo`, model
  `enterplace-demo`: answered inside the gateway with a sample text for chat completions, responses and messages,
  streaming included, nothing sent anywhere, priced at zero, recorded under the provider `demo`) plus every provider
  whose key is in the environment, an admin key, and `enterplace-master.key` (0600), then serves.
- The first thing it prints is `Enterplace is running. Open the dashboard:` and a link that signs in once: a random code
  kept only as its hash, single use, 10 minutes, from a loopback address only (any address under `--container`),
  recorded as `console_sign_in` with `via: start_link`. On a terminal with a display it opens the browser (`open` on
  macOS, `xdg-open` on Linux); `--no-open` skips that. Then the admin key once, and one line that the dashboard shows
  the settings for each tool. The per-tool settings and the provider-key export paragraph left the terminal.
- `enterplace start` again in the same folder (or `docker restart enterplace`) serves the policy it wrote with a new sign-in
  link and no new admin key; `--force` writes new ones and keeps the master key. `--yes` and `--all-tools` are still
  accepted and do nothing.
- Start here opens every checklist with **Connect a model** (paste an OpenAI, Anthropic or Gemini key, sealed as a
  provider credential and recorded, and the provider is added to the policy; or **Try without a key**, the demo
  model) and **Send your first request** (a curl, Python or Node snippet with the gateway's address and a key: the
  admin key's `$ENTERPLACE_KEY`, or a key the step makes, shown once). It turns done when the request arrives, answered
  or refused, and the first rows show on Start here.
- Provider credentials work without Postgres: sealed under the master key in `enterplace-credentials.json` beside the
  policy. `credential:` in a policy without `store:` loads when that file exists.
- `ENTERPLACE_OPENAI_BASE_URL`, `ENTERPLACE_ANTHROPIC_BASE_URL` and `ENTERPLACE_GEMINI_BASE_URL` point a provider that `enterplace
start` or Connect a model sets up at another URL, such as a proxy.
- A browser at the gateway's root (`/` with `Accept: text/html`) is sent to the console; API clients keep the JSON
  `no_key` answer. A browser's own `/favicon.ico` and touch icon requests are no longer recorded as refused requests.
- The console sign-in takes the whole `export ENTERPLACE_KEY=...` line, and says plainly when what was pasted is not a
  Enterplace key. Issuing a key on People and workloads shows the Claude Code, Codex and SDK lines with that key.
- The installer adds the install folder to the PATH in the shell's startup file (`~/.zshrc`, `~/.bashrc` or
  `~/.bash_profile` on macOS, fish's `conf.d`, `~/.profile`), once, unless `ENTERPLACE_NO_MODIFY_PATH=1`, and prints the
  one line for the current terminal.
- `scripts/ftue_check.py` walks the new-user path in CI: install from a local release, `enterplace start --no-open`, the
  sign-in link in headless Chrome, a starting choice, the demo model, the shown curl, the step turning done and the
  request in Requests; then a provider connected through the console against a mock.
- Docs: the quickstart and README open with three steps; the docs home and the website point at the same quickstart;
  the one-click page starts with a "which to pick" table, and the Railway button is hidden until its template exists.

### One-command install of the CLI

- `curl -fsSL https://enterplace.dev/install.sh | sh` installs `enterplace` on macOS and Linux, x86_64 and arm64: it
  picks the latest stable release (or the `edge` pre-release while there is none; `ENTERPLACE_VERSION=edge|vX.Y.Z`),
  verifies the release signature with `ssh-keygen` and the tarball's SHA256, installs to `~/.local/bin`
  (`ENTERPLACE_INSTALL_DIR`, with sudo for a folder you cannot write), and prints the PATH line and `enterplace start`.
- Homebrew: `brew install eliransu/tap/enterplace`, the formula pushed to the tap by every stable release.
- Releases now ship macOS arm64 and amd64 tarballs beside the linux ones. Every push to main publishes the rolling
  pre-release `edge` with the same signed files.

### Public image and one-command quickstart

- The image `ghcr.io/eliransu/enterplace` and the chart `oci://ghcr.io/eliransu/charts/enterplace` are public: no
  `docker login` or `helm registry login`, and no image pull secret. The deploy guides, the Helm chart README and
  `scripts/verify_release.sh` no longer ask for a registry token. The Terraform registry credential variables stay,
  for a private mirror, and default to none.
- The quickstart opens with one command, `docker run --name enterplace -p 8080:8080 -v enterplace-data:/var/lib/enterplace -e
OPENAI_API_KEY=sk-... ghcr.io/eliransu/enterplace`, then Docker Compose with Postgres, then a build from source.

### Tests that do not depend on timing

- The audit lock reads its time from a clock: a holder's beats, the watch of another Enterplace's lock and the fence
  that stops records are all decided on it. Production uses the system clock with the same 5 second beat and the
  same messages; the lock tests drive a clock they advance themselves, so each runs the exact sequence of beats
  and checks with no real waiting.
- Fixed: while a new Enterplace watched another one's audit lock, it held a process-wide lock through each wait, so
  every other audit log in the same process (an organization's chain, say) waited up to 40 seconds to open or close.
- Fixed: `/readyz` and the `enterplace_audit_broken` gauge could report a healthy audit log as unwritable for one
  check when a record was written at the same moment: the check read the file's size before the count of bytes
  written. It now reads the count first.
- The store can be polled on request (`Store::poll_now`). The cross-gateway store tests for deployment limits,
  rate limits and a database that goes away poll when they need to instead of waiting for the 500 ms poll.
- The parallel-limit tests in access and observe hold a request at the mock provider until the test lets it go,
  instead of relying on a slow answer; the observe tpm test waits for each usage record.

### Device agent: more tools, MCP enforcement, app lists, Windows and Linux installers (Enterprise)

- The device agent (`enterplace device`) now points nine tools at the gateway, each through the file the tool documents:
  OpenCode, Kilo CLI, Continue, Zed, Gemini CLI, Qwen Code and Aider beside Claude Code and Codex, with drift
  detection and repair for each and a backup (`<name>.enterplace-backup`) of every file it changes. It also finds
  OpenCode, Continue, Cline and Aider. Cursor, Cline, Roo Code, JetBrains AI, GitHub Copilot and Claude Desktop keep
  their endpoint where no documented file sets it: they stay `installed`, and the report, `devices.json` and the
  Devices page say why. A device with no saved profile still manages Claude Code and Codex only.
- MCP decisions are enforced, opt-in: a profile's **Blocked MCP servers** (`mcp_enforcement`) is `report` by default,
  which lists a blocked server where it is configured and changes no file. With `remove`, a blocked server is taken
  out of Claude Desktop's, Claude Code's, Cursor's, VS Code's and Zed's MCP file, the file as it was is kept beside
  it, and the Devices page lists each change under **MCP enforcement**. A profile can send approved HTTP servers
  through Enterplace's MCP gateway, a setting of its own.
- A device profile lists allowed and denied AI apps. The agent reports which are installed or running (detection
  only, nothing is stopped), and the Devices page tags each denied app on its person's row.
- `enterplace audit coverage --devices` and the Devices page show, per person, the tools set to go through Enterplace, the
  tools going direct, the denied apps and the blocked MCP servers still configured.
- Packaging: `deploy/mdm/windows/install.ps1` (binary, token, scheduled task at sign-in; deployed by Intune as a Win32
  app), `deploy/mdm/install-linux.sh` (binary, token, systemd unit), and a deployment guide for Intune, Jamf, Kandji
  and Linux. A `device-agent` CI job runs the agent's tests on Linux and Windows and checks the Windows arm64 target.
- Store migration `enterprise.devices` 5.

### One-click deploys

- Deploy Enterplace with Postgres in a few clicks or one command: a Render blueprint (`render.yaml`), a Railway template
  (`deploy/railway/`), Fly.io (`deploy/fly/fly.toml`), DigitalOcean App Platform (`.do/`), Cloud Run with Cloud SQL
  (`deploy/gcp-cloud-run/`), AWS ECS on Fargate with RDS (`deploy/aws-cloudformation/`), Azure Container Apps with
  PostgreSQL flexible server (`deploy/azure-arm/`) and Docker Compose (`deploy/compose/compose.yaml`). Guide:
  `/deploy/one-click/`.
- `enterplace start --container` with `DATABASE_URL` set writes `store: { postgres_url_env: DATABASE_URL,
policy_from: store }` and keeps the admin key in that store, made only when the store holds no admin key, so a
  redeploy on a fresh disk keeps keys and the policy and prints no second key.
- The store reads libpq's `PGSSLMODE` when the connection string names no `sslmode`.

### High availability: shared answer cache, budget leases, heartbeats

- `store: { answer_cache: true }` keeps cached answers, and a semantic cache's embeddings, in Postgres as well as
  in each gateway's memory, so an answer cached on one replica is served by all. Scope, TTL and guardrails are as
  before: a row is read back only under its rule and person or team, expires with `ttl_seconds`, and an answer the
  answer guardrails have not passed is never kept. Past 1 GiB the least recently used answers go first. Off unless
  set: answers are then written to the database, unsealed.
- Budgets are leased. With a store, a gateway reserves eight requests' worth of a budget in one statement (never
  more than 1% of it) and admits the next requests from memory, so most budgeted requests make no store round trip.
  A budget is never passed: near its limit each request is reserved exactly. A gateway may hold up to 1% of a budget
  unused for up to a second.
- Each gateway writes a heartbeat to the store every 2 seconds (`enterplace_replicas`): its name, host, version, store
  schema, start time and last write. `GET /admin/replicas` lists them with whether each is healthy (a heartbeat in
  the last 10 seconds), and the console's Policy page shows them in a Gateways panel.
- A new migration namespace, `enterplace_ha`, holds the heartbeats, the answer cache and budget raises.

### Governance: required fields, default and per-key guardrails, key bounds, model groups, raises, sessions

- `require: { headers: [...], body: [...] }` on a rule refuses a request that lacks a listed header or body field
  with `required_missing` (400).
- `default_guardrails:` at the top level runs guardrails on every rule, before its own. `guardrails:` on a key adds
  guardrails to its rule's, and never removes one. `POST /admin/keys` and `PATCH /admin/keys/<prefix>` take
  `guardrails`, and refuse a name the policy does not define.
- `POST /v1/guardrails/check` runs the caller's rule's guardrails on text the caller sends and answers with what
  they found and the masked text. No model is called, nothing is charged, and each check is recorded.
- `key_bounds:` (top level, and per role) caps what a key may be issued with: `max_days`, `max_budget` and
  `models`. A key issued without one of them gets the bound; one over a bound is refused with
  `key_bounds_exceeded` (403). A change to a key through `PATCH /admin/keys/<prefix>` holds to the same bounds.
  Keys from `enterplace login` hold to the top-level bounds: past `max_days` they get the longest lifetime allowed.
- `model_groups:` names sets of models: `group:<name>` in a rule's, a key's or a budget's `models`, and
  `{ model_group: <name>, budget, rate }` in `limits:` for one budget or rate over the whole group.
- `rate: { rph, rpd }` limits requests per calendar hour and day (UTC), in a rule and in `limits:` entries, shared
  across replicas on a store.
- Budget raises: `POST /v1/budget/raises` (or `enterplace budget raise request`) asks for more room until a date,
  `/admin/budget/raises` and `enterplace budget raise list | approve | reject | add` decide it, and while it runs every
  budget of its scope is that much larger. It ends by itself, shows in `GET /admin/explain`, and every request and
  decision is on the audit log.
- Session budgets: `budget: { usd, per: session }` and `rate: { session_requests }` on a rule cap what one session
  spends and sends. New refusal codes: `session_budget_exceeded`, `session_requests_exceeded`.
- Every request record and usage record carries `session`, with or without an events guardrail, read the same
  way. A request that names its session is placed without a second read of its body.

### Operator visibility

- Time by stage. Each forwarded answer's `Server-Timing` header names Enterplace's time in `auth`, `read`, `policy`,
  `guardrails`, `cache`, `audit`, `connect` and `first-byte` after the total. The usage record carries `stages_ms`
  (with `stream`) and `guardrail_ms`, and a request's detail in the console's request log shows them. New
  histograms: `enterplace_stage_seconds{stage}` and `enterplace_guardrail_seconds{guardrail}`. The request index gains a
  column for it (`insights` migration 2).
- More metrics: `enterplace_unpriced_requests_total{model}`, `enterplace_budget_reserved_usd`,
  `enterplace_deployment_rate_headroom_ratio{deployment}`, `enterplace_mcp_calls_total{server,outcome}` and, with
  `ENTERPLACE_METRICS_DIMENSIONS=env,app`, `enterplace_requests_by_dimension_total` from `x-enterplace-dim-<name>` request
  headers (values cleaned and capped at 100 a dimension). `ENTERPLACE_METRICS_PUSH_URL` pushes the metrics to a
  Prometheus Pushgateway.
- Traces go out as OTLP `http/json`, `http/protobuf` or `grpc` (`OTEL_EXPORTER_OTLP_PROTOCOL`). A request's span
  has a child span per attempt at a provider, named by the OpenTelemetry GenAI conventions (`chat gpt-4o`, with
  `gen_ai.operation.name`, `gen_ai.provider.name`, `gen_ai.request.model`), and per guardrail call. The provider's
  `traceparent` names the attempt's span. `ENTERPLACE_TRACE_PROPAGATION` (`caller`, `provider`, `none`) chooses whether
  Enterplace joins the caller's trace and whether it sends trace context to the provider. A protocol other than the
  three stops the start; `grpc` no longer does.
- Deployment health. `GET /admin/deployments` and the console's Deployments page show each alias deployment's state
  (up, cooling, down), last probe, limits and load, latency p50 and p90, error rate and rate headroom, and each
  provider's key pool. With a store every gateway publishes its report and reads the others' (`enterplace_routing`
  migration 4), so every replica shows the same.
- `POST /admin/providers/<name>/test` and a **Test connection** button test a provider with its model list, which
  bills nothing, and record the outcome as `test_provider`.
- The console rotates a key from its page, as `enterplace key rotate` does: the new key is shown once and the old one
  ends after the grace.
- `enterplace usage` prints spend, tokens and requests by team, person and model from `GET /admin/usage`, with
  `--since`, `--group-by` and `--csv`.
- A caller's own budget: `GET /v1/enterplace/me`, `enterplace budget status` (`--short` for a status line, with an example
  script for Claude Code's `statusLine` setting), and, on a rule with `budget_headers: true`,
  `x-enterplace-budget-remaining-usd` and `x-enterplace-budget-reset` on each answer.
- `GET /admin/usage?format=focus` writes usage as a FOCUS 1.2 cost and usage file, one line per day, organization,
  team, provider and model.
- Docs: the comparison with Bifrost's published overhead now links its benchmark pages with the date read and no
  longer calls its figures means, which those pages do not say.

### Secret managers: CyberArk Conjur and KMS-wrapped values

- Enterplace Enterprise (`secrets`): `conjur://<variable id>` reads CyberArk Conjur, signed in with a host API key or the
  workload's JWT. `aws-kms://`, `gcp-kms://` and `azure-kv-key://` hold a value encrypted with a cloud key and are
  decrypted by AWS KMS, Google Cloud KMS or Azure Key Vault's unwrapKey, so `ENTERPLACE_MASTER_KEY` can be kept wrapped.
  A raw decrypted key is used as hex.

### WebSocket passthrough

- A WebSocket to `/passthrough/<provider>/<path>` reaches a provider's realtime API that Enterplace has no route of its
  own for, on the paths a rule lists under `passthrough:`. Decided at connect, relayed frame for frame with the
  provider's key, read by the rule's guardrails, ended by a kill switch, and recorded as a `realtime_session` with
  `api: websocket_passthrough`. Not metered.

### Guardrails: an LLM judge and five more vendors

- New guardrail type `judge`: a model asked through Enterplace's own chat completions route whether the conversation
  breaks a `rubric`, with an Enterplace key of its own, so each judge call is governed, recorded and charged to that key's
  person and team. `FAIL` blocks with the finding `rubric`. Verdicts are reused for `cache_seconds` (300 by
  default). A judge never runs on requests made with its own key.
- New guardrail types, each asked in the vendor's own API: `prisma_airs` (Palo Alto Networks Prisma AIRS AI
  Runtime, with `profile_name`), `enkrypt` (Enkrypt AI), `grayswan` (Gray Swan Cygnal, with `policy_id`),
  `cisco_ai_defense` (Cisco AI Defense, `region` us, eu or ap) and `mistral_moderation`. Findings are recorded by
  kind, never content. Prompt Security, Pillar Security, Noma, Qualifire and Zscaler AI Guard are not built in: none
  publishes its request and answer fields without an account.

### Providers: images, rerank and counts across clouds, OCR, Azure and AWS SDK keys

- `POST /v1/images/generations` reaches Imagen and Gemini image models on the Gemini API and Vertex AI, and Amazon
  Titan Image Generator, Nova Canvas and Stability AI on Bedrock (`bedrock_converse`), translated both ways. A field
  with no equivalent is refused by name. Images priced `per_image` are charged for each image returned.
- `POST /v1/rerank` reaches Cohere Rerank 3.5 and Amazon Rerank on Bedrock.
- `POST /v1/messages/count_tokens` counts Converse models through Bedrock's CountTokens. For a provider with no count
  API, Enterplace answers with its own estimate, marked `"estimated": true` and `x-enterplace-token-count: estimate`.
- New route `POST /v1/responses/input_tokens`: as sent to OpenAI and Azure, as a messages count elsewhere.
- New route `POST /v1/ocr` (Mistral's OCR API), priced by the page with the new `per_page` price field.
- The Enterplace key is read from `api-key`, the header Azure OpenAI's SDKs send, with the same ambiguity check.
- boto3 and the AWS SDKs reach Bedrock through Enterplace on `/model/<id>/converse`, `/converse-stream`, `/invoke`,
  `/invoke-with-response-stream` and `/count-tokens` with an Enterplace key (`AWS_BEARER_TOKEN_BEDROCK`, or `x-api-key`
  beside a SigV4 signature, which is removed). The caller's rule decides the model; refusals come back in the AWS
  error shape (`x-amzn-errortype`).

### MCP gateway: servers without a restart, more transports, prices, token exchange, sessions

- MCP servers are added, changed and removed without a restart: by a saved policy file, `SIGHUP`, or
  `PUT`/`DELETE /admin/mcp/<name>` with the policy in the store. A server reached as before keeps the sessions
  Enterplace holds at it. `/mcp` is served whenever Enterplace runs with a policy, so the first server can be added the same
  way. A reload that names an unset variable is rejected and the version in use stays.
- `transport: sse` reaches servers that speak the older HTTP+SSE transport (MCP 2024-11-05). `transport: stdio`
  starts a server as a process (`command`, `args`, `env`): only a command listed in `ENTERPLACE_MCP_STDIO_ALLOW` in the
  gateway's own environment, with an environment emptied of everything but what `env:` names. The policy alone
  cannot make the gateway run a program.
- `call_price_usd` and `tool_prices` on a server price its tool calls. A priced call the server answered writes a
  usage record (`provider: "mcp"`, the tool as its model) and counts against the caller's budgets; with a budget
  spent, the call is refused with `budget_exceeded` before it reaches the server.
- `user_auth: token_exchange` trades the token a caller sends in `x-enterplace-subject-token` for the server's at the
  identity provider's token endpoint (RFC 8693); `user_auth: on_behalf_of` sends the on-behalf-of form. Records say
  `upstream_auth` and hold neither token.
- `GET /admin/mcp/sessions` and the console's MCP sessions page list the MCP clients connected to a gateway and each
  person's own account at a server; `DELETE /admin/mcp/sessions/<id>` ends one. New refusal code: `session_revoked`.
- A rule's `mcp_clients` names the MCP client applications that may connect, by the name a client gives itself, its
  user agent, or `oauth:<client id>`. New refusal code: `mcp_client_not_allowed`.
- An MCP server can no longer be named `sessions`.

### Console: Start here, the first run

- **Start here** is the console's new home, first in the nav; the Enterplace mark, the console root and every sign-in
  open it (they opened the Audit log). On an empty install it asks **What do you want to start with?**: coding
  agents, our own apps and agents, MCP tools, a spend limit for the team, or Claude Team seats we can only watch
  (Enterprise). The choice is recorded (`start_choice`), kept in the store (new store migration 7,
  `enterplace_settings`) or else in `enterplace-start.json` beside the audit log, and can be changed or skipped.
- Each choice has a checklist built from the gateway's real configuration: its address, the key made on the page
  (through the People issue flow, shown once), the lines for Claude Code, Codex, Cursor and the SDKs, the policy
  lines (a draft in the editor with `policy_from: store`, else Copy and the file's path), the `claude mcp add`
  command and the Claude Code managed settings with a watch token made on the page. Every step says what turns it
  done and what you then see, computed from Enterplace's records; a waiting step polls `GET /console/start/state.json`
  every 2 seconds while the tab is visible, with a **Check now** link without JavaScript.
- The first requests show on Start here with a reading of each part and the next step. Once a choice is done, the
  five-step strip (See, Know, Limit, Protect, Prove) shows the current step's next action, with the other choices
  one click away.
- Requests, Analytics, Spend, People and workloads, Teams, Policy, Audit log, MCP approvals (now listed when the
  policy has no MCP server), Alerts, Devices and a new **Watch** page (Enterprise) say what fills them when empty,
  with one action that opens the Start here step and the docs link. People who may not act see the docs link only.
- Extensions: `enterplace_console::Extension::watch` lets a binary make and count watch tokens for Start here;
  `enterplace_console::empty_page` and `request_base` draw an extension page's empty state.
- `scripts/onboarding_check.py` walks the whole first run in Chrome against a mock provider.

### Plugin events: guardrail contract v2

- A new guardrail type, `events`, sends an outside service the whole conversation as typed events: `system_prompt`,
  `user_message`, `assistant_message`, `reasoning`, `tool_definitions`, `tool_call`, `tool_result`, `mcp_tool_call`,
  `mcp_tool_result` and realtime text, the same on chat completions, the Responses API, Anthropic messages, Gemini
  and Bedrock Converse bodies. Each event carries a `session_id`, a `turn_id`, an `event_index` and a deterministic
  `event_id`, computed from the request alone, so every replica agrees. Only the new events of a call are sent;
  `history: true` adds the earlier ones. Contract v1 (`type: webhook`) is unchanged.
- `mode: enforce` waits for the verdict on requests, answers, streamed windows, MCP tool calls and results, and
  realtime text: `allow`, `block`, `mask` (per event: text, or a tool call's arguments) and `session_action: end`,
  which refuses the session with `session_ended` for `session_end_seconds`, on every replica with a store.
  `mode: observe` queues envelopes and sends them in the background, batched (`batch_url`) and retried, and never
  delays a request; a full queue drops and counts in `enterplace_events_dropped_total`.
- `stream: { chunk_chars, hold }` sends a streamed answer's text in windows; with `hold: true` the caller's tokens
  wait for each window's verdict, and a block ends the stream with the caller's API's error event.
- Deliveries are signed the Standard Webhooks way with `secret_env`. `on_failure`, `timeout_ms`, `headers_env` and
  `shadow_until` work as on other guardrails.
- `applications:` in the policy and on a rule (or `x-enterplace-application` and `x-enterplace-application-intent`, where
  the rule allows) give each envelope the application's name and stated purpose. New refusal code:
  `application_not_allowed`.
- Decision and usage records carry `session` and `turn`, and an `events` entry per plugin with findings by kind,
  event kind, index and severity, never content. `GET /admin/usage` and the request log filter by `session` and
  group by `turn`.
- A binary that embeds Enterplace sets `Extension::events` to judge the same envelopes in process.
- `examples/plugins/event-printer`: a reference plugin in one Python file that prints the event stream and blocks
  a tool call by name. Docs: governance/plugin-events.

### Plugin events: every stream, every route, masks in held streams

- Streamed answers are shown to events plugins in windows on Anthropic messages, the Responses API and Gemini's
  `streamGenerateContent` as on chat completions, and a block ends the stream with each API's own error event.
- With `stream.hold: true`, a `mask` verdict on a window rewrites the window and the stream goes on, where it used
  to end the stream. A streamed tool call waits for the verdict on the whole answer: a blocked one never reaches the
  caller, and a masked one reaches the caller with the plugin's arguments. Events that can still be masked carry
  `held: true`. Without hold a mask of a window is a verdict that does not fit, and `on_failure` applies.
- A masked Gemini tool result that is not a JSON object is sent as `{"output": "<the text>"}`, where the request
  used to be refused with a 502.
- Several events guardrails on one rule run in the order of the rule's `guardrails` list, and each sees the events
  as the ones before it masked them.
- A Responses API request with `previous_response_id` takes its session and turn from the response Enterplace recorded
  as the caller's, so a chain stays one session with no header.
- Embeddings, completions, speech, moderations, image prompts, token counting, known-shape passthrough bodies, each
  line of a batch (`phase: batch`), each line of its results (`phase: batch_result`) and a video job's prompt are
  events, and verdicts on them are obeyed.
- The sessions a plugin ended are read from the store with its 500 ms poll, not on each request: an enforcing
  plugin with a store costs no store round trip per request. Other replicas refuse an ended session within a second.
- An observing plugin's answer record is no longer waited for before the answer is returned.
- A binary's own plugin (`Extension::events`) sees realtime text on a rule with no guardrail.
- The console's Requests page filters by session, and a row's detail shows its session and turn.
- `enterplace-bench --events` measures the gateway with an events guardrail in observe mode on every rule.

### Watch mode in the self-hosted gateway (Enterplace Enterprise)

- License feature `watch`: the gateway receives Claude Code's own OpenTelemetry export at `POST /otlp/v1/metrics` and
  `POST /otlp/v1/logs` (OTLP over HTTP, protobuf or JSON), for people on Claude Team and Enterprise seats whose
  requests cannot go through a gateway. It records who used Claude Code, models, tokens by type, estimated cost,
  lines, commits, pull requests and tool decisions. It never blocks or budgets, and never keeps prompt, answer or tool
  text, even when Claude Code is told to send it.
- Watch tokens (`enterplace_watch_...`) per team or person, kept as a hash, expiring and revocable, at
  `/console/watch/tokens`. `enterplace watch setup --gateway <url> --team <team>` creates one and prints Claude Code's
  managed settings for Claude Team, Claude Enterprise, device management and a single developer.
- New audit record type `watch`, one per reported model request, error, tool decision, tool result and prompt. The
  request log has a new dimension, `source`: watched requests are rows with `source` `watch` on the Requests and
  Analytics pages and in `/admin/usage` (`?source=watch`, `group_by=source`), and count against no budget.
  `enterplace audit coverage` lists them as the tool `claude-code (watch)`. Alert rules on spend by amount and on
  unusual spend count watched cost. Audit export and retention cover the records as any other.
- `GET /console/watch/summary.json`: sums per person, model and tool. Tables in namespace `enterprise.watch`
  (`enterprise_watch_tokens`, `enterprise_watch_seen`, `enterprise_watch_series`, `enterprise_watch_daily`), which
  follow the retention period and legal hold.
- The receiver takes gzip exports (`Content-Encoding: gzip`, Claude Code's `OTEL_EXPORTER_OTLP_COMPRESSION=gzip`).
  The 4 MB limit is counted on the unpacked export, and unpacking stops there. Another compression is refused with
  `unsupported_encoding`. OTLP over gRPC and traces are not supported.
- On a team token, the email Claude Code reports becomes the name that person's gateway traffic has: the holder of
  a key whose `metadata` has that `email`, or of a key named by it. An email of the policy's `teams:` or of Members
  (SCIM's people among them) stays the email. Anyone else is listed in `summary.json` under `not_known_members`.
  A record whose `person` is a key holder's name keeps the reported address in `email`.
- Watch tokens can belong to an organization (`"org"`, `enterplace watch setup --org`): their records carry `org`, and
  with `audit: { per_org: true }` go to that organization's chain. Tables: `enterprise_watch_tokens.org`.
- The daily digest's spend and top users include watched cost, and a `Watched:` line says how much of it was.
- The hosted app's watch page is not carried over: a console page waits for a design.

### Security

- Watch tokens and device enrolment tokens follow the admin's role (Enterplace Enterprise). An admin whose role is kept
  to teams (`teams:`) could create, list and revoke watch tokens and enrolment tokens of any team, and an admin key
  sent as a bearer token to `/console/watch/tokens` or `/console/devices/tokens` acted with no role at all, so its
  organization or teams were not applied. Now a role kept to an organization, teams or customers reaches only its
  own tokens, by key and by console session: a token outside it is not listed, revoking it answers `404`, and
  creating one answers `403` with `outside_role` (`other_org` for another organization). A role kept to teams
  cannot create a token without a team.
- Enrolment tokens belong to the organization of the admin who created them (`org` in the list), or to the one an
  admin of the whole install names with `"org"` in the body, which must be one the policy lists under `orgs:`.
  Tables: `enterprise_device_tokens.org` (namespace `enterprise.devices`, migration 4).
- What an admin kept to part of the install reads follows the role too (Enterplace Enterprise). An admin whose role is
  kept to an organization or to teams read every person in `GET /console/watch/summary.json`, every device in
  `GET /console/devices/devices.json` and on the Devices page, and every MCP server in `GET /console/devices/mcp`,
  and could approve or block any server and remove any device. Now the summary holds the sums of tokens within the
  role, the device list holds the role's teams' devices enrolled with a token of the role's organization (each
  device now carries `org`), and the MCP list holds those devices' servers. Deciding on a server none of them has
  answers `403` with `outside_role`, and removing a device outside the role answers `404`. Sums watched before
  this belong to no organization. Tables: `enterprise_watch_daily.org` (namespace `enterprise.watch`, migration 3).

### Releasing

- `scripts/version.py` (run by CI, `scripts/release.sh bump` and the release workflows) fails when a store
  migration list changed since the previous release tag and the version is not a minor version above that tag,
  naming the namespace and the version to bump to. The lists' fingerprints are kept in `release/migrations.txt` and
  `enterprise/migrations.txt`, which a test of each crate checks against the code.
- `PgStore::close` stops a store's thread and closes its connections, for a program that embeds the gateway and is
  done with its store before it exits. The enterprise tests call it: a finished test used to leave its connections
  open, and a run on 16 cores peaked near 100 of them. It now peaks under 50.
- Each store test drops its database when it ends (`enterplace_server::store::TestDatabase`, in the open source and
  the enterprise tests), and `scripts/console_edit_check.py --fresh` drops the one it made. A run of
  `scripts/ci.sh` used to leave about 1 GB of test databases in the Postgres it ran against.

### Fixed: a parallel place comes back with the answer

- A request's place under a `parallel` limit (key or `limits:`) is given back as soon as its answer has ended, not
  when its usage record is written, so a caller's next request right after an answer is no longer refused with
  `parallel_limited`.

### Fixed: deleting a running background response

- A background response deleted before Enterplace saw it end is read at the provider before the delete is sent, so it is
  charged the usage the provider last reported for it (it was read after the delete, which the provider no longer
  answers, and always charged its reservation). With no usage reported it is still charged its reservation.

### Provider proxies everywhere

- A provider's `proxy_env` now carries its realtime sessions (OpenAI Realtime, Gemini Live; `headers_env` too) and
  its cloud sign-in: AWS STS, Google's token endpoint, Microsoft Entra ID and IBM Cloud IAM. The metadata services
  are always reached directly.

### Deployment limits: actual tokens, every replica

- A deployment's `tpm` counts each request at its estimate while it runs and at the tokens its answer used once it
  is settled.
- With a store, `max_parallel`, `rpm` and `tpm` count every replica's requests: each replica writes its load with the
  500 ms poll (table `enterplace_deployment_load`, migration 3 of namespace `enterplace_routing`) and checks against the
  others' from memory, with no database call on the request path.

### Devices: MCP servers approved or blocked

- The self-hosted `/device/report` takes the agent's `os` and its `mcp` inventory and keeps them (migration 3 of
  namespace `enterprise.devices`: `enterprise_devices.os`, `enterprise_device_mcp`, `enterprise_mcp_decisions`). A
  target's query or login is stripped before it is stored.
- The Devices page lists every reported MCP server with its tools, devices, whether it goes through Enterplace, and an
  Approve or Block button; `GET` and `POST /console/devices/mcp` do the same by API. Each decision is an admin record
  `device_mcp_decided`. The device profile carries the decisions (`mcp: {approved, blocked}`); the agent marks each
  server of its report and warns about blocked ones it finds configured.
- `enterplace audit coverage --devices` prints each device's MCP servers, `via_enterplace` and the decision.

### Routing resilience, continued

- Providers take `headers_env` (headers sent with every request, values from the environment) and `proxy_env` (an
  HTTP proxy its requests are tunnelled through with CONNECT, Basic credentials from the URL).
- Deployments take `max_parallel`, `rpm` and `tpm`: one at a limit is passed over, and with every deployment there
  the caller gets 429 `deployment_limit`.
- Key pools take a `weight` per key and `key_quarantine_seconds` (default 3600); aliases take
  `rate_limit_headroom_percent` (default 5).
- A request's own `fallbacks` field is honored for models the caller's rule allows; one it does not allow is refused
  with `model_not_allowed`. The field never reaches the provider.
- `enterplace check` prints each alias's worst-case wait for the first byte across retries, timeouts and fallbacks.
- Health probes are written to the audit log as the workload `enterplace-probe`, and a chat probe's cost is charged to the
  `enterplace-probe` scope. With a store, one replica at a time probes each deployment (lease in `enterplace_probe_leases`,
  migration 2 of namespace `enterplace_routing`).

### An organization added by a reload is covered at once

- With `audit: { per_org: true }`, an organization a policy reload adds gets its chain opened when the reload is used,
  copied into the request index, exported, retained, held and shipped to the segments bucket from then on, with no
  restart. The chains of organizations open at start are now copied into the request index for the life of the
  gateway (their copier stopped after its first wait).

### Devices: verified people and bound devices

- The device agent sends the person's Enterplace key from `enterplace login` in `x-enterplace-key`, and the gateway takes the
  person (and, without a team token, the team) from that key, never from the report. Reports without one are refused
  with `person_key_required`, with a bad key with `invalid_person_key`.
- A device is bound to the first person and token scope that reported it. Reports from another are refused with
  `device_bound` and listed on the Devices page under **Refused reports**. `DELETE /console/devices/devices/<id>`
  removes a device and its binding. New migration 2 in namespace `enterprise.devices`.
- The Devices page counts traffic from the store's shared request index (every replica), not this replica's audit log.

### Google's Gemini API

- Enterplace serves Google's own Gemini API, so Gemini CLI (`GOOGLE_GEMINI_BASE_URL` and `GEMINI_API_KEY`) and Google's
  SDKs go through it: `POST /v1beta/models/<model>:generateContent`, `:streamGenerateContent` (with `alt=sse`, or
  as one JSON array without it), `:countTokens`, `:embedContent`, `:batchEmbedContents` (and the `/v1/` forms), and
  `GET /v1beta/models` and `/v1beta/models/<model>`, which list only what the caller's rule allows. Requests go as
  sent to `gemini` and `vertex` providers, with the rule, aliases, kill switches, observe mode, regions, guardrails
  on request and answer text (streamed too), budgets and limits from `usageMetadata` and
  `generationConfig.maxOutputTokens`, the cache and the audit record, user agent included.
- On those routes the Enterplace key may come in `x-goog-api-key` or `?key=`. A query key is taken out before the
  request is checked: it is never forwarded, traced or recorded. Refusals there use Google's error shape. A body
  naming another model than the path is refused with `ambiguous_model`. An alias in the path is sent as its
  deployment, in the body too (countTokens' `generateContentRequest.model`).

### Routing resilience

- Timeouts per provider, alias and deployment: `timeouts: { connect_ms, first_byte_ms, total_ms, idle_ms }`, each
  looked up deployment, alias, provider, then the gateway's default (5 s, 120 s, 30 min, 5 min). A connect or
  first-byte timeout moves the request on and cools the deployment down; a total or idle timeout cuts the answer off
  and cools it down.
- Health probes: `probe: { every_seconds, with: models | chat }` on an alias's deployment checks it in the background
  and cools it down when it fails, shared through the store's cooldowns. Shown in `/readyz` under
  `checks.deployments` and as `enterplace_deployment_up`.
- Key pools: `keys: [{ key_env }, { credential }]` and `key_balance: round_robin | least_used` on a provider. A key
  answered 401 or 403 is set aside for an hour, one answered 429 rests for its Retry-After; the request moves to the
  next key at once. Each switch is in the attempts record (`key`, a hash prefix) and
  `enterplace_provider_key_switches_total`.
- Fallbacks: a provider's `fallback` chain is followed hop by hop (A, then B, then C). An alias's `fallbacks` and
  `fallback_on` (`rate_limit`, `server_error`, `timeout`, `unreachable`, `context_window`, `content_policy`) try
  other models or aliases in turn, across APIs (chat to messages and back, translated as sent). The caller's rule
  must allow each fallback by name.
- Conditional routing: `when:` on a deployment keeps it for requests by team, tag, customer, prompt size, tools,
  images or a header.
- Rate-limit-aware routing: a deployment whose provider says less than 5% of a rate limit is left goes after the
  others, under every balance (OpenAI `x-ratelimit-*`, Anthropic `anthropic-ratelimit-*`).
- `balance: adaptive` with `weights: { latency, errors, cost }`: p90 latency, a moving error rate and price, scaled
  and weighted.
- Wildcard models: `*` patterns in a provider's and a rule's `models`, and `<provider>/<model>` names. A budgeted
  request for an unpriced model is refused with `no_price`, so a pattern never escapes a budget.
- Answer headers: `x-enterplace-request-id` on every answer, and `x-enterplace-provider`, `x-enterplace-model`,
  `x-enterplace-deployment`, `x-enterplace-attempts` and `x-enterplace-cost-usd` on forwarded ones (a stream's cost is the
  prompt's estimate).

### Replicas share routing and the dry run

- With a store, session affinity pins and `lowest_latency` measurements are shared: every replica pins a coding
  agent's session to the same deployment and ranks deployments on the same pooled p90 time to first byte, read from
  memory and refreshed with the 500 ms poll (no database call per request). New tables `enterplace_affinity` and
  `enterplace_latency` in the migration namespace `enterplace_routing`. Without a store, each gateway keeps its own, as before.
- The policy dry run (`POST /admin/policy/dry-run` and the console's **Dry run**) replays every gateway's requests from
  the store's shared request index, plus this gateway's not yet copied ones, each once. Without a store it replays
  this gateway's audit log. The result names its `source` (`store` or `audit_log`) and a `note`.

### JWT on the admin API

- `role_claim` on a `jwt:` issuer: its tokens sign in to the admin API with the first role whose `sso_values` holds one
  of the claim's values (for example `groups`). Records keep the issuer and subject, never the token. A token with no
  matching role is refused with `not_admin`.

### CI

- `scripts/console_edit_check.py` (the console's editing pages in a real Chrome) runs in CI as the `console-edit` job,
  against its own Postgres, and in `scripts/ci.sh` when `ENTERPLACE_TEST_DATABASE_URL`, Chrome and `psql` are present.
  `--fresh` makes its own database.

### Batches, images and realtime

- Amazon Bedrock batch inference and Vertex AI batch prediction (Gemini, and Claude on Vertex AI) behind `/v1/files`
  and `/v1/batches`: a provider's new `batch: { bucket, role_arn, url, storage_url }` names the S3 or Cloud Storage
  bucket. Enterplace checks and translates the lines, keeps the file in the bucket, starts the provider's job, answers
  status in OpenAI's shape, meters each result line at the batch price, and serves the results as OpenAI output and
  error files owned by the batch's creator. The provider is the model's deployment; a rule with `regions:` reaches an
  alias deployment labelled with one of them. New refusal codes `batch_not_configured`, `wrong_endpoint`,
  `provider_refused`.
- Batch results pass the batch owner's `on: [answer]` guardrails when downloaded (OpenAI output files, Anthropic
  message batch results): block replaces the line's answer with an error object, mask masks, and each line with a
  finding gets a `batch_result_guardrails` record.
- File uploads and batch creations count against `rpm` (rule, key and `limits:`), and a rule's new
  `batch: { max_lines, max_open }` refuses with `batch_too_many_lines` and `batch_too_many_open`.
- `POST /v1/images/edits` and `POST /v1/images/variations`: multipart forms decided on their `model` field, guarded on
  their text fields, reserved and charged per image (`n`).
- Realtime sessions charge audio and text tokens apart, from the providers' usage details, at the new price fields
  `input_audio`, `output_audio` and `cache_read_audio`. Usage records carry `input_audio_tokens`,
  `output_audio_tokens` and `cache_read_audio_tokens`.
- The price table from LiteLLM's map now carries audio token prices and batch prices (`batch_input`, `batch_output`,
  `batch_cache_read`); a batch line pays them where set, half the model's price where not.

### Budgets, alerts and audit chains per organization

- Sliding-window budgets: `budget: { usd: 300, per: { sliding: 24h } }` counts what was spent in the 24 hours before
  now, in 1,440 slots, and never starts again all at once. Exact across replicas with a store: every replica reserves
  against the same slots under a lock on the counter. Minutes, hours, days or weeks; `tz` is refused for one. The
  refusal says the budget slides. A calendar `per: 30d` is unchanged.
- Alerts: a `budget` rule with a **percent** fires when spend reaches that percent of each budget the policy sets for a
  scope (`team:payments`, `org:acme`, `customer:globex-shop`, or a kind alone for each one), in that budget's own
  period, calendar or sliding, read from the counter enforcement reserves against; with **Forecast**, when the
  current rate would reach it by the period's end. The dollar form is unchanged.
- `provider_errors` alerts count every request no provider answered, retried or not. The `upstream_error` record
  names the provider of the last try and how many tries there were (`provider`, `tries`).
- `audit: { per_org: true }` keeps each organization's records in a hash chain of its own
  (`enterplace-audit.jsonl.orgs/<org>.jsonl`); records of no organization stay in the install's chain. `enterplace audit
verify` checks every chain, `--org <org>` one. People kept to an organization read its chain in the console, and
  others switch between chains. Retention, legal hold, audit export, alerts, the request log and segment shipping
  (under `orgs/<org>` in the bucket) work per chain. Enterplace checks every chain at start.

### Devices and coverage

- Devices (enterprise, license feature `devices`): the self-hosted gateway now serves the device agent's
  `GET /device/profile` and `POST /device/report`, with enrolment tokens scoped to the install or one team, expiring
  (1 to 365 days) and revocable from the console's new Devices page or the admin API (`/console/devices/tokens`, an
  admin key as bearer). Profiles are per team. Reports, tools and drift are kept in Postgres (namespace
  `enterprise.devices`). The Devices page shows, per person, the tools seen in traffic, enrolled devices and each tool
  calling a provider directly.
- `enterplace device` reports a state per tool (`not_installed`, `installed`, `enterplace`, `direct`) and looks for Codex,
  Claude Code, Cursor, GitHub Copilot (VS Code and CLI), Zed, JetBrains AI Assistant, Qwen Code, Gemini CLI, Kilo Code,
  Roo Code and Claude Desktop, from each tool's documented configuration files only. It sends the person `enterplace
login` saved, so the gateway answers with their team's profile. Tool names now match `enterplace audit coverage`
  (`github-copilot`, was `vscode`).
- `enterplace audit coverage --devices devices.json` merges the device reports (downloaded from the Devices page) with
  the audit log: two more columns, `devices` and `direct`.
- MCP records (`/mcp`) carry `user_agent`, so MCP clients count in the coverage report.

### Supply chain and releases

- Published images are signed with cosign, keyless (the release workflow's GitHub identity, through Sigstore), and
  carry a CycloneDX SBOM and SLSA provenance as signed attestations. The Helm chart is published as a signed OCI
  artifact, `oci://ghcr.io/eliransu/charts/enterplace`. `scripts/verify_release.sh X.Y.Z` checks the image, its SBOM and
  provenance, and the chart, and prints the digest to pin. Docs: Operations, Verify a release.
- The binary records its exact crate list inside itself (cargo-auditable), so `syft`, `grype` and `cargo audit bin`
  read the dependencies of the image and of any release binary.
- Every image CI builds is scanned (syft and Grype); a high or critical vulnerability fails the build unless
  `.grype.yaml` allows it with a reason. CodeQL analyzes the Rust code and workflows on every pull request.
- No FIPS build yet: the Verify a release page says why (ring, not a validated module, does TLS and signing) and what
  one would take.

### Docker first start

- `docker run -v enterplace-data:/var/lib/enterplace -e OPENAI_API_KEY ghcr.io/eliransu/enterplace` with no policy starts a
  working gateway in observe mode, with an admin key printed once and the tool settings, as `enterplace start` does.
  Later starts serve what the first one wrote. The image's default command is now `start --container`; a policy
  mounted at `/etc/enterplace/enterplace.policy.yaml` is served as before, and explicit `serve ...` commands (Compose, Helm,
  Terraform) are unchanged.
- `enterplace start` with `--listen 0.0.0.0:<port>` prints `http://localhost:<port>` in the tool settings, not an address
  a browser cannot open.

### Helm

- `autoscaling.enabled` renders a HorizontalPodAutoscaler on CPU and an optional per-pod custom metric (for example
  from `enterplace_overhead_seconds`); it needs `store:` in the policy, as more than one replica always did. A
  PodDisruptionBudget (`maxUnavailable: 1`) is rendered with more than one replica or with autoscaling.

### Rolling upgrades

- Two versions one minor version apart now run on one Postgres at the same time: the newer applies its migrations
  while the older keeps serving, and an older replica restarting mid-rollout still starts. A version two or more minor
  versions behind refuses the database, naming both versions. Store migration 6 adds the `enterplace_writer` table, which
  records the newest version that started on the database. Versions released before this one refuse any newer schema
  at restart, so for the upgrade to this version keep old pods from restarting during the rollout.

### Identity

- SAML 2.0 sign-in to the console (`console.saml`), beside OpenID Connect: service provider metadata at
  `/console/saml/metadata`, requests by HTTP-Redirect and answers by HTTP-POST at `/console/saml/acs`. Only signed
  assertions are taken (enveloped signatures, exclusive canonicalization, SHA-256 or SHA-512 with RSA or ECDSA),
  verified against `idp_certificate` (two certificates during a rotation); wrong audience, recipient or issuer,
  expired, replayed, unstarted, encrypted and wrapped assertions are refused and recorded (`saml_*` codes). Groups
  give roles (`admin_values`, `read_only_values`, roles' `sso_values`) and teams.
- Teams as a policy object: `teams:` with `owner`, `members` by email, `sso_values` and `metadata`, listed beside
  the teams keys name. `GET /admin/teams` and `GET /admin/teams/<name>`; `POST`, `PUT` and `DELETE` save a new policy
  version when the policy is kept in the store. The console's Teams page shows owners.
- `enterplace login` puts a developer's key in their team: the team that lists their email, else the first whose
  `sso_values` match their `role_claim` values, else `self_issue.team`. When `teams:` places people and places this
  one nowhere, and `self_issue.team` is not written, the login is refused with `sso_team`.
- Console roles kept to teams (`teams:`) or end customers (`customers:`), as `org:` keeps one to an organization: in
  the console and the admin API their holders see, issue, change and revoke only those keys, and see only those
  audit records, requests, analytics and spend. They cannot set kill switches, change credentials, the policy or
  teams.
- Setup guides for Okta, Microsoft Entra ID, Google Workspace, OneLogin, Keycloak and JumpCloud, for OpenID Connect
  and SAML.
- `enterplace login` over SAML: on a setup with `console.saml` and no `console.sso`, `enterplace login` opens the SAML
  sign-in and the browser comes back to the CLI's listener on 127.0.0.1 with a one-use code, traded for the key with
  the PKCE verifier, as with OpenID Connect. Turned on by `console.saml.self_issue` (same fields as
  `console.sso.self_issue`); groups place the key in a team the same way.
- `console.sso.scopes`: the scopes asked for at the authorization endpoint, `openid email profile` unless set (must
  include `openid`). Okta's org authorization server and OneLogin send a `groups` claim only when `groups` is asked
  for; their guides now use `scopes: openid email profile groups`.
- An ID token whose `iss` is `accounts.google.com` is taken for `issuer: https://accounts.google.com`, as Google
  documents both forms.
- The identity provider guides were checked against each vendor's current documentation: Okta's Classic experience
  step and legacy group statements, JumpCloud's response-only signing default and SSO IdP URL, Entra's direct
  membership rule for groups assigned to the app, Google's one-time client secret and Audience page, Keycloak's PKCE
  setting before 26.3, OneLogin's parameter labels. Details the vendors do not document are marked.

### Secrets

- Secret managers in `enterplace serve` (enterprise feature `secrets`): a variable the policy names with `*_env` may hold
  `vault://<path>#<field>`, `aws-sm://<name>`, `gcp-sm://projects/<p>/secrets/<s>` or `azure-kv://<vault>/<secret>`.
  Each is read at start (a failure stops the start, naming the variable), kept in memory, and read again every
  `ENTERPLACE_SECRETS_REFRESH_SECONDS` (300) and on SIGHUP; a rotated provider key is used for new requests within a
  second. Each manager signs in with its platform's chain (Vault token or Kubernetes auth, the AWS default chain,
  Application Default Credentials, Entra client secret, workload or managed identity). Without the feature a
  reference stops the start with the fix, and is never sent as a key.
- Each secret a refresh finds rotated writes a `secret_rotated` audit record, and each one it cannot read a
  `secret_refresh_failed` record (code `secret_refresh_failed`, with the reason): the variable, its reference and the
  manager, never the value. Counted in `/metrics` as `enterplace_secret_rotations_total` and
  `enterplace_secret_refresh_failures_total` by manager. With the `alerts` feature, a **system** alert rule fires on a
  failed refresh.

### Operator API and metrics

- `GET /admin/usage`: spend, tokens and requests grouped by `org`, `team`, `person`, `key`, `customer`, `tag`,
  `model`, `provider`, `agent`, `day` or `hour`, filtered by time range and any dimension, as JSON or CSV. Summed in
  SQL by the store's request index, else from the gateway's audit log. Needs `see_spend`; a role kept to an
  organization sees its own.
- The admin API covers what the console does: providers, rules, guardrails, MCP servers and aliases a part at a time
  (`/admin/<part>[/<name>]`), models and prices (`/admin/models`), budgets (`/admin/budgets`, the `limits:` list) and
  teams (`/admin/teams`). Each change is a new policy version with its admin record, as `PUT /admin/policy` makes.
- `GET /admin/openapi.json`: an OpenAPI 3.1 document of every admin route, its permission and record action. Routes
  and document come from one table; any path not in it is refused with `unknown_route` and recorded as an `admin`
  record.
- `/metrics` adds `enterplace_tokens_total` (input, output, cached, cache_write), `enterplace_request_seconds`,
  `enterplace_first_byte_seconds`, `enterplace_refusals_total`, `enterplace_guardrail_findings_total`,
  `enterplace_cache_lookups_total`, `enterplace_deployment_up`, `enterplace_deployment_cooldowns_total`,
  `enterplace_budget_limit_usd`, `enterplace_budget_remaining_usd` and `enterplace_store_up`. Labels come from the policy only;
  `ENTERPLACE_METRICS_BUDGET_SCOPES` chooses the budget scopes shown (default `global,org,team,model`).
- Alerts (enterprise): `unusual_requests`, `unusual_errors` and `unusual_latency` against a 14-day baseline per
  team, key or provider; `deployment_down`, `key_expiring`, `credential_failing`, `guardrail_vendor_failing` and
  `export_lagging`. Alert rules are in the admin API (`/admin/alerts/rules`), and an embedding binary adds admin routes
  through `enterplace_server::AdminApi`, checked and recorded by the gateway.
- Alerts (enterprise): `daily_digest` (per rule's channels, at a local time, the last 24 hours of spend, refusals,
  top users and alerts), `region_outage` (every alias deployment of a `region:` failing with none answering),
  `config_rejected` (a reload refusing a policy or keys change, or a policy version refused as `invalid_policy`),
  `kill_cleared` and `circuit_open` (an alias deployment put to cool down).
- `/admin/usage`, `/admin/teams` and the policy-changing routes honor roles kept to teams or end customers (`teams:`
  and `customers:` on a role) as they do roles kept to an organization.
- `enterplace import litellm --url <proxy> --master-key-env <VAR>` reads a running LiteLLM proxy's model list, keys and
  teams through its management API, writes team budgets as `limits:`, and issues one Enterplace key per LiteLLM key into a
  new keys file, printing each beside the key it replaces.

### Cloud providers and translation

- `kind: bedrock_converse`: every model family Bedrock serves through Converse and ConverseStream (Anthropic, Meta
  Llama, Mistral, Cohere, Amazon Nova, AI21, DeepSeek, Qwen, OpenAI gpt-oss) on the chat completions and Responses
  routes, translated both ways with tool use, images and documents, and Claude Code through `accept_messages`.
  Amazon Titan and Cohere embeddings on Bedrock. Bedrock token counts (CountTokens) for `kind: bedrock`.
- Azure OpenAI signs in with Microsoft Entra ID when it has no key: client credentials, AKS workload identity and
  managed identity, renewed in process. The Responses API and embeddings reach Azure deployments.
- Vertex AI: embeddings (`:predict`), rerank (the Ranking API), Claude token counts (count-tokens), Veo videos, and
  `kind: vertex_openai` for Model Garden models behind the OpenAI-compatible endpoint.
- Embeddings on every provider that offers them: OpenAI, Azure, Bedrock, Vertex AI, Gemini, Cohere, watsonx.ai.
- `POST /v1/responses` reaches Anthropic, Bedrock, Vertex AI, Gemini, Cohere and watsonx.ai, translated through chat,
  with Responses streaming events and function calls; state the provider does not keep is refused by name.
  `chat_as_responses: true` sends chat requests to Responses-only models.
- Reasoning maps across providers: `reasoning_effort` becomes Claude's thinking budget (1024, 4096, 16384), Gemini's
  thinking budget or level, Nova's and gpt-oss's settings on Converse, and Cohere's thinking; Claude Code's thinking
  budget becomes `reasoning_effort`; readable reasoning comes back as `reasoning_content`. The table is on the
  providers overview. **Changed:** `reasoning_effort` `low`, `medium` and `high` to Claude now sends a thinking budget
  instead of `output_config.effort`; `xhigh` and `max` still send effort.
- Signed passthrough: `/bedrock/<path>` and `/vertex/<path>` (and `/passthrough/<provider>/` for those kinds, which
  `enterplace check` no longer refuses) are signed with SigV4 or the Google token, with the model in the path decided.
- `/v1/videos` (Sora, and Veo through the same route) and `/v1/containers`, owned by their creator, guarded,
  budgeted and priced with the new `per_second` and `per_call` price fields (containers: see below).
- Native kinds `cohere` (v2 chat, embed, rerank) and `watsonx` (IBM watsonx.ai, IAM token traded for the API key).
  Presets `cohere-native`, `watsonx`, `deepseek`, `databricks` and `snowflake` (the last two need your own URL).
- A model priced under no name of its own is priced as the Bedrock model ID or Azure deployment it is called by.
- **Changed (migration):** code interpreter containers are allowed by a rule field, `containers: { sizes: [1g, 4g] }`,
  instead of the model names `container-1g`, `container-4g`, `container-16g` and `container-64g`, which are no longer
  models or prices. A rule without `containers:` allows none: move each `container-<size>` listed under a rule's
  `models:` into its `containers: { sizes: [...] }`. A container is now priced from OpenAI's per-session price by size
  (0.03, 0.12, 0.48, 1.92 US dollars per 20 minutes, by the minute, 5 at least): one session reserved at creation,
  charged for the minutes it lived when it expires or is deleted. Usage records say `model: container`,
  `container_size` and `price: per_minute`.
- Video prices checked against the providers' pages on 2026-11-14 and cited in the price table and docs:
  `veo-3.0-fast-generate-001` is 0.10 per second (it was 0.15, a wrong figure); `veo-3.1-generate-001`,
  `veo-3.1-fast-generate-001` and `veo-3.1-lite-generate-001` added. Google lists Veo "per count"; the per-second unit
  is LiteLLM's (MIT price map), and the docs say so. Sora 2 is shut down at OpenAI since 2026-09-24; its prices stay.
- `GET`, `DELETE` and `cancel` on `/v1/responses/<id>`, and `GET /v1/responses/<id>/input_items`, for the response's
  creator alone (others get 404), at OpenAI or Azure. A response translated for another provider is kept by Enterplace,
  for an hour, when the request says `"store": true`.
- Async jobs: `POST /v1/async/<route>` runs a model request in the background on the governed route and
  `GET /v1/async/<route>/<id>` reads its answer, held for its submitter for an hour (`x-enterplace-async-ttl`).
- Azure: images, transcription, speech and legacy completions on deployment paths, and the v1 API (a `url` ending in
  `/openai/v1`, no `api_version`), with images and audio sent to its preview.
- Vertex AI and the Gemini API count a Gemini model's tokens (`countTokens`) for `POST /v1/messages/count_tokens`.
- Native kinds `sagemaker` (SageMaker endpoints with an OpenAI-shaped container, signed with SigV4, streams included)
  and `replicate` (predictions translated from chat, waited for and cancelled after 60 seconds). Presets `sagemaker`,
  `replicate`, `oci` (OCI Generative AI, API key) and `triton` (Triton's OpenAI-compatible frontend).
- A Bedrock stream through signed passthrough is charged the usage its events report, not its reservation.
- With a store, async job answers and translated responses kept with `store: true` are kept in Postgres (table
  `enterplace_batches_held`, namespace `batches`, migration 2), sealed under the master key when there is one, so any
  replica answers for them; without a store they stay in the memory of the replica that took them.
- Background responses (`background: true`): the queued answer charges nothing and keeps its reservation; what the
  response used is charged once, the first time Enterplace sees it ended (read by its creator, cancelled, deleted, or polled
  once a minute), on one replica only with a store.
- Replicate streams live: `stream: true` creates the prediction with `"stream": true` and passes each event of its
  `urls.stream` on as a chat chunk, with usage read from the prediction when it is done. Input fields follow each
  model family's schema on Replicate (Meta, IBM Granite, Anthropic, Google, OpenAI), and a field a family has no
  place for is refused by name. **Changed:** `temperature`, `top_p`, `seed` and `stop` to an Anthropic model on
  Replicate, and `seed` and `stop` to a Google or OpenAI one, are now refused instead of sent.
- OCI Generative AI request signing: `oci_signing` (tenancy, user, fingerprint, and `key_file` or `key_env`) signs
  each request with an OCI API signing key, in place of an API key.
- Triton's generate extension through passthrough (`/v2/models/<model>/generate` and `/generate_stream`): the model
  is decided from the path and metered from its `num_input_tokens` and `num_output_tokens` when it reports them; an
  unpriced one under a budget is refused with `no_price`.
- Files written into a container are read by the request guardrails, and files read back from one by the answer
  guardrails, when they are text. Video requests take an `input_reference` image, as multipart or JSON, with the
  prompt guarded; Veo gets the image in its instance.

### Browser access

- `cors:` in the policy: `allowed_origins` lists the browser origins (or `"*"`) that may call Enterplace's routes. Off by
  default. Enterplace answers the preflight itself and never allows credentials; the console and the admin API answer no
  other origin. The Claude for Office and Open WebUI guides use it in place of a reverse proxy.

### One repository, one image

- The enterprise features moved into this repository as `enterprise/`, under their own commercial license
  (`enterprise/LICENSE`); everything outside it stays Apache 2.0. The open source crates still build, test and install
  (`cargo install --path crates/enterplace-cli`) on their own and never import `enterprise/`.
- One image: **`ghcr.io/eliransu/enterplace-enterprise` is renamed `ghcr.io/eliransu/enterplace`**. Change the image in your
  Compose file, Helm values (`image.repository`), Terraform `image` variable and Cloudflare `wrangler.jsonc`. Its
  binary is `/enterplace` (was `/enterplace-enterprise`): update `kubectl exec ... -- /enterplace-enterprise` commands. Without a
  license key it runs as the open source edition; a valid key unlocks the enterprise features, as before.
- The Helm chart, Terraform modules, Cloudflare template and MDM files are at `deploy/` in this repository, and still
  ship inside the image under `/deploy`. The old single-replica chart and the plain manifests in
  `deploy/kubernetes/` are gone: the StatefulSet chart replaces both.
- Release tarballs carry the same binary as the image, with `LICENSE` and `LICENSE-enterprise`.

### Fixed

- Cloudflare (and any `ENTERPLACE_AUDIT_SEGMENTS_URL` deployment) with a store: a sealed audit segment is removed from the
  disk only after the console's request log has copied its records, as it already waited for the audit export and
  alerting. Before, a segment could be retired between two copies and its requests never appeared in the request log.
- The guardrail backtest admin API (`POST /admin/guardrails/test`) needs `edit_policy`, not `credentials`.
- A Gemini Live session's decision record, written when its setup names the model, carries the caller's `user_agent`.
- Analytics budget forecasts measure each budget over its own period and time zone (`per: week`, `6h`, `tz:`), not
  over the UTC month, and with a store sum the period's spend in Postgres instead of folding up to 200,000 rows.

### Guardrails

- `type: regex` and `type: keywords` guardrails: the policy's own RE2 patterns and word or phrase lists (case and
  whole-word options), each entry named so findings, refusals and masks say which one matched; block, mask or warn,
  on requests, answers or both.
- `shadow_until` on any guardrail: until that UTC date it records `action: shadow` and enforces nothing.
- `enterplace guardrail test <name> --corpus <file>` and `POST /admin/guardrails/test`: a backtest of a guardrail over
  examples before it goes live, with hits, kinds, masked sample spans, and precision and recall on labelled examples.
  The admin API call needs the `edit_policy` permission (it asked for `credentials` at first).
- Nine more secrets kinds: `gcp_service_account_key`, `gcp_api_key`, `azure_connection_string`, `stripe_key`,
  `twilio_api_key`, `sendgrid_key`, `openai_project_key`, `anthropic_key` and `database_url`, measured on the new
  `enterplace-detectors-v2` corpus. A URL's login part is no longer reported as an email address.
- `type: model_armor`: Google Cloud Model Armor through sanitizeUserPrompt and sanitizeModelResponse.
- Function tool permissions: `function.<name>` and `!function.<name>` entries in a rule's `tools:` decide the function
  tools a request declares (OpenAI `tools` and `functions`, Responses, Anthropic, Gemini `functionDeclarations`) and
  the tool calls in an answer. `tool_action: block` (default) refuses with `tool_not_allowed`; `strip` takes them out.
  Each is recorded by tool name, never with its arguments. `!` deny entries work for MCP tools too. An MCP server can
  no longer be named `function`.
- MCP tools narrowed per key (`mcp_tools:` in the keys file and the admin API) and per request (the
  `x-enterplace-mcp-tools` header). Both only narrow the rule's `tools:`, never widen it.
- Answer guardrails read tool call arguments in every format: Anthropic `tool_use` input, Responses `function_call`
  arguments and Gemini `functionCall` args, besides chat `tool_calls`. Request guardrails read Gemini `contents` and
  `systemInstruction` text.
- `pack: gitleaks` on a `secrets` guardrail: Gitleaks' default rule set (221 rules, MIT, attributed in
  `crates/enterplace-core/data/GITLEAKS-LICENSE`), measured at 97.2% precision and 84.9% recall on the detector corpus.
- Six more vendors: `pangea`, `nemo_guardrails`, `hiddenlayer`, `lasso`, `guardrails_ai` and `aporia`.
- Transforms: `type: transform` services and the `Transform` extension hook rewrite the request before it is checked
  and sent and the answer before it is checked and returned. Each change is recorded as a diff summary of JSON paths
  under `transforms`. A request transform may not change `model` or `stream`; a failing one follows `on_failure`
  (`transform_failed`).
- Guardrails on realtime sessions: the caller's text events are dropped (or masked) when a guardrail blocks, a blocked
  transcript of what was said ends the session, and the session record lists the findings.

### Integrations

- LangChain guide (Python and JavaScript) and `scripts/langchain_check.py`, which drives LangChain against a local
  Enterplace. The Cursor guide gains a quick tunnel setup and a test of the requests Cursor's docs describe; Cursor itself
  is not run.

### Device agent

- `enterplace device` runs on Linux (root systemd unit, `deploy/mdm/enterplace-device.service`) and Windows (a logon task),
  with each tool's paths on each OS. Each report lists the MCP servers configured in Claude Desktop, Claude Code,
  Cursor, VS Code and Zed, and whether each goes through Enterplace's MCP gateway.

### Access and budget hierarchy

- Organizations: `orgs:` in the policy, `org:` on keys, rules, limits and roles. Each organization has its own rules,
  budgets, keys and console view; counters and records are kept per organization.
- End customers (`customer:` on a key, or `x-enterplace-customer` for names a rule's `customers:` lists) and request tags
  (`tags:` on a key, or `x-enterplace-tags` for tags a rule lists). An unlisted name is refused by name. Records carry
  `org`, `customer` and `tags`; `principals: { tag: ... }` names keys by tag.
- Budgets at every scope through `limits:` (global, organization, team, person, key, customer, tag, model), several
  per place, per model on a rule, with periods from a minute to a year (`day`, `week`, `6h`, `3mo`, ...) aligned to
  an IANA time zone (`tz:`). Fixed-length windows such as `per: 30d` start again every 30 days.
- `parallel:` on a rule, a key or a scope caps requests in flight, shared across replicas with a store
  (`parallel_limited`).
- Within a kind of scope each limit comes from the most specific entry; `enterplace explain` and `GET /admin/explain` list
  every limit that applies with where it is written, what it overrides and (from the gateway) what it has spent.
- Access profiles (`profiles:`) a rule includes: models, guardrails, tools and limits, with the rule's own values
  winning and every override listed.
- Console roles (`roles:`) with fine-grained permissions (`see_keys`, `issue_keys`, `revoke_keys`, `kill`,
  `credentials`, `edit_policy`, `see_spend`, `see_records`, `see_bodies`), given to keys with `role:` or through
  single sign-on with `sso_values`, enforced in the console and the admin API.
- The store's schema gains a fourth migration: the new key fields.

### Added

- `GET /readyz`: ready only when a request would be served (audit log writable, store reachable when set, a policy
  with keys or a JWT issuer, not draining, and any check an embedder adds). `/healthz` stays liveness. On `SIGTERM`
  Enterplace stops accepting, answers `/readyz` with 503 and finishes requests in flight.
- Key management: `PATCH /admin/keys/<prefix>` and `enterplace key update` change a key's expiry, budget, models, tpm,
  rpm, parallel, customer, tags, metadata, routes and source ranges, each change recorded with its before and after;
  `GET /admin/keys/<prefix>` and `enterplace key info` show a key with its spend; `POST /admin/keys/<prefix>/rotate` and
  `enterplace key rotate --grace 48h` make a new key and keep the old one for the grace, recording every use of it.
- Access: `from:` address ranges on keys and rules with `trusted_proxies:` for `X-Forwarded-For` (`ip_not_allowed`),
  key `routes` (`route_not_allowed`), key `rpm`, and `jwt:` issuers whose RS256 or
  ES256 tokens are accepted in place of an Enterplace key and recorded with their issuer and subject.
- Routing: `balance: lowest_latency` (90th percentile time to first byte) and `lowest_cost`, deployments kept `for:` a
  team or tag with `x-enterplace-tags` limited to the rule's `tags:`, `region:` labels with `regions:` residency on rules
  (a refusal, never a preference), and `session_affinity` for coding agent sessions. Each choice and its reason is in
  the decision record's `routing`.

### Added

- The policy kept in the store as versions (`store.policy_from: store`): the console and `PUT /admin/policy` save a
  new version, checked as `enterplace check` checks a file, live on every gateway within 2 seconds. Optional approval by a
  second admin (`store.approval: true`), a dry run against recent requests, one-click rollback, export and import as
  YAML, and every change in the audit chain. The file stays the source by default, for GitOps.
- Console pages: Models (add a model with its price and aliases, change a price), Teams, key editing on People and
  workloads, and Policy versions with the editor, diffs, approval, dry run and rollback.

### Changed

- Adding, removing or repointing a provider no longer needs a restart: the reload builds its route.
- The console's People page reads keys from the store when there is one.

### Added

- Files, batches and fine-tuning jobs served natively (`/v1/files`, `/v1/batches`, `/v1/messages/batches`,
  `/v1/fine_tuning/jobs`): each owned by the person who created it, every batch line decided by the policy and the
  guardrails before the provider sees the file (a refused line is named by number), the batch's estimate reserved at
  batch prices against budgets, and results metered with one usage record per line.
- `file_retention_days` on a rule: uploads expire at the provider and Enterplace deletes what is left when the time is up.
- Realtime sessions over WebSocket: OpenAI Realtime and Gemini Live, decided at connect (Gemini on its setup),
  metered per response from the provider's usage events, ended by a kill switch or a spent budget, and recorded
  without content.
- `POST /v1/completions` (legacy text completions) for openai providers, guarded on its prompt and priced from usage.

### The first tagged release

The first tagged release: a governed AI gateway in one static binary. Every request carries a person's or workload's
identity, passes a policy decision and lands in a hash-chained audit log before Enterplace forwards it with the provider key.

### Gateway and routes

- OpenAI routes: chat completions, Responses, embeddings, image generation, audio transcription and speech,
  moderations and rerank, plus `GET /v1/models` in the shape the caller expects.
- Anthropic routes for Claude Code and the Anthropic SDKs: messages and token counting.
- Passthrough to a provider's own API on the paths a rule names (`/passthrough/<provider>/<path>`), recorded, limited
  and charged like any other call.
- An MCP gateway at `/mcp`: tools from upstream MCP servers, limited per rule, each call audited.
- Proxy, CDN and caller address headers stay with Enterplace and never reach a provider. `accept-encoding` is not
  forwarded, so every answer can be read for usage, guardrails and translation.

### Providers

- Provider kinds: OpenAI and compatible servers, Anthropic, Azure OpenAI, Claude on Amazon Bedrock (signed with AWS
  Signature Version 4), Gemini, and Gemini and Claude on Vertex AI.
- Translation both ways: chat completions to Claude models (`accept_chat`) and Claude Code's messages to chat models
  (`accept_messages`). A field that cannot be carried across is refused, never dropped.
- A catalog of 119 provider presets (`preset: groq`), each URL taken from the vendor's own API documentation, with
  `enterplace providers` to list them.
- Provider keys from a file (`key_file`), rotated without a restart.
- A live test matrix (`scripts/live_matrix.py`, `.github/workflows/live.yml`): every route against each real provider
  kind, nightly, with a token cap per run. Without provider keys every cell says it was skipped.

### Identity and policy

- Enterplace keys per person and workload, with an optional expiry, budget, model list and tokens-per-minute limit, issued
  from the command line, the admin API or the console.
- A policy file of rules by team, person or anyone, checked by `enterplace check` with the line and the fix for every
  mistake. Policy and keys reload within 2 seconds, without a restart.
- Kill switches with a reason (`enterplace kill`, `enterplace unkill`).
- First run: `enterplace init` writes a starter policy and `enterplace serve` prints a one-time setup link that makes the first
  admin key, with a prompt to copy into a coding agent that connects a project to Enterplace.
- `enterplace login` gives a developer an expiring key of their own through single sign-on.

### Guardrails

- Built-in detectors for secrets and personal data, measured on a published corpus of 1,223 labelled lines with
  precision and recall per kind. Labelled medical record numbers and dates of birth are found.
- Seven guardrail vendors and outside services by webhook, on requests and on answers.
- A streamed answer can be checked as it comes and stopped partway (`check_stream_every`).

### Spend and routing

- Usage and cost of every answer, with prices built in for most models (`enterplace prices`).
- Budgets per team, person or key, requests and tokens per minute, and a cache per rule.
- Retries, one fallback per provider, and model aliases over several deployments with weights, context window and
  content policy fallbacks, and a circuit breaker per deployment with half-open probes.

### Several gateways, one store

- With `store:` in the policy, every gateway on one Postgres database shares keys, kill switches and budgets. TLS to
  the database follows libpq's `sslmode` and `sslrootcert`, and a Unix socket (the Cloud SQL connector) works without
  TLS.

### Audit and observability

- A hash-chained audit log and `enterplace audit verify`. The log cannot be removed or replaced while Enterplace holds it, on
  Linux, macOS and Windows, and its lock holds across containers and machines on one share.
- Prometheus metrics on an address of their own (`--metrics`).
- OpenTelemetry traces over OTLP/HTTP, joined to the caller's trace, carrying no prompt, answer or key.

### Console and command line

- An admin console: audit log, people and keys, policy and spend, with sign-in by admin key or OpenID Connect.
- `enterplace import litellm`: a policy from a LiteLLM proxy configuration.
- The command line is a library (`enterplace_cli::run`), and the server has extension points (routes, console pages,
  `/healthz` fields, store migrations), so a binary that embeds Enterplace adds its own commands and pages.

### Releases and deployment

- Reproducible builds: two builds from scratch give the same bytes, checked on every release.
- Signed releases: `SHA256SUMS` and SLSA provenance, signed with the release SSH key in `release/allowed_signers`, and
  a rollback check that an older binary still reads the newer one's data.
- A container image built `FROM scratch` that runs as a non-root user, and a Helm chart for one replica.
- The docs site: getting started, deploy guides for Docker, Kubernetes, AWS, Google Cloud and Azure, integrations,
  governance, providers, routing, operations, reference and migration guides from LiteLLM and Bifrost.

### Security

- YAML is read by serde-saphyr in place of serde_yaml_ng, which dropped the unmaintained unsafe-libyaml
  (RUSTSEC-2024-0449). Duplicate keys are refused and YAML 1.1 words such as `yes` stay text.

The commercial features (`enterprise/`, licensed by key), in the same image:

### Enterprise: One image

- `ghcr.io/eliransu/enterplace` (first published as `ghcr.io/eliransu/enterplace-enterprise`) for amd64 and arm64, under 50 MB, running as a non-root user. It serves
  `/etc/enterplace/enterplace.policy.yaml` by default and runs every open source command too (`key new`, `audit verify`,
  `check`), so no separate binary is needed.
- The image carries the Helm chart and the Terraform modules under `/deploy`.

### Enterprise: License

- A signed license key (`ENTERPLACE_LICENSE` or `ENTERPLACE_LICENSE_FILE`), checked offline, unlocks the enterprise features.
  An expired license keeps them on for 30 days, then turns them off; model traffic is never stopped. `/healthz` shows
  the license without its token.

### Enterprise: Members and access

- Members with owner, admin and viewer roles, invites by one-time link and password sign-in, on the gateway's own
  console. Removing a person revokes every key named with their email and ends their session at once.
- In the Enterplace app: single sign-on per organization through its own OpenID Connect provider (Okta, Entra ID, Google
  Workspace), two-step sign-in with recovery codes, and SCIM 2.0 provisioning.
- Scoped, expiring admin API tokens for staff, each write recorded with the caller's name.

### Enterprise: Governance

- Policy versions with diffs, a dry run against recorded traffic, and approval by a second admin before a change goes
  live.
- Audit export to a signed webhook, Splunk HEC or Datadog, a backfill of up to 90 days, a pull API for a SIEM that
  cannot receive a POST, retention, legal hold and an NDJSON archive.
- Compliance evidence reports for SOC 2, ISO 27001, the EU AI Act and the NIST AI RMF.
- Workload identity: OIDC token exchange for short-lived keys.
- Provider keys from files, HashiCorp Vault or AWS Secrets Manager, rotated without a restart.

### Enterprise: Hosted service and hybrid nodes

- A control plane and web app: sign up, keys, gateways, audit log, spend by team, person and model, and a back office
  for staff.
- A hosted gateway per organization, and hybrid nodes that pull their configuration, ship an allowlist of audit fields
  and guardrail findings, and keep serving when the control plane is down.
- Watch mode for Claude Team and Enterprise subscriptions: Claude Code's own telemetry, usage by person and model,
  with no prompt, answer or tool content stored.
- A device agent with enrolment tokens, a profile per organization, coverage and drift reporting, and MDM templates.
- A page that gives a coding agent the prompt to connect a project to the gateway.

### Enterprise: Deployment

- Docker Compose with Postgres, written from the Docker guide and tested end to end on every change.
- A Helm chart run as a StatefulSet, each replica with its own audit log, several replicas sharing a Postgres store,
  tested on kind.
- Terraform modules for AWS (ECS, RDS, EFS), Google Cloud (Cloud Run, Cloud SQL, Filestore) and Azure (Container Apps,
  Azure Database for PostgreSQL, Azure Files).

### Enterprise: Security

- Fixes from the cloud security review: a credential per hosted gateway, SCIM and password links limited to people of
  one organization, outbound fetches over HTTPS only with no redirects or private addresses, read-only staff, and rate
  limits on public forms.
