# Open Agentic Web — Spec & Reference Format Notes

- **Written against:** **MVP Profile 0.3 (18 November 2026)** on **11 December 2026** (verified from `cognizant-ai-labs/agentic-web` commit `a0ceda3`; 0.3 differs from MVP Profile 0.2 of 6 Nov 2026 only in two fixed SharePoint links and two typos, with no normative rule changes).
- **Sources inspected:** `cognizant-ai-labs/agentic-web` (`docs/worldwide_agentic_web_mvp_spec.md` — **MVP Profile 0.3, 18 Nov 2026**; `README.md`; `examples/*`; `skills/agentify-website/runtime/*`; `skills/agentify-website/templates/*`; `skills/agentify-website/references/linking.md`; `skills/agentify-website/scripts/build_network.mjs`).
- **Licenses:**
  - `cognizant-ai-labs/agentic-web`: **Apache License 2.0** (`LICENSE`).
  - `nsDeploy` browser runtime (bundled copy at commit `53a787c`, 2026-11-11, with `agentic-web` edits): **Apache License 2.0** (`skills/agentify-website/runtime/LICENSE.txt`, `skills/agentify-website/runtime/README.md`). Upstream `cognizant-ai-lab/nsdeploy` HEAD license: `TODO(verify)` if we later pull directly from upstream.

---

## 1. Real Artifact Formats (Exact Field Names)

### (a) `agent-manifest.json`

Verified in `examples/guesthouse_agentified/agent-manifest.json`, `examples/marrow_point_pizza_agentified/agent-manifest.json`, `skills/agentify-website/templates/agent-manifest.json`, `skills/agentify-website/runtime/engine.js`, and spec §3.3.

```json
{
  "brand": "Little Oven Pizza Assistant",
  "networks": [
    {
      "name": "little_oven_pizza",
      "front_man": "little_oven_assistant",
      "hocon": "./little_oven_pizza.network.json",
      "description": "Ask about our pizzas...",
      "tags": ["agentified-website"],
      "sample_queries": ["..."]
    }
  ],
  "llm_router": {
    "base_url": "https://api.otari.ai/api/v1",
    "mock": false,
    "byok_router": "https://api.otari.ai/api/v1",
    "publisher_funded": false
  },
  "allowed_peers": ["http://127.0.0.1:8080"],
  "peer_policy": { "mode": "closed", "deny_origins": [], "note": "..." },
  "actions": {
    "version": 1,
    "module": "./site-actions.js",
    "bridge": "./bridge/action-bridge.html",
    "agentTools": ["get_restaurant_state", "place_demo_order"]
  }
}
```

- **Required per spec §3.3:** `networks[]` entries with `name`, `front_man`, `hocon` (relative path or `http(s)` URL); `llm_router`; `allowed_peers` / `peer_policy`.
- **Optional top-level blocks seen in examples & runtime:** `brand`, `theme` (`primary`), `agent_mcp` (`protocol`, `network`, `front_man`, `available`, `reason`), `linking` (`protocol`, `exports[]`, `imports[]`, `link_updates.mode`), `deployment` (`mode`, `self_contained_runtime`, `browser_mock`, `direct_byok`, `direct_mcp_requires_cors`, `public_mcp_facade`), `actions` (`version`, `module`, `bridge`, `agentTools[]`), `coded_tools` (`bundle`, `integrity` — optional SRI digest, `engine.js:238-239`).
- **Policy evaluation (`runtime/engine.js:89-102`):** Checks `manifest.peer_policy` (or legacy `web_policy`). If `mode === "open"`, allows `http:`/`https:` origins not in `deny_origins` (or `denied_origins`). Otherwise (`mode: "closed"` or omitted), allows only origins listed in top-level `allowed_peers` (plus runtime-added link origins).

### (b) Network Definition (JSON Form, conventionally `<name>.network.json`)

Verified in `examples/marrow_point_pizza_agentified/little_oven_pizza.network.json`, `docs/worldwide_agentic_web_mvp_spec.md` §2.2, `runtime/kernel.js`, and `runtime/generated/validation.gen.mjs`.

```json
{
  "metadata": { "description": "Local services guide", "sample_queries": ["..."] },
  "llm_config": { "model_name": "alibaba/qwen3.8-flash" },
  "max_steps": 12,
  "cruse": { "version": 1 },
  "link_labels": { "https://peer.example/transit": "Transit Desk" },
  "commondefs": { "replacement_strings": { "site_name": "..." } },
  "tools": [
    {
      "name": "guide",
      "function": {
        "description": "Finds the right local service",
        "parameters": {
          "type": "object",
          "properties": { "request": { "type": "string" } },
          "required": ["request"]
        }
      },
      "instructions": "Understand the request and delegate it",
      "tools": ["lodging", "https://peer.example/transit"]
    }
  ]
}
```

- **Top-level fields:** `metadata` (`description`, optional `sample_queries`), `tools[]` (non-empty array of agent/tool definitions — **not** `agents`), optional `llm_config` (`model_name`), `max_steps`, `max_iterations`, `max_execution_seconds`, `max_attempts`, `verbose`, `error_formatter`, `error_fragments`, `cruse` (`version`), `link_labels`, `link_slots`, `links`, `commondefs` (`replacement_strings`, `replacement_values`).
- **Per-agent fields inside `tools[]`:** `name` (unique string), `function` (`description`, optional JSON Schema `parameters`, optional `sly_data_output_schema` for coded tools), `instructions` (for LLM agents), `tools[]` (downstream references), optional `allow` (private context rules), optional `class` (coded tool) or `toolbox` (REST tool), plus any inherited top-level defaults.
- **Note on `commondefs`:** Published `.network.json` files in `examples/` still keep `commondefs.replacement_strings` and `{token}` placeholders, which `runtime/kernel.js:107-143` expands in the browser at load time. Only HOCON `include` directives and `${ENV}` substitutions are forbidden in published form (spec §2, `templates/network.hocon:8-10`).

### (c) `links.json`

Verified in `docs/worldwide_agentic_web_mvp_spec.md` §3.3, `examples/guesthouse_agentified/links.json`, `skills/agentify-website/templates/links.json`, and `runtime/engine.js:276-285`.

```json
{
  "version": 1,
  "networks": {
    "local_services": {
      "transit": "https://peer.example/agents/transit"
    }
  }
}
```

- Top-level keys: `version` (`1`) and `networks` (map of `<local_network_name>` -> map of `<symbolic_ref>` -> `<peer_network_url>`).
- Loaded by `engine.js:278` from `<site_base>/links.json` and merged into `config.links`. Browser-local user overrides are stored in `localStorage` under `nsdeploy-link-v1::<base>::<network>::<ref>` (`engine.js:288`).

### (d) How Agents Reference Local Agents, Peer URLs, Symbolic Links, MCP Tools, and Site Actions

Verified in `runtime/generated/graph.gen.mjs`, `runtime/kernel.js:63-90,196-201`, and `runtime/runner.js:173-242`.

| Reference kind          | Representation in agent's `tools[]`                                                | How runtime classifies it                                                                                                                                                                        |
| ----------------------- | ---------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Local internal agent    | `"lodging"` (string matching another `tools[].name`)                               | `agent` (or `coded` if target has `class`, `toolbox` if `toolbox`)                                                                                                                               |
| Peer agent network      | `"https://peer.example/agents/transit"` or `"/local_net"`                          | `remote` — URL starting with `http://`, `https://`, or `/`; final path segment must match exact `networks[].name` in `<preceding_path>/agent-manifest.json` (`remote.js:59-68`, `engine.js:458`) |
| Symbolic peer link      | `"transit"` (string) **AND** declared in top-level `link_slots: { "transit": {} }` | `link` — resolved via `links.json` (`config.links`) or user prompt (`kernel.js:198`, `engine.js:338`)                                                                                            |
| MCP server (object)     | `{ "url": "https://tools.example/mcp", "tools": ["search"] }`                      | `mcp` (`kernel.js:69`, spec §2.2)                                                                                                                                                                |
| MCP server (string URL) | `"https://tools.example/mcp"`                                                      | `mcp` when URL host has label `mcp` or path has segment `mcp` (`kernel.js:71-76`, `graph.gen.mjs:11-17`)                                                                                         |
| Registered site actions | **Not** in agent's `tools[]`                                                       | Listed by name in `agent-manifest.json` under `actions.agentTools[]`; injected as `website_<name>` tools (`runner.js:236-242`)                                                                   |

### (e) Private Context (`sly_data`) & Execution Limits

- **Private context allow rules (`runtime/kernel.js:44-59`, `runtime/generated/sly_data.gen.mjs`, `runtime/runner.js:418,509`):**
  ```json
  "allow": {
    "to_downstream": { "sly_data": ["applicant_tier"] },
    "to_upstream": { "sly_data": ["eligibility_band"] }
  }
  ```
  - Deny-by-default across boundaries: if omitted or empty, `{}` is sent.
  - Runtime `filter_sly_data` technically allows `"*"`, which bypasses explicit field naming — our validator should reject/flag `"*"`.
  - MCP auth headers can be passed via `sly_data.http_headers[serverUrl]` (`runtime/engine.js:487`, `runtime/mcp.js:8`).
  - Coded tools may declare `function.sly_data_output_schema.properties` to whitelist returned keys (`runtime/runner.js:270`).
- **Execution limits:**
  - **Config fields** pushed from network root to agents (`runtime/kernel.js:96-105`): `max_steps` (default `12`, `runner.js:609`), `max_iterations`, `max_execution_seconds`, `max_attempts`.
  - **Runtime-enforced composition caps** (`runtime/engine.js:562-570`, `runtime/remote.js:30`, `runtime/runner.js:321`, `runtime/actions.js:71-75`, `runtime/sandbox.js:66`):
    - Composition depth: `maxDepth = 5` (includes caller site)
    - Remote calls per turn: `maxRemoteCalls = 4`, `maxCallsPerPeer = 1`
    - Agent invocations per turn: `maxAgentCalls = 24`
    - Turn deadline: `90_000 ms` (pauses while waiting on visitor consent/confirmation UI, `engine.js:147-159`)
    - Parallel tool concurrency: `maxConcurrency = 4`
    - Site action timeout: `timeoutMs` default `180_000 ms`, valid range `100`–`300_000 ms`
    - Coded-tool Worker timeout: `15_000 ms`

---

## 2. Unclear / Missing Items & Differences vs Brief (Sections 3 & 8)

1. **Spec version:** Brief §1 says MVP Profile 0.2 (6 Nov 2026); the live spec is **MVP Profile 0.3 (18 Nov 2026)** (README FAQ states 0.2 and 0.3 are equivalent aside from fixed links/typos).
2. **`front_man` lives in `agent-manifest.json`, not `.network.json`:** Brief §8.2 expects `validate(network)` to check "front agent exists". In a standalone `.network.json`, there is no `front_man` field — the runtime infers it via `find_front_man` (first agent with `instructions` and no `class`/`toolbox`, else `tools[0]`). **Implication:** `validate(network)` can check that a valid front agent can be inferred, and should also support an optional context/manifest parameter (or `validateBundle(manifest, network, links?)`) to verify `manifest.networks[].front_man` exists in `network.tools[]`.
3. **Field naming differences:** Manifest uses `front_man` and `hocon` (not `front_agent` / `network_definition`). Network uses `tools[]` for its agent list (not `agents[]`). `allowed_peers` is top-level on the manifest, while `peer_policy` is an object `{ mode, deny_origins, note }`.
4. **`links.json` requires `link_slots` in the network:** Brief §8.5 uses `links.json` to map a symbolic name to the peer scholarship URL. In `runtime/kernel.js:198,220`, a symbolic name in `tools[]` fails validation as `"missing"` unless it is also listed in top-level `link_slots`. Also note `references/linking.md:203` advises direct URLs + `link_labels` for fixed partners; using `link_slots` + `links.json` works cleanly as long as the binding exists in `links.json` (otherwise the UI prompts the visitor for a URL).
5. **Site action `effect` values:** Brief §9 lists `read | write`, whereas the real runtime (`runtime/actions.js`, README FAQ) uses **`read | write | irreversible`** (only `irreversible` prompts on same-site; both `write` and `irreversible` open the partner window cross-site). Coordinate with Members 1, 3, and 5 before locking `SiteAction`.
6. **Unimplemented / unspecified gaps (`TODO(verify)`):**
   - **Size limit** (Brief §8.2): No normative JSON byte limit exists in the spec or `validation.gen.mjs` (`build_network.mjs` only caps expanded instructions at `5000` chars by default). Pick an Evloid limit (e.g., 256 KB or 512 KB) — `TODO(verify)`.
   - **Destination-scoped `sly_data` policies** (spec §5): Spec describes destination-scoped rules, but `kernel.js` only reads per-agent `allow.to_downstream.sly_data` and `allow.to_upstream.sly_data` arrays (no destination key yet) — `TODO(verify)`.
   - **Upstream `sly_data` return across peers:** `kernel.js` defines `allowedUpstreamSly`, but `engine.js` `Session.invoke` does not return `sly_data` from a peer session — `TODO(verify)`.
   - **MCP `tools` allowlist filtering:** Spec §2.2 shows `{ "url": "...", "tools": ["search"] }`, but `runtime/runner.js:199` currently registers every tool returned by `client.listTools()` without filtering by `ref.tools` — `TODO(verify)` if our validator should still validate `tools` as `string[]`.
   - **Execution-limit maximums** (Brief §8.3): Spec §3.1 says limits are subject to "runtime-defined maximums" without standard numeric upper bounds. We can adopt the reference runtime's caps (`maxDepth: 5`, `maxRemoteCalls: 4`, `maxAgentCalls: 24`, `maxSteps: 12`, `deadline: 90s`, `maxConcurrency: 4`) as defaults/ceilings after confirming with Members 3 and 5 — `TODO(verify)`.
   - **Upstream `cognizant-ai-lab/nsdeploy` HEAD license & PR #10 TS runtime:** Verified Apache 2.0 on the copy bundled in `agentic-web`; upstream HEAD `TODO(verify)`.

---

## 3. Team Monorepo Skeleton

Because `main` started with only `README.md`, no old desktop-browser code needed archiving. Current pnpm workspace layout for all 5 team members:

```text
agentic-browser/
├── package.json                  # Workspace root scripts (test, typecheck, build, lint) + shared devDeps
├── pnpm-workspace.yaml           # Declares packages/* and apps/*
├── tsconfig.base.json            # Strict TS settings shared across all packages
├── .gitignore                    # node_modules, dist, .env*, coverage, .firebase
├── docs/
│   └── spec-notes.md             # This file
├── packages/
│   ├── schema/                   # Member 4 (Dhanya) — Shared TS types + Zod schemas + contracts
│   │   ├── package.json
│   │   ├── tsconfig.json
│   │   └── src/index.ts
│   ├── validator/                # Member 4 (Dhanya) — validate(), rules v1/v2, Ajv checks, fixtures
│   │   ├── package.json
│   │   ├── tsconfig.json
│   │   └── src/index.ts
│   └── exporter/                 # Member 3 — Static bundle builder + zip (fflate)
│       ├── package.json
│       ├── tsconfig.json
│       └── src/index.ts
└── apps/
    ├── site/                     # Members 1, 2, 3, 5 — Main Evloid React/Vite app + Firebase Site A
    │   ├── package.json
    │   ├── tsconfig.json
    │   └── src/index.ts
    └── peer-site/                # Member 4 (Dhanya) — Scholarship peer network + Firebase Site B
        ├── package.json
        ├── tsconfig.json
        └── src/index.ts
```

- **Shared root config ownership:** The minimal root skeleton (`pnpm-workspace.yaml`, root `package.json`, `tsconfig.base.json`, `.gitignore`, placeholder `packages/*` and `apps/*`) landed on `main` via PR #1 so all 5 members branch from the same workspace layout without merge conflicts.
- **Dependency flow:** `packages/validator`, `packages/exporter`, `apps/site`, and `apps/peer-site` depend on `@evloid/schema` (`workspace:*`); `apps/site` and `packages/exporter` depend on `@evloid/validator` (`workspace:*`).
