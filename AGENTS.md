# Coding agent guide for Evloid

This file is for every teammate's coding agent. Read it before changing the repository, then follow the teammate's current request. The project plan describes intended features, not evidence that they work today.

## Current repository state

Evloid aims to help developers create, validate, run, and export open agentic websites. It must also demonstrate its own browser-run agent network and a consent-gated scholarship peer on a second origin.

This repository currently has a pnpm workspace skeleton, `docs/spec-notes.md`, and `docs/security/threat-model.md`. The five workspace entry points are placeholders. There is no implemented editor, agent network, validator, runtime integration, exporter, peer site, or deployed site in this checkout. The threat model lists required controls; it does not mean they are implemented.

Read `README.md` for setup and ownership, `docs/spec-notes.md` for recorded artifact formats and reference-runtime behavior, and `docs/security/threat-model.md` before work involving keys, peers, private context, writes, or logs. The spec notes flag details that still require checking against the reference sources. Do not invent specification fields or claim an unverified detail is settled.

## Workspaces and owners

| Workspace | Purpose | Owner |
| --- | --- | --- |
| `packages/schema` | Shared network, manifest, links, action, and validation types | Member 4 |
| `packages/validator` | Pure validation functions and fixtures | Member 4 |
| `packages/exporter` | Browser-side deployable file map and ZIP | Member 3 |
| `apps/site` | Main UI, demo network, runtime host, editor, and security UI | Members 1, 2, 3, 5 |
| `apps/peer-site` | Separate-origin scholarship network | Member 4 |

`apps/site` is shared by four members. Coordinate changes to shared entry points and contracts; use clear feature/module boundaries rather than assuming exclusive ownership of that folder. Package manifests do not yet declare workspace dependencies, so add only those needed by actual code.

## Member 1: Agent network and AI Architect

**Core deliverable:** Evloid's fictional college-admissions network. Define an admissions front agent, course and fee agents, a scholarship peer reference, fictional data, and typed `get_courses` and `calculate_fee` site actions. Calculate fees in deterministic code, not in a model response. Agree on the network JSON shape with Members 2 and 4, action registration with Member 3, and action security with Member 5. Run the network through Member 4's validator and Member 3's browser runtime when available.

**After the core flow works:** Provide three starter templates. Build AI Architect to turn a user requirement into network JSON, validate it, attempt at most two repairs, run security lint, and show a diff for human approval before applying it. Evaluate it against 10 representative requirements and report actual results.

## Member 2: Editor, UI, and presentation

**Core deliverable:** The main site shell, chat interface, form editor, live JSON preview, inline validation errors, import/export controls, and BYOK settings UI. Use the shared network model as the single source of truth so the form and JSON preview stay in sync. The editor should let a user add, rename, and remove agents, set the front agent, edit instructions, and add internal, peer, and site-action references. Connect the UI to Member 4's validator, Member 3's runtime/exporter, Member 1's network/templates, and Member 5's consent and logging interfaces.

**After the core flow works:** Add a read-only graph view first, then editing interactions if time allows; add templates, undo/redo, permission and tester result screens, responsive polish, accessibility checks, screenshots, and the demo flow.

## Member 3: Runtime, hosting, and export

**Core deliverable:** Integrate the reference nsDeploy browser runtime and make the main site publicly accessible over HTTPS. Set up a separate hosting origin for Member 4's peer site. Configure CORS for public artifacts and CSP with Member 5. Own the inference path: decide the proxy host, keep any platform model key server-side, and enforce rate and spend limits. Expose runtime events and hooks needed for consent, confirmation, and logs.

Build `packages/exporter` so a validated project can produce a manifest, network JSON, `links.json`, hosting headers, runtime files, and a README in a ZIP. Check the package on a clean host. Own deployment and CI. Verify reference-runtime packaging and license before bundling it.

## Member 4: Schema, validator, peer site, and tester

**Core deliverable:** Define shared types in `packages/schema` with Members 1 and 2, then implement `validate()` in `packages/validator` as a pure function returning actionable issues with rule ID, severity, JSON path, message, and suggestion. It should report malformed input without crashing. Cover the proposed V01-V08 rules first, then the later rules after checking their exact fields and limits. Add meaningful fixtures and tests.

Build the scholarship network in `apps/peer-site` and serve its manifest and network from a different origin with suitable CORS headers. Coordinate consent-gated, exact-name peer loading and execution limits with Members 3 and 5. Later add the compatibility tester with pass/fail/inconclusive results and two-origin browser tests. The manifest explorer is optional if time remains.

## Member 5: Security, consent, and permissions

**Core deliverable:** Turn `docs/security/threat-model.md` into enforced behavior. Define the consent request and sanitized log event contracts. Require destination-and-purpose consent before peer discovery or other third-party contact; treat redirects as new destinations. Gate requests in the runtime rather than only hiding UI buttons. Keep private context denied by default and share only named approved fields. Keep BYOK keys out of peer requests, logs, exported files, and URLs. Require runtime-owned confirmation before writes, with the approved destination and arguments shown to the user.

Coordinate CSP and key handling with Member 3 and the UI with Member 2. Later add the permission manager, injection lint, malicious-peer tests with Member 4, and a final security review. Mark a control complete only when code and tests demonstrate it.

## Shared contracts and integration

- Keep `packages/schema` as the shared source for network, manifest, links, action, and event types. Discuss contract changes with consumers before changing them.
- A published network uses top-level `tools[]`; the manifest identifies a network's `front_man` and its definition via `hocon`. Follow `docs/spec-notes.md` for the detailed shapes and verify any flagged fields before relying on them.
- `validate(network, options?)` should return issues rather than throw. Manifest and links validation may need separate functions or context; settle that interface with consumers.
- Agree on `LogEvent`, `ConsentRequest`, `SiteAction`, and `ExportInput` shapes before integrating across workspaces. The `SiteAction.effect` values are still a team decision.
- Treat external manifests, peer networks, tool responses, and generated text as untrusted data. Runtime policy owns network dispatch, private-context filtering, write confirmation, and limits.
- Use fictional sample data. Never put real keys, student records, or credentials in the repo or demo artifacts.

## Team demo network format

Use the following as the shared format for Evloid's admissions demo. Members 1, 2, and 4 should use the same field names and IDs in the editor, schema, validator, fixtures, and network. Members 3 and 5 should use them when integrating runtime actions and consent. This is a team contract for the demo; confirm reference-runtime details marked for verification in `docs/spec-notes.md` before claiming specification conformance.

The published network file is `evloid_admissions.network.json`. Its agent list is top-level `tools[]`; the front agent is selected in the manifest, not by a `front_man` field in this file. Site actions are registered through the manifest and appear to agents as `website_get_courses` and `website_calculate_fee`; they are not entries in an agent's `tools[]` list.

```json
{
  "metadata": { "description": "Fictional college admissions guide" },
  "link_slots": { "scholarships": {} },
  "tools": [
    {
      "name": "admission_coordinator",
      "function": { "description": "Routes admissions questions to the right specialist" },
      "instructions": "Help with fictional college admissions. Delegate course questions to course_agent, fee questions to fee_agent, and scholarship questions to the scholarships peer. Do not invent fees or eligibility decisions.",
      "tools": ["course_agent", "fee_agent", "scholarships"]
    },
    {
      "name": "course_agent",
      "function": { "description": "Answers questions about available courses" },
      "instructions": "Use website_get_courses for the fictional course catalogue. Answer only from its returned data.",
      "tools": []
    },
    {
      "name": "fee_agent",
      "function": { "description": "Answers annual tuition questions" },
      "instructions": "Use website_calculate_fee for annual tuition. Never calculate or guess a fee in the model.",
      "tools": []
    }
  ]
}
```

The main site's `agent-manifest.json` entry uses `name: "evloid_admissions"`, `front_man: "admission_coordinator"`, and `hocon: "./evloid_admissions.network.json"`. Its `actions.agentTools[]` names are `get_courses` and `calculate_fee`. Set router configuration, action module/bridge paths, and the allowed peer origin when Members 3, 4, and 5 have confirmed their deployment details; do not publish example URLs as real destinations.

The main site's `links.json` uses this shape, replacing the example URL with the peer site's actual HTTPS network URL. The URL's final path component must match the peer network's declared name.

```json
{
  "version": 1,
  "networks": {
    "evloid_admissions": {
      "scholarships": "https://peer.example.invalid/scholarship_network"
    }
  }
}
```

Use fictional annual tuition data in INR: `bsc_computer_science` = 80000, `bba` = 65000, and `ba_design` = 70000. `get_courses` takes an empty object and returns `courses[]` with `id`, `name`, and `annual_fee_inr`. `calculate_fee` takes `{ "course_id": string }` and returns `course_id`, `currency: "INR"`, and `annual_fee_inr` from that table; reject unknown IDs. Both actions are read-only. Scholarship information comes from the peer and does not silently alter this fee calculation.

## Working and verification rules

- Use a feature branch and PR for team changes; avoid direct commits to `main`. Coordinate shared config and cross-workspace edits with the affected owners.
- Keep the first working browser-run network, editor, validator, consent flow, peer site, and export path ahead of optional graph, AI generation, debugger, and explorer work.
- After implementing a feature, run the relevant typecheck, lint, tests, and format check from `README.md`; report which commands actually ran and their results. The root Vitest config allows a no-test run, so `pnpm test` passing alone does not prove coverage.
- Do not claim a public URL, security property, spec conformance, or deployable ZIP without checking it. Record limitations and unresolved reference-spec questions plainly.
- Follow the current user's instructions for whether to edit, run commands, build, commit, or deploy. A planning document alone does not authorize unrelated work.
