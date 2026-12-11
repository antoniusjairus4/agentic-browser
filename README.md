# Evloid

Evloid is a static web platform that helps developers turn an ordinary website into an open agentic website conforming to Cognizant's Minimum Viable Specification for a Worldwide Agentic Web (MVP Profile 0.3). Developers can describe or edit an agent network, validate it against the specification, test cross-origin interoperability, and export a deployable static package. Evloid is also an open agentic website itself: it publishes its own agent network, runs it directly in the visitor's browser, invokes registered site actions, and loads a peer scholarship network on a separate origin only after explicit user consent.

## Workspace Layout

| Path                 | Package             | Owner              |
| -------------------- | ------------------- | ------------------ |
| `packages/schema`    | `@evloid/schema`    | Member 4 (Dhanya)  |
| `packages/validator` | `@evloid/validator` | Member 4 (Dhanya)  |
| `packages/exporter`  | `@evloid/exporter`  | Member 3           |
| `apps/site`          | `@evloid/site`      | Members 1, 2, 3, 5 |
| `apps/peer-site`     | `@evloid/peer-site` | Member 4 (Dhanya)  |
| `docs/`              | Spec notes & docs   | All members        |

## Getting started

### Prerequisites

- **Node.js:** `>=24.15.0` (tested on `v24.15.0`)
- **pnpm:** `12.29.0` (pinned via `packageManager` in `package.json`)

If `pnpm` is not installed yet, install the pinned version with:

```shell
npm install -g pnpm@12.29.0
```

### Install and run checks

```shell
pnpm install
pnpm -r typecheck
pnpm lint
pnpm test
pnpm format:check
```

To auto-format files with Prettier:

```shell
pnpm format
```

## Architecture (TODO)

- TODO: Document browser-only runtime flow, consent gates, inference proxy, and cross-origin peer composition.

## Deployment (TODO)

- TODO: Document Firebase Hosting Site A (`apps/site`), Site B (`apps/peer-site`), CORS/CSP headers, and CI.

## Demo & Submission (TODO)

- TODO: Add live public URLs, screenshots, and the under-2-minute YouTube demo link.

---

Licence: to be decided by the team (check the reference runtime's licence first)
