# @evloid/site

Owner: Members 1, 2, 3, 5

## Admissions demo handoff

- Publish `public/evloid_admissions.network.json` at the site root. It defines the `admission_coordinator` front agent, `course_agent`, `fee_agent`, and the `scholarships` link slot.
- Bundle `src/admissions/site-actions.ts` as a browser ES module that exports `registerActions`. The manifest should select `front_man: "admission_coordinator"`, point `hocon` to `./evloid_admissions.network.json`, and list `get_courses` and `calculate_fee` in `actions.agentTools`. Both actions have effect `read`.
- Bind `scholarships` in `links.json` only after the peer's actual HTTPS network URL and separate origin are confirmed. Peer discovery and execution must go through the runtime consent gate. Router, action module, and bridge URLs belong to the runtime/hosting integration.
