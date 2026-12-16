import { describe, expect, expectTypeOf, it } from "vitest";
import type {
  Agent,
  AgentManifest,
  Links,
  ManifestNetwork,
  Network,
  ToolRef,
  ValidationIssue,
} from "./index.js";

describe("@evloid/schema shared contract types", () => {
  it("accepts the team demo admissions network, manifest entry, links, and validation issue shapes", () => {
    const sampleNetwork: Network = {
      metadata: { description: "Fictional college admissions guide" },
      link_slots: { scholarships: {} },
      tools: [
        {
          name: "admission_coordinator",
          function: { description: "Routes admissions questions to the right specialist" },
          instructions: "Help with fictional college admissions.",
          tools: ["course_agent", { url: "https://tools.example.invalid/mcp", tools: ["search"] }],
        },
      ],
    };

    const manifestEntry: ManifestNetwork = {
      name: "evloid_admissions",
      front_man: "admission_coordinator",
      hocon: "./evloid_admissions.network.json",
    };

    const manifest: AgentManifest = {
      networks: [manifestEntry],
      actions: { agentTools: ["get_courses", "calculate_fee"] },
    };

    const links: Links = {
      version: 1,
      networks: {
        evloid_admissions: {
          scholarships: "https://peer.example.invalid/scholarship_network",
        },
      },
    };

    const issue: ValidationIssue = {
      ruleId: "V02",
      severity: "error",
      path: "$.metadata.description",
      message: '"metadata.description" must be a non-empty string.',
      suggestion: 'Set "metadata.description" to a concise summary.',
    };

    expectTypeOf(sampleNetwork.tools).toEqualTypeOf<Agent[]>();
    expectTypeOf(sampleNetwork.tools[0]?.tools).toEqualTypeOf<ToolRef[] | undefined>();
    expect(manifest.networks[0]?.front_man).toBe("admission_coordinator");
    expect(links.version).toBe(1);
    expect(issue.severity).toBe("error");
  });
});
