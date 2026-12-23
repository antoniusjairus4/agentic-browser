import { describe, expect, it } from "vitest";
import type { Network } from "@evloid/schema";
import { validate } from "@evloid/validator";
import networkJson from "../../public/evloid_admissions.network.json";
import { calculateFee, getCourses, registerActions } from "./site-actions.js";

describe("admissions network", () => {
  it("uses the agreed agents and scholarship link and passes the active validator rules", () => {
    const network: Network = networkJson;
    expect(validate(network)).toEqual([]);
    expect(network.tools.map((agent) => agent.name)).toEqual([
      "admission_coordinator",
      "course_agent",
      "fee_agent",
    ]);
    expect(network.tools[0]?.tools).toEqual(["course_agent", "fee_agent", "scholarships"]);
    expect(network.link_slots).toHaveProperty("scholarships");
  });
});

describe("admissions site actions", () => {
  it("returns fresh fictional course data and deterministic annual fees", () => {
    const first = getCourses({});
    expect(first.courses).toEqual([
      { id: "bsc_computer_science", name: "B.Sc. Computer Science", annual_fee_inr: 80_000 },
      { id: "bba", name: "BBA", annual_fee_inr: 65_000 },
      { id: "ba_design", name: "B.A. Design", annual_fee_inr: 70_000 },
    ]);
    first.courses[0]!.annual_fee_inr = 1;
    expect(getCourses({}).courses[0]?.annual_fee_inr).toBe(80_000);
    expect(calculateFee({ course_id: "bsc_computer_science" })).toEqual({
      course_id: "bsc_computer_science",
      currency: "INR",
      annual_fee_inr: 80_000,
    });
    expect(calculateFee({ course_id: "bba" }).annual_fee_inr).toBe(65_000);
    expect(calculateFee({ course_id: "ba_design" }).annual_fee_inr).toBe(70_000);
  });

  it("rejects invalid arguments and unknown course IDs", () => {
    expect(() => getCourses({ extra: true } as never)).toThrow(TypeError);
    expect(() => calculateFee({ course_id: "unknown" })).toThrow(RangeError);
    expect(() => calculateFee({ course_id: 123 } as never)).toThrow(TypeError);
    expect(() => calculateFee({ course_id: "bba", extra: true } as never)).toThrow(TypeError);
  });

  it("registers only the two read-only actions with strict input schemas", () => {
    const registered: unknown[] = [];
    registerActions({ register: (action) => registered.push(action) });
    expect(registered).toMatchObject([
      {
        name: "get_courses",
        effect: "read",
        inputSchema: { type: "object", properties: {}, additionalProperties: false },
      },
      {
        name: "calculate_fee",
        effect: "read",
        inputSchema: {
          type: "object",
          required: ["course_id"],
          additionalProperties: false,
        },
      },
    ]);
  });
});
