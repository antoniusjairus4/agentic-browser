export interface Course {
  id: string;
  name: string;
  annual_fee_inr: number;
}

export interface GetCoursesResult {
  courses: Course[];
}

export interface CalculateFeeArgs {
  readonly course_id: string;
}

export interface CalculateFeeResult {
  readonly course_id: string;
  readonly currency: "INR";
  readonly annual_fee_inr: number;
}

interface ActionDefinition<Args, Result> {
  readonly name: string;
  readonly description: string;
  readonly effect: "read";
  readonly inputSchema: Readonly<Record<string, unknown>>;
  readonly execute: (args: Args) => Result;
}

interface ActionRegistry {
  register<Args, Result>(action: ActionDefinition<Args, Result>): void;
}

const COURSES = [
  { id: "bsc_computer_science", name: "B.Sc. Computer Science", annual_fee_inr: 80_000 },
  { id: "bba", name: "BBA", annual_fee_inr: 65_000 },
  { id: "ba_design", name: "B.A. Design", annual_fee_inr: 70_000 },
] as const satisfies readonly Course[];

function hasExactKeys(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).length === keys.length &&
    keys.every((key) => Object.hasOwn(value, key))
  );
}

export function getCourses(args: Record<string, never>): GetCoursesResult {
  if (!hasExactKeys(args, [])) {
    throw new TypeError("get_courses expects an empty object.");
  }
  return { courses: COURSES.map((course) => ({ ...course })) };
}

export function calculateFee(args: CalculateFeeArgs): CalculateFeeResult {
  if (!hasExactKeys(args, ["course_id"]) || typeof args.course_id !== "string") {
    throw new TypeError("calculate_fee expects a course_id string.");
  }
  const course = COURSES.find((entry) => entry.id === args.course_id);
  if (!course) {
    throw new RangeError("Unknown course_id.");
  }
  return { course_id: course.id, currency: "INR", annual_fee_inr: course.annual_fee_inr };
}

export function registerActions(actions: ActionRegistry): void {
  actions.register({
    name: "get_courses",
    description: "Read the fictional course catalogue and annual tuition in INR.",
    effect: "read",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    execute: getCourses,
  });
  actions.register({
    name: "calculate_fee",
    description:
      "Look up the fictional annual tuition for a course ID. No scholarship discount is applied.",
    effect: "read",
    inputSchema: {
      type: "object",
      required: ["course_id"],
      properties: { course_id: { type: "string", enum: COURSES.map((course) => course.id) } },
      additionalProperties: false,
    },
    execute: calculateFee,
  });
}
