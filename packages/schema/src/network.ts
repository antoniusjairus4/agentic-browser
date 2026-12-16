/**
 * Shared agent-network types based on AGENTS.md ("Team demo network format")
 * and docs/spec-notes.md (MVP Profile 0.3).
 */

export interface McpToolRef {
  url: string;
  tools?: string[];
}

export type ToolRef = string | McpToolRef;

export interface AgentFunction {
  description: string;
  // TODO(verify): confirm exact JSON Schema draft subset accepted by nsDeploy runtime
  parameters?: Record<string, unknown>;
}

export interface Agent {
  name: string;
  function: AgentFunction;
  instructions: string;
  tools?: ToolRef[];
  // TODO(verify): confirm allow.to_downstream.sly_data / to_upstream.sly_data and destination-scoped rules
  allow?: unknown;
  // TODO(verify): confirm per-agent max_steps override shape and numeric ceiling
  max_steps?: unknown;
}

export interface NetworkMetadata {
  description: string;
}

export interface Network {
  metadata: NetworkMetadata;
  link_slots?: Record<string, object>;
  tools: Agent[];
  // TODO(verify): confirm network-level max_steps numeric ceiling with Members 3 and 5
  max_steps?: unknown;
  // TODO(verify): confirm link_labels Record<string, string> contract across runtime versions
  link_labels?: unknown;
  // TODO(verify): confirm commondefs replacement_strings / replacement_values shapes
  commondefs?: unknown;
}
