/**
 * Manifest and peer-link map types (types only — no manifest/links validation rules yet).
 * Field names match AGENTS.md and docs/spec-notes.md.
 */

export interface ManifestNetwork {
  name: string;
  front_man: string;
  hocon: string;
}

export interface ManifestActions {
  agentTools: string[];
}

export interface AgentManifest {
  networks: ManifestNetwork[];
  actions?: ManifestActions;
}

export interface Links {
  version: 1;
  networks: Record<string, Record<string, string>>;
}
