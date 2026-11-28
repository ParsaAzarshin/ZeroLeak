/**
 * Supported canary payload categories in ZeroLeak.
 */
export type PayloadCategory =
  | 'xss'
  | 'sqli'
  | 'nosqli'
  | 'template-injection'
  | 'header-crlf'
  | 'path-traversal'
  | 'validation-bypass';

/**
 * Target evaluation context for a canary payload.
 */
export type PayloadContext =
  | 'html-body'
  | 'html-attribute'
  | 'sql-string'
  | 'json-body'
  | 'template-expression'
  | 'http-header'
  | 'filesystem-path'
  | 'input-bounds';

/**
 * Definition of a non-destructive detection-only canary payload.
 */
export interface CanaryPayload {
  id: string;
  version: string;
  category: PayloadCategory;
  context: PayloadContext;
  description: string;
  /** Harmless canary value or template (placeholders like {{CANARY}} may be substituted). */
  template: string;
  /** Human-readable explanation of how the detector recognizes vulnerability signals. */
  expectedDetection: string;
}
