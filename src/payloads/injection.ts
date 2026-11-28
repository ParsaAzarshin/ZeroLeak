import type { CanaryPayload } from '@payloads/types';

export const INJECTION_CANARY_VERSION = '1.0.0';

/**
 * Benign, detection-only probes for SQLi/NoSQLi, template evaluation, CRLF,
 * path handling leaks, and input validation bypass.
 */
export const INJECTION_PAYLOADS: readonly CanaryPayload[] = [
  {
    id: 'sqli-single-quote-probe',
    version: INJECTION_CANARY_VERSION,
    category: 'sqli',
    context: 'sql-string',
    description: 'Single quote probe to detect unparameterized SQL syntax error leaks.',
    template: "'",
    expectedDetection:
      'HTTP 500 or database syntax error pattern (e.g. SQLITE_ERROR, SQL syntax, PostgreSQL) in response.',
  },
  {
    id: 'nosqli-ne-operator-probe',
    version: INJECTION_CANARY_VERSION,
    category: 'nosqli',
    context: 'json-body',
    description: 'Benign Mongo-style operator probe {"$ne":null} for JSON endpoints.',
    template: '{"$ne":null}',
    expectedDetection:
      'Database/ODM error leak (MongoError, CastError) or unexpected query behavior.',
  },
  {
    id: 'ssti-curly-math-probe',
    version: INJECTION_CANARY_VERSION,
    category: 'template-injection',
    context: 'template-expression',
    description: 'Harmless arithmetic expression {{7*7}} to detect template evaluation.',
    template: '{{7*7}}',
    expectedDetection:
      'Response evaluates the expression and outputs "49" when baseline did not contain it.',
  },
  {
    id: 'ssti-dollar-math-probe',
    version: INJECTION_CANARY_VERSION,
    category: 'template-injection',
    context: 'template-expression',
    description: 'Harmless arithmetic expression ${7*7} to detect EL/template evaluation.',
    template: '${7*7}',
    expectedDetection:
      'Response evaluates the expression and outputs "49" when baseline did not contain it.',
  },
  {
    id: 'crlf-header-probe',
    version: INJECTION_CANARY_VERSION,
    category: 'header-crlf',
    context: 'http-header',
    description: 'Benign CRLF header injection indicator probe.',
    template: 'zl\r\nX-ZL-CRLF: 1',
    expectedDetection:
      'Server echoes injected X-ZL-CRLF response header or fails with HTTP 500 header error.',
  },
  {
    id: 'path-traversal-probe',
    version: INJECTION_CANARY_VERSION,
    category: 'path-traversal',
    context: 'filesystem-path',
    description: 'Non-existent relative path probe to detect unvalidated file path handling.',
    template: '../../../../nonexistent_zl_probe_file',
    expectedDetection:
      'Response leaks filesystem path errors (ENOENT, no such file, open failed) or reflects raw traversal path.',
  },
  {
    id: 'validation-oversized-probe',
    version: INJECTION_CANARY_VERSION,
    category: 'validation-bypass',
    context: 'input-bounds',
    description: 'Oversized 4096-char string to check server length handling.',
    template: 'A'.repeat(4096),
    expectedDetection: 'Server returns HTTP 500 or leaks stack trace/unhandled exception details.',
  },
  {
    id: 'validation-nullbyte-unicode-probe',
    version: INJECTION_CANARY_VERSION,
    category: 'validation-bypass',
    context: 'input-bounds',
    description: 'Null-byte and unicode probe to test input sanitization/type validation.',
    template: 'zl\u0000test\u202e',
    expectedDetection: 'Server returns HTTP 500 or leaks internal stack trace/error messages.',
  },
];
