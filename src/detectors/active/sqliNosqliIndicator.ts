import type { DiscoveredForm } from '@core/formDiscovery';
import type { ActiveDetector, ActiveDetectorContext, Finding } from '@detectors/types';
import { getTestableFields, submitFormProbe } from '@detectors/active/submissionHelper';
import { getPayloadsByCategory } from '@payloads/index';

const DB_ERROR_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'SQLite error', regex: /SQLITE_ERROR|sqlite3|near ".*": syntax error/i },
  {
    label: 'SQL syntax error',
    regex: /you have an error in your sql syntax|sql syntax|unclosed quotation mark/i,
  },
  { label: 'PostgreSQL error', regex: /pg_query|psycopg2|PSQLException|ERROR:\s+syntax error/i },
  { label: 'MySQL/MariaDB error', regex: /mysql_fetch|mysqli_|SQLSTATE\[/i },
  { label: 'NoSQL/Mongo error', regex: /MongoError|MongoServerError|CastError|BSONTypeError/i },
];

function matchDbError(text: string): string | null {
  for (const pat of DB_ERROR_PATTERNS) {
    if (pat.regex.test(text)) {
      return pat.label;
    }
  }
  return null;
}

/**
 * Active detector (15): SQL / NoSQL injection error and syntax indicator probes.
 */
export const sqliNosqliIndicatorDetector: ActiveDetector = {
  id: 'sqli-nosqli-indicator',
  name: 'SQL / NoSQL Injection Indicators',
  severity: 'critical',
  mode: 'active',
  async run(form: DiscoveredForm, ctx: ActiveDetectorContext): Promise<Finding[]> {
    const fields = getTestableFields(form);
    if (fields.length === 0) return [];

    const sqliProbes = getPayloadsByCategory('sqli');
    const nosqliProbes = getPayloadsByCategory('nosqli');
    const findings: Finding[] = [];

    for (const field of fields) {
      for (const probe of sqliProbes) {
        const res = await submitFormProbe(form, ctx.guardedFetch, {
          overrideFieldName: field.name!,
          overrideValue: probe.template,
        });
        const matched = res ? matchDbError(res.bodyText) : null;
        if (res && (matched || res.status >= 500)) {
          findings.push({
            id: `${form.id}-${field.name}-${probe.id}`,
            detectorId: 'sqli-nosqli-indicator',
            detectorName: 'SQL / NoSQL Injection Indicators',
            mode: 'active',
            severity: matched ? 'critical' : 'high',
            title: `SQL error indicator on "${field.name}" (${matched ?? `HTTP ${res.status}`})`,
            explanation:
              'Submitting a single-quote syntax probe triggered a database error signature or HTTP 500 response, indicating missing query parameterization.',
            formId: form.id,
            elementSelector: field.selector,
            recommendation:
              'Use parameterized prepared statements / ORM bind variables instead of concatenating user inputs into queries.',
            codeExample: `const user = await db.query('SELECT id, email FROM users WHERE email = $1', [email]);`,
            owaspRef: 'OWASP A03:2021 - Injection',
            cweId: 'CWE-89',
            evidence: matched ?? `HTTP ${res.status} on probe ${probe.id}`,
          });
          break;
        }
      }

      if (form.method === 'POST') {
        for (const probe of nosqliProbes) {
          const res = await submitFormProbe(form, ctx.guardedFetch, {
            overrideFieldName: field.name!,
            overrideValue: probe.template,
            bodyMode: 'json',
          });
          const matched = res ? matchDbError(res.bodyText) : null;
          if (res && matched) {
            findings.push({
              id: `${form.id}-${field.name}-${probe.id}`,
              detectorId: 'sqli-nosqli-indicator',
              detectorName: 'SQL / NoSQL Injection Indicators',
              mode: 'active',
              severity: 'critical',
              title: `NoSQL error indicator on "${field.name}" (${matched})`,
              explanation:
                'Sending a JSON operator probe {"$ne":null} produced a database/ODM error, suggesting unvalidated query objects.',
              formId: form.id,
              elementSelector: field.selector,
              recommendation:
                'Validate request bodies with a strict schema (e.g. Zod string type) so operator objects cannot reach database filters.',
              codeExample: `const schema = z.object({ username: z.string().min(1) });`,
              owaspRef: 'OWASP A03:2021 - Injection',
              cweId: 'CWE-943',
              evidence: matched,
            });
          }
        }
      }
    }

    return findings;
  },
};
