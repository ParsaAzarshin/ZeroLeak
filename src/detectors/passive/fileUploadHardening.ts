import type { DiscoveredForm } from '@core/formDiscovery';
import type { Detector, DetectorContext, Finding } from '@detectors/types';

/**
 * Passive detector for file upload input hardening (accept filter, multipart encoding, size reminders).
 */
export const fileUploadHardeningDetector: Detector = {
  id: 'file-upload-hardening',
  name: 'File Upload Hardening',
  severity: 'low',
  mode: 'passive',
  run(form: DiscoveredForm, _ctx: DetectorContext): Finding[] {
    const findings: Finding[] = [];
    const fileFields = form.fields.filter((f) => f.type === 'file');
    if (fileFields.length === 0) {
      return findings;
    }

    for (const fileField of fileFields) {
      if (!fileField.accept || fileField.accept.trim() === '') {
        findings.push({
          id: `${form.id}-${fileField.selector}-missing-accept`,
          detectorId: 'file-upload-hardening',
          detectorName: 'File Upload Hardening',
          mode: 'passive',
          severity: 'low',
          title: 'File upload input missing accept attribute and client-side size check note',
          explanation:
            'Without an accept attribute, browsers allow selecting arbitrary executable/HTML files, and HTML alone enforces no file size limit (risking large upload DoS or unexpected file types).',
          formId: form.id,
          elementSelector: fileField.selector,
          recommendation:
            'Specify allowed extensions/MIME types via accept, validate file.size in JS before uploading, and strictly verify magic bytes, size limits, and storage isolation on the server.',
          codeExample: `<input type="file" name="avatar" accept="image/png,image/jpeg" />\n// Also check file.size <= 5 * 1024 * 1024 in JS and on the server`,
          owaspRef: 'OWASP A04:2021 - Insecure Design',
          cweId: 'CWE-434',
        });
      }
    }

    if (!form.isImplicitForm && form.method === 'POST' && form.enctype !== 'multipart/form-data') {
      findings.push({
        id: `${form.id}-file-enctype`,
        detectorId: 'file-upload-hardening',
        detectorName: 'File Upload Hardening',
        mode: 'passive',
        severity: 'low',
        title: 'File upload form missing enctype="multipart/form-data"',
        explanation:
          'A standard POST form containing <input type="file"> without enctype="multipart/form-data" sends only the filename string rather than the file binary.',
        formId: form.id,
        elementSelector: form.selector,
        recommendation: 'Add enctype="multipart/form-data" to file upload forms.',
        codeExample: `<form method="POST" action="/upload" enctype="multipart/form-data">`,
        owaspRef: 'OWASP A05:2021 - Security Misconfiguration',
        cweId: 'CWE-20',
        evidence: `enctype=${form.enctype}`,
      });
    }

    return findings;
  },
};
