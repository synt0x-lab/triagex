import {
  type ManualContent,
  type ManualKind,
  type ManualSeverity,
  type RatedContent,
} from '@/features/manual/api';
import { defaultValues, formatVector } from '@/features/manual/cvss';

/** The values of the content form; lists are edited as text. */
export interface ContentValues {
  kind: ManualKind;
  title: string;
  description: string;
  remediation: string;
  /** One URL per line. */
  references: string;
  /** CWE IDs separated by commas or spaces, with or without the CWE- prefix. */
  cwes: string;
  /** How the severity is set: from a CVSS vector or by hand. */
  rating: 'cvss' | 'severity';
  vector: string;
  severity: ManualSeverity;
}

export const emptyContent: ContentValues = {
  kind: 'vulnerability',
  title: '',
  description: '',
  remediation: '',
  references: '',
  cwes: '',
  rating: 'cvss',
  vector: formatVector('3.1', defaultValues('3.1')),
  severity: 'medium',
};

/** The form values of stored content. */
export function contentValues(c: RatedContent): ContentValues {
  return {
    kind: c.kind,
    title: c.title,
    description: c.description,
    remediation: c.remediation,
    references: c.references.join('\n'),
    cwes: c.cwes.map((id) => `CWE-${String(id)}`).join(', '),
    rating: c.severity_source === 'cvss' && c.cvss?.vector ? 'cvss' : 'severity',
    vector: c.cvss?.vector ?? emptyContent.vector,
    severity: c.severity,
  };
}

/** The content to send; the server validates it again. */
export function contentInput(v: ContentValues): ManualContent {
  const references = v.references
    .split('\n')
    .map((r) => r.trim())
    .filter((r) => r !== '');
  const cwes = v.cwes
    .split(/[\s,;]+/)
    .map((c) => c.replace(/^CWE-/i, ''))
    .filter((c) => c !== '')
    .map(Number);
  return {
    kind: v.kind,
    title: v.title.trim(),
    description: v.description,
    remediation: v.remediation,
    references,
    cwes,
    ...(v.rating === 'cvss' ? { cvss_vector: v.vector.trim() } : { severity: v.severity }),
  };
}
