/**
 * Shared Windows Update patch-currency evaluator used by both the SEBI Hot
 * (control 15) and IRDAI Hot (control 12) compliance registers.
 *
 * Rules:
 * - Non-Windows endpoints are marked not assessed.
 * - Microsoft Defender signature / antimalware-platform / definition refreshes
 *   are excluded in either direction — signature freshness is not patch currency.
 * - Only operating-system quality/security updates are scored.
 * - An update that has never recorded a success, whose most recent attempt failed
 *   or aborted, and whose most recent attempt is newer than the newest successful
 *   quality update is outstanding. That supersession guard prevents old KBs
 *   superseded by a later cumulative update from being reported as open failures.
 * - 'InProgress' is neither a success nor a failure and is not scored.
 */

import { fmtDateTime } from '../../../Compliance/shared/complianceDateUtils';

export const WINDOWS_PATCH_MAX_AGE_DAYS = 30;
export const WINDOWS_UPDATE_SIGNATURE_RE = /security intelligence update|antimalware platform|definition update/i;
export const WINDOWS_UPDATE_QUALITY_RE = /cumulative update|servicing stack|security update|\.net framework|feature update|^windows \d+, version/i;

export interface WindowsUpdateCheckResult {
  compliant: boolean;
  assessed?: false;
  reason: string;
  detail: string;
}

export interface WindowsUpdateComplianceOptions {
  /** Phrase describing the target window when history is empty (e.g. "patches are applied within the SLA"). */
  emptyHistoryPhrase: string;
  /** Clause explaining the 30-day default on compliant results (e.g. "not a regulator-mandated deadline"). */
  compliantThresholdClause: string;
  /** Clause explaining the 30-day default on non-compliant results (e.g. "a regulator-mandated deadline"). */
  nonCompliantThresholdClause: string;
  /** Current Unix timestamp in seconds (injectable for tests). */
  nowSec?: number;
  /** Timestamp formatter (injectable for tests; defaults to shared fmtDateTime). */
  formatDateTime?: (unixSec: number) => string;
}

const titleOf = (row: Record<string, unknown>) => String(row.title ?? '').trim();
const codeOf = (row: Record<string, unknown>) => String(row.result_code ?? '').trim().toLowerCase();
const dateOf = (row: Record<string, unknown>) => {
  const n = Number(String(row.date ?? '').trim());
  return Number.isFinite(n) && n > 0 ? n : null;
};
const kbOf = (row: Record<string, unknown>) => (
  titleOf(row).match(/KB\d{5,}/i)?.[0] || titleOf(row) || 'untitled update'
);

export function extractWindowsUpdateHistoryRows(payload: unknown): Array<Record<string, unknown>> {
  const typed = payload as { status?: string; data?: unknown[] } | null;
  return typed?.status === 'Success' && Array.isArray(typed.data)
    ? (typed.data as Array<Record<string, unknown>>)
    : [];
}

export function windowsUpdateNotWindowsCheck(): WindowsUpdateCheckResult {
  return {
    compliant: false,
    assessed: false,
    reason: 'This is not a Windows endpoint, so the Windows Update record this check reads does not exist for it and patch currency on this node was not measured.',
    detail: 'Not assessed — not a Windows endpoint',
  };
}

export function windowsUpdateFetchFailedCheck(): WindowsUpdateCheckResult {
  return {
    compliant: false,
    assessed: false,
    reason: 'Vajra could not fetch the Windows Update history for this node — the request failed before any update data was returned — so patch currency on this node was not measured.',
    detail: 'Not assessed — update history fetch failed',
  };
}

export function evaluateWindowsUpdateHistory(
  historyRows: Array<Record<string, unknown>>,
  options: WindowsUpdateComplianceOptions,
): WindowsUpdateCheckResult {
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const format = options.formatDateTime ?? fmtDateTime;

  const substantive = historyRows.filter((row) => !WINDOWS_UPDATE_SIGNATURE_RE.test(titleOf(row)));
  const quality = substantive.filter((row) => WINDOWS_UPDATE_QUALITY_RE.test(titleOf(row)));
  const lastOkSec = quality
    .filter((row) => codeOf(row) === 'succeeded')
    .reduce<number | null>((acc, row) => {
      const d = dateOf(row);
      return d !== null && (acc === null || d > acc) ? d : acc;
    }, null);

  const attemptsByUpdate = new Map<string, Array<Record<string, unknown>>>();
  quality.forEach((row) => {
    const id = String(row.update_id ?? '').trim() || titleOf(row);
    const list = attemptsByUpdate.get(id);
    if (list) list.push(row);
    else attemptsByUpdate.set(id, [row]);
  });

  const outstanding: Array<{ label: string; when: number | null }> = [];
  attemptsByUpdate.forEach((attempts) => {
    if (attempts.some((row) => codeOf(row) === 'succeeded')) return;
    const newest = attempts.reduce((best, row) => {
      const d = dateOf(row);
      const bd = dateOf(best);
      return d !== null && (bd === null || d > bd) ? row : best;
    }, attempts[0]);
    const code = codeOf(newest);
    if (code !== 'failed' && code !== 'aborted') return;
    const when = dateOf(newest);
    // Supersession guard: ignore failures older than or equal to the latest successful quality update.
    if (lastOkSec !== null && (when === null || when <= lastOkSec)) return;
    outstanding.push({ label: kbOf(newest), when });
  });

  if (historyRows.length === 0) {
    return {
      compliant: false,
      assessed: false,
      reason: `Vajra read back no Windows Update history for this node, so whether ${options.emptyHistoryPhrase} was not measured. An empty update history is not evidence that the node is unpatched.`,
      detail: 'Not assessed — no Windows Update history',
    };
  }

  if (outstanding.length > 0) {
    const newestFailure = outstanding.reduce<number | null>((acc, o) => (
      o.when !== null && (acc === null || o.when > acc) ? o.when : acc
    ), null);
    const names = outstanding.slice(0, 8).map((o) => o.label).join(', ');
    return {
      compliant: false,
      reason: `${outstanding.length} operating-system quality/security update${outstanding.length !== 1 ? 's have' : ' has'} never installed successfully on this node and ${outstanding.length !== 1 ? 'their' : 'its'} most recent attempt failed: ${names}${outstanding.length > 8 ? `, and ${outstanding.length - 8} more` : ''}${newestFailure !== null ? `. The most recent failure was recorded on ${format(newestFailure)}` : ''}. Updates already superseded by a later successful cumulative are excluded, so ${outstanding.length !== 1 ? 'these are' : 'this is'} still outstanding. Unresolved failed patches leave known vulnerabilities unmitigated.`,
      detail: `${outstanding.length} failed OS update${outstanding.length !== 1 ? 's' : ''} outstanding`,
    };
  }

  if (lastOkSec !== null) {
    const daysOld = (nowSec - lastOkSec) / 86400;
    return daysOld <= WINDOWS_PATCH_MAX_AGE_DAYS
      ? {
        compliant: true,
        reason: `The newest operating-system quality/security update on this node installed successfully on ${format(lastOkSec)} (${Math.round(daysOld)} day${Math.round(daysOld) !== 1 ? 's' : ''} ago), within Vajra's default ${WINDOWS_PATCH_MAX_AGE_DAYS}-day patch recency threshold, and no OS update is recorded as failing without a later success. The threshold is a Vajra platform default, ${options.compliantThresholdClause}. Microsoft Defender signature refreshes are excluded from this measurement.`,
        detail: `Last OS patch ${Math.round(daysOld)} day${Math.round(daysOld) !== 1 ? 's' : ''} ago`,
      }
      : {
        compliant: false,
        reason: `The newest operating-system quality/security update on this node installed successfully on ${format(lastOkSec)}, ${Math.round(daysOld)} days ago — beyond Vajra's default ${WINDOWS_PATCH_MAX_AGE_DAYS}-day patch recency threshold, which is a Vajra platform default rather than ${options.nonCompliantThresholdClause}. Microsoft Defender signature refreshes are excluded from this measurement, so recent signature activity does not offset it.`,
        detail: `${Math.round(daysOld)} days since last OS patch`,
      };
  }

  return {
    compliant: false,
    assessed: false,
    reason: `The Windows Update history Vajra holds for this node (${historyRows.length} record${historyRows.length !== 1 ? 's' : ''}) contains no operating-system quality-update record — only Defender signature refreshes and application packages — so patch currency was not measured. Signature freshness is not evidence of patch currency in either direction.`,
    detail: 'Not assessed — no OS quality-update record',
  };
}
