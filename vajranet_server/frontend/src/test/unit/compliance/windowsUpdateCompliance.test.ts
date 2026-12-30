import { describe, it, expect } from 'vitest';
import {
  evaluateWindowsUpdateHistory,
  extractWindowsUpdateHistoryRows,
  windowsUpdateFetchFailedCheck,
  windowsUpdateNotWindowsCheck,
} from '@/features/Nodes/NodesView/utils/windowsUpdateCompliance';

const DAY = 86400;
const NOW_SEC = 1_760_000_000;
const fmt = (unixSec: number) => `ts:${unixSec}`;

const sebiOptions = {
  emptyHistoryPhrase: 'patches are applied within the SLA',
  compliantThresholdClause: 'not a regulator-mandated deadline',
  nonCompliantThresholdClause: 'a regulator-mandated deadline',
  nowSec: NOW_SEC,
  formatDateTime: fmt,
};

const irdaiOptions = {
  emptyHistoryPhrase: 'operating-system patches are applied within the recency window',
  compliantThresholdClause: 'not an IRDAI-mandated deadline — Annexure III names no figure',
  nonCompliantThresholdClause: 'an IRDAI-mandated deadline',
  nowSec: NOW_SEC,
  formatDateTime: fmt,
};

describe('extractWindowsUpdateHistoryRows', () => {
  it('returns rows only when status is Success and data is an array', () => {
    const rows = [{ title: 'Cumulative Update (KB5001234)' }];
    expect(extractWindowsUpdateHistoryRows({ status: 'Success', data: rows })).toEqual(rows);
    expect(extractWindowsUpdateHistoryRows({ status: 'Error', data: rows })).toEqual([]);
    expect(extractWindowsUpdateHistoryRows({ status: 'Success', data: null })).toEqual([]);
    expect(extractWindowsUpdateHistoryRows(null)).toEqual([]);
    expect(extractWindowsUpdateHistoryRows(undefined)).toEqual([]);
  });
});

describe('windowsUpdateCompliance static helpers', () => {
  it('returns not-assessed check for non-Windows hosts', () => {
    expect(windowsUpdateNotWindowsCheck()).toEqual({
      compliant: false,
      assessed: false,
      reason: 'This is not a Windows endpoint, so the Windows Update record this check reads does not exist for it and patch currency on this node was not measured.',
      detail: 'Not assessed — not a Windows endpoint',
    });
  });

  it('returns not-assessed check when update history fetch fails', () => {
    expect(windowsUpdateFetchFailedCheck()).toEqual({
      compliant: false,
      assessed: false,
      reason: 'Vajra could not fetch the Windows Update history for this node — the request failed before any update data was returned — so patch currency on this node was not measured.',
      detail: 'Not assessed — update history fetch failed',
    });
  });
});

describe('evaluateWindowsUpdateHistory', () => {
  it('returns not assessed when history is empty, preserving register-specific phrasing', () => {
    const sebi = evaluateWindowsUpdateHistory([], sebiOptions);
    const irdai = evaluateWindowsUpdateHistory([], irdaiOptions);

    expect(sebi.compliant).toBe(false);
    expect(sebi.assessed).toBe(false);
    expect(sebi.detail).toBe('Not assessed — no Windows Update history');
    expect(sebi.reason).toContain('patches are applied within the SLA');

    expect(irdai.compliant).toBe(false);
    expect(irdai.assessed).toBe(false);
    expect(irdai.reason).toContain('operating-system patches are applied within the recency window');
  });

  it('returns not assessed when history contains only Defender signatures and app packages', () => {
    const result = evaluateWindowsUpdateHistory([
      { title: 'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602', result_code: 'Succeeded', date: String(NOW_SEC - DAY) },
      { title: 'Antimalware Platform Update KB4052623', result_code: 'Succeeded', date: String(NOW_SEC - 2 * DAY) },
      { title: 'Definition Update for Windows Defender', result_code: 'Failed', date: String(NOW_SEC - 3 * DAY) },
      { title: 'Microsoft Store App Package', result_code: 'Failed', date: String(NOW_SEC - 4 * DAY) },
    ], sebiOptions);

    expect(result.compliant).toBe(false);
    expect(result.assessed).toBe(false);
    expect(result.detail).toBe('Not assessed — no OS quality-update record');
    expect(result.reason).toContain('(4 records)');
  });

  it('passes when the newest OS quality update succeeded within 30 days', () => {
    const exact30 = NOW_SEC - 30 * DAY;
    const sebi = evaluateWindowsUpdateHistory([
      { update_id: 'u1', title: '2026-12 Cumulative Update for Windows 11 (KB5049999)', result_code: 'Succeeded', date: String(exact30) },
    ], sebiOptions);
    const irdai = evaluateWindowsUpdateHistory([
      { update_id: 'u1', title: '2026-12 Cumulative Update for Windows 11 (KB5049999)', result_code: 'Succeeded', date: String(exact30) },
    ], irdaiOptions);

    expect(sebi.compliant).toBe(true);
    expect(sebi.detail).toBe('Last OS patch 30 days ago');
    expect(sebi.reason).toContain(`ts:${exact30}`);
    expect(sebi.reason).toContain('not a regulator-mandated deadline.');

    expect(irdai.compliant).toBe(true);
    expect(irdai.reason).toContain('not an IRDAI-mandated deadline — Annexure III names no figure.');
  });

  it('fails when the newest OS quality update is older than 30 days even if Defender signatures are fresh', () => {
    const stale = NOW_SEC - 31 * DAY;
    const sebi = evaluateWindowsUpdateHistory([
      { update_id: 'u1', title: '2026-11 Cumulative Update for Windows 11 (KB5048888)', result_code: 'Succeeded', date: String(stale) },
      { update_id: 'def', title: 'Security Intelligence Update for Microsoft Defender - KB2267602', result_code: 'Succeeded', date: String(NOW_SEC - 3600) },
    ], sebiOptions);
    const irdai = evaluateWindowsUpdateHistory([
      { update_id: 'u1', title: '2026-11 Cumulative Update for Windows 11 (KB5048888)', result_code: 'Succeeded', date: String(stale) },
    ], irdaiOptions);

    expect(sebi.compliant).toBe(false);
    expect(sebi.detail).toBe('31 days since last OS patch');
    expect(sebi.reason).toContain('rather than a regulator-mandated deadline.');

    expect(irdai.compliant).toBe(false);
    expect(irdai.reason).toContain('rather than an IRDAI-mandated deadline.');
  });

  it('excludes failed updates superseded by a later successful cumulative (supersession guard)', () => {
    const result = evaluateWindowsUpdateHistory([
      { update_id: 'old-kb', title: 'Cumulative Update for Windows 11 (KB5040001)', result_code: 'Failed', date: String(NOW_SEC - 20 * DAY) },
      { update_id: 'no-date-kb', title: 'Security Update for Windows (KB5040002)', result_code: 'Aborted', date: '' },
      { update_id: 'new-kb', title: 'Cumulative Update for Windows 11 (KB5049000)', result_code: 'Succeeded', date: String(NOW_SEC - 5 * DAY) },
    ], sebiOptions);

    expect(result.compliant).toBe(true);
    expect(result.detail).toBe('Last OS patch 5 days ago');
  });

  it('ignores an earlier failure when the same update_id later succeeded', () => {
    const result = evaluateWindowsUpdateHistory([
      { update_id: 'u1', title: 'Cumulative Update for Windows 11 (KB5049000)', result_code: 'Failed', date: String(NOW_SEC - 6 * DAY) },
      { update_id: 'u1', title: 'Cumulative Update for Windows 11 (KB5049000)', result_code: 'Succeeded', date: String(NOW_SEC - 4 * DAY) },
    ], sebiOptions);

    expect(result.compliant).toBe(true);
    expect(result.detail).toBe('Last OS patch 4 days ago');
  });

  it('flags a failed or aborted OS update newer than the latest successful cumulative', () => {
    const newestFail = NOW_SEC - 2 * DAY;
    const result = evaluateWindowsUpdateHistory([
      { update_id: 'ok-kb', title: 'Cumulative Update for Windows 11 (KB5048000)', result_code: 'Succeeded', date: String(NOW_SEC - 10 * DAY) },
      { update_id: 'fail-kb', title: 'Security Update for Windows 11 (KB5049555)', result_code: 'Aborted', date: String(newestFail) },
    ], sebiOptions);

    expect(result.compliant).toBe(false);
    expect(result.detail).toBe('1 failed OS update outstanding');
    expect(result.reason).toContain('1 operating-system quality/security update has never installed successfully');
    expect(result.reason).toContain('KB5049555');
    expect(result.reason).toContain(`ts:${newestFail}`);
  });

  it('ignores InProgress attempts', () => {
    const result = evaluateWindowsUpdateHistory([
      { update_id: 'ok-kb', title: 'Cumulative Update for Windows 11 (KB5048000)', result_code: 'Succeeded', date: String(NOW_SEC - 10 * DAY) },
      { update_id: 'wip-kb', title: 'Cumulative Update for Windows 11 (KB5049666)', result_code: 'InProgress', date: String(NOW_SEC - DAY) },
    ], sebiOptions);

    expect(result.compliant).toBe(true);
    expect(result.detail).toBe('Last OS patch 10 days ago');
  });

  it('truncates outstanding update names after 8 entries and pluralizes wording', () => {
    const rows = Array.from({ length: 10 }, (_, i) => ({
      update_id: `kb-${i}`,
      title: `Security Update (KB505000${i})`,
      result_code: 'Failed',
      date: String(NOW_SEC - (i + 1) * 3600),
    }));
    const result = evaluateWindowsUpdateHistory(rows, sebiOptions);

    expect(result.compliant).toBe(false);
    expect(result.detail).toBe('10 failed OS updates outstanding');
    expect(result.reason).toContain('10 operating-system quality/security updates have never installed successfully');
    expect(result.reason).toContain('and 2 more');
    expect(result.reason).toContain('these are still outstanding');
  });

  it('uses the newest attempt per update_id (ignores earlier failure when latest attempt is InProgress)', () => {
    const result = evaluateWindowsUpdateHistory([
      { update_id: 'u-retry', title: 'Cumulative Update for Windows 11 (KB5049777)', result_code: 'Failed', date: String(NOW_SEC - 2 * DAY) },
      { update_id: 'u-retry', title: 'Cumulative Update for Windows 11 (KB5049777)', result_code: 'InProgress', date: String(NOW_SEC - DAY) },
    ], sebiOptions);

    expect(result.compliant).toBe(false);
    expect(result.assessed).toBe(false);
    expect(result.detail).toBe('Not assessed — no OS quality-update record');
  });
});
