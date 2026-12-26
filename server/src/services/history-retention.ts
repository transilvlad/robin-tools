import { query } from '../db/connection.js';
import { logger } from '../logger.js';

const HISTORY_SWEEP_INTERVAL_MS = 60 * 60_000;
let historySweepTimer: NodeJS.Timeout | null = null;

export async function deleteExpiredHistory(retentionDays: number): Promise<void> {
  try {
    const result = await query(
      `DELETE FROM robin_tools_module.check_history
       WHERE created_at < LOCALTIMESTAMP - make_interval(days => $1)`,
      [retentionDays]
    );
    if (result.rowCount) {
      logger.info('Deleted check history past its retention', {
        retentionDays,
        deleted: result.rowCount,
      });
    }
  } catch (error) {
    // The next sweep tries again.
    logger.error('Failed to delete expired check history', { detail: (error as Error).message });
  }
}

/** Deletes history older than `retentionDays` now and every hour; 0 keeps everything. */
export function startHistoryRetention(retentionDays: number): void {
  if (historySweepTimer || retentionDays <= 0) {
    return;
  }
  void deleteExpiredHistory(retentionDays);
  historySweepTimer = setInterval(
    () => void deleteExpiredHistory(retentionDays),
    HISTORY_SWEEP_INTERVAL_MS
  );
  historySweepTimer.unref();
}

export function stopHistoryRetention(): void {
  if (historySweepTimer) {
    clearInterval(historySweepTimer);
    historySweepTimer = null;
  }
}
