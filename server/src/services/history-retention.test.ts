import assert from 'node:assert/strict';
import test, { mock } from 'node:test';

let statements: Array<{ text: string; params: unknown[] }> = [];
let databaseDown = false;
mock.module('../db/connection.js', {
  namedExports: {
    query: async (text: string, params: unknown[]) => {
      statements.push({ text, params });
      if (databaseDown) throw new Error('connect ECONNREFUSED');
      return { rows: [], rowCount: 0 };
    },
  },
});

const { startHistoryRetention, stopHistoryRetention } = await import('./history-retention.js');

test('history is deleted at start and every hour once a retention is set', (t) => {
  t.mock.timers.enable({ apis: ['setInterval'] });
  databaseDown = true; // a failed sweep must not stop the next one
  startHistoryRetention(30);
  assert.equal(statements.length, 1);
  assert.match(
    statements[0].text,
    /^DELETE FROM robin_tools_module\.check_history\s+WHERE created_at </
  );
  assert.deepEqual(statements[0].params, [30]);

  t.mock.timers.tick(60 * 60_000);
  assert.equal(statements.length, 2);
  stopHistoryRetention();
  t.mock.timers.tick(60 * 60_000);
  assert.equal(statements.length, 2);
});

test('history is kept when no retention is set', () => {
  statements = [];
  startHistoryRetention(0);
  assert.equal(statements.length, 0);
});
