import { DatabaseSync } from 'node:sqlite';

export function createSqliteD1Database() {
  const sqlite = new DatabaseSync(':memory:');
  let queue = Promise.resolve();
  return {
    exec(sql) {
      sqlite.exec(sql);
    },
    batch(statements) {
      const result = queue.then(async () => {
        sqlite.exec('BEGIN');
        try {
          const results = [];
          for (const statement of statements) {
            const row = await statement.run();
            if (!row.success) throw new Error('fixture batch failed');
            results.push(row);
          }
          sqlite.exec('COMMIT');
          return results;
        } catch (error) {
          sqlite.exec('ROLLBACK');
          throw error;
        }
      });
      queue = result.catch(() => {});
      return result;
    },
    prepare(sql) {
      return {
        _params: [],
        bind(...params) {
          this._params = params;
          return this;
        },
        async first(col) {
          const row = sqlite.prepare(sql).get(...this._params);
          if (!row) return null;
          return col ? row[col] : row;
        },
        async all() {
          const rows = sqlite.prepare(sql).all(...this._params);
          return { results: rows, success: true, meta: { changes: 0 } };
        },
        async run() {
          const info = sqlite.prepare(sql).run(...this._params);
          return { success: true, meta: { changes: Number(info.changes ?? 0) } };
        },
      };
    },
  };
}
