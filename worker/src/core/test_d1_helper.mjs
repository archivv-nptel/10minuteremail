import { DatabaseSync } from 'node:sqlite';

export function createSqliteD1Database() {
  const sqlite = new DatabaseSync(':memory:');
  return {
    exec(sql) {
      sqlite.exec(sql);
    },
    async batch(statements) {
      sqlite.exec('BEGIN');
      try {
        const results = statements.map((statement) => statement.runSync());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) {
        sqlite.exec('ROLLBACK');
        throw error;
      }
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
        runSync() {
          const info = sqlite.prepare(sql).run(...this._params);
          return { success: true, meta: { changes: Number(info.changes ?? 0) } };
        },
        async run() { return this.runSync(); },
      };
    },
  };
}
