// Keep checks and the protected write on the same connection and writer lock.
export function writeTransaction(db, work) {
  db.exec('BEGIN IMMEDIATE');
  let committed = false;
  try {
    const result = work();
    db.exec('COMMIT');
    committed = true;
    return result;
  } finally {
    if (!committed) db.exec('ROLLBACK');
  }
}
