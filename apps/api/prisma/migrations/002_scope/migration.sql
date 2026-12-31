PRAGMA foreign_keys=OFF;
BEGIN IMMEDIATE;
CREATE TABLE "ScopedIndicator" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "type" TEXT NOT NULL,
  "value" TEXT NOT NULL,
  "category" TEXT NOT NULL,
  "source" TEXT NOT NULL,
  "confidence" INTEGER NOT NULL,
  "severity" INTEGER NOT NULL,
  "first" DATETIME NOT NULL,
  "last" DATETIME NOT NULL,
  "expires" DATETIME NOT NULL,
  "active" BOOLEAN NOT NULL, sim BOOLEAN
);

INSERT INTO ScopedIndicator SELECT *,NULL FROM ThreatIndicator;
DROP TABLE ThreatIndicator;
ALTER TABLE ScopedIndicator RENAME TO ThreatIndicator;
CREATE UNIQUE INDEX ThreatIndicator_value_sim_key ON ThreatIndicator(value,sim);
CREATE INDEX ThreatIndicator_created_idx ON ThreatIndicator(created);
CREATE INDEX ThreatIndicator_type_idx ON ThreatIndicator(type);
COMMIT;
PRAGMA foreign_keys=ON;