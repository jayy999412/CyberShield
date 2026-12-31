CREATE TABLE "User" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "email" TEXT NOT NULL UNIQUE,
  "password" TEXT NOT NULL,
  "role" TEXT NOT NULL,
  "active" BOOLEAN NOT NULL
);
CREATE INDEX "User_created_idx" ON "User"("created");
CREATE TABLE "RefreshToken" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "userId" TEXT NOT NULL REFERENCES User(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "digest" TEXT NOT NULL UNIQUE,
  "expires" DATETIME NOT NULL,
  "revoked" BOOLEAN NOT NULL,
  "family" TEXT NOT NULL
);
CREATE INDEX "RefreshToken_created_idx" ON "RefreshToken"("created");
CREATE INDEX "RefreshToken_userId_idx" ON "RefreshToken"("userId");
CREATE INDEX "RefreshToken_family_idx" ON "RefreshToken"("family");
CREATE TABLE "LoginAttempt" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "email" TEXT NOT NULL,
  "success" BOOLEAN NOT NULL
);
CREATE INDEX "LoginAttempt_created_idx" ON "LoginAttempt"("created");
CREATE INDEX "LoginAttempt_email_idx" ON "LoginAttempt"("email");
CREATE TABLE "Asset" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "host" TEXT NOT NULL,
  "criticality" INTEGER NOT NULL,
  "sim" BOOLEAN NOT NULL,
  UNIQUE(host,sim)
);
CREATE INDEX "Asset_created_idx" ON "Asset"("created");
CREATE INDEX "Asset_sim_idx" ON "Asset"("sim");
CREATE TABLE "LogSource" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "name" TEXT NOT NULL,
  "kind" TEXT NOT NULL,
  "active" BOOLEAN NOT NULL,
  "sim" BOOLEAN NOT NULL,
  UNIQUE(name,sim)
);
CREATE INDEX "LogSource_created_idx" ON "LogSource"("created");
CREATE INDEX "LogSource_sim_idx" ON "LogSource"("sim");
CREATE TABLE "SecurityEvent" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "fingerprint" TEXT NOT NULL UNIQUE,
  "assetId" TEXT NOT NULL REFERENCES Asset(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "logSourceId" TEXT NOT NULL REFERENCES LogSource(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "occurred" DATETIME NOT NULL,
  "type" TEXT NOT NULL,
  "severity" INTEGER NOT NULL,
  "src" TEXT NOT NULL,
  "dst" TEXT NOT NULL,
  "username" TEXT NOT NULL,
  "message" TEXT NOT NULL,
  "category" TEXT NOT NULL,
  "metadata" TEXT NOT NULL,
  "status" TEXT NOT NULL,
  "sim" BOOLEAN NOT NULL
);
CREATE INDEX "SecurityEvent_created_idx" ON "SecurityEvent"("created");
CREATE INDEX "SecurityEvent_assetId_idx" ON "SecurityEvent"("assetId");
CREATE INDEX "SecurityEvent_logSourceId_idx" ON "SecurityEvent"("logSourceId");
CREATE INDEX "SecurityEvent_occurred_idx" ON "SecurityEvent"("occurred");
CREATE INDEX "SecurityEvent_type_idx" ON "SecurityEvent"("type");
CREATE INDEX "SecurityEvent_sim_idx" ON "SecurityEvent"("sim");
CREATE TABLE "DetectionRule" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "name" TEXT NOT NULL UNIQUE,
  "type" TEXT NOT NULL,
  "threshold" INTEGER NOT NULL,
  "seconds" INTEGER NOT NULL,
  "cooldown" INTEGER NOT NULL,
  "confidence" INTEGER NOT NULL,
  "active" BOOLEAN NOT NULL,
  "revision" INTEGER NOT NULL
);
CREATE INDEX "DetectionRule_created_idx" ON "DetectionRule"("created");
CREATE INDEX "DetectionRule_type_idx" ON "DetectionRule"("type");
CREATE TABLE "DetectionRuleVersion" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "detectionRuleId" TEXT NOT NULL REFERENCES DetectionRule(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "revision" INTEGER NOT NULL,
  "config" TEXT NOT NULL,
  UNIQUE(detectionRuleId,revision)
);
CREATE INDEX "DetectionRuleVersion_created_idx" ON "DetectionRuleVersion"("created");
CREATE INDEX "DetectionRuleVersion_detectionRuleId_idx" ON "DetectionRuleVersion"("detectionRuleId");
CREATE TABLE "DetectionMatch" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "securityEventId" TEXT NOT NULL REFERENCES SecurityEvent(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "detectionRuleId" TEXT NOT NULL REFERENCES DetectionRule(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "score" INTEGER NOT NULL,
  "factors" TEXT NOT NULL,
  "related" TEXT NOT NULL,
  "sim" BOOLEAN NOT NULL
);
CREATE INDEX "DetectionMatch_created_idx" ON "DetectionMatch"("created");
CREATE INDEX "DetectionMatch_securityEventId_idx" ON "DetectionMatch"("securityEventId");
CREATE INDEX "DetectionMatch_detectionRuleId_idx" ON "DetectionMatch"("detectionRuleId");
CREATE INDEX "DetectionMatch_sim_idx" ON "DetectionMatch"("sim");
CREATE TABLE "Alert" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "detectionMatchId" TEXT NOT NULL REFERENCES DetectionMatch(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "status" TEXT NOT NULL,
  "severity" INTEGER NOT NULL,
  "assigned" TEXT REFERENCES User(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "suppressed" BOOLEAN NOT NULL,
  "sim" BOOLEAN NOT NULL
);
CREATE INDEX "Alert_created_idx" ON "Alert"("created");
CREATE INDEX "Alert_detectionMatchId_idx" ON "Alert"("detectionMatchId");
CREATE INDEX "Alert_assigned_idx" ON "Alert"("assigned");
CREATE INDEX "Alert_sim_idx" ON "Alert"("sim");
CREATE TABLE "AlertHistory" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "alertId" TEXT NOT NULL REFERENCES Alert(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "actor" TEXT NOT NULL REFERENCES User(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "detail" TEXT NOT NULL
);
CREATE INDEX "AlertHistory_created_idx" ON "AlertHistory"("created");
CREATE INDEX "AlertHistory_alertId_idx" ON "AlertHistory"("alertId");
CREATE INDEX "AlertHistory_actor_idx" ON "AlertHistory"("actor");
CREATE TABLE "Incident" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "title" TEXT NOT NULL,
  "status" TEXT NOT NULL,
  "severity" INTEGER NOT NULL,
  "assigned" TEXT REFERENCES User(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "summary" TEXT NOT NULL,
  "remediation" TEXT NOT NULL,
  "sim" BOOLEAN NOT NULL
);
CREATE INDEX "Incident_created_idx" ON "Incident"("created");
CREATE INDEX "Incident_assigned_idx" ON "Incident"("assigned");
CREATE INDEX "Incident_sim_idx" ON "Incident"("sim");
CREATE TABLE "IncidentAlert" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "incidentId" TEXT NOT NULL REFERENCES Incident(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "alertId" TEXT NOT NULL REFERENCES Alert(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  UNIQUE(incidentId,alertId)
);
CREATE INDEX "IncidentAlert_created_idx" ON "IncidentAlert"("created");
CREATE INDEX "IncidentAlert_incidentId_idx" ON "IncidentAlert"("incidentId");
CREATE INDEX "IncidentAlert_alertId_idx" ON "IncidentAlert"("alertId");
CREATE TABLE "IncidentNote" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "incidentId" TEXT NOT NULL REFERENCES Incident(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "actor" TEXT NOT NULL REFERENCES User(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "text" TEXT NOT NULL,
  "evidence" TEXT NOT NULL
);
CREATE INDEX "IncidentNote_created_idx" ON "IncidentNote"("created");
CREATE INDEX "IncidentNote_incidentId_idx" ON "IncidentNote"("incidentId");
CREATE INDEX "IncidentNote_actor_idx" ON "IncidentNote"("actor");
CREATE TABLE "IncidentHistory" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "incidentId" TEXT NOT NULL REFERENCES Incident(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "actor" TEXT NOT NULL REFERENCES User(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "detail" TEXT NOT NULL
);
CREATE INDEX "IncidentHistory_created_idx" ON "IncidentHistory"("created");
CREATE INDEX "IncidentHistory_incidentId_idx" ON "IncidentHistory"("incidentId");
CREATE INDEX "IncidentHistory_actor_idx" ON "IncidentHistory"("actor");
CREATE TABLE "ThreatIndicator" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "type" TEXT NOT NULL,
  "value" TEXT NOT NULL UNIQUE,
  "category" TEXT NOT NULL,
  "source" TEXT NOT NULL,
  "confidence" INTEGER NOT NULL,
  "severity" INTEGER NOT NULL,
  "first" DATETIME NOT NULL,
  "last" DATETIME NOT NULL,
  "expires" DATETIME NOT NULL,
  "active" BOOLEAN NOT NULL
);
CREATE INDEX "ThreatIndicator_created_idx" ON "ThreatIndicator"("created");
CREATE INDEX "ThreatIndicator_type_idx" ON "ThreatIndicator"("type");
CREATE TABLE "IndicatorMatch" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "threatIndicatorId" TEXT NOT NULL REFERENCES ThreatIndicator(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "securityEventId" TEXT NOT NULL REFERENCES SecurityEvent(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "sim" BOOLEAN NOT NULL,
  UNIQUE(threatIndicatorId,securityEventId)
);
CREATE INDEX "IndicatorMatch_created_idx" ON "IndicatorMatch"("created");
CREATE INDEX "IndicatorMatch_threatIndicatorId_idx" ON "IndicatorMatch"("threatIndicatorId");
CREATE INDEX "IndicatorMatch_securityEventId_idx" ON "IndicatorMatch"("securityEventId");
CREATE INDEX "IndicatorMatch_sim_idx" ON "IndicatorMatch"("sim");
CREATE TABLE "SystemMetric" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "cpu" REAL NOT NULL,
  "ram" REAL NOT NULL,
  "disk" REAL NOT NULL,
  "uptime" REAL NOT NULL,
  "details" TEXT NOT NULL,
  "latency" REAL NOT NULL
);
CREATE INDEX "SystemMetric_created_idx" ON "SystemMetric"("created");
CREATE TABLE "CollectorStatus" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "logSourceId" TEXT NOT NULL REFERENCES LogSource(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "state" TEXT NOT NULL,
  "detail" TEXT NOT NULL
);
CREATE INDEX "CollectorStatus_created_idx" ON "CollectorStatus"("created");
CREATE INDEX "CollectorStatus_logSourceId_idx" ON "CollectorStatus"("logSourceId");
CREATE TABLE "Notification" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "alertId" TEXT NOT NULL REFERENCES Alert(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "sim" BOOLEAN NOT NULL
);
CREATE INDEX "Notification_created_idx" ON "Notification"("created");
CREATE INDEX "Notification_alertId_idx" ON "Notification"("alertId");
CREATE INDEX "Notification_sim_idx" ON "Notification"("sim");
CREATE TABLE "AuditLog" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "actor" TEXT NOT NULL,
  "action" TEXT NOT NULL,
  "resource" TEXT NOT NULL,
  "result" TEXT NOT NULL,
  "metadata" TEXT NOT NULL,
  "previous" TEXT NOT NULL,
  "digest" TEXT NOT NULL UNIQUE
);
CREATE INDEX "AuditLog_created_idx" ON "AuditLog"("created");
CREATE TABLE "Report" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "actor" TEXT NOT NULL REFERENCES User(id) ON DELETE RESTRICT ON UPDATE CASCADE,
  "kind" TEXT NOT NULL,
  "format" TEXT NOT NULL,
  "filters" TEXT NOT NULL,
  "sim" BOOLEAN NOT NULL
);
CREATE INDEX "Report_created_idx" ON "Report"("created");
CREATE INDEX "Report_actor_idx" ON "Report"("actor");
CREATE INDEX "Report_sim_idx" ON "Report"("sim");
CREATE TABLE "SystemSetting" (
  id TEXT PRIMARY KEY NOT NULL,
  created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "key" TEXT NOT NULL UNIQUE,
  "value" TEXT NOT NULL
);
CREATE INDEX "SystemSetting_created_idx" ON "SystemSetting"("created");
