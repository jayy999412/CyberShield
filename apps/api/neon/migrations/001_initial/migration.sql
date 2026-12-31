-- CreateSchema
CREATE SCHEMA IF NOT EXISTS "public";

-- CreateTable
CREATE TABLE "User" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "email" TEXT NOT NULL,
    "password" TEXT NOT NULL,
    "role" TEXT NOT NULL,
    "active" BOOLEAN NOT NULL,

    CONSTRAINT "User_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "RefreshToken" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "userId" TEXT NOT NULL,
    "digest" TEXT NOT NULL,
    "expires" TIMESTAMP(3) NOT NULL,
    "revoked" BOOLEAN NOT NULL,
    "family" TEXT NOT NULL,

    CONSTRAINT "RefreshToken_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "LoginAttempt" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "email" TEXT NOT NULL,
    "success" BOOLEAN NOT NULL,

    CONSTRAINT "LoginAttempt_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Asset" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "host" TEXT NOT NULL,
    "criticality" INTEGER NOT NULL,
    "sim" BOOLEAN NOT NULL,

    CONSTRAINT "Asset_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "LogSource" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "name" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "active" BOOLEAN NOT NULL,
    "sim" BOOLEAN NOT NULL,

    CONSTRAINT "LogSource_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SecurityEvent" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "fingerprint" TEXT NOT NULL,
    "assetId" TEXT NOT NULL,
    "logSourceId" TEXT NOT NULL,
    "occurred" TIMESTAMP(3) NOT NULL,
    "type" TEXT NOT NULL,
    "severity" INTEGER NOT NULL,
    "src" TEXT NOT NULL,
    "dst" TEXT NOT NULL,
    "username" TEXT NOT NULL,
    "message" TEXT NOT NULL,
    "category" TEXT NOT NULL,
    "metadata" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "sim" BOOLEAN NOT NULL,

    CONSTRAINT "SecurityEvent_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DetectionRule" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "name" TEXT NOT NULL,
    "type" TEXT NOT NULL,
    "threshold" INTEGER NOT NULL,
    "seconds" INTEGER NOT NULL,
    "cooldown" INTEGER NOT NULL,
    "confidence" INTEGER NOT NULL,
    "active" BOOLEAN NOT NULL,
    "revision" INTEGER NOT NULL,

    CONSTRAINT "DetectionRule_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DetectionRuleVersion" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "detectionRuleId" TEXT NOT NULL,
    "revision" INTEGER NOT NULL,
    "config" TEXT NOT NULL,

    CONSTRAINT "DetectionRuleVersion_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DetectionMatch" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "securityEventId" TEXT NOT NULL,
    "detectionRuleId" TEXT NOT NULL,
    "score" INTEGER NOT NULL,
    "factors" TEXT NOT NULL,
    "related" TEXT NOT NULL,
    "sim" BOOLEAN NOT NULL,

    CONSTRAINT "DetectionMatch_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Alert" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "detectionMatchId" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "severity" INTEGER NOT NULL,
    "assigned" TEXT,
    "suppressed" BOOLEAN NOT NULL,
    "sim" BOOLEAN NOT NULL,

    CONSTRAINT "Alert_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AlertHistory" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "alertId" TEXT NOT NULL,
    "actor" TEXT NOT NULL,
    "detail" TEXT NOT NULL,

    CONSTRAINT "AlertHistory_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Incident" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "title" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "severity" INTEGER NOT NULL,
    "assigned" TEXT,
    "summary" TEXT NOT NULL,
    "remediation" TEXT NOT NULL,
    "sim" BOOLEAN NOT NULL,

    CONSTRAINT "Incident_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IncidentAlert" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "incidentId" TEXT NOT NULL,
    "alertId" TEXT NOT NULL,

    CONSTRAINT "IncidentAlert_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IncidentNote" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "incidentId" TEXT NOT NULL,
    "actor" TEXT NOT NULL,
    "text" TEXT NOT NULL,
    "evidence" TEXT NOT NULL,

    CONSTRAINT "IncidentNote_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IncidentHistory" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "incidentId" TEXT NOT NULL,
    "actor" TEXT NOT NULL,
    "detail" TEXT NOT NULL,

    CONSTRAINT "IncidentHistory_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ThreatIndicator" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "type" TEXT NOT NULL,
    "value" TEXT NOT NULL,
    "sim" BOOLEAN,
    "category" TEXT NOT NULL,
    "source" TEXT NOT NULL,
    "confidence" INTEGER NOT NULL,
    "severity" INTEGER NOT NULL,
    "first" TIMESTAMP(3) NOT NULL,
    "last" TIMESTAMP(3) NOT NULL,
    "expires" TIMESTAMP(3) NOT NULL,
    "active" BOOLEAN NOT NULL,

    CONSTRAINT "ThreatIndicator_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IndicatorMatch" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "threatIndicatorId" TEXT NOT NULL,
    "securityEventId" TEXT NOT NULL,
    "sim" BOOLEAN NOT NULL,

    CONSTRAINT "IndicatorMatch_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SystemMetric" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "cpu" DOUBLE PRECISION NOT NULL,
    "ram" DOUBLE PRECISION NOT NULL,
    "disk" DOUBLE PRECISION NOT NULL,
    "uptime" DOUBLE PRECISION NOT NULL,
    "details" TEXT NOT NULL,
    "latency" DOUBLE PRECISION NOT NULL,

    CONSTRAINT "SystemMetric_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "CollectorStatus" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "logSourceId" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "detail" TEXT NOT NULL,

    CONSTRAINT "CollectorStatus_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Notification" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "alertId" TEXT NOT NULL,
    "sim" BOOLEAN NOT NULL,

    CONSTRAINT "Notification_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AuditLog" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "actor" TEXT NOT NULL,
    "action" TEXT NOT NULL,
    "resource" TEXT NOT NULL,
    "result" TEXT NOT NULL,
    "metadata" TEXT NOT NULL,
    "previous" TEXT NOT NULL,
    "digest" TEXT NOT NULL,

    CONSTRAINT "AuditLog_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Report" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "actor" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "format" TEXT NOT NULL,
    "filters" TEXT NOT NULL,
    "sim" BOOLEAN NOT NULL,

    CONSTRAINT "Report_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SystemSetting" (
    "id" TEXT NOT NULL,
    "created" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "key" TEXT NOT NULL,
    "value" TEXT NOT NULL,

    CONSTRAINT "SystemSetting_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "User_email_key" ON "User"("email");

-- CreateIndex
CREATE INDEX "User_created_idx" ON "User"("created");

-- CreateIndex
CREATE UNIQUE INDEX "RefreshToken_digest_key" ON "RefreshToken"("digest");

-- CreateIndex
CREATE INDEX "RefreshToken_created_idx" ON "RefreshToken"("created");

-- CreateIndex
CREATE INDEX "RefreshToken_userId_idx" ON "RefreshToken"("userId");

-- CreateIndex
CREATE INDEX "RefreshToken_family_idx" ON "RefreshToken"("family");

-- CreateIndex
CREATE INDEX "LoginAttempt_created_idx" ON "LoginAttempt"("created");

-- CreateIndex
CREATE INDEX "LoginAttempt_email_idx" ON "LoginAttempt"("email");

-- CreateIndex
CREATE INDEX "Asset_created_idx" ON "Asset"("created");

-- CreateIndex
CREATE INDEX "Asset_sim_idx" ON "Asset"("sim");

-- CreateIndex
CREATE UNIQUE INDEX "Asset_host_sim_key" ON "Asset"("host", "sim");

-- CreateIndex
CREATE INDEX "LogSource_created_idx" ON "LogSource"("created");

-- CreateIndex
CREATE INDEX "LogSource_sim_idx" ON "LogSource"("sim");

-- CreateIndex
CREATE UNIQUE INDEX "LogSource_name_sim_key" ON "LogSource"("name", "sim");

-- CreateIndex
CREATE UNIQUE INDEX "SecurityEvent_fingerprint_key" ON "SecurityEvent"("fingerprint");

-- CreateIndex
CREATE INDEX "SecurityEvent_created_idx" ON "SecurityEvent"("created");

-- CreateIndex
CREATE INDEX "SecurityEvent_assetId_idx" ON "SecurityEvent"("assetId");

-- CreateIndex
CREATE INDEX "SecurityEvent_logSourceId_idx" ON "SecurityEvent"("logSourceId");

-- CreateIndex
CREATE INDEX "SecurityEvent_occurred_idx" ON "SecurityEvent"("occurred");

-- CreateIndex
CREATE INDEX "SecurityEvent_type_idx" ON "SecurityEvent"("type");

-- CreateIndex
CREATE INDEX "SecurityEvent_sim_idx" ON "SecurityEvent"("sim");

-- CreateIndex
CREATE UNIQUE INDEX "DetectionRule_name_key" ON "DetectionRule"("name");

-- CreateIndex
CREATE INDEX "DetectionRule_created_idx" ON "DetectionRule"("created");

-- CreateIndex
CREATE INDEX "DetectionRule_type_idx" ON "DetectionRule"("type");

-- CreateIndex
CREATE INDEX "DetectionRuleVersion_created_idx" ON "DetectionRuleVersion"("created");

-- CreateIndex
CREATE INDEX "DetectionRuleVersion_detectionRuleId_idx" ON "DetectionRuleVersion"("detectionRuleId");

-- CreateIndex
CREATE UNIQUE INDEX "DetectionRuleVersion_detectionRuleId_revision_key" ON "DetectionRuleVersion"("detectionRuleId", "revision");

-- CreateIndex
CREATE INDEX "DetectionMatch_created_idx" ON "DetectionMatch"("created");

-- CreateIndex
CREATE INDEX "DetectionMatch_securityEventId_idx" ON "DetectionMatch"("securityEventId");

-- CreateIndex
CREATE INDEX "DetectionMatch_detectionRuleId_idx" ON "DetectionMatch"("detectionRuleId");

-- CreateIndex
CREATE INDEX "DetectionMatch_sim_idx" ON "DetectionMatch"("sim");

-- CreateIndex
CREATE INDEX "Alert_created_idx" ON "Alert"("created");

-- CreateIndex
CREATE INDEX "Alert_detectionMatchId_idx" ON "Alert"("detectionMatchId");

-- CreateIndex
CREATE INDEX "Alert_assigned_idx" ON "Alert"("assigned");

-- CreateIndex
CREATE INDEX "Alert_sim_idx" ON "Alert"("sim");

-- CreateIndex
CREATE INDEX "AlertHistory_created_idx" ON "AlertHistory"("created");

-- CreateIndex
CREATE INDEX "AlertHistory_alertId_idx" ON "AlertHistory"("alertId");

-- CreateIndex
CREATE INDEX "AlertHistory_actor_idx" ON "AlertHistory"("actor");

-- CreateIndex
CREATE INDEX "Incident_created_idx" ON "Incident"("created");

-- CreateIndex
CREATE INDEX "Incident_assigned_idx" ON "Incident"("assigned");

-- CreateIndex
CREATE INDEX "Incident_sim_idx" ON "Incident"("sim");

-- CreateIndex
CREATE INDEX "IncidentAlert_created_idx" ON "IncidentAlert"("created");

-- CreateIndex
CREATE INDEX "IncidentAlert_incidentId_idx" ON "IncidentAlert"("incidentId");

-- CreateIndex
CREATE INDEX "IncidentAlert_alertId_idx" ON "IncidentAlert"("alertId");

-- CreateIndex
CREATE UNIQUE INDEX "IncidentAlert_incidentId_alertId_key" ON "IncidentAlert"("incidentId", "alertId");

-- CreateIndex
CREATE INDEX "IncidentNote_created_idx" ON "IncidentNote"("created");

-- CreateIndex
CREATE INDEX "IncidentNote_incidentId_idx" ON "IncidentNote"("incidentId");

-- CreateIndex
CREATE INDEX "IncidentNote_actor_idx" ON "IncidentNote"("actor");

-- CreateIndex
CREATE INDEX "IncidentHistory_created_idx" ON "IncidentHistory"("created");

-- CreateIndex
CREATE INDEX "IncidentHistory_incidentId_idx" ON "IncidentHistory"("incidentId");

-- CreateIndex
CREATE INDEX "IncidentHistory_actor_idx" ON "IncidentHistory"("actor");

-- CreateIndex
CREATE INDEX "ThreatIndicator_created_idx" ON "ThreatIndicator"("created");

-- CreateIndex
CREATE INDEX "ThreatIndicator_type_idx" ON "ThreatIndicator"("type");

-- CreateIndex
CREATE UNIQUE INDEX "ThreatIndicator_value_sim_key" ON "ThreatIndicator"("value", "sim");

-- CreateIndex
CREATE INDEX "IndicatorMatch_created_idx" ON "IndicatorMatch"("created");

-- CreateIndex
CREATE INDEX "IndicatorMatch_threatIndicatorId_idx" ON "IndicatorMatch"("threatIndicatorId");

-- CreateIndex
CREATE INDEX "IndicatorMatch_securityEventId_idx" ON "IndicatorMatch"("securityEventId");

-- CreateIndex
CREATE INDEX "IndicatorMatch_sim_idx" ON "IndicatorMatch"("sim");

-- CreateIndex
CREATE UNIQUE INDEX "IndicatorMatch_threatIndicatorId_securityEventId_key" ON "IndicatorMatch"("threatIndicatorId", "securityEventId");

-- CreateIndex
CREATE INDEX "SystemMetric_created_idx" ON "SystemMetric"("created");

-- CreateIndex
CREATE INDEX "CollectorStatus_created_idx" ON "CollectorStatus"("created");

-- CreateIndex
CREATE INDEX "CollectorStatus_logSourceId_idx" ON "CollectorStatus"("logSourceId");

-- CreateIndex
CREATE INDEX "Notification_created_idx" ON "Notification"("created");

-- CreateIndex
CREATE INDEX "Notification_alertId_idx" ON "Notification"("alertId");

-- CreateIndex
CREATE INDEX "Notification_sim_idx" ON "Notification"("sim");

-- CreateIndex
CREATE UNIQUE INDEX "AuditLog_digest_key" ON "AuditLog"("digest");

-- CreateIndex
CREATE INDEX "AuditLog_created_idx" ON "AuditLog"("created");

-- CreateIndex
CREATE INDEX "Report_created_idx" ON "Report"("created");

-- CreateIndex
CREATE INDEX "Report_actor_idx" ON "Report"("actor");

-- CreateIndex
CREATE INDEX "Report_sim_idx" ON "Report"("sim");

-- CreateIndex
CREATE UNIQUE INDEX "SystemSetting_key_key" ON "SystemSetting"("key");

-- CreateIndex
CREATE INDEX "SystemSetting_created_idx" ON "SystemSetting"("created");

-- AddForeignKey
ALTER TABLE "RefreshToken" ADD CONSTRAINT "RefreshToken_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SecurityEvent" ADD CONSTRAINT "SecurityEvent_assetId_fkey" FOREIGN KEY ("assetId") REFERENCES "Asset"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SecurityEvent" ADD CONSTRAINT "SecurityEvent_logSourceId_fkey" FOREIGN KEY ("logSourceId") REFERENCES "LogSource"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DetectionRuleVersion" ADD CONSTRAINT "DetectionRuleVersion_detectionRuleId_fkey" FOREIGN KEY ("detectionRuleId") REFERENCES "DetectionRule"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DetectionMatch" ADD CONSTRAINT "DetectionMatch_securityEventId_fkey" FOREIGN KEY ("securityEventId") REFERENCES "SecurityEvent"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DetectionMatch" ADD CONSTRAINT "DetectionMatch_detectionRuleId_fkey" FOREIGN KEY ("detectionRuleId") REFERENCES "DetectionRule"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Alert" ADD CONSTRAINT "Alert_detectionMatchId_fkey" FOREIGN KEY ("detectionMatchId") REFERENCES "DetectionMatch"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Alert" ADD CONSTRAINT "Alert_assigned_fkey" FOREIGN KEY ("assigned") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AlertHistory" ADD CONSTRAINT "AlertHistory_alertId_fkey" FOREIGN KEY ("alertId") REFERENCES "Alert"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AlertHistory" ADD CONSTRAINT "AlertHistory_actor_fkey" FOREIGN KEY ("actor") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Incident" ADD CONSTRAINT "Incident_assigned_fkey" FOREIGN KEY ("assigned") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IncidentAlert" ADD CONSTRAINT "IncidentAlert_incidentId_fkey" FOREIGN KEY ("incidentId") REFERENCES "Incident"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IncidentAlert" ADD CONSTRAINT "IncidentAlert_alertId_fkey" FOREIGN KEY ("alertId") REFERENCES "Alert"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IncidentNote" ADD CONSTRAINT "IncidentNote_incidentId_fkey" FOREIGN KEY ("incidentId") REFERENCES "Incident"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IncidentNote" ADD CONSTRAINT "IncidentNote_actor_fkey" FOREIGN KEY ("actor") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IncidentHistory" ADD CONSTRAINT "IncidentHistory_incidentId_fkey" FOREIGN KEY ("incidentId") REFERENCES "Incident"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IncidentHistory" ADD CONSTRAINT "IncidentHistory_actor_fkey" FOREIGN KEY ("actor") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IndicatorMatch" ADD CONSTRAINT "IndicatorMatch_threatIndicatorId_fkey" FOREIGN KEY ("threatIndicatorId") REFERENCES "ThreatIndicator"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IndicatorMatch" ADD CONSTRAINT "IndicatorMatch_securityEventId_fkey" FOREIGN KEY ("securityEventId") REFERENCES "SecurityEvent"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "CollectorStatus" ADD CONSTRAINT "CollectorStatus_logSourceId_fkey" FOREIGN KEY ("logSourceId") REFERENCES "LogSource"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Notification" ADD CONSTRAINT "Notification_alertId_fkey" FOREIGN KEY ("alertId") REFERENCES "Alert"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Report" ADD CONSTRAINT "Report_actor_fkey" FOREIGN KEY ("actor") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
