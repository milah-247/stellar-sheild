-- CreateEnum
CREATE TYPE "ScanType" AS ENUM ('transaction', 'wallet', 'asset', 'contract');

-- CreateEnum
CREATE TYPE "StellarNetwork" AS ENUM ('testnet', 'mainnet');

-- CreateEnum
CREATE TYPE "Severity" AS ENUM ('critical', 'high', 'medium', 'low', 'informational');

-- CreateEnum
CREATE TYPE "Confidence" AS ENUM ('high', 'medium', 'low');

-- CreateEnum
CREATE TYPE "FindingKind" AS ENUM ('confirmed', 'potential', 'informational');

-- CreateEnum
CREATE TYPE "RiskStatus" AS ENUM ('scored', 'inconclusive');

-- CreateEnum
CREATE TYPE "ThreatEntityType" AS ENUM ('account', 'asset_issuer', 'contract', 'domain');

-- CreateEnum
CREATE TYPE "ThreatCategory" AS ENUM ('scam', 'phishing', 'impersonation', 'malicious_contract', 'drainer', 'spam', 'other');

-- CreateEnum
CREATE TYPE "VerificationStatus" AS ENUM ('verified', 'community_reported');

-- CreateEnum
CREATE TYPE "ModerationStatus" AS ENUM ('pending', 'approved', 'rejected');

-- CreateTable
CREATE TABLE "User" (
    "id" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "User_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "UserPreferences" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "showInformational" BOOLEAN NOT NULL DEFAULT true,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "UserPreferences_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Scan" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "scanType" "ScanType" NOT NULL,
    "subject" TEXT NOT NULL,
    "network" "StellarNetwork" NOT NULL,
    "riskStatus" "RiskStatus" NOT NULL,
    "score" INTEGER,
    "classification" TEXT,
    "highestSeverity" "Severity",
    "findingCount" INTEGER NOT NULL DEFAULT 0,
    "scannerVersion" TEXT NOT NULL,
    "scoringVersion" TEXT NOT NULL,
    "report" JSONB NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Scan_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SecurityFinding" (
    "id" TEXT NOT NULL,
    "scanId" TEXT NOT NULL,
    "ruleId" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "severity" "Severity" NOT NULL,
    "confidence" "Confidence" NOT NULL,
    "kind" "FindingKind" NOT NULL,
    "category" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SecurityFinding_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ThreatRecord" (
    "id" TEXT NOT NULL,
    "identifier" TEXT NOT NULL,
    "network" "StellarNetwork" NOT NULL,
    "entityType" "ThreatEntityType" NOT NULL,
    "category" "ThreatCategory" NOT NULL,
    "description" TEXT NOT NULL,
    "evidence" TEXT[],
    "confidence" "Confidence" NOT NULL,
    "verificationStatus" "VerificationStatus" NOT NULL,
    "source" TEXT NOT NULL,
    "isDemoData" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "lastReviewedAt" TIMESTAMP(3),

    CONSTRAINT "ThreatRecord_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ThreatReport" (
    "id" TEXT NOT NULL,
    "identifier" TEXT NOT NULL,
    "network" "StellarNetwork" NOT NULL,
    "entityType" "ThreatEntityType" NOT NULL,
    "category" "ThreatCategory" NOT NULL,
    "reason" TEXT NOT NULL,
    "evidence" TEXT[],
    "reporterId" TEXT NOT NULL,
    "status" "ModerationStatus" NOT NULL DEFAULT 'pending',
    "moderationNote" TEXT,
    "threatRecordId" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "reviewedAt" TIMESTAMP(3),

    CONSTRAINT "ThreatReport_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "MonitoredAddress" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "address" TEXT NOT NULL,
    "network" "StellarNetwork" NOT NULL,
    "label" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "MonitoredAddress_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SecurityAlert" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "monitoredAddressId" TEXT,
    "title" TEXT NOT NULL,
    "message" TEXT NOT NULL,
    "severity" "Severity" NOT NULL,
    "readAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SecurityAlert_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "UserPreferences_userId_key" ON "UserPreferences"("userId");

-- CreateIndex
CREATE INDEX "Scan_userId_createdAt_idx" ON "Scan"("userId", "createdAt");

-- CreateIndex
CREATE INDEX "Scan_userId_scanType_idx" ON "Scan"("userId", "scanType");

-- CreateIndex
CREATE INDEX "Scan_subject_idx" ON "Scan"("subject");

-- CreateIndex
CREATE INDEX "SecurityFinding_scanId_idx" ON "SecurityFinding"("scanId");

-- CreateIndex
CREATE INDEX "SecurityFinding_ruleId_idx" ON "SecurityFinding"("ruleId");

-- CreateIndex
CREATE INDEX "ThreatRecord_verificationStatus_idx" ON "ThreatRecord"("verificationStatus");

-- CreateIndex
CREATE UNIQUE INDEX "ThreatRecord_network_identifier_key" ON "ThreatRecord"("network", "identifier");

-- CreateIndex
CREATE INDEX "ThreatReport_network_identifier_status_idx" ON "ThreatReport"("network", "identifier", "status");

-- CreateIndex
CREATE INDEX "ThreatReport_status_createdAt_idx" ON "ThreatReport"("status", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "ThreatReport_reporterId_network_identifier_key" ON "ThreatReport"("reporterId", "network", "identifier");

-- CreateIndex
CREATE UNIQUE INDEX "MonitoredAddress_userId_network_address_key" ON "MonitoredAddress"("userId", "network", "address");

-- CreateIndex
CREATE INDEX "SecurityAlert_userId_createdAt_idx" ON "SecurityAlert"("userId", "createdAt");

-- AddForeignKey
ALTER TABLE "UserPreferences" ADD CONSTRAINT "UserPreferences_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Scan" ADD CONSTRAINT "Scan_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SecurityFinding" ADD CONSTRAINT "SecurityFinding_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ThreatReport" ADD CONSTRAINT "ThreatReport_reporterId_fkey" FOREIGN KEY ("reporterId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ThreatReport" ADD CONSTRAINT "ThreatReport_threatRecordId_fkey" FOREIGN KEY ("threatRecordId") REFERENCES "ThreatRecord"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "MonitoredAddress" ADD CONSTRAINT "MonitoredAddress_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SecurityAlert" ADD CONSTRAINT "SecurityAlert_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SecurityAlert" ADD CONSTRAINT "SecurityAlert_monitoredAddressId_fkey" FOREIGN KEY ("monitoredAddressId") REFERENCES "MonitoredAddress"("id") ON DELETE SET NULL ON UPDATE CASCADE;
