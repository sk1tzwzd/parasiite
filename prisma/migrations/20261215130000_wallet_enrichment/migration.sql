-- Read-only wallet enrichment snapshots (token balances, USD value, EIP-7702 delegation).
CREATE TABLE "WalletSnapshot" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "userId" TEXT NOT NULL,
  "chain" TEXT NOT NULL,
  "address" TEXT NOT NULL,
  "nativeBalance" TEXT,
  "nativeUsd" TEXT,
  "tokensJson" TEXT NOT NULL DEFAULT '[]',
  "totalUsd" TEXT,
  "delegatedTo" TEXT,
  "approvalsJson" TEXT,
  "approvalsNote" TEXT,
  "notesJson" TEXT NOT NULL DEFAULT '[]',
  "checkedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "source" TEXT NOT NULL DEFAULT 'MANUAL',
  "sourceId" TEXT,
  "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX "WalletSnapshot_userId_chain_address_key" ON "WalletSnapshot"("userId", "chain", "address");
CREATE INDEX "WalletSnapshot_userId_checkedAt_idx" ON "WalletSnapshot"("userId", "checkedAt");
