import { NextRequest, NextResponse } from "next/server";
import crypto from "crypto";
import { sql, ensureAegisBootstrap } from "@/lib/db";

export async function GET() {
  try {
    const { primaryKey, allKeys, policies, treasury } = await ensureAegisBootstrap();

    const logs = await sql`
      SELECT * FROM aegis_audit_logs
      ORDER BY created_at DESC
      LIMIT 30
    `;

    const metrics = await sql`
      SELECT
        COUNT(*)::int AS total_requests,
        COUNT(*) FILTER (WHERE verdict = 'BLOCKED')::int AS blocked_count,
        COUNT(*) FILTER (WHERE verdict = 'REDACTED')::int AS redacted_count,
        COALESCE(ROUND(AVG(total_ms)), 0)::int AS avg_latency_ms
      FROM aegis_audit_logs
    `;

    return NextResponse.json({
      apiKey: primaryKey,
      allKeys,
      policies,
      treasury,
      logs,
      metrics: metrics[0],
    });
  } catch (err: unknown) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to load telemetry" },
      { status: 500 }
    );
  }
}

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();

    if (body.action === "create_key") {
      const orgName = String(body.orgName || "Enterprise AI Team").trim();
      const randomHex = crypto.randomBytes(10).toString("hex");
      const newKey = `ag_live_${randomHex}`;
      const created = await sql`
        INSERT INTO aegis_api_keys (org_name, api_key, plan_tier, calls_used, calls_limit)
        VALUES (${orgName}, ${newKey}, 'pro_usage', 0, 250000)
        RETURNING *
      `;
      return NextResponse.json({ createdKey: created[0] });
    }

    if (body.action === "reset_treasury") {
      const updated = await sql`
        UPDATE aegis_treasury
        SET balance_usd = 50000.00, total_refunded_usd = 0.00, updated_at = NOW()
        WHERE id = 1
        RETURNING *
      `;
      return NextResponse.json({ treasury: updated[0] });
    }

    return NextResponse.json({ error: "Unsupported action" }, { status: 400 });
  } catch (err: unknown) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Action failed" },
      { status: 500 }
    );
  }
}

export async function PATCH(req: NextRequest) {
  try {
    const { policyKey, enabled } = await req.json();
    const updated = await sql`
      UPDATE aegis_policies
      SET enabled = ${Boolean(enabled)}, updated_at = NOW()
      WHERE policy_key = ${policyKey}
      RETURNING *
    `;
    return NextResponse.json({ policy: updated[0] });
  } catch (err: unknown) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to update policy" },
      { status: 500 }
    );
  }
}