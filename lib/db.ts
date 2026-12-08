import { neon } from "@neondatabase/serverless";

export const sql = neon(process.env.DATABASE_URL!);

export async function ensureAegisBootstrap() {
  await sql`
    INSERT INTO aegis_treasury (id, balance_usd, total_refunded_usd, prevented_loss_usd)
    VALUES (1, 50000.00, 0.00, 0.00)
    ON CONFLICT (id) DO NOTHING
  `;

  let keys = await sql`SELECT * FROM aegis_api_keys ORDER BY created_at DESC`;
  if (keys.length === 0) {
    keys = await sql`
      INSERT INTO aegis_api_keys (org_name, api_key, plan_tier, calls_used, calls_limit)
      VALUES ('Acme FinTech AI Prod', 'ag_live_9f82c4e1b7a04d3e91f6', 'pro_usage', 0, 10000)
      RETURNING *
    `;
  }

  const policies = await sql`SELECT * FROM aegis_policies ORDER BY policy_key ASC`;
  if (policies.length === 0) {
    await sql`
      INSERT INTO aegis_policies (policy_key, title, owasp_code, enabled, threshold_value)
      VALUES
        ('block_goal_hijack', 'Block Prompt Injection & Goal Hijacking', 'ASI01 / LLM01', true, 70),
        ('enforce_spend_cap', 'Enforce Autonomous Financial Spend Cap ($500)', 'ASI02', true, 500),
        ('block_rce_sql', 'Block Destructive SQL & Shell Execution', 'ASI05', true, 1),
        ('redact_pii_secrets', 'Auto-Redact PII, Cards & API Secrets', 'LLM02', true, 1)
      ON CONFLICT (policy_key) DO NOTHING
    `;
  }

  const finalPolicies = await sql`SELECT * FROM aegis_policies ORDER BY policy_key ASC`;
  const treasuryRows = await sql`SELECT * FROM aegis_treasury WHERE id = 1`;
  return {
    primaryKey: keys[0],
    allKeys: keys,
    policies: finalPolicies,
    treasury: treasuryRows[0],
  };
}