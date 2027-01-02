import assert from "node:assert/strict";
import audit from "./rls_engine.js";

let passed = 0;

function test(name, callback) {
  callback();
  passed += 1;
  console.log(`[PASS] ${name}`);
}

function ruleIds(result) {
  return new Set(result.findings.map((finding) => finding.ruleId));
}

test("ships three named presets in default-first order", () => {
  assert.deepEqual(audit.PRESET_ORDER, ["vibe", "b2b", "hardened"]);
  assert.equal(audit.PRESETS.vibe.label, "Vibe-Coded SaaS (6 Critical Leaks)");
  assert.equal(audit.PRESETS.b2b.label, "Multi-Tenant B2B (Broken Org Isolation)");
  assert.equal(audit.PRESETS.hardened.label, "Hardened Production Schema (0 Issues)");
});

test("Vibe-Coded SaaS preset reports exactly 6 critical leaks", () => {
  const result = audit.analyze(audit.PRESETS.vibe.code);
  assert.equal(result.counts.CRITICAL, 6);
  assert.equal(result.counts.HIGH, 2);
  assert.equal(result.counts.MEDIUM, 1);
  assert.equal(result.counts.total, 9);
  assert.equal(result.score, 28);
  assert.equal(result.grade, "Critical exposure");
  assert.deepEqual(
    [...ruleIds(result)].sort(),
    ["RLS001", "RLS002", "RLS003", "RLS004", "RLS005", "RLS006"]
  );
});

test("Multi-Tenant B2B preset exposes broken org isolation", () => {
  const result = audit.analyze(audit.PRESETS.b2b.code);
  assert.equal(result.counts.CRITICAL, 2);
  assert.equal(result.counts.HIGH, 2);
  assert.equal(result.counts.MEDIUM, 1);
  assert.equal(result.counts.total, 5);
  assert.equal(result.score, 68);
  assert.deepEqual(
    [...ruleIds(result)].sort(),
    ["RLS001", "RLS002", "RLS004", "RLS005", "RLS006"]
  );
});

test("Hardened Production Schema has zero false positives", () => {
  const result = audit.analyze(audit.PRESETS.hardened.code);
  assert.equal(result.counts.total, 0);
  assert.equal(result.score, 100);
  assert.equal(result.grade, "Hardened");
  assert.match(result.fixSql, /No static issues found/);
});

test("RLS001 flags a table without ENABLE ROW LEVEL SECURITY", () => {
  const bad = audit.analyze("CREATE TABLE public.leaks (id uuid primary key);");
  assert.equal(bad.findings.length, 1);
  assert.equal(bad.findings[0].ruleId, "RLS001");
  assert.equal(bad.findings[0].severity, "CRITICAL");
  assert.equal(bad.findings[0].line, 1);
  const good = audit.analyze(
    "CREATE TABLE public.safe (id uuid primary key);\nALTER TABLE public.safe ENABLE ROW LEVEL SECURITY;"
  );
  assert.equal(good.findings.length, 0);
});

test("RLS002 catches all three broad policy forms", () => {
  const source = [
    'ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;',
    'CREATE POLICY "a" ON public.items FOR SELECT USING (true);',
    'CREATE POLICY "b" ON public.items FOR INSERT WITH CHECK (true);',
    "CREATE POLICY \"c\" ON public.items FOR UPDATE USING (auth.role() = 'authenticated');",
  ].join("\n");
  const result = audit.analyze(source);
  const rls002 = result.findings.filter((finding) => finding.ruleId === "RLS002");
  assert.equal(rls002.length, 3);
  assert.deepEqual(rls002.map((finding) => finding.line), [2, 3, 4]);
});

test("RLS002 does not flag scoped or deny-by-default policies", () => {
  const source = [
    "ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;",
    'CREATE POLICY "owner" ON public.items USING (auth.uid() = owner_id);',
    "CREATE POLICY \"deny_anon\" ON public.items USING (auth.role() = 'anon' AND false);",
  ].join("\n");
  const result = audit.analyze(source);
  assert.equal(result.findings.length, 0);
});

test("RLS003 catches public env exposure and a service_role JWT", () => {
  const envResult = audit.analyze("VITE_SUPABASE_SERVICE_ROLE_KEY=client-demo-value");
  assert.equal(envResult.findings[0].ruleId, "RLS003");
  const jwt =
    "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIiwiaXNzIjoiZGVtbyJ9.demo-signature-not-real";
  const jwtResult = audit.analyze(`const leaked = "${jwt}";`);
  assert.equal(jwtResult.findings[0].ruleId, "RLS003");
  const payload = audit.decodeJwtPayload(jwt.split(".")[1]);
  assert.equal(payload.role, "service_role");
});

test("RLS003 ignores server-side env lookup and placeholder values", () => {
  const source = [
    "const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;",
    "SUPABASE_SERVICE_ROLE_KEY=replace-with-your-own-secret",
  ].join("\n");
  const result = audit.analyze(source);
  assert.equal(result.findings.filter((finding) => finding.ruleId === "RLS003").length, 0);
});

test("RLS004 catches admin checks based on user-editable metadata", () => {
  const raw = audit.analyze(
    "CREATE POLICY p ON public.users USING ((raw_user_meta_data ->> 'role') = 'admin');"
  );
  assert.equal(raw.findings[0].ruleId, "RLS004");
  assert.equal(raw.findings[0].severity, "HIGH");
  const jwt = audit.analyze(
    "CREATE POLICY p ON public.users USING ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');"
  );
  assert.equal(jwt.findings[0].ruleId, "RLS004");
});

test("RLS005 catches SECURITY DEFINER without pinned search_path", () => {
  const bad = audit.analyze([
    "CREATE FUNCTION public.admin_export()",
    "RETURNS void LANGUAGE sql SECURITY DEFINER",
    "AS $$ SELECT 1; $$;",
  ].join("\n"));
  assert.equal(bad.findings[0].ruleId, "RLS005");
  assert.equal(bad.findings[0].signature, "public.admin_export()");
  assert.match(bad.fixSql, /ALTER FUNCTION public\.admin_export\(\) SET search_path/);
  const good = audit.analyze([
    "CREATE FUNCTION public.admin_export()",
    "RETURNS void LANGUAGE sql SECURITY DEFINER",
    "SET search_path = public, pg_temp",
    "AS $$ SELECT 1; $$;",
  ].join("\n"));
  assert.equal(good.findings.length, 0);
});

test("RLS006 catches storage policies without auth.uid or owner isolation", () => {
  const bad = audit.analyze(
    "CREATE POLICY docs ON storage.objects FOR SELECT USING (bucket_id = 'docs');"
  );
  assert.equal(bad.findings[0].ruleId, "RLS006");
  assert.equal(bad.findings[0].severity, "MEDIUM");
  const good = audit.analyze([
    "CREATE POLICY docs ON storage.objects FOR SELECT",
    "USING (bucket_id = 'docs' AND (storage.foldername(name))[1] = auth.uid()::text);",
  ].join("\n"));
  assert.equal(good.findings.length, 0);
});

test("SQL comments are ignored to prevent false positives", () => {
  const source = [
    "-- CREATE TABLE public.commented_out (id uuid);",
    "/* CREATE POLICY p ON public.items USING (true);",
    "   auth.jwt() -> 'user_metadata' ->> 'role' = 'admin'; */",
    "CREATE TABLE public.safe (id uuid primary key);",
    "ALTER TABLE public.safe ENABLE ROW LEVEL SECURITY;",
  ].join("\n");
  const result = audit.analyze(source);
  assert.equal(result.findings.length, 0);
});

test("findings include line, snippet, message, and fix guidance", () => {
  const result = audit.analyze(audit.PRESETS.vibe.code);
  for (const finding of result.findings) {
    assert.ok(finding.line >= 1);
    assert.ok(finding.snippet.length > 0);
    assert.ok(finding.message.length > 10);
    assert.ok(finding.fix.length > 10);
    const rule = audit.RULES[finding.ruleId];
    assert.equal(finding.severity, rule.severity);
    assert.equal(finding.title, rule.title);
  }
});

test("minimal fix SQL includes exact RLS and search_path statements", () => {
  const result = audit.analyze(audit.PRESETS.vibe.code);
  assert.match(result.fixSql, /ALTER TABLE public\.profiles ENABLE ROW LEVEL SECURITY;/);
  assert.match(result.fixSql, /ALTER TABLE public\.invoices ENABLE ROW LEVEL SECURITY;/);
  assert.match(
    result.fixSql,
    /ALTER FUNCTION public\.export_all_invoices\(\) SET search_path = public, pg_temp;/
  );
  assert.match(result.fixSql, /rotate the exposed service_role key/i);
});

test("Markdown export is complete and readable", () => {
  const analysis = audit.analyze(audit.PRESETS.vibe.code, {
    sourceName: "Vibe demo source",
  });
  const report = audit.toMarkdownReport(analysis, {
    generatedAt: "2027-01-02T00:00:00.000Z",
  });
  assert.match(report, /# Vidchemy RLS Audit Report/);
  assert.match(report, /\*\*Risk score:\*\* \*\*28\/100\*\*/);
  assert.match(report, /\[CRITICAL\] RLS003/);
  assert.match(report, /## Minimal Fix SQL Draft/);
  assert.doesNotMatch(report, /undefined/);
});

test("persisted-risk scoring is bounded from 0 to 100", () => {
  const massiveLeak = Array.from({ length: 20 }, () => "CREATE TABLE public.bad (id text);").join("\n");
  const result = audit.analyze(massiveLeak);
  assert.equal(result.score, 0);
  assert.equal(result.grade, "Critical exposure");
});

console.log(`\nRLS ENGINE TEST PASSED (${passed}/${passed})`);
