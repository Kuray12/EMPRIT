-- Performance dataset for one organization (slug perf-test-org). Run as the database admin.
-- Volumes: 600 assets, 5,000 findings (mixed severity/status/category), 20,000 evidence records,
-- 2,000 validations, 300 finding events per 1,000 findings.
BEGIN;
INSERT INTO tenants (id, name, slug, industry, country, timezone, status)
VALUES ('00000000-0000-4000-8000-00000000beef', 'Perf Test Org', 'perf-test-org', 'Financial Services', 'ID', 'UTC', 'active')
ON CONFLICT (slug) DO NOTHING;

INSERT INTO scope_targets (tenant_id, kind, value, include_subdomains, status, verification_method, verification_token, verified_at)
VALUES ('00000000-0000-4000-8000-00000000beef', 'domain', 'perf-example.co.id', true, 'verified', 'attestation', 'x', now());

INSERT INTO assets (tenant_id, kind, value, attribution, confidence, status, risk_score, criticality)
SELECT '00000000-0000-4000-8000-00000000beef',
       (ARRAY['subdomain','web','service','ip'])[1 + (g % 4)],
       CASE g % 4 WHEN 0 THEN 'h' || g || '.perf-example.co.id' WHEN 1 THEN 'https://h' || g || '.perf-example.co.id'
                  WHEN 2 THEN '203.0.' || (g / 250) || '.' || (g % 250) || ':443/tcp' ELSE '198.51.' || (g / 250) || '.' || (g % 250) END,
       'confirmed', 90, 'active', (g * 7) % 100, (ARRAY['low','medium','high','critical'])[1 + (g % 4)]
FROM generate_series(1, 600) g;

INSERT INTO findings (tenant_id, dedupe_key, rule_id, asset_id, location, title, category, severity, confidence, risk_score, status,
                      source_engine, first_seen, last_seen, due_at, cve_id, vuln_status, priority)
SELECT '00000000-0000-4000-8000-00000000beef', md5('perf' || g),
       (ARRAY['http.missing_hsts','http.missing_csp','net.exposed_database','tls.cert_expired','dns.spf_missing','api.graphql_introspection','cve'])[1 + (g % 7)],
       (SELECT id FROM assets WHERE tenant_id = '00000000-0000-4000-8000-00000000beef' ORDER BY id OFFSET (g % 600) LIMIT 1),
       'https://h' || (g % 600) || '.perf-example.co.id/' || g,
       'Perf finding ' || g,
       (ARRAY['web','web','network','tls','email','api','vulnerability'])[1 + (g % 7)],
       (ARRAY['critical','high','medium','medium','low','low','info'])[1 + (g % 7)],
       (ARRAY['confirmed','firm','tentative'])[1 + (g % 3)], (g * 13) % 100,
       (ARRAY['open','open','in_progress','resolved','reopened','unable_to_verify','accepted_risk','open'])[1 + (g % 8)],
       CASE WHEN g % 7 = 6 THEN 'cve-correlation' ELSE 'emprit-asm' END,
       now() - make_interval(days => g % 120), now() - make_interval(days => g % 10),
       now() + make_interval(days => (g % 60) - 20),
       CASE WHEN g % 7 = 6 THEN 'CVE-2024-' || (1000 + g % 400) END,
       CASE WHEN g % 7 = 6 THEN (ARRAY['potentially_affected','needs_verification','confirmed_vulnerable'])[1 + (g % 3)] END,
       CASE WHEN g % 7 = 6 THEN (g * 11) % 100 END
FROM generate_series(1, 5000) g;

INSERT INTO evidence (tenant_id, finding_id, kind, outcome, data, sha256)
SELECT f.tenant_id, f.id, 'http', CASE WHEN r % 4 = 0 THEN 'pass' ELSE 'fail' END,
       jsonb_build_object('url', f.location, 'status', 200, 'headers', jsonb_build_object('server', 'nginx'), 'n', r), md5(f.id::text || r)
FROM findings f, generate_series(1, 4) r
WHERE f.tenant_id = '00000000-0000-4000-8000-00000000beef';

INSERT INTO finding_events (tenant_id, finding_id, kind, from_status, to_status, note)
SELECT tenant_id, id, 'detected', NULL, 'open', 'perf' FROM findings WHERE tenant_id = '00000000-0000-4000-8000-00000000beef';

INSERT INTO validations (tenant_id, finding_id, trigger, validator, status, previous_status, resulting_status, detail, created_at, finished_at)
SELECT tenant_id, id, 'manual', 'http.header.hsts', (ARRAY['fixed','present','inconclusive'])[1 + (number % 3)]::varchar, 'open', status,
       'perf', now() - interval '1 day', now() - interval '1 day'
FROM findings WHERE tenant_id = '00000000-0000-4000-8000-00000000beef' AND number % 5 < 2;
COMMIT;
