BEGIN;
SET LOCAL search_path TO pg_catalog, public;
CREATE TABLE IF NOT EXISTS public.feat179_source_retirements (
  scope uuid PRIMARY KEY, run uuid NOT NULL UNIQUE, manifest text NOT NULL CHECK(length(manifest)=64),
  expected_balance bigint NOT NULL, expected_revision bigint NOT NULL, recorded_at timestamptz NOT NULL DEFAULT now()
);
LOCK TABLE public.demo_credit_accounts,public.demo_credit_postings,public.demo_credit_turns,public.demo_credit_operations,
 public.demo_credit_receipts,public.demo_credit_lines,public.demo_credit_command_links,public.demo_credit_child_allocations IN SHARE ROW EXCLUSIVE MODE;
SELECT 1 / (EXISTS(SELECT 1 FROM public.demo_credit_accounts
 WHERE scope=:'scope'::uuid AND balance=:'balance'::bigint AND revision=:'revision'::bigint
 AND owner_id='12500000-0000-4000-8000-000000000001' AND tenant_id='12500000-0000-4000-8000-100000000001'))::int;
INSERT INTO public.feat179_source_retirements(scope,run,manifest,expected_balance,expected_revision)
 VALUES(:'scope'::uuid,:'run'::uuid,:'manifest',:'balance'::bigint,:'revision'::bigint) ON CONFLICT DO NOTHING;
SELECT 1 / (EXISTS(SELECT 1 FROM public.feat179_source_retirements WHERE scope=:'scope'::uuid AND run=:'run'::uuid AND manifest=:'manifest'))::int;
CREATE OR REPLACE FUNCTION public.feat179_require_active_demo_scope() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (TG_OP <> 'INSERT' AND EXISTS(SELECT 1 FROM public.feat179_source_retirements WHERE scope=OLD.scope))
 OR (TG_OP <> 'DELETE' AND EXISTS(SELECT 1 FROM public.feat179_source_retirements WHERE scope=NEW.scope)) THEN
   RAISE EXCEPTION 'original daily scope retired' USING ERRCODE='55000';
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;
DO $$
DECLARE rel text;
BEGIN
 FOREACH rel IN ARRAY ARRAY['demo_credit_accounts','demo_credit_postings','demo_credit_turns','demo_credit_operations',
   'demo_credit_receipts','demo_credit_lines','demo_credit_command_links','demo_credit_child_allocations'] LOOP
   IF NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=to_regclass('public.'||rel) AND tgname='feat179_retired_scope') THEN
     EXECUTE format('CREATE TRIGGER feat179_retired_scope BEFORE INSERT OR UPDATE OR DELETE ON public.%I FOR EACH ROW EXECUTE FUNCTION public.feat179_require_active_demo_scope()',rel);
   END IF;
 END LOOP;
END $$;
COMMIT;
