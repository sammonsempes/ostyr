-- Run by restore.sh as ostyr_service on a restored database, before the platform starts: raises the order numbers and removes the open links, all or nothing.
BEGIN;
SET LOCAL statement_timeout = '300s';
DROP TABLE IF EXISTS public.ostyr_restore_repair;
CREATE TEMPORARY TABLE restored_agents (tenant text NOT NULL, agent_id text NOT NULL) ON COMMIT DROP;
COPY pg_temp.restored_agents (tenant, agent_id) FROM STDIN;
\.
UPDATE public.agent_command_sequences SET last = last + :margin, confirmed = confirmed + :margin;
\echo order numbers raised by :margin: :ROW_COUNT
SELECT to_regclass('public.agent_enrolment_codes') IS NOT NULL AS has_agent_codes \gset
\if :has_agent_codes
INSERT INTO pg_temp.restored_agents SELECT tenant, agent_id FROM public.agent_enrolment_codes WHERE spent_at IS NOT NULL;
DELETE FROM public.agent_enrolment_codes WHERE spent_at IS NULL;
\echo open agent links removed: :ROW_COUNT
\endif
INSERT INTO public.agent_command_sequences (tenant, agent_id, class, last, confirmed)
    SELECT DISTINCT a.tenant, a.agent_id, c.class, :margin, :margin FROM pg_temp.restored_agents a CROSS JOIN (VALUES ('routine'), ('sensitive')) c (class)
    ON CONFLICT DO NOTHING;
\echo order numbers added for agents without one: :ROW_COUNT
DELETE FROM public.passkey_enrolment_codes;
\echo passkey links removed: :ROW_COUNT
CREATE TABLE public.ostyr_restore_repair (id text PRIMARY KEY);
INSERT INTO public.ostyr_restore_repair VALUES (:'id');
COMMIT;
