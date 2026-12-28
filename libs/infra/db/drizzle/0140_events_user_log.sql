-- The account security log reads its page by type.
--
-- idx_events_user_log: an account's user events of one type in a realm, by
-- (time, id).
--
-- events_security_log_page, as 0118 made it, with another plan: for each type
-- `p_matches` names, the newest matching events of that type, at most the
-- page's limit, then the newest of those. 0118 read every event of the
-- account and sorted them, so an account with many events of a type the log
-- does not list, such as `userinfo.served`, made each page slow. What a page
-- answers is unchanged: an event of a type named twice is read once, and
-- matches when any element of its type does.
--
-- The function keeps its signature, owner and grants, and the release before
-- this one calls it unchanged, so a rolling upgrade is safe. SECURITY DEFINER
-- with a pinned search_path, the table named with its schema; without JIT,
-- whose compilation would take longer than the read, and planned for the
-- account at each call, never with a plan the connection kept. Building the
-- index reads events once and locks it against writes until the migration run
-- commits: a request that records an event waits for it. Forward-only.
CREATE INDEX "idx_events_user_log" ON "events" USING btree ("realm_id","subject_id","type","time","id") WHERE "events"."category" = 'user' and "events"."subject_type" = 'user';--> statement-breakpoint
CREATE OR REPLACE FUNCTION "events_security_log_page"(
  p_realm_id uuid,
  p_user_id text,
  p_matches jsonb,
  p_from_time bigint,
  p_before_time bigint,
  p_before_id uuid,
  p_limit integer
)
RETURNS SETOF public."events"
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET jit = off
SET plan_cache_mode = force_custom_plan
AS $$
  SELECT e.*
    FROM (
      SELECT DISTINCT m."match" ->> 'type' AS "type"
        FROM jsonb_array_elements(
               CASE WHEN jsonb_typeof(p_matches) = 'array' THEN p_matches ELSE '[]'::jsonb END
             ) AS m("match")
    ) t
   CROSS JOIN LATERAL (
      SELECT w.*
        FROM public."events" w
       WHERE w."realm_id" = p_realm_id
         AND w."subject_id" = p_user_id
         AND w."subject_type" = 'user'
         AND w."category" = 'user'
         AND w."type" = t."type"
         AND w."time" >= p_from_time
         AND w."time" <= coalesce(p_before_time, 9223372036854775807)
         AND (
           p_before_time IS NULL
           OR (w."time", w."id") < (p_before_time, p_before_id)
         )
         AND EXISTS (
           SELECT 1
             FROM jsonb_array_elements(p_matches) AS m("match")
            WHERE m."match" ->> 'type' = w."type"
              AND (
                (m."match" -> 'data') IS NULL
                OR w."data" @> (m."match" -> 'data')
              )
         )
       ORDER BY w."time" DESC, w."id" DESC
       LIMIT least(greatest(coalesce(p_limit, 0), 0), 1000)
   ) e
   ORDER BY e."time" DESC, e."id" DESC
   LIMIT least(greatest(coalesce(p_limit, 0), 0), 1000)
$$;
