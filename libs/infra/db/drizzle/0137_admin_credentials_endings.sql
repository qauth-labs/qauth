-- What a change of an admin's credentials (`admins.credentials.update`) ends
-- beside them. The admin role holds no grant on `admin_enrolments` and no write
-- on `user_recovery_codes`.
--
-- admin_enrolments_withdraw: delete the account's enrolment nobody used, so its
-- link opens nothing. A used one stays.
-- admin_recovery_codes_delete: delete the account's recovery codes.
--
-- Each answers how many rows it deleted, and deletes only for a person's
-- account of the realm that holds an admin grant not revoked, as
-- admin_credentials_remove (migration 0096) does; users_delete_recovery_codes
-- (migration 0100) keeps refusing such an account.
--
-- SECURITY DEFINER with a pinned search_path, every name with its schema,
-- EXECUTE revoked from PUBLIC. It only creates functions: a release before this
-- one never names them. Forward-only.
CREATE FUNCTION "admin_enrolments_withdraw"(p_realm_id uuid, p_user_id uuid)
RETURNS integer
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  WITH deleted AS (
    DELETE FROM public."admin_enrolments" e
     WHERE e."realm_id" = p_realm_id
       AND e."user_id" = p_user_id
       AND e."used_at" IS NULL
       AND EXISTS (
         SELECT 1 FROM public."users" u
          WHERE u."id" = p_user_id
            AND u."realm_id" = p_realm_id
            AND NOT u."is_service_account"
            AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")
            AND EXISTS (
              SELECT 1 FROM public."admin_grants" g
               WHERE g."user_id" = u."id" AND g."revoked_at" IS NULL
            )
       )
    RETURNING 1
  )
  SELECT count(*)::integer FROM deleted
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "admin_enrolments_withdraw"(uuid, uuid) FROM PUBLIC;--> statement-breakpoint
CREATE FUNCTION "admin_recovery_codes_delete"(p_realm_id uuid, p_user_id uuid)
RETURNS integer
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  WITH deleted AS (
    DELETE FROM public."user_recovery_codes" r
     WHERE r."realm_id" = p_realm_id
       AND r."user_id" = p_user_id
       AND EXISTS (
         SELECT 1 FROM public."users" u
          WHERE u."id" = p_user_id
            AND u."realm_id" = p_realm_id
            AND NOT u."is_service_account"
            AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")
            AND EXISTS (
              SELECT 1 FROM public."admin_grants" g
               WHERE g."user_id" = u."id" AND g."revoked_at" IS NULL
            )
       )
    RETURNING 1
  )
  SELECT count(*)::integer FROM deleted
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "admin_recovery_codes_delete"(uuid, uuid) FROM PUBLIC;
