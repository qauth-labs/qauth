-- #697 (ADR-020 fork E): a realm's user profile schema names fields whose
-- values are `user_attributes` rows under the field's name, written
-- unverified, whose `source` says who last edited the value: `self_reported`
-- for the person, `admin_reported` for an admin. The admin API writes them
-- as the admin role's database user, which holds only SELECT on
-- `user_attributes` (the grants map): the function below gives it what a
-- profile value needs and no more.
--
-- user_attributes_set_profile_value: write the value of one field of a
-- person's account of the realm, never a service account's (marked or
-- bound): the value under `p_source`, unverified, with no expiry and no
-- provenance, and the field's row of the other profile source deleted, so
-- one row holds it; a NULL value deletes both. It refuses a source that is
-- not a profile source, a key that is not a field name or that names a
-- claim the server sets itself in any spelling, and a value of more than
-- 255 characters or none. The key rule matters for `email` above all: the
-- address a person registers is a `self_reported` row of that key, which
-- claim resolution reads once it is verified, so no caller reaches it, or
-- any row of another source, through this function. It answers the
-- account's id, or no row when the realm holds no such account.
--
-- SECURITY DEFINER: it writes the table as its owner. Its search_path is
-- pinned, every statement names its schema, and EXECUTE is revoked from
-- PUBLIC; the per-role grants give it to the admin role alone. A new
-- function only: a release before this one never names it, so it is safe
-- during a rolling upgrade. Forward-only.
CREATE FUNCTION "user_attributes_set_profile_value"(
  p_realm_id uuid,
  p_user_id uuid,
  p_attr_key text,
  p_source text,
  p_value text,
  p_at bigint
)
RETURNS TABLE ("account_id" uuid)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF p_source IS NULL OR p_source NOT IN ('self_reported', 'admin_reported') THEN
    RAISE EXCEPTION 'user_attributes_set_profile_value: not a profile source'
      USING ERRCODE = '22023';
  END IF;
  IF p_attr_key IS NULL
     OR p_attr_key !~ '^[a-z][a-zA-Z0-9]{0,63}$'
     OR lower(p_attr_key) IN (
       'iss', 'sub', 'aud', 'exp', 'iat', 'nbf', 'jti', 'sid', 'treeid', 'act',
       'cnf', 'clientid', 'clientname', 'scope', 'tokenuse', 'amr', 'acr',
       'authtime', 'nonce', 'azp', 'athash', 'chash', 'email', 'emailverified'
     ) THEN
    RAISE EXCEPTION 'user_attributes_set_profile_value: not a profile field name'
      USING ERRCODE = '22023';
  END IF;
  IF p_value IS NOT NULL AND (char_length(p_value) < 1 OR char_length(p_value) > 255) THEN
    RAISE EXCEPTION 'user_attributes_set_profile_value: a value has 1 to 255 characters'
      USING ERRCODE = '22023';
  END IF;
  PERFORM 1
     FROM public."users" u
    WHERE u."realm_id" = p_realm_id
      AND u."id" = p_user_id
      AND NOT u."is_service_account"
      AND NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id");
  IF NOT FOUND THEN
    RETURN;
  END IF;
  IF p_value IS NULL THEN
    DELETE FROM public."user_attributes" a
     WHERE a."user_id" = p_user_id
       AND a."attr_key" = p_attr_key
       AND a."source" IN ('self_reported', 'admin_reported');
  ELSE
    INSERT INTO public."user_attributes" AS a
      ("user_id", "source", "attr_key", "attr_value", "verified", "expires_at", "provenance", "created_at", "updated_at")
    VALUES (p_user_id, p_source, p_attr_key, p_value, false, NULL, NULL, p_at, p_at)
    ON CONFLICT ("user_id", "source", "attr_key") DO UPDATE
       SET "attr_value" = EXCLUDED."attr_value",
           "verified" = false,
           "expires_at" = NULL,
           "provenance" = NULL,
           "updated_at" = EXCLUDED."updated_at";
    DELETE FROM public."user_attributes" a
     WHERE a."user_id" = p_user_id
       AND a."attr_key" = p_attr_key
       AND a."source" IN ('self_reported', 'admin_reported')
       AND a."source" <> p_source;
  END IF;
  RETURN QUERY SELECT p_user_id;
END;
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION "user_attributes_set_profile_value"(uuid, uuid, text, text, text, bigint) FROM PUBLIC;
