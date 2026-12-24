-- #1343 (ADR-017 F1d): an import writes a person's profile values under a
-- third source, `imported`: nobody has edited them here yet. A field still
-- has one row at most, so the function that writes an edited value replaces
-- the imported row as it replaces the other editor's.
--
-- user_attributes_set_profile_value (migration 0113), replaced: its two
-- DELETEs take the field's `imported` row too. Nothing else of it changes. It
-- still writes under `self_reported` and `admin_reported` alone, so no caller
-- of it can pass a value off as an imported one, and it touches no row of any
-- other source. CREATE OR REPLACE keeps its owner and its grants: EXECUTE
-- stays revoked from PUBLIC and given to the admin role. A release before this
-- one calls it as it did, so it is safe during a rolling upgrade. Forward-only.
CREATE OR REPLACE FUNCTION "user_attributes_set_profile_value"(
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
       AND a."source" IN ('self_reported', 'admin_reported', 'imported');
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
       AND a."source" IN ('self_reported', 'admin_reported', 'imported')
       AND a."source" <> p_source;
  END IF;
  RETURN QUERY SELECT p_user_id;
END;
$$;
