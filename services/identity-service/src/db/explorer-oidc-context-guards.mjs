/** Only the already established OIDC resolver can read these candidates.
 * This function cannot create a subject, change its binding or issue a session.
 */
export const explorerOidcContextDefinition = `
CREATE OR REPLACE FUNCTION openpc.find_explorer_oidc_contexts(
  issuer_value text, subject_value text, audience_value text, registered_participants uuid[]
) RETURNS TABLE(
  participant_id uuid, principal_id uuid, identity_subject_id uuid,
  credential_id uuid, credential_revision text, membership_created_at timestamptz, conflicting boolean
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, control AS $$
WITH candidates AS (
  SELECT m.participant_id, m.membership_id, b.identity_subject_id, c.credential_id,
    c.row_version, m.created_at,
    count(*) OVER (PARTITION BY m.participant_id, m.membership_id) AS credential_count
  FROM control.identity_oidc_binding b
  JOIN control.participant_membership m ON m.identity_subject_id = b.identity_subject_id
  JOIN control.credential c ON c.participant_id = m.participant_id AND c.principal_id = m.membership_id
    AND c.issuer = b.issuer AND c.subject = b.subject AND c.audience = b.audience
  WHERE b.issuer = issuer_value AND b.subject = subject_value AND b.audience = audience_value
    AND b.state = 'BOUND' AND c.kind = 'OIDC_SUBJECT' AND c.state = 'ACTIVE'
    AND c.credential_epoch > 0 AND c.valid_from <= statement_timestamp()
    AND (c.valid_until IS NULL OR c.valid_until > statement_timestamp())
    AND m.participant_id = any(registered_participants)
)
SELECT DISTINCT ON (c.created_at, c.participant_id, c.membership_id)
  c.participant_id, c.membership_id, c.identity_subject_id, c.credential_id, c.row_version::text,
  c.created_at, c.credential_count <> 1
FROM candidates c
ORDER BY c.created_at DESC, c.participant_id, c.membership_id, c.credential_id
$$;
`;

export const explorerOidcContextGrants = `
ALTER FUNCTION openpc.find_explorer_oidc_contexts(text,text,text,uuid[]) OWNER TO openpc_identity_binding_owner;
REVOKE ALL ON FUNCTION openpc.find_explorer_oidc_contexts(text,text,text,uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openpc.find_explorer_oidc_contexts(text,text,text,uuid[]) TO openpc_identity_binding_resolver;
`;
