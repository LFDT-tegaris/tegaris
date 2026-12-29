RESET ROLE;
DO $role$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'openpc_explorer_identity') THEN
    CREATE ROLE openpc_explorer_identity NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
END
$role$;
CREATE TABLE "control"."explorer_authorization" (
	"sid" uuid PRIMARY KEY NOT NULL,
	"refresh_digest" "bytea" NOT NULL,
	"client_id" text NOT NULL,
	"scope_id" text NOT NULL,
	"registration_id" text NOT NULL,
	"identity_subject_id" uuid,
	"participant_id" uuid,
	"principal_id" uuid,
	"privacy_domain_id" uuid,
	"target_id" uuid,
	"explorer_binding" "bytea",
	"login_ref" uuid NOT NULL,
	"chain_id" numeric(20, 0) NOT NULL,
	"genesis_hash" "bytea" NOT NULL,
	"created_at" timestamp with time zone NOT NULL,
	"last_activity_at" timestamp with time zone NOT NULL,
	"idle_expires_at" timestamp with time zone NOT NULL,
	"absolute_expires_at" timestamp with time zone NOT NULL,
	"ended_at" timestamp with time zone,
	CONSTRAINT "explorer_authorization_refresh_digest_unique" UNIQUE("refresh_digest"),
	CONSTRAINT "explorer_auth_viewer_context_ck" CHECK (
    num_nonnulls("control"."explorer_authorization"."identity_subject_id", "control"."explorer_authorization"."participant_id", "control"."explorer_authorization"."principal_id",
      "control"."explorer_authorization"."privacy_domain_id", "control"."explorer_authorization"."target_id", "control"."explorer_authorization"."explorer_binding") = 6
    and octet_length("control"."explorer_authorization"."explorer_binding") = 32),
	CONSTRAINT "explorer_auth_digests_ck" CHECK (octet_length("control"."explorer_authorization"."refresh_digest") = 32
    and octet_length("control"."explorer_authorization"."genesis_hash") = 32),
	CONSTRAINT "explorer_auth_chain_ck" CHECK ("control"."explorer_authorization"."chain_id" > 0 and "control"."explorer_authorization"."chain_id" <= 18446744073709551615),
	CONSTRAINT "explorer_auth_expiry_ck" CHECK ("control"."explorer_authorization"."created_at" <= "control"."explorer_authorization"."last_activity_at"
    and "control"."explorer_authorization"."last_activity_at" < "control"."explorer_authorization"."idle_expires_at" and "control"."explorer_authorization"."idle_expires_at" <= "control"."explorer_authorization"."absolute_expires_at")
);--> statement-breakpoint
ALTER TABLE "control"."explorer_authorization" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "control"."explorer_login_flow" (
	"flow_id" "bytea" PRIMARY KEY NOT NULL,
	"custody_digest" "bytea" NOT NULL,
	"csrf_digest" "bytea" NOT NULL,
	"client_id" text NOT NULL,
	"scope_id" text NOT NULL,
	"registration_id" text NOT NULL,
	"redirect_uri" text NOT NULL,
	"state_sealed" "bytea" NOT NULL,
	"pkce_s256" text NOT NULL,
	"created_at" timestamp with time zone NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"login_ref" uuid,
	"identity_subject_id" uuid,
	"participant_id" uuid,
	"principal_id" uuid,
	"privacy_domain_id" uuid,
	"target_id" uuid,
	"explorer_binding" "bytea",
	"code_digest" "bytea",
	"code_expires_at" timestamp with time zone,
	"consumed_at" timestamp with time zone,
	"ended_at" timestamp with time zone,
	CONSTRAINT "explorer_login_flow_code_digest_unique" UNIQUE("code_digest"),
	CONSTRAINT "explorer_flow_digests_ck" CHECK (octet_length("control"."explorer_login_flow"."flow_id") = 32
    and octet_length("control"."explorer_login_flow"."custody_digest") = 32 and octet_length("control"."explorer_login_flow"."csrf_digest") = 32),
	CONSTRAINT "explorer_flow_viewer_context_ck" CHECK (
    num_nonnulls("control"."explorer_login_flow"."login_ref", "control"."explorer_login_flow"."identity_subject_id", "control"."explorer_login_flow"."participant_id", "control"."explorer_login_flow"."principal_id",
      "control"."explorer_login_flow"."privacy_domain_id", "control"."explorer_login_flow"."target_id", "control"."explorer_login_flow"."explorer_binding") in (0, 7)
    and ("control"."explorer_login_flow"."explorer_binding" is null or octet_length("control"."explorer_login_flow"."explorer_binding") = 32)),
	CONSTRAINT "explorer_flow_expiry_ck" CHECK ("control"."explorer_login_flow"."expires_at" > "control"."explorer_login_flow"."created_at"),
	CONSTRAINT "explorer_flow_code_ck" CHECK (
    (("control"."explorer_login_flow"."code_digest" is null) = ("control"."explorer_login_flow"."code_expires_at" is null))
    and ("control"."explorer_login_flow"."code_digest" is null or ("control"."explorer_login_flow"."login_ref" is not null and octet_length("control"."explorer_login_flow"."code_digest") = 32
      and "control"."explorer_login_flow"."code_expires_at" <= "control"."explorer_login_flow"."expires_at"))
    and ("control"."explorer_login_flow"."consumed_at" is null or "control"."explorer_login_flow"."code_digest" is not null))
);--> statement-breakpoint
ALTER TABLE "control"."explorer_login_flow" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "control"."explorer_verified_login" (
	"login_ref" uuid PRIMARY KEY NOT NULL,
	"identity_subject_id" uuid NOT NULL,
	"participant_id" uuid NOT NULL,
	"principal_id" uuid NOT NULL,
	"credential_id" uuid NOT NULL,
	"credential_revision" numeric(20, 0) NOT NULL,
	"verified_at" timestamp with time zone NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"ended_at" timestamp with time zone,
	CONSTRAINT "explorer_login_credential_revision_ck" CHECK ("control"."explorer_verified_login"."credential_revision" > 0),
	CONSTRAINT "explorer_login_expiry_ck" CHECK ("control"."explorer_verified_login"."expires_at" > "control"."explorer_verified_login"."verified_at")
);--> statement-breakpoint
ALTER TABLE "control"."explorer_verified_login" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "control"."explorer_wallet_challenge" (
	"challenge_id" uuid PRIMARY KEY NOT NULL,
	"flow_digest" "bytea" NOT NULL,
	"participant_id" uuid NOT NULL,
	"privacy_domain_id" uuid NOT NULL,
	"principal_id" uuid NOT NULL,
	"identity_subject_id" uuid NOT NULL,
	"chain_id" numeric(20, 0) NOT NULL,
	"wallet_address" text NOT NULL,
	"wallet_binding_id" uuid NOT NULL,
	"binding_epoch" numeric(20, 0) NOT NULL,
	"explorer_binding" "bytea" NOT NULL,
	"invitation_id" uuid,
	"nonce_digest" "bytea" NOT NULL,
	"message_digest" "bytea" NOT NULL,
	"message_sealed" "bytea",
	"issued_at" timestamp with time zone NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"consumed_at" timestamp with time zone,
	CONSTRAINT "explorer_wallet_challenge_wallet_ck" CHECK ("control"."explorer_wallet_challenge"."chain_id" > 0 and "control"."explorer_wallet_challenge"."binding_epoch" > 0
      and "control"."explorer_wallet_challenge"."wallet_address" ~ '^0x[0-9a-f]{40}$'),
	CONSTRAINT "explorer_wallet_challenge_shape_ck" CHECK (octet_length("control"."explorer_wallet_challenge"."flow_digest") = 32
    and octet_length("control"."explorer_wallet_challenge"."explorer_binding") = 32 and octet_length("control"."explorer_wallet_challenge"."nonce_digest") = 32
    and octet_length("control"."explorer_wallet_challenge"."message_digest") = 32 and "control"."explorer_wallet_challenge"."expires_at" > "control"."explorer_wallet_challenge"."issued_at"
    and (("control"."explorer_wallet_challenge"."consumed_at" is null) = ("control"."explorer_wallet_challenge"."message_sealed" is not null)))
);--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_challenge" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "control"."explorer_wallet_invitation" (
	"invitation_id" uuid PRIMARY KEY NOT NULL,
	"token_digest" "bytea" NOT NULL,
	"participant_id" uuid NOT NULL,
	"privacy_domain_id" uuid NOT NULL,
	"principal_id" uuid NOT NULL,
	"identity_subject_id" uuid NOT NULL,
	"chain_id" numeric(20, 0) NOT NULL,
	"wallet_address" text NOT NULL,
	"wallet_binding_id" uuid NOT NULL,
	"binding_epoch" numeric(20, 0) NOT NULL,
	"explorer_binding" "bytea" NOT NULL,
	"issued_by" uuid NOT NULL,
	"issued_at" timestamp with time zone NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"cancelled_at" timestamp with time zone,
	"consumed_at" timestamp with time zone,
	CONSTRAINT "explorer_wallet_invitation_token_digest_unique" UNIQUE("token_digest"),
	CONSTRAINT "explorer_wallet_invite_wallet_ck" CHECK ("control"."explorer_wallet_invitation"."chain_id" > 0 and "control"."explorer_wallet_invitation"."binding_epoch" > 0
      and "control"."explorer_wallet_invitation"."wallet_address" ~ '^0x[0-9a-f]{40}$'),
	CONSTRAINT "explorer_wallet_invite_shape_ck" CHECK (octet_length("control"."explorer_wallet_invitation"."token_digest") = 32
    and octet_length("control"."explorer_wallet_invitation"."explorer_binding") = 32 and "control"."explorer_wallet_invitation"."expires_at" > "control"."explorer_wallet_invitation"."issued_at"
    and num_nonnulls("control"."explorer_wallet_invitation"."cancelled_at", "control"."explorer_wallet_invitation"."consumed_at") <= 1)
);--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_invitation" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "control"."explorer_wallet_request" (
	"request_id" uuid PRIMARY KEY NOT NULL,
	"participant_id" uuid NOT NULL,
	"privacy_domain_id" uuid NOT NULL,
	"principal_id" uuid NOT NULL,
	"identity_subject_id" uuid NOT NULL,
	"chain_id" numeric(20, 0) NOT NULL,
	"wallet_address" text NOT NULL,
	"explorer_binding" "bytea" NOT NULL,
	"operation_id" uuid,
	"wallet_binding_id" uuid,
	"created_at" timestamp with time zone NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"closed_at" timestamp with time zone,
	CONSTRAINT "explorer_wallet_request_shape_ck" CHECK ("control"."explorer_wallet_request"."chain_id" > 0
    and "control"."explorer_wallet_request"."wallet_address" ~ '^0x[0-9a-f]{40}$' and octet_length("control"."explorer_wallet_request"."explorer_binding") = 32
    and "control"."explorer_wallet_request"."expires_at" > "control"."explorer_wallet_request"."created_at"),
	CONSTRAINT "explorer_wallet_request_resolution_ck" CHECK ("control"."explorer_wallet_request"."wallet_binding_id" is null
    or ("control"."explorer_wallet_request"."operation_id" is not null and "control"."explorer_wallet_request"."closed_at" is not null))
);--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_request" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "control"."explorer_wallet_verification" (
	"participant_id" uuid NOT NULL,
	"privacy_domain_id" uuid NOT NULL,
	"principal_id" uuid NOT NULL,
	"identity_subject_id" uuid NOT NULL,
	"chain_id" numeric(20, 0) NOT NULL,
	"wallet_address" text NOT NULL,
	"wallet_binding_id" uuid NOT NULL,
	"binding_epoch" numeric(20, 0) NOT NULL,
	"challenge_id" uuid NOT NULL,
	"verified_at" timestamp with time zone NOT NULL,
	"invalidated_at" timestamp with time zone,
	CONSTRAINT "explorer_wallet_verification_pk" PRIMARY KEY("wallet_binding_id","binding_epoch"),
	CONSTRAINT "explorer_wallet_verification_challenge_id_unique" UNIQUE("challenge_id"),
	CONSTRAINT "explorer_wallet_verification_wallet_ck" CHECK ("control"."explorer_wallet_verification"."chain_id" > 0 and "control"."explorer_wallet_verification"."binding_epoch" > 0
      and "control"."explorer_wallet_verification"."wallet_address" ~ '^0x[0-9a-f]{40}$')
);--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_verification" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
ALTER TABLE "control"."explorer_authorization" ADD CONSTRAINT "explorer_auth_login_fk" FOREIGN KEY ("login_ref") REFERENCES "control"."explorer_verified_login"("login_ref") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_authorization" ADD CONSTRAINT "explorer_auth_principal_scope_fk" FOREIGN KEY ("participant_id","principal_id") REFERENCES "control"."principal"("participant_id","principal_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_authorization" ADD CONSTRAINT "explorer_auth_privacy_scope_fk" FOREIGN KEY ("participant_id","privacy_domain_id") REFERENCES "control"."privacy_domain"("participant_id","privacy_domain_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_login_flow" ADD CONSTRAINT "explorer_flow_login_fk" FOREIGN KEY ("login_ref") REFERENCES "control"."explorer_verified_login"("login_ref") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_login_flow" ADD CONSTRAINT "explorer_flow_principal_scope_fk" FOREIGN KEY ("participant_id","principal_id") REFERENCES "control"."principal"("participant_id","principal_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_login_flow" ADD CONSTRAINT "explorer_flow_privacy_scope_fk" FOREIGN KEY ("participant_id","privacy_domain_id") REFERENCES "control"."privacy_domain"("participant_id","privacy_domain_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_verified_login" ADD CONSTRAINT "explorer_login_subject_fk" FOREIGN KEY ("identity_subject_id") REFERENCES "control"."identity_subject"("identity_subject_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_verified_login" ADD CONSTRAINT "explorer_login_membership_fk" FOREIGN KEY ("principal_id") REFERENCES "control"."participant_membership"("membership_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_verified_login" ADD CONSTRAINT "explorer_login_credential_scope_fk" FOREIGN KEY ("participant_id","principal_id","credential_id") REFERENCES "control"."credential"("participant_id","principal_id","credential_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_challenge" ADD CONSTRAINT "explorer_wallet_challenge_principal_scope_fk" FOREIGN KEY ("participant_id","principal_id") REFERENCES "control"."principal"("participant_id","principal_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_challenge" ADD CONSTRAINT "explorer_wallet_challenge_privacy_scope_fk" FOREIGN KEY ("participant_id","privacy_domain_id") REFERENCES "control"."privacy_domain"("participant_id","privacy_domain_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_challenge" ADD CONSTRAINT "explorer_wallet_challenge_human_fk" FOREIGN KEY ("identity_subject_id") REFERENCES "control"."identity_subject"("identity_subject_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_challenge" ADD CONSTRAINT "explorer_wallet_challenge_binding_fk" FOREIGN KEY ("wallet_binding_id") REFERENCES "control"."wallet_binding"("wallet_binding_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_challenge" ADD CONSTRAINT "explorer_wallet_challenge_invite_fk" FOREIGN KEY ("invitation_id") REFERENCES "control"."explorer_wallet_invitation"("invitation_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_invitation" ADD CONSTRAINT "explorer_wallet_invite_principal_scope_fk" FOREIGN KEY ("participant_id","principal_id") REFERENCES "control"."principal"("participant_id","principal_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_invitation" ADD CONSTRAINT "explorer_wallet_invite_privacy_scope_fk" FOREIGN KEY ("participant_id","privacy_domain_id") REFERENCES "control"."privacy_domain"("participant_id","privacy_domain_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_invitation" ADD CONSTRAINT "explorer_wallet_invite_human_fk" FOREIGN KEY ("identity_subject_id") REFERENCES "control"."identity_subject"("identity_subject_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_invitation" ADD CONSTRAINT "explorer_wallet_invite_binding_fk" FOREIGN KEY ("wallet_binding_id") REFERENCES "control"."wallet_binding"("wallet_binding_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_invitation" ADD CONSTRAINT "explorer_wallet_invite_admin_fk" FOREIGN KEY ("participant_id","issued_by") REFERENCES "control"."principal"("participant_id","principal_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_request" ADD CONSTRAINT "explorer_wallet_request_principal_scope_fk" FOREIGN KEY ("participant_id","principal_id") REFERENCES "control"."principal"("participant_id","principal_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_request" ADD CONSTRAINT "explorer_wallet_request_privacy_scope_fk" FOREIGN KEY ("participant_id","privacy_domain_id") REFERENCES "control"."privacy_domain"("participant_id","privacy_domain_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_request" ADD CONSTRAINT "explorer_wallet_request_human_fk" FOREIGN KEY ("identity_subject_id") REFERENCES "control"."identity_subject"("identity_subject_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_request" ADD CONSTRAINT "explorer_wallet_request_binding_fk" FOREIGN KEY ("wallet_binding_id") REFERENCES "control"."wallet_binding"("wallet_binding_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_verification" ADD CONSTRAINT "explorer_wallet_verification_principal_scope_fk" FOREIGN KEY ("participant_id","principal_id") REFERENCES "control"."principal"("participant_id","principal_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_verification" ADD CONSTRAINT "explorer_wallet_verification_privacy_scope_fk" FOREIGN KEY ("participant_id","privacy_domain_id") REFERENCES "control"."privacy_domain"("participant_id","privacy_domain_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_verification" ADD CONSTRAINT "explorer_wallet_verification_human_fk" FOREIGN KEY ("identity_subject_id") REFERENCES "control"."identity_subject"("identity_subject_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "control"."explorer_wallet_verification" ADD CONSTRAINT "explorer_wallet_verification_binding_fk" FOREIGN KEY ("wallet_binding_id") REFERENCES "control"."wallet_binding"("wallet_binding_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "explorer_auth_login_idx" ON "control"."explorer_authorization" USING btree ("login_ref");--> statement-breakpoint
CREATE INDEX "explorer_auth_expiry_idx" ON "control"."explorer_authorization" USING btree ("absolute_expires_at");--> statement-breakpoint
CREATE INDEX "explorer_flow_expiry_idx" ON "control"."explorer_login_flow" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX "explorer_flow_login_idx" ON "control"."explorer_login_flow" USING btree ("login_ref");--> statement-breakpoint
CREATE INDEX "explorer_login_expiry_idx" ON "control"."explorer_verified_login" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX "explorer_wallet_challenge_expiry_idx" ON "control"."explorer_wallet_challenge" USING btree ("expires_at");--> statement-breakpoint
CREATE UNIQUE INDEX "explorer_wallet_invite_current_uq" ON "control"."explorer_wallet_invitation" USING btree ("wallet_binding_id","binding_epoch") WHERE "control"."explorer_wallet_invitation"."cancelled_at" is null and "control"."explorer_wallet_invitation"."consumed_at" is null;--> statement-breakpoint
CREATE INDEX "explorer_wallet_invite_expiry_idx" ON "control"."explorer_wallet_invitation" USING btree ("expires_at");--> statement-breakpoint
CREATE UNIQUE INDEX "explorer_wallet_request_pending_uq" ON "control"."explorer_wallet_request" USING btree ("participant_id","privacy_domain_id","principal_id","chain_id","wallet_address") WHERE "control"."explorer_wallet_request"."closed_at" is null;--> statement-breakpoint
CREATE INDEX "explorer_wallet_request_expiry_idx" ON "control"."explorer_wallet_request" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX "explorer_wallet_verification_viewer_idx" ON "control"."explorer_wallet_verification" USING btree ("participant_id","privacy_domain_id","principal_id","chain_id") WHERE "control"."explorer_wallet_verification"."invalidated_at" is null;--> statement-breakpoint
CREATE POLICY "explorer_identity_owner" ON "control"."explorer_authorization" AS PERMISSIVE FOR ALL TO "openpc_explorer_identity" USING (true) WITH CHECK (true);--> statement-breakpoint
CREATE POLICY "explorer_identity_owner" ON "control"."explorer_login_flow" AS PERMISSIVE FOR ALL TO "openpc_explorer_identity" USING (true) WITH CHECK (true);--> statement-breakpoint
CREATE POLICY "explorer_identity_owner" ON "control"."explorer_verified_login" AS PERMISSIVE FOR ALL TO "openpc_explorer_identity" USING (true) WITH CHECK (true);--> statement-breakpoint
CREATE POLICY "participant_isolation" ON "control"."explorer_wallet_challenge" AS PERMISSIVE FOR ALL TO "openpc_control_platform_runtime", "openpc_control_reader", "openpc_control_runtime", "openpc_control_worker" USING (openpc.matches_participant("control"."explorer_wallet_challenge"."participant_id")) WITH CHECK (openpc.matches_participant("control"."explorer_wallet_challenge"."participant_id"));--> statement-breakpoint
CREATE POLICY "privacy_domain_isolation" ON "control"."explorer_wallet_challenge" AS RESTRICTIVE FOR ALL TO "openpc_control_platform_runtime", "openpc_control_reader", "openpc_control_runtime", "openpc_control_worker" USING (
      openpc.matches_participant("control"."explorer_wallet_challenge"."participant_id")
      and openpc.matches_privacy("control"."explorer_wallet_challenge"."privacy_domain_id")
    ) WITH CHECK (
      openpc.matches_participant("control"."explorer_wallet_challenge"."participant_id")
      and openpc.matches_privacy("control"."explorer_wallet_challenge"."privacy_domain_id")
    );--> statement-breakpoint
CREATE POLICY "participant_isolation" ON "control"."explorer_wallet_invitation" AS PERMISSIVE FOR ALL TO "openpc_control_platform_runtime", "openpc_control_reader", "openpc_control_runtime", "openpc_control_worker" USING (openpc.matches_participant("control"."explorer_wallet_invitation"."participant_id")) WITH CHECK (openpc.matches_participant("control"."explorer_wallet_invitation"."participant_id"));--> statement-breakpoint
CREATE POLICY "privacy_domain_isolation" ON "control"."explorer_wallet_invitation" AS RESTRICTIVE FOR ALL TO "openpc_control_platform_runtime", "openpc_control_reader", "openpc_control_runtime", "openpc_control_worker" USING (
      openpc.matches_participant("control"."explorer_wallet_invitation"."participant_id")
      and openpc.matches_privacy("control"."explorer_wallet_invitation"."privacy_domain_id")
    ) WITH CHECK (
      openpc.matches_participant("control"."explorer_wallet_invitation"."participant_id")
      and openpc.matches_privacy("control"."explorer_wallet_invitation"."privacy_domain_id")
    );--> statement-breakpoint
CREATE POLICY "participant_isolation" ON "control"."explorer_wallet_request" AS PERMISSIVE FOR ALL TO "openpc_control_platform_runtime", "openpc_control_reader", "openpc_control_runtime", "openpc_control_worker" USING (openpc.matches_participant("control"."explorer_wallet_request"."participant_id")) WITH CHECK (openpc.matches_participant("control"."explorer_wallet_request"."participant_id"));--> statement-breakpoint
CREATE POLICY "privacy_domain_isolation" ON "control"."explorer_wallet_request" AS RESTRICTIVE FOR ALL TO "openpc_control_platform_runtime", "openpc_control_reader", "openpc_control_runtime", "openpc_control_worker" USING (
      openpc.matches_participant("control"."explorer_wallet_request"."participant_id")
      and openpc.matches_privacy("control"."explorer_wallet_request"."privacy_domain_id")
    ) WITH CHECK (
      openpc.matches_participant("control"."explorer_wallet_request"."participant_id")
      and openpc.matches_privacy("control"."explorer_wallet_request"."privacy_domain_id")
    );--> statement-breakpoint
CREATE POLICY "participant_isolation" ON "control"."explorer_wallet_verification" AS PERMISSIVE FOR ALL TO "openpc_control_platform_runtime", "openpc_control_reader", "openpc_control_runtime", "openpc_control_worker" USING (openpc.matches_participant("control"."explorer_wallet_verification"."participant_id")) WITH CHECK (openpc.matches_participant("control"."explorer_wallet_verification"."participant_id"));--> statement-breakpoint
CREATE POLICY "privacy_domain_isolation" ON "control"."explorer_wallet_verification" AS RESTRICTIVE FOR ALL TO "openpc_control_platform_runtime", "openpc_control_reader", "openpc_control_runtime", "openpc_control_worker" USING (
      openpc.matches_participant("control"."explorer_wallet_verification"."participant_id")
      and openpc.matches_privacy("control"."explorer_wallet_verification"."privacy_domain_id")
    ) WITH CHECK (
      openpc.matches_participant("control"."explorer_wallet_verification"."participant_id")
      and openpc.matches_privacy("control"."explorer_wallet_verification"."privacy_domain_id")
    );
-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT
ALTER TABLE control.explorer_authorization OWNER TO openpc_control_owner;
ALTER TABLE control.explorer_login_flow OWNER TO openpc_control_owner;
ALTER TABLE control.explorer_verified_login OWNER TO openpc_control_owner;
ALTER TABLE control.explorer_wallet_challenge OWNER TO openpc_control_owner;
ALTER TABLE control.explorer_wallet_invitation OWNER TO openpc_control_owner;
ALTER TABLE control.explorer_wallet_request OWNER TO openpc_control_owner;
ALTER TABLE control.explorer_wallet_verification OWNER TO openpc_control_owner;
SET ROLE openpc_control_owner;
ALTER TABLE control.explorer_authorization FORCE ROW LEVEL SECURITY;
ALTER TABLE control.explorer_login_flow FORCE ROW LEVEL SECURITY;
ALTER TABLE control.explorer_verified_login FORCE ROW LEVEL SECURITY;
ALTER TABLE control.explorer_wallet_challenge FORCE ROW LEVEL SECURITY;
ALTER TABLE control.explorer_wallet_invitation FORCE ROW LEVEL SECURITY;
ALTER TABLE control.explorer_wallet_request FORCE ROW LEVEL SECURITY;
ALTER TABLE control.explorer_wallet_verification FORCE ROW LEVEL SECURITY;
REVOKE ALL ON control.explorer_authorization, control.explorer_login_flow, control.explorer_verified_login, control.explorer_wallet_challenge, control.explorer_wallet_invitation, control.explorer_wallet_request, control.explorer_wallet_verification FROM PUBLIC;
GRANT USAGE ON SCHEMA control TO openpc_explorer_identity;
GRANT SELECT, INSERT, UPDATE ON control.explorer_authorization, control.explorer_login_flow, control.explorer_verified_login, control.explorer_wallet_challenge, control.explorer_wallet_invitation, control.explorer_wallet_request, control.explorer_wallet_verification TO openpc_explorer_identity;
GRANT DELETE ON control.explorer_authorization, control.explorer_login_flow, control.explorer_verified_login TO openpc_explorer_identity;
