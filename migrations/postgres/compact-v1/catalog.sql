-- Compare effective grant bits and grantors independently of ACL array ordering.
SET LOCAL search_path = pg_catalog;
CREATE FUNCTION pg_temp.grants_for(aclitem[]) RETURNS jsonb
LANGUAGE sql STABLE STRICT AS $$
  SELECT jsonb_agg(jsonb_build_array(grantor::regrole::text,
      CASE WHEN grantee=0 THEN 'PUBLIC' ELSE grantee::regrole::text END, privilege_type, is_grantable)
    ORDER BY grantor::regrole::text COLLATE "C", grantee::regrole::text COLLATE "C",
             privilege_type COLLATE "C", is_grantable)
  FROM aclexplode($1)
$$;

-- Fleet adds scoped logins and marker roles after installation. Only their
-- documented membership edges vary. Any extra grants still change the digest.
CREATE TEMP VIEW scoped_roles AS
SELECT oid,rolname FROM pg_roles
WHERE rolname ~ '^openpc_(rs_(login|scope|pre)|ra_login)_[A-Za-z0-9_-]{43}$'
 AND rolcanlogin=(rolname ~ '^openpc_r[sa]_login_')
 AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
 AND rolinherit AND rolconnlimit=-1 AND rolconfig IS NULL AND rolvaliduntil IS NULL;

-- Definitions use a fixed search path. Keep column numbers and literal function
-- bodies: both are inspected by guards. OIDs and role password hashes are local.
CREATE TEMP VIEW compact_objects AS
WITH ns AS (
  SELECT * FROM pg_namespace WHERE nspname NOT IN ('information_schema') AND nspname !~ '^pg_'
), rel AS (
  SELECT c.* FROM pg_class c JOIN ns ON ns.oid=c.relnamespace
)
SELECT 'schemas' AS kind, jsonb_build_array(nspname,nspowner::regrole,
  pg_temp.grants_for(coalesce(nspacl,acldefault('n',nspowner)))) AS definition FROM ns
UNION ALL
SELECT 'relations', jsonb_build_array(oid::regclass,relkind,relowner::regrole,relpersistence,
  relrowsecurity,relforcerowsecurity,relispartition,relreplident,reloptions,
  pg_temp.grants_for(coalesce(relacl,acldefault(CASE WHEN relkind='S' THEN 'S'::"char" ELSE 'r'::"char" END,relowner))),
  CASE WHEN relkind IN ('v','m') THEN pg_get_viewdef(oid) END)
FROM rel
UNION ALL
SELECT 'columns', jsonb_build_array(a.attrelid::regclass,a.attnum,a.attname,format_type(a.atttypid,a.atttypmod),
  a.attnotnull,a.attidentity,a.attgenerated,a.attcollation::regcollation,a.attstorage,a.attcompression,
  pg_get_expr(d.adbin,d.adrelid),pg_temp.grants_for(a.attacl))
FROM pg_attribute a JOIN rel c ON c.oid=a.attrelid
LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
WHERE a.attnum>0 AND NOT a.attisdropped AND c.relkind IN ('r','p','v','m','f')
UNION ALL
SELECT 'constraints', jsonb_build_array(k.conrelid::regclass,k.conname,k.contype,k.convalidated,k.conenforced,
  k.condeferrable,k.condeferred,k.connoinherit,k.conkey,k.confkey,pg_get_expr(k.conbin,k.conrelid),pg_get_constraintdef(k.oid))
FROM pg_constraint k JOIN ns ON ns.oid=k.connamespace
UNION ALL
SELECT 'functions', jsonb_build_array(p.oid::regprocedure,p.proowner::regrole,p.prosrc,pg_get_functiondef(p.oid),
  p.prosecdef,p.proconfig,p.provolatile,p.proparallel,p.proleakproof,p.proisstrict,
  pg_temp.grants_for(coalesce(p.proacl,acldefault('f',p.proowner))))
FROM pg_proc p JOIN ns ON ns.oid=p.pronamespace WHERE p.prokind IN ('p','f')
UNION ALL
SELECT 'policies', jsonb_build_array(polrelid::regclass,polname,polcmd,polpermissive,
  (SELECT array_agg(r::regrole::text ORDER BY r::regrole::text COLLATE "C") FROM unnest(polroles) r),
  pg_get_expr(polqual,polrelid),pg_get_expr(polwithcheck,polrelid))
FROM pg_policy JOIN rel c ON c.oid=polrelid
UNION ALL
SELECT 'triggers', jsonb_build_array(tgrelid::regclass,tgname,tgenabled,pg_get_triggerdef(t.oid))
FROM pg_trigger t JOIN rel c ON c.oid=tgrelid WHERE NOT tgisinternal
UNION ALL
SELECT 'indexes', jsonb_build_array(indexrelid::regclass,indisvalid,indisready,indislive,pg_get_indexdef(indexrelid))
FROM pg_index JOIN rel c ON c.oid=indexrelid
UNION ALL
SELECT 'types', jsonb_build_array(t.oid::regtype,typtype,typowner::regrole,pg_temp.grants_for(typacl),
  (SELECT array_agg(enumlabel ORDER BY enumsortorder) FROM pg_enum WHERE enumtypid=t.oid))
FROM pg_type t JOIN ns ON ns.oid=t.typnamespace
UNION ALL
SELECT 'sequences', jsonb_build_array(seqrelid::regclass,seqtypid::regtype,seqstart,seqincrement,seqmax,seqmin,seqcache,seqcycle)
FROM pg_sequence JOIN rel c ON c.oid=seqrelid
UNION ALL
SELECT 'extensions', jsonb_build_array(extname,extversion,extnamespace::regnamespace,extowner::regrole) FROM pg_extension
UNION ALL
SELECT 'database', jsonb_build_array(datname,datdba::regrole,pg_temp.grants_for(coalesce(datacl,acldefault('d',datdba))))
FROM pg_database WHERE datname=current_database()
UNION ALL
SELECT 'defaults', jsonb_build_array(defaclrole::regrole,defaclnamespace::regnamespace,defaclobjtype,
  pg_temp.grants_for(defaclacl)) FROM pg_default_acl
UNION ALL
SELECT 'system_grants', jsonb_build_array(p.oid::regprocedure,p.proowner::regrole,pg_temp.grants_for(p.proacl))
FROM pg_proc p WHERE p.pronamespace='pg_catalog'::regnamespace
  AND EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee>=16384)
UNION ALL
SELECT 'roles', jsonb_build_array(rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,
  rolbypassrls,rolconnlimit,rolvaliduntil,rolconfig)
FROM pg_roles WHERE (oid=10 OR oid>=16384) AND oid NOT IN (SELECT oid FROM scoped_roles)
UNION ALL
SELECT 'memberships', jsonb_build_array(roleid::regrole,member::regrole,grantor::regrole,admin_option,inherit_option,set_option)
FROM pg_auth_members m WHERE (roleid>=16384 OR member>=16384)
 AND NOT EXISTS (
   SELECT FROM scoped_roles s JOIN pg_roles parent ON parent.oid=m.roleid
   WHERE s.oid=m.member AND s.rolname ~ '^openpc_r[sa]_login_' AND m.grantor=10 AND NOT m.admin_option
     AND ((parent.rolname='openpc_control_worker' AND m.inherit_option AND m.set_option)
       OR (s.rolname ~ '^openpc_rs_login_' AND NOT m.inherit_option AND NOT m.set_option
           AND parent.rolname IN (replace(s.rolname,'openpc_rs_login_','openpc_rs_scope_'),
                                  replace(s.rolname,'openpc_rs_login_','openpc_rs_pre_'))))
 );

CREATE TEMP VIEW compact_fingerprints AS
SELECT kind, count(*) AS objects,
  encode(sha256(convert_to(string_agg(definition::text,E'\n' ORDER BY definition::text COLLATE "C"),'UTF8')),'hex') AS digest
FROM compact_objects GROUP BY kind;
