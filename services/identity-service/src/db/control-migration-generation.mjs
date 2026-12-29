/** Custom migrations still pass the one-new-file guard before security projection.
 * This mode is for guard-only changes; applied migration bytes are never inputs. */
export function controlMigrationGenerationArguments(args) {
  if (args.length === 1 && args[0] === '--wallet-recovery-witness')
    return ['generate', '--custom', '--name', 'wallet_recovery_witness'];
  if (args.length === 1 && args[0] === '--contract-administration-catalogues')
    return ['generate', '--custom', '--name', 'contract_administration_catalogues'];
  if (args.length === 1 && args[0] === '--foundation-review-renewal')
    return ['generate', '--custom', '--name', 'foundation_review_renewal'];
  if (args.length === 1 && args[0] === '--runtime-ceiling-scoped-grants')
    return ['generate', '--custom', '--name', 'runtime_ceiling_scoped_grants'];
  if (args.length === 1 && args[0] === '--runtime-ceiling-readmission')
    return ['generate', '--name', 'runtime_ceiling_readmission'];
  if (args.length === 1 && args[0] === '--participant-envelope-activation-scope')
    return ['generate', '--custom', '--name', 'participant_envelope_activation_scope'];
  if (args.length === 1 && args[0] === '--participant-envelope-activation-binding')
    return ['generate', '--custom', '--name', 'participant_envelope_activation_binding'];
  if (args.length === 1 && args[0] === '--participant-envelope-signing')
    return ['generate', '--name', 'participant_envelope_signing'];
  if (args.length === 1 && args[0] === '--explorer-oidc-context')
    return ['generate', '--custom', '--name', 'explorer_oidc_context'];
  if (args.length === 1 && args[0] === '--explorer-identity-storage')
    return ['generate', '--name', 'explorer_identity_storage'];
  if (args.length === 0) return ['generate'];
  if (args.length === 1 && args[0] === '--fact-producer-authority')
    return ['generate', '--custom', '--name', 'fact_producer_authority'];
  if (args.length === 1 && args[0] === '--runtime-ceiling-signing-attempt')
    return ['generate', '--custom', '--name', 'runtime_ceiling_signing_attempt'];
  if (args.length === 1 && args[0] === '--runtime-ceiling-scope-grants')
    return ['generate', '--custom', '--name', 'runtime_ceiling_scope_grants'];
  if (args.length === 1 && args[0] === '--setup-approval-renewal')
    return ['generate', '--custom', '--name', 'setup_approval_renewal'];
  if (args.length === 1 && args[0] === '--wallet-rpc') return ['generate', '--name', 'wallet_rpc'];
  if (args.length === 1 && args[0] === '--runtime-publication')
    return ['generate', '--name', 'runtime_publication'];
  if (args.length === 1 && args[0] === '--runtime-roles')
    return ['generate', '--name', 'runtime_roles'];
  if (args.length === 1 && args[0] === '--runtime-envelope-activation')
    return ['generate', '--custom', '--name', 'runtime_envelope_activation'];
  if (args.length === 1 && args[0] === '--runtime-ceiling')
    return ['generate', '--name', 'runtime_ceiling'];
  if (args.length === 1 && args[0] === '--module-successor-operation')
    return ['generate', '--name', 'module_successor_operation'];
  if (args.length === 1 && args[0] === '--module-successor-inventory-bound')
    return ['generate', '--custom', '--name', 'module_successor_inventory_bound'];
  if (args.length === 1 && args[0] === '--module-successor-receipts')
    return ['generate', '--custom', '--name', 'module_successor_receipts'];
  if (args.length === 1 && args[0] === '--module-successor-signing-attempt')
    return ['generate', '--custom', '--name', 'module_successor_signing_attempt'];
  if (args.length === 1 && args[0] === '--module-successor-authority-snapshot')
    return ['generate', '--custom', '--name', 'module_successor_authority_snapshot'];
  if (args.length === 1 && args[0] === '--test-ttl')
    return ['generate', '--name', 'test_ttl_policy'];
  if (args.length === 1 && args[0] === '--platform-initial-only') return ['generate'];
  if (args.length === 1 && args[0] === '--platform-initial-confirmation') return ['generate'];
  if (args.length === 1 && args[0] === '--platform-initial-activation') return ['generate'];
  if (args.length === 1 && args[0] === '--participant-bootstrap-pair') return ['generate'];
  if (args.length === 1 && args[0] === '--foundation-policy') return ['generate'];
  if (args.length === 1 && args[0] === '--participant-administration-root') return ['generate'];
  if (args.length === 1 && args[0] === '--participant-role-grant') return ['generate'];
  if (args.length === 1 && args[0] === '--participant-role-assignment') return ['generate'];
  if (args.length === 1 && args[0] === '--platform-initial-reenrollment')
    return ['generate', '--custom', '--name', 'platform_initial_reenrollment'];
  if (args.length === 1 && args[0] === '--issuer-continuation-only')
    return ['generate', '--custom', '--name', 'identity_envelope_continuation_scope'];
  if (args.length === 1 && args[0] === '--issuer-replacement-only')
    return ['generate', '--custom', '--name', 'identity_envelope_issuer_replacement'];
  if (args.length !== 2 || args[0] !== '--custom-name' || !/^[a-z][a-z0-9_]{1,63}$/u.test(args[1]))
    throw new Error('Unsupported control migration generation arguments');
  return ['generate', '--custom', '--name', args[1]];
}

export function selectNewControlMigration(args, migrations) {
  if (
    args.length !== 2 ||
    args[0] !== '--new-migration' ||
    !/^[0-9]{4}_[a-z][a-z0-9_]*\.sql$/u.test(args[1]) ||
    args[1] !== [...migrations].sort().at(-1)
  )
    throw new Error('Security projection requires the exact new latest migration');
  return args[1];
}
export function assertUnprojectedControlMigration(sql) {
  if (
    sql.includes('-- OPENPC GENERATED SECURITY TAIL; DO NOT EDIT') ||
    sql.includes('-- OPENPC GENERATED REQUEST CONTEXT PREAMBLE; DO NOT EDIT')
  )
    throw new Error('Refusing to rewrite an already projected control migration');
}
