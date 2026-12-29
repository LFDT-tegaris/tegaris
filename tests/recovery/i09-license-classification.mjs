function identifiers(expression) {
  return [...expression.matchAll(/[A-Za-z0-9][A-Za-z0-9.+-]*/g)]
    .map(([value]) => value)
    .filter((value) => !['AND', 'OR', 'WITH'].includes(value));
}

function alternatives(expression) {
  return expression
    .replaceAll('/', ' OR ')
    .replace(/[()]/g, '')
    .split(/\s+OR\s+/)
    .map((part) => identifiers(part));
}

export function classifyLicense(expression, policy, { firstParty = false } = {}) {
  if (firstParty && expression === 'UNLICENSED') return 'FIRST_PARTY';
  const choices = alternatives(expression);
  if (choices.length === 0 || choices.some((choice) => choice.length === 0)) return 'DENY';
  if (
    choices.some((choice) =>
      choice.every((value) => policy.allowLicenseIdentifiers.includes(value)),
    )
  ) {
    return 'ALLOW';
  }
  const values = choices.flat();
  if (values.some((value) => policy.reviewLicenseIdentifiers.includes(value))) return 'REVIEW';
  if (values.some((value) => policy.unqualifiedLicenseIdentifiers?.includes(value))) {
    return 'UNQUALIFIED';
  }
  return 'DENY';
}

export function classifyInventory(inventory, policy) {
  const findings = Object.entries(inventory)
    .map(([expression, packages]) => ({
      expression,
      packageCount: packages.length,
      disposition: classifyLicense(expression, policy),
      components: packages.flatMap((entry) =>
        entry.versions.map((version) => `${entry.name}@${version}`),
      ),
    }))
    .sort((left, right) => left.expression.localeCompare(right.expression));
  return {
    findings,
    localTechnicalStatus: findings.some(({ disposition }) => disposition === 'DENY')
      ? 'FAIL'
      : 'PASS',
    releaseQualification: findings.every(({ disposition }) => disposition === 'ALLOW')
      ? 'LOCALLY_LICENSE_ELIGIBLE'
      : 'NOT_PROVEN_OPEN',
  };
}
