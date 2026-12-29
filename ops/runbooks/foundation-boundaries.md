# Local foundation boundaries

Use synthetic data and versioned `secret://` references in the local foundation.
Keep secret values and production endpoints out of fixtures.

Before declaring the foundation ready, verify the selected profile, signed
qualification inputs, migration compatibility and secret references. If
validation fails, keep the previous accepted generation in effect. Without an
accepted generation the service must remain unready.

The [local recovery rehearsal](i09-local-recovery-rehearsal.md) covers synthetic
backup and restore. Production deployment, activation and live migration need
their own operator approvals, profile evidence and recovery drills.
