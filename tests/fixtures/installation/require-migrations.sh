# Source before allocating a database for a historical migration fixture.
case "${OPENPC_TEST_MIGRATION_ROOT:-}" in
  /*) ;;
  *) echo 'Set OPENPC_TEST_MIGRATION_ROOT and run pnpm run test:prepare-migrations first.' >&2; exit 64 ;;
esac
for lane in identity control-api policy; do
  if [ ! -f "$OPENPC_TEST_MIGRATION_ROOT/migrations/postgres/$lane/meta/_journal.json" ]; then
    echo "Missing $lane migration fixture. See tests/README.md." >&2
    exit 66
  fi
done
unset lane
