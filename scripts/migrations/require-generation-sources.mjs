import { existsSync, readFileSync } from 'node:fs';

const root = new URL('../../migrations/postgres/', import.meta.url);
const anchors = {
  'control-api': '0272_explorer_reader_approval',
  'identity': '0273_explorer_oidc_context',
  'policy': '0018_module_artifact_payload_retirement',
};

function expanded(lane, tag) {
  const journal = new URL(`${lane}/meta/_journal.json`, root);
  if (!existsSync(journal) || !existsSync(new URL(`${lane}/${tag}.sql`, root))) return false;
  return JSON.parse(readFileSync(journal, 'utf8')).entries.some((entry) => entry.tag === tag);
}

if (
  existsSync(new URL('compact-v1', root)) ||
  !Object.entries(anchors).every(([lane, tag]) => expanded(lane, tag))
) {
  throw new Error(
    'Migration generation requires the expanded history and Explorer journals. See migrations/postgres/compact-v1/README.md.',
  );
}
