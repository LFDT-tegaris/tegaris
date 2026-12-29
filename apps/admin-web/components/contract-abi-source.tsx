'use client';
import { Box, Button, FileUpload, Text } from '@chakra-ui/react';
import { Upload } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { MAX_ABI_SOURCE_BYTES } from '../../../services/control-api/src/configuration/contract-abi/provenance';
import { MAX_ABI_ITEMS } from '../../../services/control-api/src/configuration/contract-abi/limits';
import { FloatingTextarea } from './floating-field';

export function ContractAbiSource({
  values,
  disabled,
  onChange,
}: {
  values: Record<string, string>;
  disabled: boolean;
  onChange: (changes: Record<string, string>) => void;
}) {
  const [status, setStatus] = useState('Upload an ABI JSON array or paste the original source.');
  const revision = useRef(0);
  const latest = useRef(values);
  latest.current = values;
  useEffect(
    () => () => {
      revision.current += 1;
    },
    [],
  );
  async function upload(file?: File) {
    const current = ++revision.current;
    const before = values;
    if (!file) return;
    if (file.size === 0 || file.size > MAX_ABI_SOURCE_BYTES) {
      setStatus(
        `Choose a nonempty file of at most ${MAX_ABI_SOURCE_BYTES.toLocaleString()} bytes.`,
      );
      return;
    }
    try {
      const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(
        await file.arrayBuffer(),
      );
      const parsed: unknown = JSON.parse(text);
      if (!Array.isArray(parsed) || !parsed.length || parsed.length > MAX_ABI_ITEMS)
        throw Error('Invalid ABI');
      if (
        current !== revision.current ||
        ['abiSource', 'source', 'locator', 'retrievedAt'].some(
          (field) => latest.current[field] !== before[field],
        )
      )
        return;
      onChange({
        abiSource: text,
        source: 'LOCAL_UPLOAD',
        locator: `local-upload:${encodeURIComponent(file.name)}`,
        retrievedAt: new Date().toISOString(),
      });
      setStatus(`${file.name} loaded. The owner validates the ABI during review.`);
    } catch {
      if (current === revision.current)
        setStatus(
          'Choose a valid UTF-8 ABI JSON array; compiler artifact wrappers are not supported.',
        );
    }
  }
  return (
    <Box>
      <FileUpload.Root
        disabled={disabled}
        maxFiles={1}
        accept={['application/json', '.json']}
        onFileAccept={({ files }) => void upload(files[0])}
        onFileReject={() => setStatus('Choose a valid ABI JSON file.')}
      >
        <FileUpload.HiddenInput aria-label="Upload original ABI" />
        <FileUpload.Trigger asChild>
          <Button variant="outline" className="cursor-pointer">
            <Upload size={16} aria-hidden="true" /> Choose ABI file
          </Button>
        </FileUpload.Trigger>
      </FileUpload.Root>
      <Text role="status" className="mt-2 text-sm text-[var(--ui-muted)]">
        {status}
      </Text>
      <FloatingTextarea
        label="Original ABI JSON array"
        required
        spellCheck={false}
        disabled={disabled}
        value={values.abiSource ?? ''}
        onChange={(event) => {
          revision.current += 1;
          onChange({ abiSource: event.target.value });
        }}
      />
    </Box>
  );
}
