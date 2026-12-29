'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { Catalogue } from './catalogue';

export function PolicyVersionSelector({
  id,
  policySetId,
  currentVersionId,
  versionHref,
  onClose,
}: {
  id: string;
  policySetId: string;
  currentVersionId: string;
  versionHref?: (id: string) => string;
  onClose: () => void;
}) {
  return (
    <Box
      id={id}
      as="section"
      aria-label="Choose policy version"
      onKeyDown={(event) => {
        if (event.key === 'Escape') {
          event.stopPropagation();
          onClose();
        }
      }}
      className="mb-7 w-full min-w-0"
    >
      <Flex className="mb-4 items-center justify-between gap-4">
        <div>
          <h2>Choose another version</h2>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Versions of this policy set, as recorded by the owner.
          </Text>
        </div>
        <Button variant="outline" onClick={onClose}>
          Close
        </Button>
      </Flex>
      <Catalogue
        kind="events"
        policySetId={policySetId}
        currentVersionId={currentVersionId}
        versionHref={versionHref}
      />
    </Box>
  );
}
