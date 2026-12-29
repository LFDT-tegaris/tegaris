import { execFileSync } from 'node:child_process';
import { expect, it, vi } from 'vitest';
import { validatePolicySemantics } from './policy-semantics.js';
import { PolicyDocumentRejection } from './errors.js';
vi.mock('node:child_process', () => ({ execFileSync: vi.fn() }));
it('recognizes only the semantic owner closed rejection result', () => {
  vi.mocked(execFileSync).mockReturnValue(JSON.stringify({ code: 'PC-POLICY-2003' }));
  expect(() => validatePolicySemantics({ invalid: true })).toThrow(PolicyDocumentRejection);
});
it.each(['timeout', 'shape', 'decode'] as const)(
  'does not turn %s failure into a definitive document rejection',
  (mode) => {
    vi.mocked(execFileSync).mockImplementation(() => {
      if (mode === 'timeout') throw new Error('unavailable');
      return JSON.stringify(mode === 'shape' ? { identity: 'wrong' } : { code: 'PC-POLICY-2003' });
    });
    try {
      validatePolicySemantics({}, mode === 'decode' ? 'DECODE_SEMANTICS' : 'SEMANTICS');
      throw new Error('unexpected success');
    } catch (error) {
      expect(error).not.toBeInstanceOf(PolicyDocumentRejection);
      expect(error).toMatchObject({ code: 'PC-POLICY-2003' });
    }
  },
);
