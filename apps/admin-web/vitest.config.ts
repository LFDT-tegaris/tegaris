import { configDefaults, defineConfig } from 'vitest/config';

const serverContracts = ['app/api/v1/ui/*.test.ts'];

export default defineConfig({
  test: {
    projects: [
      {
        test: {
          name: 'server-contracts',
          environment: 'node',
          include: serverContracts,
        },
      },
      {
        test: {
          name: 'browser-components',
          environment: 'jsdom',
          setupFiles: ['./test/setup.ts'],
          exclude: [...configDefaults.exclude, ...serverContracts],
        },
      },
    ],
  },
});
