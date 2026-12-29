import type { Metadata } from 'next';
import { headers } from 'next/headers';
import '@fontsource/inter/400.css';
import '@fontsource/inter/500.css';
import '@fontsource/inter/600.css';
import '@fontsource/poppins/500.css';
import './styles.css';
import { Providers } from '../components/providers';
import { EmotionRegistry } from '../components/emotion-registry';
import { Shell } from '../components/shell';
import { themeBootstrap } from '../lib/theme';

export const metadata: Metadata = {
  title: 'Tegaris',
  description: 'Manage participants, permissions, policies and protected RPC access with Tegaris.',
  icons: { icon: `${process.env.NEXT_PUBLIC_BASE_PATH ?? ''}/brand/tegaris-favicon.svg` },
};
export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  const nonce = (await headers()).get('x-nonce') ?? undefined;
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script nonce={nonce} dangerouslySetInnerHTML={{ __html: themeBootstrap }} />
      </head>
      <body>
        <EmotionRegistry nonce={nonce}>
          <Providers>
            <Shell>{children}</Shell>
          </Providers>
        </EmotionRegistry>
      </body>
    </html>
  );
}
