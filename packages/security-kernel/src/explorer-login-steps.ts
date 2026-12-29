/** Privacy Explorer browser and Identity continuation steps. */
export const ExplorerLoginStep = {
  SignIn: 'sign_in',
  Wallet: 'wallet',
  Confirm: 'confirm',
  Redirect: 'redirect',
} as const;

export const explorerUiSettingsPath = '/internal/v1/explorer-login/ui-settings';

/** Existing workbench callback shared by browser sign-in and wallet invitations. */
export const oidcCallbackPath = '/api/v1/ui/oidc-session/callback';
