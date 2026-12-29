import type { NextRequest } from 'next/server';
import { explorerFormActions } from '../../../../../features/explorer-login/contract';
import { handleExplorerForm } from '../../../../../features/explorer-login/form-actions';

export function POST(request: NextRequest) {
  return handleExplorerForm(request, explorerFormActions.Confirm);
}
