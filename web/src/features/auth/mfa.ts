import { queryOptions, useMutation, useQueryClient } from '@tanstack/react-query';
import type { TFunction } from 'i18next';

import { api, ApiError, expectOk, problemDetailValue, unwrap } from '@/api/client';
import type { components } from '@/api/schema';
import { sessionQueryKey } from '@/features/auth/session';

export type MFAStatus = components['schemas']['MFAStatusBody'];
export type TOTPEnrollment = components['schemas']['TOTPEnrollment'];

/** The current password and, where the operation asks for it, a second-factor proof. */
export interface Credentials {
  current_password: string;
  code?: string;
  recovery_code?: string;
}

// Not under "auth": a 401 here means the session has ended, handled globally.
const mfaKey = ['account', 'mfa'] as const;

export const mfaStatusQuery = queryOptions({
  queryKey: mfaKey,
  queryFn: async ({ signal }) => unwrap(await api.GET('/auth/mfa', { signal })),
});

/**
 * A change of the own second factor. Afterwards the factor's state and the session
 * (which reports it, and may have been restricted to enrolling) are read again.
 */
function useMFAMutation<TVariables, TData>(
  name: string,
  mutationFn: (variables: TVariables) => Promise<TData>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...mfaKey, name],
    mutationFn,
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: mfaKey });
    },
  });
}

/** Starts setting up (or replacing) the authenticator app; nothing changes yet. */
export const useStartTOTP = () =>
  useMutation({
    mutationKey: [...mfaKey, 'start'],
    mutationFn: async (body: Credentials) => unwrap(await api.POST('/auth/mfa/totp', { body })),
  });

/** Confirms the new key with a code; returns the new recovery codes. */
export function useConfirmTOTP() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...mfaKey, 'confirm'],
    mutationFn: async (code: string) =>
      unwrap(await api.POST('/auth/mfa/totp/confirm', { body: { code } })).recovery_codes,
    // The session is read again only when the user has seen the recovery codes:
    // an enrollment restriction ending would otherwise navigate away from them.
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: mfaKey });
    },
  });
}

export const useRegenerateRecoveryCodes = () =>
  useMFAMutation(
    'recovery-codes',
    async (body: Credentials) =>
      unwrap(await api.POST('/auth/mfa/recovery-codes', { body })).recovery_codes,
  );

export function useRemoveMFA() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...mfaKey, 'remove'],
    mutationFn: async (body: Credentials) => {
      expectOk(await api.DELETE('/auth/mfa', { body }));
    },
    onSuccess: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: mfaKey }),
        queryClient.invalidateQueries({ queryKey: sessionQueryKey }),
      ]);
    },
  });
}

export interface Proof {
  recovery: boolean;
  value: string;
}

export const emptyProof: Proof = { recovery: false, value: '' };

/** The proof as request fields: a code or a recovery code, or nothing. */
export function proofFields(proof: Proof): Pick<Credentials, 'code' | 'recovery_code'> {
  if (proof.value.trim() === '') {
    return {};
  }
  return proof.recovery ? { recovery_code: proof.value } : { code: proof.value };
}

/** Explains a failed own-factor operation by the reason the server gave. */
export function mfaErrorMessage(error: unknown, t: TFunction): string {
  if (error instanceof ApiError && error.status === 429) {
    return t('auth.password.reasons.throttled');
  }
  switch (problemDetailValue(error, 'reason')) {
    case 'wrong_password':
      return t('auth.password.reasons.wrong_password');
    case 'wrong_code':
      return t('auth.mfa.errors.wrong_code');
    case 'code_required':
      return t('auth.mfa.errors.code_required');
    case 'no_pending_enrollment':
      return t('auth.mfa.errors.no_pending_enrollment');
    case 'not_enrolled':
      return t('auth.mfa.errors.not_enrolled');
    case 'mfa_required_by_policy':
      return t('auth.mfa.errors.mfa_required_by_policy');
    default:
      return t('auth.mfa.errors.generic');
  }
}

/**
 * The recovery codes as a text file, for downloading. Created as a Blob in the
 * browser: the codes never leave it again.
 */
export function recoveryCodesFile(
  codes: readonly string[],
  username: string,
  issued: Date,
): string {
  return [
    `TriageX recovery codes for ${username}`,
    `Issued ${issued.toISOString()}`,
    'Each code works once. Keep them as safe as your password.',
    '',
    ...codes,
    '',
  ].join('\n');
}
