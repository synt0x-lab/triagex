import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { correction, generate } from 'lean-qr';
import { describe, expect, it, vi } from 'vitest';

import { renderWithQuery } from '@/test/render';

import { recoveryCodesFile } from './mfa';
import { MFASetup } from './mfa-setup';
import { QRCode } from './qr-code';

const problem = (status: number, reason: string) =>
  Response.json(
    { status, title: 'Error', errors: [{ location: 'body.code', value: { reason } }] },
    { status, headers: { 'Content-Type': 'application/problem+json' } },
  );

const enrollment = {
  secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
  uri: 'otpauth://totp/TriageX:alice?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=TriageX',
  expires_at: '2026-12-02T12:10:00Z',
};
const codes = Array.from(
  { length: 10 },
  (_, i) => `AAAA-BBBB-CCCC-DD${String(i).padStart(2, '0')}`,
);

describe('QRCode', () => {
  it('draws every dark module of the code, and only those', () => {
    const { container } = renderWithQuery(<QRCode value={enrollment.uri} label="QR" />);
    const svg = screen.getByRole('img', { name: 'QR' });
    const bitmap = generate(enrollment.uri, { minCorrectionLevel: correction.M });
    const modules = bitmap.size + 8;
    expect(svg).toHaveAttribute('viewBox', `0 0 ${modules} ${modules}`);

    // Rasterise the path (runs of "M x y h w v1 h -w z") and compare.
    const d = container.querySelector('path')?.getAttribute('d') ?? '';
    const dark = new Set<string>();
    for (const [, x, y, w] of d.matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+z/g)) {
      for (let i = 0; i < Number(w); i++) {
        dark.add(`${Number(x) + i - 4},${Number(y) - 4}`);
      }
    }
    let expected = 0;
    for (let y = 0; y < bitmap.size; y++) {
      for (let x = 0; x < bitmap.size; x++) {
        if (bitmap.get(x, y)) {
          expected++;
          expect(dark.has(`${x},${y}`)).toBe(true);
        }
      }
    }
    expect(dark.size).toBe(expected);
  });
});

describe('MFASetup', () => {
  it('starts with the password, confirms a code and shows the recovery codes once', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(Response.json(enrollment))
      .mockResolvedValueOnce(problem(422, 'wrong_code'))
      .mockResolvedValueOnce(Response.json({ recovery_codes: codes }));
    const onDone = vi.fn();
    renderWithQuery(<MFASetup username="alice" enrolled={false} onDone={onDone} />);
    const user = userEvent.setup();

    // A first setup asks for no code.
    expect(screen.queryByLabelText('Code of the authenticator app')).not.toBeInTheDocument();
    await user.type(screen.getByLabelText('Current password'), 'secret');
    await user.click(screen.getByRole('button', { name: 'Continue' }));

    expect(await screen.findByRole('img', { name: /QR code with the key/ })).toBeInTheDocument();
    expect(screen.getByLabelText('Key')).toHaveTextContent('JBSW Y3DP EHPK 3PXP');
    await user.type(screen.getByLabelText('Code of the authenticator app'), '123456');
    await user.click(screen.getByRole('button', { name: 'Confirm' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('The code is wrong');

    await user.type(screen.getByLabelText('Code of the authenticator app'), '654321');
    await user.click(screen.getByRole('button', { name: 'Confirm' }));
    const list = await screen.findByRole('list', { name: 'Recovery codes' });
    expect(within(list).getAllByRole('listitem')).toHaveLength(10);

    // Done only after the user says the codes are stored.
    const done = screen.getByRole('button', { name: 'Done' });
    expect(done).toBeDisabled();
    await user.click(screen.getByLabelText('I have stored the recovery codes'));
    await user.click(done);
    expect(onDone).toHaveBeenCalledOnce();

    const start = fetchMock.mock.calls[0]?.[0] as Request;
    expect(new URL(start.url).pathname).toBe('/api/v1/auth/mfa/totp');
    expect(await start.json()).toEqual({ current_password: 'secret' });
    const confirm = fetchMock.mock.calls[2]?.[0] as Request;
    expect(await confirm.json()).toEqual({ code: '654321' });
  });

  it('asks for a code of the current factor when replacing it', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json(enrollment));
    renderWithQuery(<MFASetup username="alice" enrolled onDone={vi.fn()} />);
    const user = userEvent.setup();

    await user.type(screen.getByLabelText('Current password'), 'secret');
    expect(screen.getByRole('button', { name: 'Continue' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Use a recovery code instead' }));
    await user.type(screen.getByLabelText('Recovery code'), 'aaaa bbbb');
    await user.click(screen.getByRole('button', { name: 'Continue' }));

    await screen.findByRole('img', { name: /QR code/ });
    const start = fetchMock.mock.calls[0]?.[0] as Request;
    expect(await start.json()).toEqual({ current_password: 'secret', recovery_code: 'aaaa bbbb' });
  });

  it('starts again when the setup has expired', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(Response.json(enrollment))
      .mockResolvedValueOnce(problem(409, 'no_pending_enrollment'));
    renderWithQuery(<MFASetup username="alice" enrolled={false} onDone={vi.fn()} />);
    const user = userEvent.setup();

    await user.type(screen.getByLabelText('Current password'), 'secret');
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    await user.type(await screen.findByLabelText('Code of the authenticator app'), '123456');
    await user.click(screen.getByRole('button', { name: 'Confirm' }));

    expect(await screen.findByLabelText('Current password')).toHaveValue('');
  });
});

describe('recoveryCodesFile', () => {
  it('lists every code with a header', () => {
    const text = recoveryCodesFile(codes, 'alice', new Date('2026-12-02T10:00:00Z'));
    expect(text).toContain('TriageX recovery codes for alice');
    expect(text).toContain('2026-12-02T10:00:00.000Z');
    for (const c of codes) {
      expect(text).toContain(`\n${c}\n`);
    }
  });
});
