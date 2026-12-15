import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import ResultFeedback from './ResultFeedback';

describe('ResultFeedback', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('asks about the verdict, never a score', () => {
    render(<ResultFeedback scanId="abc" />);
    fireEvent.click(screen.getByTitle('No, not helpful'));
    fireEvent.click(screen.getByLabelText('Verdict seems wrong'));
    expect(document.body.textContent).not.toMatch(/score/i);
    expect(document.querySelector('input[type="range"]')).toBeNull();
    expect(screen.getByLabelText('Allow')).toBeTruthy();
    expect(screen.getByLabelText('Needs review')).toBeTruthy();
    expect(screen.getByLabelText('Block')).toBeTruthy();
  });

  it('sends the expected verdict in the comment and no suggested score', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true });
    vi.stubGlobal('fetch', fetchMock);
    render(<ResultFeedback scanId="abc" />);
    fireEvent.click(screen.getByTitle('No, not helpful'));
    fireEvent.click(screen.getByLabelText('Verdict seems wrong'));
    fireEvent.click(screen.getByLabelText('Block'));
    fireEvent.click(screen.getByText('Submit'));
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    const body = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(body).toEqual({ scan_id: 'abc', helpful: false, reason: 'score_off', comment: 'Expected verdict: Block' });
  });
});
