import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import MovedPage from '../MovedPage';

function renderAt(entry) {
  return render(
    <MemoryRouter initialEntries={[entry]}>
      <Routes>
        <Route path="*" element={<MovedPage />} />
      </Routes>
    </MemoryRouter>,
  );
}

describe('MovedPage', () => {
  afterEach(() => vi.restoreAllMocks());

  it('links out on a first load, without reloading', () => {
    const reload = vi.fn();
    vi.spyOn(window, 'location', 'get').mockReturnValue({ ...window.location, reload });
    // MemoryRouter gives its first entry the key "default", as a first page load does.
    renderAt('/guides?x=1#top');
    expect(screen.getByRole('heading', { name: 'This page has moved' })).toBeTruthy();
    expect(screen.getByRole('link').getAttribute('href')).toBe('https://extensionshield.com/guides?x=1#top');
    expect(reload).not.toHaveBeenCalled();
  });

  it('loads the address for real when a link led here, after clearing the router state', () => {
    const reload = vi.fn();
    vi.spyOn(window, 'location', 'get').mockReturnValue({ ...window.location, reload });
    const replaceState = vi.spyOn(window.history, 'replaceState').mockImplementation(() => {});
    renderAt({ pathname: '/research/methodology', hash: '#decision-table', key: 'abc123' });
    expect(replaceState).toHaveBeenCalledWith(null, '', '/research/methodology#decision-table');
    expect(reload).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('heading')).toBeNull();
  });
});
