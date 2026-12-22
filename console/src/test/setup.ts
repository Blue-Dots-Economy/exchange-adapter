import '@testing-library/jest-dom/vitest';
import { cleanup } from '@testing-library/react';
import { afterEach } from 'vitest';

afterEach(cleanup);

// happy-dom has no dialogs; tests spy on this one.
if (typeof window.confirm !== 'function') window.confirm = () => true;
