import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';

it('has no runtime dependency', () => {
  const file = readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8');
  const names = Object.keys(JSON.parse(file) as object);
  expect(names.filter((name) => /dependencies$/i.test(name))).toEqual(['devDependencies']);
});
