import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, expect, it } from 'vitest';

const root = join(import.meta.dirname, '..');
const folder = mkdtempSync(join(root, 'test', '.readme-'));

afterAll(() => rmSync(folder, { recursive: true }));

it('has examples that compile', () => {
  const readme = readFileSync(join(root, 'README.md'), 'utf8');
  const examples = [...readme.matchAll(/```ts\n\/\/ (\S+)\n(.*?)```/gs)];
  expect(examples.map(([, name]) => name)).toEqual([
    'auth.ts',
    'sign-in.ts',
    'session.ts',
    'sign-out.ts',
    'service.ts',
    'api.ts'
  ]);
  for (const [, name = '', code = ''] of examples) writeFileSync(join(folder, name), code);
  const compilerOptions = {
    noEmit: true,
    rootDir: root,
    paths: { centarisone: [join(root, 'src/index.ts')] }
  };
  const config = {
    extends: join(root, 'tsconfig.json'),
    compilerOptions,
    include: [],
    files: examples.map(([, name]) => `./${name}`)
  };
  writeFileSync(join(folder, 'tsconfig.json'), JSON.stringify(config));
  const { status, stdout } = spawnSync(join(root, 'node_modules/.bin/tsc'), ['-p', folder], {
    encoding: 'utf8'
  });
  expect({ status, stdout }).toEqual({ status: 0, stdout: '' });
}, 30_000);
