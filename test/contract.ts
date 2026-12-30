import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

export const CONTRACT = join(import.meta.dirname, '..', 'contract');

export function vectors<T>(file: string): T {
  return JSON.parse(readFileSync(join(CONTRACT, 'auth', file), 'utf8')) as T;
}

export function filesOf(contract: string): string[] {
  return readdirSync(join(contract, 'auth'), { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => join(entry.parentPath, entry.name).slice(contract.length + 1))
    .toSorted();
}

export function problemsOf(contract: string): string[] {
  const lines = readFileSync(join(contract, 'SHA256SUMS'), 'utf8').trimEnd().split('\n');
  const expected = new Map(lines.map((line) => [line.slice(66), line.slice(0, 64)]));
  const found = new Set(filesOf(contract));
  const extra = [...found].filter((file) => !expected.has(file)).map((file) => `extra: ${file}`);
  const wrong = [...expected].flatMap(([file, checksum]) => {
    if (!found.has(file)) return [`missing: ${file}`];
    const actual = createHash('sha256')
      .update(readFileSync(join(contract, file)))
      .digest('hex');
    return actual === checksum ? [] : [`changed: ${file}`];
  });
  return [...extra, ...wrong];
}
