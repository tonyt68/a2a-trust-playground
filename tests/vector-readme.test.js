/**
 * Regenerating the vectors reproduces the committed README's table, row for
 * row, so a regeneration changes nothing in it but the generated-at date.
 * Until 2026-12-01 the row for vector 11 (contributed in PR #2) was written by
 * hand, and the generator would have replaced it with the vector's description.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { vectorRow } from '../scripts/vector-readme.mjs';

const dir = new URL('../docs/draft/vectors/', import.meta.url);
const readme = readFileSync(new URL('README.md', dir), 'utf8');
const committedRows = readme.split('\n').filter((l) => /^\| `\d\d-[^`]+\.json` \|/.test(l));
const files = readdirSync(dir).filter((f) => f.endsWith('.json')).sort();

describe('the vectors README is reproducible from the vectors', () => {
  it('has one table row per vector file', () => {
    expect(committedRows.map((r) => r.match(/`([^`]+)`/)[1])).toEqual(files);
  });

  for (const file of files) {
    it(`the row for ${file} is the one the generator writes`, () => {
      const body = JSON.parse(readFileSync(new URL(file, dir), 'utf8'));
      expect(committedRows.find((r) => r.startsWith(`| \`${file}\``))).toBe(vectorRow(file, body));
    });
  }
});
