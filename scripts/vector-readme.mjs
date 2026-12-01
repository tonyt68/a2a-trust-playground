/**
 * The vectors README's table row for each vector file, so that regenerating
 * the vectors (scripts/gen-vectors.mjs) reproduces the committed README.
 *
 * A row lists the vectors' names: each vector's, with its expected verdict, for
 * a list of vectors; each case's, for a file of cases. A file whose vectors
 * carry no names (11, a before/after sequence) states its row here instead,
 * rather than falling back to its description.
 */
export const ROW_SUMMARIES = Object.freeze({
  '11-grant-revocation-delegation.json':
    'valid parent and child before grant revocation; revoked child refused and parent accepted after CRL refresh; new spawn under revoked grant refused',
});

/**
 * `body` as buildVectors returns it, or as the committed file holds it (a list
 * of vectors is written under `vectors`).
 */
export function vectorRow(file, body) {
  const list = Array.isArray(body) ? body : body.vectors;
  const what = Array.isArray(list)
    ? list.map((v) => `${v.name} (${v.expected.verdict === 'PASS' ? 'PASS' : v.expected.error_code})`).join('; ')
    : body.cases ? body.cases.map((c) => c.name).join('; ')
      : ROW_SUMMARIES[file] ?? body.description;
  return `| \`${file}\` | ${what} |`;
}
