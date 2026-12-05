/// <reference types="vite/client" />
import { describe, expect, it } from 'vitest';
import { parseAcvpJson, parseExpectedResults, runKatVectors } from '../kat';
import prompt from './fixtures/acvp-pure/prompt.json?raw';
import expectedResults from './fixtures/acvp-pure/expectedResults.json?raw';

describe('NIST ACVP external pure ML-DSA signatures', () => {
    const { vectors } = parseAcvpJson(prompt);
    const expected = parseExpectedResults(expectedResults);

    for (const variant of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const) {
        it(`matches both published ${variant} verdicts`, async () => {
            const cases = vectors.filter(v => v.parameterSet === variant);
            expect(cases).toHaveLength(2);
            const result = await runKatVectors(variant, cases, cases.length, expected);
            expect(result.skipped).toBe(0);
            expect(result.expectedMismatches).toBe(0);
            expect(result.vectors.map(v => v.expectedPassed)).toEqual([true, false]);
            expect(result.vectors.map(v => v.verifyOk)).toEqual([true, false]);
        });
    }
});
