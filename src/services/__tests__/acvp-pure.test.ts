/// <reference types="vite/client" />
import { createHash } from 'node:crypto';
import { getMLDSAInstance, signMessage, uint8ArrayToHex, type MLDSAVariant } from '../mldsa';
import deterministic from './fixtures/acvp-pure/deterministic.json?raw';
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

type ReferenceDigest = {
    variant: MLDSAVariant;
    publicKeySha256: string;
    signatureSha256: string;
};

describe('deterministic signing against the pq-crystals reference', () => {
    const rows: ReferenceDigest[] = JSON.parse(deterministic);
    for (const row of rows) {
        it(`reproduces the reference ${row.variant} key and signature`, () => {
            const seed = Uint8Array.from({ length: 32 }, (_, i) => i);
            const { publicKey, secretKey } = getMLDSAInstance(row.variant).keygen(seed);
            expect(createHash('sha256').update(publicKey).digest('hex')).toBe(row.publicKeySha256);
            const signature = signMessage(row.variant, uint8ArrayToHex(secretKey), 'offline interop', {
                mode: 'pure',
                hashAlg: 'SHA-256', // Ignored in pure mode.
                contextText: 'mldsa-playground',
                deterministic: true,
            });
            expect(createHash('sha256').update(Buffer.from(signature, 'hex')).digest('hex'))
                .toBe(row.signatureSha256);
        });
    }
});
