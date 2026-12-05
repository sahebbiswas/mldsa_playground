# Pure ML-DSA SigVer fixtures

Source: [NIST ACVP-Server sample prompt and expected results, c719d09](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204). On 2026-12-05, six cases were selected and the JSON was reformatted. All fields in each selected case, including context and expected verdict, are unchanged. See [NIST's notice](NIST-NOTICE.md).

| External pure SigVer group | Accept | Reject |
|---|---:|---:|
| 1 (ML-DSA-44) | 3 | 11 |
| 3 (ML-DSA-65) | 32 | 33 |
| 5 (ML-DSA-87) | 63 | 66 |

CI reads the committed files offline using the normal KAT parser and verifier. These cases check verification of externally supplied signatures. They do not exercise key generation, signing, prehash or external-μ mode.

The portable [pq-crystals reference C verifier](https://github.com/pq-crystals/dilithium/tree/d35ba3fe5449bee3e6d43e1f296c3ca818bd36be) independently reproduced the six expected verdicts using the exact message and context bytes from each case.

## Deterministic cross-verification

`deterministic.json` pins SHA-256 of each raw public key and signature produced by the reference C code. For these public test cases only, the key-generation seed is bytes 00 through 1f and signing uses 32 zero bytes of additional randomness. The ASCII message is `offline interop` and the ASCII context is `mldsa-playground`. The C code verifies its signature before emitting anything. The tests compare the playground signer's output with those exact bytes by digest.

To regenerate, check out the pq-crystals commit linked above and point `ref` at its `ref` directory. From this fixture directory, run the following in Bash. The helper writes only the raw public key followed by the signature. The split offsets for modes 2, 3 and 5 are 1312, 1952 and 2592 bytes, respectively.

```bash
work=$(mktemp -d)
for mode in 2 3 5; do
  cc -O2 -I"$ref" -DDILITHIUM_MODE="$mode" reference.c \
    "$ref"/{sign,packing,polyvec,poly,ntt,reduce,rounding,fips202,symmetric-shake}.c \
    -o "$work/mldsa-reference-$mode" &&
    "$work/mldsa-reference-$mode" > "$work/mldsa-reference-$mode.bin" || exit 1
done
```
