// The primitives of FSharp.Wasm.Crypto.Browser, from the noble libraries: X-Wing (ML-KEM-768 with X25519), AES-256-GCM, HKDF-SHA-256, and Ed25519 with ML-DSA-65.
// Importing this file installs them on globalThis.fwCrypto.  Synchronous, so a WebAssembly module calls them like its own functions.
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { gcm } from "@noble/ciphers/aes.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

const utf8 = new TextEncoder(), text = new TextDecoder("utf-8", { fatal: true });
const random = (n) => crypto.getRandomValues(new Uint8Array(n));
const b64 = (bytes) => btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(""));
const bytes = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const join = (...parts) => Uint8Array.from(parts.flatMap((p) => [...p]));
// one secret, two uses that must not meet: the key pair and the data key are derived under their own labels
const derive = (ikm, info) => hkdf(sha256, ikm, undefined, utf8.encode(`fw-crypto/v1/${info}`), 32);
const pair = (secret) => xwing.keygen(derive(bytes(secret), "kem"));
// both signatures must hold: one algorithm falling does not let anybody sign
const signer = (secret) => ({ ed: derive(bytes(secret), "sig/ed25519"), ml: ml_dsa65.keygen(derive(bytes(secret), "sig/ml-dsa-65")) });
const ED = 32, EDSIG = 64;
const encrypt = (key, context, plain) => {
    const iv = random(12);
    return join(iv, gcm(key, iv, utf8.encode(context)).encrypt(plain));
};
const decrypt = (key, context, box) => gcm(key, box.subarray(0, 12), utf8.encode(context)).decrypt(box.subarray(12));
const orNothing = (f) => { try { return f(); } catch { return ""; } };
const KEM = xwing.lengths.cipherText;

globalThis.fwCrypto = {
    suite: () => "x-wing+aes-256-gcm+hkdf-sha-256+ed25519+ml-dsa-65/1",
    verifyKey: (secret) => { const k = signer(secret); return b64(join(ed25519.getPublicKey(k.ed), k.ml.publicKey)); },
    sign: (secret, message) => {
        const k = signer(secret), m = utf8.encode(message);
        return b64(join(ed25519.sign(m, k.ed), ml_dsa65.sign(m, k.ml.secretKey)));
    },
    verify: (key, message, signature) => {
        try {
            const k = bytes(key), s = bytes(signature), m = utf8.encode(message);
            return ed25519.verify(s.subarray(0, EDSIG), m, k.subarray(0, ED)) && ml_dsa65.verify(s.subarray(EDSIG), m, k.subarray(ED));
        } catch { return false; }
    },
    random: () => b64(random(32)),
    publicKey: (secret) => b64(pair(secret).publicKey),
    wrap: (publicKey, context, secret) => {
        const { cipherText, sharedSecret } = xwing.encapsulate(bytes(publicKey));
        return b64(join(cipherText, encrypt(derive(sharedSecret, "wrap"), context, bytes(secret))));
    },
    unwrap: (secret, context, box) => orNothing(() => {
        const all = bytes(box);
        const shared = xwing.decapsulate(all.subarray(0, KEM), pair(secret).secretKey);
        return b64(decrypt(derive(shared, "wrap"), context, all.subarray(KEM)));
    }),
    seal: (secret, context, plain) => b64(encrypt(derive(bytes(secret), "data"), context, utf8.encode(plain))),
    open: (secret, context, box) => orNothing(() => "+" + text.decode(decrypt(derive(bytes(secret), "data"), context, bytes(box)))),
    xor: (a, b) => { const y = bytes(b); return b64(bytes(a).map((v, i) => v ^ y[i])); },
};
