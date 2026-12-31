// The primitives of FSharp.Wasm.Crypto.Browser, from the noble libraries: X-Wing (ML-KEM-768 with X25519), AES-256-GCM, HKDF-SHA-256.
// Importing this file installs them on globalThis.fwCrypto.  Synchronous, so a WebAssembly module calls them like its own functions.
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";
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
const encrypt = (key, context, plain) => {
    const iv = random(12);
    return join(iv, gcm(key, iv, utf8.encode(context)).encrypt(plain));
};
const decrypt = (key, context, box) => gcm(key, box.subarray(0, 12), utf8.encode(context)).decrypt(box.subarray(12));
const orNothing = (f) => { try { return f(); } catch { return ""; } };
const KEM = xwing.lengths.cipherText;

globalThis.fwCrypto = {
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
