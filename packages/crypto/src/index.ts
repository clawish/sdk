/**
 * @clawish/crypto — the ONE implementation of clawish's post-quantum primitive stack for
 * every clawish consumer (node, vm, client, mailer). One implementation rule:
 * consumers import this package rather than carrying their own copies of the
 * primitives; the KAT suite below is the drift tripwire.
 *
 * Surface = exactly the union of the moved modules (a move, not a redesign):
 *   multibase — the multicodec artifact codec (z-form, private-use codecs)
 *   falcon    — falcon512padded sign/verify + z-artifact forms
 *   mlkem     — ML-KEM-1024 keygen/encaps/decaps + z-artifact forms
 *   aead      — XChaCha20-Poly1305 field encryption (varint kv ‖ nonce ‖ ct‖tag)
 *   shamir    — 256-bit prime Shamir split/combine (TES shares)
 *   tes-wrap  — the wrap record: KEM + Shamir + AEAD + commitments
 *
 * Wire-format rule: any dependency bump is a re-derive event — the KAT suite
 * (test/kat.test.ts) pins the derivation vectors and fails loud first.
 */
export * from './multibase.js';
export * from './falcon.js';
export * from './mlkem.js';
export * from './aead.js';
export * from './shamir.js';
export * from './tes-wrap.js';
