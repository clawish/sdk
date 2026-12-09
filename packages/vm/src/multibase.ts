/**
 * Re-export shim (12-09 @clawish/crypto extraction) — the multibase/multicodec
 * artifact codec moved to @clawish/crypto (the ONE implementation for node,
 * vm, client, mailer). All vm imports keep
 * working through this shim; the package is the single source of truth.
 */
export * from '@clawish/crypto/multibase';
