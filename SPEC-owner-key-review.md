# SPEC — Owner signing key for device orders (Wundervault computer jobs r2, §0.1 rev 5)

## Context
Wundervault: a zero-knowledge secrets vault. The site (server) relays everything but must never be able to
read secrets or AUTHOR owner actions. A "device" (computer) runs a "helper app" (Node daemon, root-installed,
runs as a system account). Devices are paired once: the device uploads a P-256 key (+ ML-KEM-768 key signed by it);
the owner types the device's pairing code into the vault page, compares a fingerprint and confirms.

Owner orders to a device (here: `cjob-set`, a scheduled job) are sealed TO the device (WVB2: P-256 ECDH +
ML-KEM-768 → AES-GCM). The seal proves the recipient only; the site holds the device's public key and could
write an order itself. **This change makes every order carry the owner's signature.** Devices must work with
NO agent connected (so the older per-agent vault-key HMAC can't be used).

Threat model: the site backend/DB/relay is hostile. The page's JavaScript is trusted (served integrity is a
separate problem, out of scope). An agent (AI) may have a non-root account on the device and may read the
terminal; it must not be able to complete the pin step for the owner.

## Design
- Owner signing key = Ed25519 + ML-DSA-65, both derived in the browser from the vault master (escrow) key:
  seeds = HKDF-SHA256(master, salt=32 zero bytes, info='wv-owner-sign-ed25519-1' / 'wv-owner-sign-mldsa65-1').
  Never stored or sent. The master key is stable across passphrase change and recovery.
- Signed order (inside the seal): `{v:1, kind, o:<order JSON text>, sig:{ed25519, mldsa65}}`, both signatures
  over UTF-8 `wv-owner-order-1\n<device fp>\n<kind>\n<o>`. Device: exact keys, base64 exact lengths, kind must
  equal the expected kind, BOTH signatures verify against the pinned key, only then parse `o` and run the
  existing validation (expiry, version, broker fp, etc.).
- Pinning: at pairing confirm, the page seals `{type:'owner-pin', v:1, fp, ed25519, mldsa65, issued_at, tag}`
  TO the device and shows an 8-char code (alphabet 23456789ABCDEFGHJKMNPQRSTUVWXYZ, shown XXXX-XXXX).
  tag = HMAC-SHA256(HKDF(code, salt='wv-owner-pin-1', info=fp), 'wv-owner-pin-1\n'+fp+'\n'+ed_b64+'\n'+pq_b64+'\n'+issued_at).
  The pairing terminal (root) asks for the code in place of the old "is that your account? [y/N]"; the device
  opens the offer, checks fp, freshness (10 min + 5 min clock slack), tag; then writes owner-key.json (public
  keys only, 0644, atomic) and only then the paired marker. Because the tag is inside the seal, the site cannot
  test codes offline; a substituted offer needs the code (≈39.6 bits), one owner attempt per run.
- Devices paired earlier: owner presses "Trust this device" (page seals an offer, site keeps it 10 min, owner-only
  POST); `sudo wundervault-agent --trust-vault` fetches it by fingerprint (unauthenticated GET; ciphertext only)
  and asks for the code.
- Site columns: broker_pair_requests.owner_pin; broker_keys.owner_pin_offer, owner_pin_offer_expires_at,
  owner_key_id (unused yet). A bad offer blob → 422 before anything is written.

## Acceptance checks
1. An order sealed to the device but unsigned (the r1 form) is refused before its contents are parsed.
2. Refused: signature by another key; signed for another device; for another kind; any change to `o`; either
   half of the hybrid signature wrong; extra/missing wrapper fields; no pinned key ("does not trust your vault yet").
3. The page's derivation, signing and offer are byte-compatible with the helper (cross-check test).
4. Pinning succeeds only with the code the page showed; a wrong code, other device's offer, stale offer, or an
   offer whose keys were swapped is refused, and nothing is written.
5. Nothing is paired (no marker, no owner key) unless the code check passed.
6. The site cannot open, alter undetectably, or brute-force the offer; it only stores and relays it.
7. Only the device's owner can file a "Trust this device" offer (two-owner test); offers expire in 10 minutes.
8. owner-key.json is refused if it is a symlink, group/other-writable, oversized, or its id doesn't match its keys.
9. The site never receives the code or any private key material.
10. The SITE still accepts an older page's confirm without owner_pin (older helpers keep pairing). A 2.12+ helper
    REFUSES a confirmation without an offer (no downgrade to an unchecked pairing) and tells the owner to reload the vault.
11. No regression in the existing pairing ceremony (fingerprint check, first-claimer rule, expiry).
12. "Trust this device" (an already-paired device): the keys come from the site, so the page shows the fingerprint it
    sealed to beside the code, and --trust-vault prints the device's own fingerprint before asking; the owner types the
    code only if they match (the pairing check, repeated). Without it a site could seal to its own key and guess offline.
