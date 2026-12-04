# Asymmetric Mode

The symmetric master key is great for one person or a small trusted team — but it has to be distributed out-of-band, and revoking one person means rotating the key for everyone. For teams, dotseal offers an **opt-in asymmetric mode** modeled on SOPS + `age`, using the post-quantum hybrid **ML-KEM-768 + X25519** with no dependency beyond `cryptography`.

## How it works (envelope encryption)

1. A single random **data key (DEK)** encrypts every value in the file (exactly like the symmetric path).
2. The DEK is then **wrapped** once per recipient with HPKE (RFC 9180): ML-KEM-768 + X25519 → HKDF-SHA256 → AES-256-GCM. Both halves of the hybrid have to be broken to recover it.
3. Each developer unwraps the DEK with their own private key, then decrypts the values.

The body grows `O(variables)`; the recipient header grows `O(developers)`. Adding a teammate appends one small header line — **no value re-encryption, and no secret is ever transferred between people.**

## Workflow

```bash
# 1. Each developer generates their own key pair, once.
#    Writes .dotseal.prv (gitignored, mode 0600) and prints the PUBLIC key.
dotseal keygen

# 2. Encrypt for one or more recipients (their public keys, dsk-pq-pub-...).
dotseal encrypt --recipient dsk-pq-pub-ALICE... --recipient dsk-pq-pub-BOB...

# 3. Each recipient decrypts with their own private key (auto-discovered
#    from .dotseal.prv, or pass it explicitly).
dotseal decrypt --private-key-file .dotseal.prv

# 4. Grant a new teammate access later (you must already be a recipient).
#    Refused when your slot does not open the file's values (a slot copied in
#    from another file) or when the file has no sealed values yet. It lists the
#    variables it shares: check they belong to this file, because a writer can
#    swap in another file's slot together with that file's values.
dotseal add-recipient dsk-pq-pub-CAROL... .env.enc --private-key-file .dotseal.prv

# 5. Revoke a teammate's slot.
dotseal rm-recipient dsk-pq-pub-CAROL... .env.enc
```

Public keys (`dsk-pq-pub-...`) are safe to commit/share; private keys (`dsk-pq-prv-...`) must stay secret. You can keep a list of recipients in a file (one `dsk-pq-pub-...` per line, `#` comments allowed) and pass it with `--recipients-file`.

## Key resolution

The private key is resolved in this order (first match wins):

1. An explicit `--private-key` argument (CLI) or `private_key=` argument (loader).
2. An explicit `--private-key-file` path (an error if the file does not exist).
3. The `DOTSEAL_PRIVATE_KEY` environment variable.
4. A local `.dotseal.prv` file (searched for in the current directory and upward).

`dotseal decrypt`, `dotseal edit`, and `load_env()` **auto-detect** whether a file is symmetric or asymmetric from its metadata — you just supply the matching key material.

## Migrating from X25519-only keys (`v=2`)

Files wrapped for `dsk-pub-...` keys can still be read, edited and pruned with `rm-recipient`, but X25519 alone is not safe against a quantum computer, and nothing new is wrapped that way (no `encrypt`, no `add-recipient`). `set` and `edit` warn about such files.

First upgrade dotseal everywhere that reads the files (laptops, CI, production, version pins). Older releases cannot read `v=3`: they report a wrong or missing master key.

```bash
# 1. Every developer, and whoever owns the CI key, creates a new key OUTSIDE
#    the repository and shares the public half. (`dotseal pubkey
#    --private-key-file ~/dotseal-pq.prv` prints it again.)
dotseal keygen --out ~/dotseal-pq.prv

# 2. One current recipient lists all the new public keys, CI included, in
#    recipients.txt and rotates EVERY asymmetric file, then commits them.
dotseal rotate .env.enc --private-key-file .dotseal.prv --recipients-file recipients.txt

# 3. After pulling the rotated files, each developer swaps the keys. The backup
#    keeps old commits readable.
mv .dotseal.prv ~/dotseal-x25519.prv
mv ~/dotseal-pq.prv .dotseal.prv
```

Check that `.dotseal.prv` is listed in `.gitignore`. If you use `DOTSEAL_PRIVATE_KEY` (for example in CI), update it together with the rotated files.

Old commits keep the X25519-wrapped data key. If a secret has to stay confidential for years, change the secret itself after migrating.

## What encryption does not prove

Anyone can encrypt to a public key, so a file does not show who wrote it. Someone with write access can replace it with their own values under a data key they know, and read whatever you add to it afterwards. Review changes to encrypted files, including the `# dotseal` lines, like code.

## Same name, different value per developer?

Envelope encryption gives every recipient the **same** value for a variable. If you genuinely need different developers to receive *different values for the same variable name*, that requires storing one ciphertext per developer for that variable — a separate "per-recipient override" concept that is not part of this release.

## Revocation caveat

`rm-recipient` drops a recipient's wrapped-DEK slot but does **not** rotate the DEK, so a removed recipient can still decrypt older committed versions from git history. To fully revoke, re-encrypt from cleartext (which generates a fresh DEK).

## Programmatic API

```python
from dotseal import (
    generate_recipient_keypair,
    encrypt_text_asymmetric,
    decrypt_text_asymmetric,
)

priv, pub = generate_recipient_keypair()
enc = encrypt_text_asymmetric("FOO=bar\n", [pub])   # -> ".env.enc" text
cleartext = decrypt_text_asymmetric(enc, priv)       # -> ".env" text
```

## See also

- [File Format](FILE_FORMAT.md): `v=3` (and legacy `v=2`) on-disk layout details.
- [Usage and CLI](USAGE.md): command usage and options.
- [Key Management](KEY_MANAGEMENT.md): rotation and handling guidance.
