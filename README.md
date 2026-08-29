# Puppet Anonymizer

Strips sensitive data out of a Puppet repository — hostnames, IPs, emails,
private keys, SSH keys, passwords, hashes — and replaces it with generic,
consistent placeholders, so you can share the repo publicly or paste it into
an AI chat for debugging without leaking anything real.

Ships as a **single executable**. No runtime, no package manager, nothing
else to install.

## Install

Prebuilt binaries aren't published yet — build one from source (only needed
once; requires the latest stable [Go](https://go.dev) release, currently
1.26+):

```sh
git clone https://github.com/YannLeBezvoet/Puppet-Anonymizer.git
cd Puppet-Anonymizer
go build ./cmd/PuppetAnonymizer
```

You now have a single `PuppetAnonymizer` binary. Move it anywhere on your
`PATH` if you want to run it from other directories.

## Quick start

```sh
./PuppetAnonymizer /path/to/my-puppet-repo
```

This writes an anonymized **copy** next to the original
(`my-puppet-repo-anonymized/`) and prints a summary of what it found. Your
original repo is never touched.

```
anonymized copy written to /path/to/my-puppet-repo-anonymized

findings:
  hash       2 occurrence(s), 2 distinct value(s)
  secret     3 occurrence(s), 3 distinct value(s)
  email      2 occurrence(s), 2 distinct value(s)
  ipv4       1 occurrence(s), 1 distinct value(s)
  fqdn       4 occurrence(s), 4 distinct value(s)
```

You can now share the `-anonymized` folder.

## Usage

```
PuppetAnonymizer [flags] <path-to-repo-or-file>
```

| Flag | Effect |
|---|---|
| *(none)* | Write an anonymized copy next to the source; original untouched. |
| `--output <path>` | Write the anonymized copy to a specific path instead. |
| `--in-place` | Anonymize the given path directly, no copy. |
| `--dry-run` | Just print what would be anonymized — write nothing. |
| `--entropy` | Also flag random-looking quoted strings (API keys, tokens) that don't have a suggestive variable name. Off by default — noisier, see below. |

Point it at a single file instead of a directory and it anonymizes just that
file — no separate flag needed.

```sh
# preview what would be found, no files written
PuppetAnonymizer --dry-run ~/repos/puppet-prod

# anonymize one manifest you want to paste into a chat
PuppetAnonymizer manifests/site.pp

# write the copy somewhere specific
PuppetAnonymizer --output /tmp/shareable ~/repos/puppet-prod
```

## What gets detected

| Category | Examples | Replaced with |
|---|---|---|
| Private keys / certificates | `-----BEGIN RSA PRIVATE KEY-----...` | Redacted placeholder block |
| SSH public keys | `ssh-ed25519 AAAA... user@host` (`ssh_authorized_key`, `sshkey`) | Same key type, fake key material |
| Password hashes | `$6$rounds=...$...`, bcrypt `$2b$...`, bare MD5/SHA1/SHA256/SHA512 hex (also covers git commit refs) | Same format/length, fake digest |
| Secrets by name | Any quoted value assigned to a `password`/`secret`/`token`/`api_key`/`credential`/... variable or Hiera key | `REDACTED-xxxxxxxx` |
| Emails | `admin@acme.com` | `user-xxxxxx@example.com` |
| IPv4 addresses | `10.20.30.40` | An address in the documentation ranges reserved by RFC 5737 |
| Internal hostnames | `db01.prod.acme.com` (3+ labels — plain public domains like `github.com` are left alone) | `host-xxxxxx.example.com` |

Scanned file types: `.pp`, `.yaml`, `.yml`, `.json`, `.erb`, `.epp`.

**The same original value always produces the same placeholder**, everywhere
in the repo. If `db01.prod.acme.com` appears in five files, all five get the
same fake hostname — the structure and relationships in your code stay
intact, which is what makes the anonymized copy actually useful for
debugging.

Values that are Puppet variable references (`"${db_password}"`) are left
alone rather than replaced — replacing them would silently turn a dynamic
reference into a fake literal and change what the code does, not just what
it says.

### `--entropy`: catching secrets without a suggestive name

The default secret detector only catches a value if its variable/key name
looks like a credential (`password`, `token`, ...). `--entropy` additionally
flags any quoted, space-free token of 20+ characters that "looks random"
(e.g. `$vendor_key = 'aQ7mZ2xK9vL4pR1wN8tY3jH6cB0sD5eF'`, where nothing in
the name hints at a secret).

It's off by default because this kind of heuristic can also flag things that
aren't secrets — long non-secret tokens, encoded blobs, etc. Turn it on when
you want a broader safety net and are prepared to eyeball a few extra
findings; leave it off for a quieter, more predictable run.

## How placeholders stay consistent (and why nothing sensitive is stored)

Placeholders are derived deterministically from the original value using a
salted fingerprint (HMAC-SHA256) — **not** from a saved table of real values.
Concretely:

- A random salt is generated the first time you run the tool against a given
  repo, and kept outside any folder you'd share (in your user config
  directory, e.g. `~/.config/puppet-anonymizer/salts` on Linux).
- Re-running the tool on the same repo reuses that salt, so you get the
  exact same placeholders again — useful if you re-share an updated version
  of the repo later in the same debugging conversation.
- Nothing sensitive is ever written to disk by the tool itself: only the
  salt is persisted, and the salt alone doesn't reveal the original values.

## Known limitations

- Secrets must be quoted to be detected by name (`password: 'x'` — an
  unquoted `password: x` is not caught).
- `.eyaml` (hiera-eyaml encrypted data) isn't scanned — its values are
  already encrypted ciphertext, not plaintext secrets.
- `--entropy` and the bare-hex hash detector can both flag non-sensitive
  values that merely look random (long hashes/IDs) — review the report
  before sharing if you've enabled `--entropy`.
