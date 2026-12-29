# Treage threat model

Treage encrypts and recovers files on a trusted host with age and a Trezor.
This model covers the CLI, its installed packages and the release process.
Record validation results separately for each reviewed commit.

## Assets and data flow

Protect file contents, each per-file age identity, the file key managed by
age, PIN input, passphrases, pairing codes and credentials. Preserve the
source and existing files. Recovery requires both output files and access
to the original wallet with the same passphrase, if enabled.

```mermaid
flowchart LR
    user[User]
    subgraph host[Trusted host]
        cli[Treage]
        keygen[age-keygen]
        age[age]
        store[(Host keyring)]
        plain[(Plaintext)]
    end
    subgraph device[Device boundary]
        wallet[Trezor]
    end
    subgraph storage[Untrusted storage]
        cipher[.age]
        meta[.treage]
    end
    user -->|Paths and prompts| cli
    user -->|Device confirmation| wallet
    cli <-->|Pairing credentials| store
    keygen -->|Fresh identity| cli
    cli -->|Recovered identity for validation| keygen
    cli <-->|SLIP-0011 request and result| wallet
    cli -->|Identity via stdin| age
    plain <-->|File contents| age
    age <-->|Ciphertext| cipher
    cli <-->|Recovery metadata| meta
```

- **Encryption.** Treage sends a padded private key to the Trezor and the
  original identity to age. It publishes the ciphertext and metadata
  containing the encrypted private key after both operations succeed.
- **Decryption.** Treage reads the metadata and asks the Trezor to decrypt
  the private key. After confirmation, Treage checks the recovered identity
  with `age-keygen` and passes it to age. Treage cannot identify the wallet
  used to create the files. Both plaintext and private identity reach the host.

## Entry points and trust boundaries

| Input and source | Trust assumption |
| --- | --- |
| CLI options, paths and terminal input from the user | The user chooses a private directory, keeps paths stable and uses a trusted terminal. File names may disclose information. |
| `.age` and `.treage` from storage or another person | An attacker can read, replace, mix, replay, truncate or delete either file. Treat both as untrusted on recovery. |
| Host environment and executables | Trust the OS, Python, dependencies, keyring backend, `TREZOR_PATH`, `TREAGE_AGE_DIR`, both age tools and any symlink targets. |
| USB or Bluetooth device and user approval | Trust the selected device and firmware. The user checks the pairing code and label. The device sees a host-supplied label and cannot verify a file or destination. |
| Source changes, release inputs and downloaded packages | Trust the repository owner, protected workflows, release app, runners, build tools and distribution channels. Contributors can propose changes. Only the owner approves publication. |

## Threats and review priorities

Review **high** priorities first. A failure can expose a secret, release a
key without intended approval, destroy data or compromise distributed code.
**Medium** priorities concern misleading information and loss of provenance
where a user must independently choose or trust a file. Priorities reflect
impact and how directly untrusted input reaches the operation.

### High — Disclosure through files or the host

An observer with both outputs might recover plaintext if Treage writes a
private identity to metadata. Other users or processes might see secrets
in terminal output, arguments, logs or temporary files.

**Controls.** Each encryption requests a fresh hybrid identity. Treage
stores the encrypted private key, pipes the identity to age, suppresses
child diagnostics and disables logging during operations. It requests
hidden terminal input for secrets.

**Verify.** Trace identities and credentials through success, cancellation
and errors. Inspect both outputs, arguments, environment, logs and temporary
files. Check permissions on tentative plaintext and repeat encryption of
the same input.

### High — Substituted age tools

A substituted program can read a private identity or plaintext.

**Controls.** Treage requires an absolute directory with executable
`age` and `age-keygen`. Each operation selects its own binary and flags.
File paths are absolute. Treage launches without a shell or a PATH search.

**Verify.** Check missing, relative and incomplete directories, competing
tools on PATH, names beginning with a dash and invalid operations.
An absolute path alone cannot establish the origin or integrity of a tool.

### High — Unintended pairing or key release

A user may pair with the wrong host, leave credentials on a shared machine
or approve a misleading label.

**Controls.** THP pairing is explicit. Treage stores credentials through
the host keyring and can forget local pairings. Decryption requests
device confirmation using the recorded derivation path, label and
confirmation policy.

**Verify.** Check unpaired and already paired devices, interrupted prompts,
credential store failures and session cleanup. Verify the device request
and cancellation path. Record which checks used hardware.

### High — Malicious metadata or invalid file pairs

Altered metadata may trigger an unintended device operation or mislead
someone performing manual recovery. A wrong wallet or damaged ciphertext
can lead to incorrect or partial output.

**Controls.** Treage limits metadata to 1 MiB and checks the required JSON
fields before device access. It ignores embedded recovery instructions.
Treage checks padding, requires one native hybrid identity, validates it
with `age-keygen -y` and waits for age to succeed before publishing plaintext.

**Verify.** Exercise malformed fields, unexpected identities, mismatched
files and partial output followed by failure. Confirm metadata cannot set
output paths. Compare manual recovery steps against a trusted README.

### High — Data loss or incomplete output

Conflicting paths, write failures or interruption can destroy an existing
file or leave an incomplete pair.

**Controls.** Treage checks destinations, stages files in their destination
directories, flushes and closes them before renaming, and attempts rollback
if publication fails.

**Verify.** Test collisions, dangling links and failed writes. Interrupt
each rename. Check that failure publishing `.treage` removes the new `.age`
where possible and preserves the source. Inspect cleanup diagnostics.

### High — Substituted packages or vulnerable dependencies

A distribution may differ from the reviewed source or pull in a vulnerable
dependency. A compromised release credential can affect future releases.

**Controls.** Protected branches and tags, owner approval, checks on the
tagged SHA, isolated package installs, dependency audits and digest checks
limit substitution. PyPI publication uses Trusted Publishing. The release
app can write directly to main for the version bump.

**Verify.** Review workflow permissions, app access, tag targets and artifact
digests. Compare the candidate and final SHA, package versions, dependency
audits and public installations. The owner checks the scan result and
revision separately from the workflow's attachment checks.

### Medium — File substitution and replay

An older or substituted valid pair may decrypt successfully.

**Controls.** The device shows the supplied label for the user to check.
Treage provides no independent proof of origin or freshness.

**Verify.** Confirm that renaming either the `.age` or the `.treage` file
leaves the original label unchanged. Check that the recovery instructions
explain the limits of device confirmation.

## Residual risks and validation

The `.treage` file stores the label in plaintext. For files encrypted
with Treage, the label includes the original filename.

Metadata is unauthenticated. PKCS#7 supplies padding only. Loss of either
file or wallet access can prevent recovery. A new host can pair separately.
A compromised host can capture secrets during use. This review excludes
the internals of age, firmware, transport protocols, the OS and keyring.

Concurrent filesystem changes are outside scope. Publishing two files is
not atomic. A crash or failed cleanup can leave incomplete output or
temporary plaintext. Secure erasure of files, memory, swap and crash dumps
is outside Treage's control.

For each candidate, compare the reviewed SHA with the scan target and CI
run. Use tests, code review and available device evidence to evaluate the
controls above. Identify gaps and unresolved risks before approval. Review
the model again when entry points, trust assumptions or release permissions
change. Repeat validation for any changed candidate.
