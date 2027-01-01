# Bitwarden Backup Decryptor

[![Dart](https://img.shields.io/badge/Dart-0175C2?style=for-the-badge&logo=dart&logoColor=white)](https://dart.dev)
[![Coveralls](https://img.shields.io/coverallsCoverage/github/elliotwutingfeng/bitwarden_backup_decryptor?logo=coveralls&style=for-the-badge)](https://coveralls.io/github/elliotwutingfeng/bitwarden_backup_decryptor?branch=main)
[![LICENSE](https://img.shields.io/badge/LICENSE-GPLv3-GREEN?style=for-the-badge)](LICENSE)

Offline command-line tool, not a library, to decrypt and audit backup files exported from [Bitwarden](https://bitwarden.com). This application is not affiliated with Bitwarden, Inc.

Do not add it to your `pubspec.yaml`. It has no public Dart API, and its internals may change in any release. Version numbers describe changes to the commands, options, exit codes and output format only, and may not necessarily follow semantic versioning conventions.

> [!CAUTION]
> Bitwarden Backup Decryptor is an **unofficial** third-party application. It is **not affiliated** with Bitwarden, Inc., and it is **not endorsed** by Bitwarden, Inc. Use it at your own risk.

---

> [!IMPORTANT]
> Bitwarden provides two [encrypted export types](https://bitwarden.com/help/encrypted-export), _account restricted exports_ and _password protected exports_. This tool can only decrypt _password protected exports_.

## Requirements

- **Minimum Dart SDK:** 3.14.0
- **OS:** Either Windows, macOS, or Linux

### Safety

> [!CAUTION]
> This program decrypts your backup file and writes its passwords to stdout in plaintext. By default, this means the passwords will be displayed on the screen.
>
> **Recommended precautions:**
>
> - Do NOT decrypt your backup file in public areas, or in the presence of untrusted persons and surveillance cameras.
> - Do NOT decrypt your backup file on a machine that you suspect to be infected by malware.
> - ENSURE that your terminal session output is not being unintentionally saved or recorded.

## Install

To reduce risk of supply-chain attacks, install only from a clone of this repository. The commands below use the exact dependency versions in `pubspec.lock` and check their content against its hashes.

```bash
git clone https://github.com/elliotwutingfeng/bitwarden_backup_decryptor
cd bitwarden_backup_decryptor
dart pub get --enforce-lockfile
dart install "bitwarden_backup_decryptor@{path: $PWD}"
# You may need to add the Dart SDK's bin directory to your PATH environment variable, if it is not already.
# Usage: bitwarden_backup_decryptor your_backup_file.json
```

## Decrypt vault

**File:** `test/encrypted_test_argon2id.json`

**Password:** `passphrase`

```bash
# Install the exact dependency versions in pubspec.lock, and check that their content is unchanged
dart pub get --enforce-lockfile

# When prompted, enter the password. The password for this file is "passphrase" (without quotes).
dart run bin/bitwarden_backup_decryptor.dart test/encrypted_test_argon2id.json
```

The output should be the content of `test/individual.json` as plaintext.

Add `--silent` to hide the progress messages. The password prompt and any errors are still shown, on stderr.

```bash
dart run bin/bitwarden_backup_decryptor.dart --silent test/encrypted_test_argon2id.json
```

## Password audit

Add `--audit` to check the login passwords in the backup file. The audit report is written to stdout **instead of** the decrypted vault. It shows the affected passwords in plaintext, without item names or usernames.

```bash
dart run bin/bitwarden_backup_decryptor.dart --audit test/encrypted_test_argon2id.json
```

```text
🔍 Number of logins with a password: 7 logins

🚨 Duplicate passwords: 1 password, used by 2 logins
Used by 2 logins:
Summer2023!

🔔 Similar password groups: 1 group
Summer2023!
$ummer2024

💀 Weak passwords (zxcvbn score below 3): 4 passwords
mypassword
8629
$ummer2024
Summer2023!
```

### Duplicate passwords

Passwords (exact duplicates) used by more than one login. The most used passwords are listed first.

### Similar passwords

Groups of passwords with similar spelling, such as `Summer2023!` and `$ummer2024`. If one password in a group leaks, the others in the same group are easy to guess. The largest groups are listed first.

> [!NOTE]
> For similar passwords detection, groups are found with [DBSCAN](https://en.wikipedia.org/wiki/DBSCAN), using a method adapted from [RuleForge](https://doi.org/10.1016/j.fsidi.2025.301865). Letter case and common substitutions such as `@` for `a` are ignored, up to 34% of the characters may differ, and the Jaro-Winkler distance may be at most 0.3. The detector does not consider semantic similarity, such as `blaze` versus `combust`.

### Weak passwords

Passwords that score below the minimum, on a scale from 0 (weakest) to 4 (strongest), with [zxcvbnm](https://pub.dev/packages/zxcvbnm), a Dart version of the [zxcvbn](https://dropbox.tech/security/zxcvbn-realistic-password-strength-estimation) estimator that Bitwarden uses. Passwords are listed from easiest to hardest to guess.

The minimum score is 3 by default, as in Bitwarden. To change it, set `--min-score` to a whole number from 2 to 4.

  ```bash
  dart run bin/bitwarden_backup_decryptor.dart --audit --min-score=4 test/encrypted_test_argon2id.json
  ```

  > [!NOTE]
  > The weak passwords detector accounts for common words from multiple languages (not just English), so the results may be stricter than Bitwarden's.
  >
  > Password history, card codes and custom fields are not checked. No online lookups for breached passwords are made (e.g. <https://haveibeenpwned.com> etc.).

## Testing

Tested on individual vaults as of Bitwarden Version 2024.8.1

### Default KDF settings

```bash
make tests_default
```

### Maximum KDF settings

**Warning:** The following command uses the most resource-intensive KDF settings supported by Bitwarden and will take a long time to run.

**Recommended System Requirements:** 8-Core CPU and at least 8 GB available RAM.

```bash
make tests_maximum
```

### Further reading

- <https://bitwarden.com/help/export-your-data>
- <https://bitwarden.com/help/encrypted-export>
- <https://bitwarden.com/help/what-encryption-is-used>
