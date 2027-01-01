# Security

> [!CAUTION]
> Bitwarden Backup Decryptor is an **unofficial** third-party application. It is **not affiliated** with Bitwarden, Inc., and it is **not endorsed** by Bitwarden, Inc. Use it at your own risk.

Bitwarden Backup Decryptor is an offline command-line tool for Windows, macOS and Linux. You run it from a terminal, type your backup password, and it prints your vault or a password audit. This page explains how to report a security problem with it, and which risks are already known.

It is not a library. Using its code inside another Dart or Flutter program is not supported.

## Reporting a problem

Please report it privately: open the repository's [Security tab](https://github.com/elliotwutingfeng/bitwarden_backup_decryptor/security) and choose **Report a vulnerability**. If that button is missing, open an issue that only asks for a private contact, without any details of the problem.

**Never send a real backup file or a real password.** Reproduce the problem with one of the `test/encrypted_test_*.json` files, whose password is `passphrase`, or with an export from a throwaway Bitwarden account.

Tell us the command you ran, what happened, what you expected, the version or commit you used, your operating system and the output of `dart --version`.

Fixes go to the `main` branch and into a new release. Older versions are not patched. Details are published once the fix is there, with attribution to you if you want it.

## What to report

- The tool accepts a wrong password, or decrypts a backup whose encrypted data was modified.
- Your password, a key or vault content ends up somewhere other than the intended output, such as in an error message, a file or a network request.
- The password is visible as plaintext while you type it.
- The audit report reveals item names or usernames, or a password in it can send control codes to your terminal.
- A crafted encrypted backup file makes the tool run code, make network requests, or read or change other files.

Other bugs can go in a public issue, including a valid backup that fails to decrypt or an audit that misses a weak password. The rule about real backups and passwords applies there too.

## Known limits

These follow from what the tool does, so they are not vulnerabilities:

- **The output is plaintext.** Anyone who can see your screen, your terminal history or a file you redirect the output to can read your passwords. See the [safety precautions](README.md#safety).
- **The computer must be trustworthy.** The tool cannot protect you from malware, or from someone who controls your account on that machine.
- **Secrets stay in memory until the tool exits.** The password, keys and decrypted vault are not wiped, and the operating system may write them to swap or a crash dump.
- **The encrypted backup file decides how much work is needed.** Its key derivation settings are used before the password can be checked, so a tampered file can use a lot of memory and time. Only open backups you trust.
- **An encrypted backup is only as strong as its password.** Anyone with a copy of the file can try passwords against it without using this tool.

## Problems in other projects

Problems with the export format or with Bitwarden's own apps should go to Bitwarden. Encryption and hashing come from [cipherlib](https://pub.dev/packages/cipherlib), and password scores come from [zxcvbnm](https://pub.dev/packages/zxcvbnm), so flaws in those packages should go to their maintainers. If you are not sure where a problem belongs, report it here.
