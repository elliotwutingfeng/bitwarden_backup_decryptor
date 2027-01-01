// Offline command-line tool, not a library, to decrypt and audit backup files
// exported from Bitwarden. This application is not affiliated
// with Bitwarden, Inc.
// Copyright (C) 2024 Wu Tingfeng <wutingfeng@outlook.com>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

import 'dart:convert';
import 'dart:io';

import 'package:bitwarden_backup_decryptor/src/audit_vault.dart';
import 'package:bitwarden_backup_decryptor/src/decrypt_vault.dart';

/// Prompt user for password.
String getPass({String prompt = ''}) {
  stderr.write(prompt);
  final bool echoMode = stdin.echoMode;
  stdin.echoMode = false;
  final String passphrase = stdin.readLineSync(encoding: utf8) ?? '';
  stdin.echoMode = echoMode;
  stderr.writeln();
  return passphrase;
}

/// Separate the options in [args] from the arguments for [getVault].
///
/// `minScore` is null if the user did not ask for an audit. `silent` is true if
/// progress messages should be hidden.
({List<String> vaultArgs, int? minScore, bool silent}) parseArgs(
  List<String> args,
) {
  const String option = '--min-score=';
  final List<String> vaultArgs = [];
  bool audit = false;
  bool silent = false;
  int? minScore;
  for (final String arg in args) {
    if (arg == '--audit') {
      audit = true;
    } else if (arg == '--silent') {
      silent = true;
    } else if (arg.startsWith(option)) {
      minScore = int.tryParse(arg.substring(option.length), radix: 10);
      if (minScore == null ||
          minScore < lowestMinScore ||
          minScore > highestMinScore) {
        throw ArgumentError(
          '--min-score must be a whole number from $lowestMinScore to '
          '$highestMinScore',
        );
      }
    } else {
      vaultArgs.add(arg);
    }
  }
  if (minScore != null && !audit) {
    throw ArgumentError('--min-score can only be used with --audit');
  }
  return (
    vaultArgs: vaultArgs,
    minScore: audit ? minScore ?? defaultMinScore : null,
    silent: silent,
  );
}

/// Read encrypted vault content from user prompt.
Map<String, dynamic> getVault(List<String> args) {
  if (args.length != 1) {
    throw ArgumentError(
      'Usage: bitwarden_backup_decryptor [--silent] '
      '[--audit [--min-score=<$lowestMinScore-$highestMinScore>]] <filename>',
    );
  }
  final String filePath = args[0];
  late String vaultContent;
  try {
    vaultContent = File(filePath).readAsStringSync();
  } on FileSystemException catch (e) {
    throw FileSystemException('${e.message}: ${e.path}');
  }
  late Map<String, dynamic> vault;
  try {
    vault = jsonDecode(vaultContent) as Map<String, dynamic>;
  } on FormatException {
    throw FormatException('Failed to parse JSON file. Invalid JSON?');
  }
  final String passphraseSalt = // ignore: unused_local_variable
      vault['salt'] as String;
  final int kdfType = vault['kdfType'] as int; // ignore: unused_local_variable
  final int kdfIterations = // ignore: unused_local_variable
      vault['kdfIterations'] as int;
  final int? kdfMemory = // ignore: unused_local_variable
      vault['kdfMemory'] as int?;
  final int? kdfParallelism = // ignore: unused_local_variable
      vault['kdfParallelism'] as int?;
  final String encKeyValidation = // ignore: unused_local_variable
      vault['encKeyValidation_DO_NOT_EDIT'] as String;
  final String data = vault['data'] as String; // ignore: unused_local_variable

  return vault;
}

// coverage:ignore-start
void main(List<String> args) {
  void terminate(String message) {
    stderr.writeln('⛔ $message');
    exit(1);
  }

  try {
    final (:List<String> vaultArgs, :int? minScore, :bool silent) = parseArgs(
      args,
    );
    void showProgress(String message) {
      if (!silent) {
        stderr.writeln(message);
      }
    }

    final Map<String, dynamic> vault = getVault(vaultArgs);
    final String passphrase = getPass(
      prompt: '🔑 Enter Bitwarden encrypted backup password: ',
    );
    showProgress('🔓 Decrypting...');
    final String plainTextVault = decryptVault(vault, passphrase);
    if (minScore == null) {
      showProgress('');
      stdout.write(plainTextVault);
    } else {
      showProgress('⏳ Generating password audit...');
      final String audit = auditVault(plainTextVault, minScore: minScore);
      showProgress('');
      stdout.write(audit);
    }
  } on FormatException catch (e) {
    terminate(e.message);
  } on IncorrectPasswordException catch (e) {
    terminate(e.message);
  } on FileSystemException catch (e) {
    terminate(e.message);
  } on StdinException catch (e) {
    terminate(e.message);
  } on ArgumentError catch (e) {
    terminate(e.message as String);
  } on TypeError catch (e) {
    terminate(e.toString());
  }
}
// coverage:ignore-end
