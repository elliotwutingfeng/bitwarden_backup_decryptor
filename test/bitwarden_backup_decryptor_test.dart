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
import 'dart:math';
import 'dart:typed_data';

import 'package:bitwarden_backup_decryptor/src/audit_vault.dart';
import 'package:bitwarden_backup_decryptor/src/cli.dart';
import 'package:bitwarden_backup_decryptor/src/create_test_vault.dart' as ctv;
import 'package:bitwarden_backup_decryptor/src/crypto.dart';
import 'package:bitwarden_backup_decryptor/src/decrypt_vault.dart';
import 'package:cipherlib/codecs.dart';
import 'package:mocktail/mocktail.dart';
import 'package:test/test.dart';

class MockStdin extends Mock implements Stdin {}

final Matcher throwsIncorrectPasswordException = throwsA(
  isA<IncorrectPasswordException>(),
);

final Matcher throwsFileSystemException = throwsA(isA<FileSystemException>());

final Matcher throwsTypeError = throwsA(isA<TypeError>());

void main() {
  group('getPass', () {
    test('Captures passphrase correctly', () {
      final MockStdin stdin = MockStdin();

      when(() => stdin.readLineSync(encoding: utf8))
          .thenReturn(ctv.testPassphrase);
      when(() => stdin.echoMode).thenReturn(false);

      IOOverrides.runZoned(() {
        expect(getPass(), ctv.testPassphrase);
      }, stdin: () => stdin);
    });
  }, timeout: Timeout(Duration(seconds: 30)));

  group('parseArgs', () {
    test('Leaves other arguments for getVault', () {
      final (:List<String> vaultArgs, :int? minScore, :bool silent) = parseArgs(
        ['a.json', '--other'],
      );
      expect(vaultArgs, ['a.json', '--other']);
      expect(minScore, isNull);
      expect(silent, isFalse);
    });
    test('Reads the silent option with and without an audit', () {
      for (final (List<String> args, int? expected) in [
        (['--silent', 'a.json'], null),
        (['a.json', '--silent'], null),
        (['--audit', '--silent', 'a.json'], 3),
      ]) {
        final (:List<String> vaultArgs, :int? minScore, :bool silent) =
            parseArgs(args);
        expect(vaultArgs, ['a.json']);
        expect(minScore, expected);
        expect(silent, isTrue);
      }
    });
    test('Reads the audit options in any order', () {
      for (final (List<String> args, int expected) in [
        (['--audit', 'a.json'], 3),
        (['a.json', '--audit'], 3),
        (['--audit', '--min-score=2', 'a.json'], 2),
        (['--min-score=4', 'a.json', '--audit'], 4),
      ]) {
        final (:List<String> vaultArgs, :int? minScore, :bool silent) =
            parseArgs(args);
        expect(vaultArgs, ['a.json']);
        expect(minScore, expected);
        expect(silent, isFalse);
      }
    });
    test('Rejects an invalid minimum score', () {
      for (final String score in ['1', '5', '-3', '2.5', '0x3', 'a', '']) {
        expect(
          () => parseArgs(['--audit', '--min-score=$score', 'a.json']),
          throwsArgumentError,
          reason: score,
        );
      }
      expect(
        () => parseArgs(['--min-score=3', 'a.json']),
        throwsArgumentError,
      ); // without --audit
    });
  });

  group('getVault', () {
    test('Parses vault correctly', () {
      expect(
        getVault([ctv.testEncryptedVaultFileName['PBKDF2']!['default']!]),
        ctv.testEncryptedVault['PBKDF2']!['default']!,
      );
      expect(
        () => getVault([]),
        throwsA(
          isArgumentError.having(
            (ArgumentError e) => e.message,
            'message',
            'Usage: bitwarden_backup_decryptor '
                '[--silent] [--audit [--min-score=<2-4>]] <filename>',
          ),
        ),
      ); // args too short
      expect(
        () => getVault([
          ctv.testEncryptedVaultFileName['PBKDF2']!['default']!,
          ctv.testEncryptedVaultFileName['PBKDF2']!['default']!,
        ]),
        throwsArgumentError,
      ); // args too long
    });
    test('Rejects invalid file path', () {
      expect(() => getVault(['']), throwsFileSystemException);
    });
    test('Rejects invalid JSON file', () {
      expect(
        () => getVault(['test/bitwarden_backup_decryptor_test.dart']),
        throwsFormatException,
      );
    });
  }, timeout: Timeout(Duration(seconds: 30)));

  group('main', () {
    test('Exits cleanly when stdin is not a terminal', () async {
      final ProcessResult result = await Process.run(
        Platform.resolvedExecutable,
        [
          'bin/bitwarden_backup_decryptor.dart',
          ctv.testEncryptedVaultFileName['PBKDF2']!['default']!,
        ],
      );
      expect(result.exitCode, 1);
      expect(result.stdout, isEmpty);
      expect(result.stderr, isNot(contains('Unhandled exception')));
    });
    test('Accepts --audit before or after the filename', () async {
      final String fileName =
          ctv.testEncryptedVaultFileName['PBKDF2']!['default']!;
      for (final List<String> args in [
        ['--audit', fileName],
        [fileName, '--audit'],
      ]) {
        final ProcessResult result = await Process.run(
          Platform.resolvedExecutable,
          ['bin/bitwarden_backup_decryptor.dart', ...args],
        );
        expect(result.exitCode, 1); // stdin is not a terminal
        expect(result.stdout, isEmpty);
        expect(result.stderr, isNot(contains('Usage')));
      }
    });
  }, timeout: Timeout(Duration(seconds: 30)));

  group('decryptVault', () {
    for (final String strength in ['default', 'maximum']) {
      test(
        'Correct password -> Decryption success | KDF settings: $strength',
        () {
          expect(
            decryptVault(
              ctv.testEncryptedVault['PBKDF2']![strength]
                  as Map<String, dynamic>,
              ctv.testPassphrase,
            ),
            ctv.testPlainTextVault,
          );
          expect(
            decryptVault(
              ctv.testEncryptedVault['Argon2id']![strength]
                  as Map<String, dynamic>,
              ctv.testPassphrase,
            ),
            ctv.testPlainTextVault,
          );
        },
        tags: strength,
      );

      test(
        'Wrong password -> Decryption failure | KDF settings: $strength',
        () {
          for (final String wrongPassphrase in ['', '${ctv.testPassphrase}A']) {
            expect(
              () => decryptVault(
                ctv.testEncryptedVault['PBKDF2']![strength]
                    as Map<String, dynamic>,
                wrongPassphrase,
              ),
              throwsIncorrectPasswordException,
            );
            expect(
              () => decryptVault(
                ctv.testEncryptedVault['Argon2id']![strength]
                    as Map<String, dynamic>,
                wrongPassphrase,
              ),
              throwsIncorrectPasswordException,
            );
          }
        },
        tags: strength,
      );
    }
    test('Wrong vault format -> Decryption failure', () {
      expect(
        () => decryptVault(jsonDecode('') as Map<String, dynamic>, ''),
        throwsFormatException,
      );
      expect(
        () => decryptVault(
          jsonDecode(
            '{"salt":"","kdfType":1,"kdfIterations":1,'
            '"kdfMemory":1,"kdfParallelism":1,'
            '"encKeyValidation_DO_NOT_EDIT":""}',
          ) as Map<String, dynamic>,
          '',
        ),
        throwsFormatException,
      );
      expect(
        () => decryptVault(
          jsonDecode(
            '{"salt":null,"kdfType":null,"kdfIterations":null,'
            '"kdfMemory":null,"kdfParallelism":null}',
          ) as Map<String, dynamic>,
          '',
        ),
        throwsTypeError,
      );
      expect(
        () => decryptVault(
          jsonDecode(
            '{"salt":"","kdfType":999,"kdfIterations":1,'
            '"kdfMemory":1,"kdfParallelism":1}',
          ) as Map<String, dynamic>,
          '',
        ),
        throwsArgumentError,
      );
    });
  }, timeout: Timeout(Duration(minutes: 15)));

  group('createTestVault', () {
    for (final String strength in ['default', 'maximum']) {
      test('Encrypts correctly | KDF settings: $strength', () {
        expect(
          jsonDecode(ctv.createTestVault(0, strength)),
          ctv.testEncryptedVault['PBKDF2']![strength]!,
        );
        expect(
          jsonDecode(ctv.createTestVault(1, strength)),
          ctv.testEncryptedVault['Argon2id']![strength]!,
        );

        expect(
          () => ctv.createTestVault(1, 'notAStrength'),
          throwsArgumentError,
        );
        expect(() => ctv.createTestVault(2, strength), throwsArgumentError);
      }, tags: strength);
    }
  }, timeout: Timeout(Duration(minutes: 15)));

  group('findWeak', () {
    // Scores in the comments are from the original zxcvbn 4.4.
    test('Finds passwords with a zxcvbn score below the minimum', () {
      const List<String> passwords = [
        'velvet-anchor-mosaic-thunder-pickle', // 4
        'kT9#vQz2L', // 3
        'Summer2023!', // 2
        'Password123!', // 1
        'password', // 0
      ];
      for (final (int minScore, List<String> expected) in [
        (2, ['password', 'Password123!']),
        (3, ['password', 'Password123!', 'Summer2023!']),
        (4, ['password', 'Password123!', 'Summer2023!', 'kT9#vQz2L']),
      ]) {
        expect(findWeak(passwords, minScore), expected);
      }
    });
    test('Finds weak passwords in languages other than English', () {
      // zxcvbn-ts 3.0.4 scores each of them 1 with all of its languages.
      const List<String> passwords = [
        'Schmetterling7',
        'Geburtstag99',
        'dziekuje12',
        'bienvenue2023',
        'mariposa2024',
      ];
      expect(findWeak(passwords, 2), unorderedEquals(passwords));
    });
    test('Accepts passwords with several backslashes', () {
      expect(
        findWeak([
          r'\z\D`%', // 1
          r'543)%R-N(\Xn\tteNL/q', // 4
        ], 3),
        [r'\z\D`%'],
      );
    });
  });

  group('isWithinEdits', () {
    test('Compares the Levenshtein distance with the limit', () {
      final List<int> kitten = 'kitten'.codeUnits;
      final List<int> sitting = 'sitting'.codeUnits;
      expect(isWithinEdits(kitten, sitting, 3), isTrue);
      expect(isWithinEdits(kitten, sitting, 2), isFalse);
      expect(isWithinEdits(sitting, kitten, 3), isTrue);
      expect(isWithinEdits(kitten, kitten, 0), isTrue);
      expect(isWithinEdits(kitten, 'kit'.codeUnits, 2), isFalse);
    });
  });

  group('mustExceedEdits', () {
    test('Never rules out a pair that is within the limit', () {
      final Random random = Random(1);
      List<int> randomText() =>
          List.generate(random.nextInt(9), (_) => 97 + random.nextInt(6));
      int ruledOut = 0;
      for (int i = 0; i < 5000; i++) {
        final List<int> a = randomText();
        final List<int> b = randomText();
        final int maxEdits = random.nextInt(4);
        if (mustExceedEdits(characterBits(a), characterBits(b), maxEdits)) {
          ruledOut++;
          expect(isWithinEdits(a, b, maxEdits), isFalse, reason: '$a $b');
        }
      }
      expect(ruledOut, greaterThan(500));
    });
  });

  group('jaroWinklerDistance', () {
    test("Matches Winkler's published examples", () {
      double distance(String a, String b) =>
          jaroWinklerDistance(a.codeUnits, b.codeUnits);
      expect(distance('MARTHA', 'MARHTA'), closeTo(1 - 0.9611, 0.0001));
      expect(distance('DIXON', 'DICKSONX'), closeTo(1 - 0.8133, 0.0001));
      expect(distance('DWAYNE', 'DUANE'), closeTo(1 - 0.84, 0.0001));
      expect(distance('same', 'same'), 0);
      expect(distance('abc', 'xyz'), 1);
      expect(distance('', ''), 0);
      expect(distance('', 'a'), 1);
    });
  });

  group('dbscan', () {
    List<List<int>> cluster(List<int> points, int minPoints) => dbscan(
      points.length,
      (int a, int b) => (points[a] - points[b]).abs() <= 1,
      minPoints,
    );

    test('Separates clusters from noise', () {
      expect(cluster([10, 1, 50, 2, 11, 3], 2), [
        [0, 4],
        [1, 3, 5],
      ]);
      expect(cluster([], 2), isEmpty);
    });
    test('Does not extend a cluster through border points', () {
      // Only 2 is a core point (1, 1, 2, 3). 4 is only next to border point 3.
      expect(cluster([1, 1, 2, 3, 4], 4), [
        [2, 0, 1, 3],
      ]);
    });
  });

  group('auditVault', () {
    String vaultOf(List<String?> passwords) => jsonEncode({
      'items': [
        for (final String? password in passwords)
          {
            'name': 'Item name',
            'login': {'username': 'user', 'password': password},
          },
      ],
    });

    test('Reports duplicate, similar and weak passwords', () {
      // The strong passphrases of 'Bank' and 'Cloud Storage' are absent.
      expect(auditVault(ctv.testPlainTextVault), r'''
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
''');
    });
    test('Lists the most used duplicate passwords first', () {
      expect(
        auditVault(
          vaultOf([
            for (final String password in ['8629', 'zebra', 'kitten']) ...[
              password,
              password,
            ],
            'kitten',
          ]),
        ),
        contains('''
🚨 Duplicate passwords: 3 passwords, used by 7 logins
Used by 3 logins:
kitten

Used by 2 logins:
8629
zebra

🔔 Similar'''),
      );
    });
    test('Lists the largest group of similar passwords first', () {
      expect(
        auditVault(
          vaultOf([
            for (final String word in ['kitten7', 'zebra99', 'Summer202'])
              for (int i = 0; i < (word == 'Summer202' ? 3 : 2); i++) '$word$i',
          ]),
        ),
        contains('''
🔔 Similar password groups: 3 groups
Summer2020
Summer2021
Summer2022

kitten70
kitten71

zebra990
zebra991

💀 Weak'''),
      );
    });
    test('Separates groups of similar passwords with a blank line', () {
      expect(
        auditVault(
          vaultOf(['Summer2023', 'kitten77', 'Summer2024', 'kitten78']),
        ),
        contains('''
🔔 Similar password groups: 2 groups
Summer2023
Summer2024

kitten77
kitten78

💀 Weak passwords'''),
      );
    });
    test('Uses singular and plural counts', () {
      expect(auditVault(vaultOf([])), '''
🔍 Number of logins with a password: 0 logins

🚨 Duplicate passwords: 0 passwords

🔔 Similar password groups: 0 groups

💀 Weak passwords (zxcvbn score below 3): 0 passwords
''');
      expect(
        auditVault(vaultOf(['8629', '8629', 'kitten', 'kitten', 'kitten'])),
        contains('🚨 Duplicate passwords: 2 passwords, used by 5 logins\n'),
      );
      expect(auditVault(vaultOf(['8629'])), endsWith(': 1 password\n8629\n'));
    });
    test('Applies the chosen minimum score', () {
      expect(
        auditVault(vaultOf(['Summer2023!', 'password']), minScore: 2),
        endsWith(
          '\n💀 Weak passwords (zxcvbn score below 2): 1 password\npassword\n',
        ),
      );
    });
    test('Skips logins without a password', () {
      expect(
        auditVault(vaultOf([null, '', '8629'])),
        startsWith('🔍 Number of logins with a password: 1 login\n'),
      );
    });
    test('Escapes only control characters', () {
      expect(
        auditVault(vaultOf(['a\n\x1b[2J"\\é', 'a\n\x1b[2J"\\é'])),
        contains('\nUsed by 2 logins:\na\\x0a\\x1b[2J"\\é\n'),
      );
    });
    test('Rejects a vault without items', () {
      expect(() => auditVault('{}'), throwsTypeError);
    });
  });

  group('aesCbc', () {
    test('Reject arguments with invalid lengths', () {
      expect(
        () => aesCbc(Uint8List(0), Uint8List(16), Uint8List(16), true),
        throwsArgumentError,
      );
      expect(
        () => aesCbc(Uint8List(16), Uint8List(0), Uint8List(16), true),
        throwsArgumentError,
      );
      expect(
        () => aesCbc(Uint8List(16), Uint8List(16), Uint8List(17), true),
        throwsStateError,
      );
      expect(
        aesCbc(Uint8List(16), Uint8List(16), Uint8List(16), true),
        fromBase64('ZulL1O-KLDuITPpZyjQrLg==', codec: Base64Codec.urlSafe),
      );
    });
  }, timeout: Timeout(Duration(seconds: 30)));
}
