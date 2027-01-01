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

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart';

Uint8List hmacSHA256Digest(Uint8List key, Uint8List data) =>
    sha256.hmac.by(key).convert(data).bytes;

(Uint8List encKey, Uint8List macKey) getEncAndMacKeys(
  String passphrase,
  String passphraseSalt,
  int kdfType,
  int kdfIterations,
  int? kdfMemory,
  int? kdfParallelism,
) {
  final Uint8List password = toUtf8(passphrase);
  final Uint8List salt = toUtf8(passphraseSalt);
  const int keyLength = 32;
  late Uint8List key;
  if (kdfType == 0) {
    key = sha256
        .pbkdf2(salt, iterations: kdfIterations, keyLength: keyLength)
        .convert(password)
        .bytes;
  } else if (kdfType == 1) {
    key = Argon2(
      hashLength: keyLength,
      iterations: kdfIterations,
      parallelism: kdfParallelism ?? 4,
      memorySizeKB: (kdfMemory ?? 64) * 1024,
      salt: sha256.convert(salt).bytes,
    ).convert(password).bytes;
  } else {
    throw ArgumentError('Unknown KDF type');
  }

  final Uint8List encKey = sha256
      .hkdf(info: toUtf8('enc'), keyLength: keyLength)
      .expand(key)
      .bytes;
  final Uint8List macKey = sha256
      .hkdf(info: toUtf8('mac'), keyLength: keyLength)
      .expand(key)
      .bytes;

  return (encKey, macKey);
}

/// PKCS7 padding before AES-CBC encryption.
Uint8List pad(Uint8List bytes, int blockSizeBytes) {
  final int padLength = blockSizeBytes - (bytes.length % blockSizeBytes);
  final Uint8List padded = Uint8List(bytes.length + padLength)
    ..setAll(0, bytes);
  Padding.pkcs7.pad(padded, bytes.length);
  return padded;
}

/// PKCS7 unpadding after AES-CBC decryption.
Uint8List unpad(Uint8List bytes) => Padding.pkcs7.unpad(bytes, bytes.length);

/// Encrypts/Decrypts [sourceText] with symmetric [key] and initialization
/// vector [iv].
///
/// To encrypt, set [encrypt] to true. To decrypt, set [encrypt] to false.
Uint8List aesCbc(
  Uint8List key,
  Uint8List iv,
  Uint8List sourceText,
  bool encrypt,
) {
  final AESCBC cbc = AES(key).cbc(padding: Padding.none);
  return encrypt
      ? cbc.encrypt(sourceText, iv: iv)
      : cbc.decrypt(sourceText, iv: iv);
}
