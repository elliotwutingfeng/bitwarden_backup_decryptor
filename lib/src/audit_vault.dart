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

import 'dart:collection';
import 'dart:convert';
import 'dart:math';

import 'package:zxcvbnm/languages/ar.dart' as ar;
import 'package:zxcvbnm/languages/cs.dart' as cs;
import 'package:zxcvbnm/languages/de.dart' as de;
import 'package:zxcvbnm/languages/en.dart' as en;
import 'package:zxcvbnm/languages/es_es.dart' as es_es;
import 'package:zxcvbnm/languages/fi.dart' as fi;
import 'package:zxcvbnm/languages/fr.dart' as fr;
import 'package:zxcvbnm/languages/id.dart' as id;
import 'package:zxcvbnm/languages/it.dart' as it;
import 'package:zxcvbnm/languages/ja.dart' as ja;
import 'package:zxcvbnm/languages/nl_be.dart' as nl_be;
import 'package:zxcvbnm/languages/pl.dart' as pl;
import 'package:zxcvbnm/languages/pt_br.dart' as pt_br;
import 'package:zxcvbnm/matchers.dart';
import 'package:zxcvbnm/options.dart';
import 'package:zxcvbnm/zxcvbnm.dart';

/// Minimum zxcvbn score, from 0 to 4, unless the user chooses another one.
/// Passwords below it are weak. Bitwarden's weak passwords report uses the same
/// minimum.
const int defaultMinScore = 3;

/// Range that the user can choose the minimum score from.
const int lowestMinScore = 2;
const int highestMinScore = 4;

/// First MDBSCAN radius (eps1): the largest share of characters that may differ
/// between two similar passwords.
const double maxEditShare = 0.34;

/// Second MDBSCAN radius (eps2): the largest Jaro-Winkler distance between two
/// similar passwords.
const double maxJaroWinklerDistance = 0.3;

/// DBSCAN density threshold, counting the point itself. At 2, any two similar
/// passwords are enough to form a cluster.
const int minClusterSize = 2;

/// Common character substitutions, undone before passwords are compared.
const Map<String, String> _substitutions = {
  '!': 'i',
  r'$': 's',
  '0': 'o',
  '1': 'i',
  '2': 'z',
  '3': 'e',
  '4': 'a',
  '5': 's',
  '6': 'g',
  '7': 't',
  '8': 'b',
  '9': 'g',
  '@': 'a',
};

/// Options that are reused for every password.
///
/// zxcvbnm 1.1.2 copies its options for each password, and every copy ranks all
/// dictionary words again, which takes most of the time.
class _ReusedOptions extends Options {
  _ReusedOptions({required super.dictionaries});

  /// Returns these options unchanged, as [findWeak] never overrides any.
  @override
  Options copyWith({
    List<BaseMatcher>? matchers,
    Set<Dictionaries>? dictionaries,
    List<String>? userInputs,
    L33tTable? l33tTable,
    Graph? graph,
    bool? useLevenshteinDistance,
    int? levenshteinThreshold,
    int? l33tMaxSubstitutions,
    int? maxLength,
  }) => this;
}

/// Password strength estimator with the dictionaries of every language that
/// zxcvbnm includes.
final Zxcvbnm _estimator = Zxcvbnm(
  options: _ReusedOptions(
    dictionaries: {
      ...ar.dictionaries,
      ...cs.dictionaries,
      ...de.dictionaries,
      ...en.dictionaries,
      ...es_es.dictionaries,
      ...fi.dictionaries,
      ...fr.dictionaries,
      ...id.dictionaries,
      ...it.dictionaries,
      ...ja.dictionaries,
      ...nl_be.dictionaries,
      ...pl.dictionaries,
      ...pt_br.dictionaries,
    },
  ),
);

/// Find the [passwords] with a zxcvbn score below [minScore], from easiest to
/// hardest to guess.
List<String> findWeak(Iterable<String> passwords, int minScore) {
  final Map<String, double> guesses = {};
  for (final String password in passwords) {
    // zxcvbnm 1.1.2 throws if a password has several backslashes, so replace
    // them with another character that it treats as a separator.
    final Result result = _estimator(password.replaceAll(r'\', '-'));
    if (result.score < minScore) {
      guesses[password] = result.guesses;
    }
  }
  return guesses.keys.toList()
    ..sort((String a, String b) => guesses[a]!.compareTo(guesses[b]!));
}

/// The set of characters in [text], folded into the 64 bits of an integer.
int characterBits(List<int> text) =>
    text.fold(0, (int bits, int character) => bits | 1 << (character & 63));

/// Whether two texts must be more than [maxEdits] edits apart, judging only by
/// their [characterBits].
///
/// Each character found in just one of the texts costs at least one edit, so
/// this rules out most pairs without computing a distance. It never rules out
/// a pair that is within [maxEdits].
bool mustExceedEdits(int bitsA, int bitsB, int maxEdits) {
  for (int bits in [bitsA & ~bitsB, bitsB & ~bitsA]) {
    for (int edits = 0; bits != 0; edits++) {
      if (edits == maxEdits) {
        return true;
      }
      bits &= bits - 1; // Clears the lowest set bit.
    }
  }
  return false;
}

/// Whether the Levenshtein distance between [a] and [b] is at most [maxEdits].
bool isWithinEdits(List<int> a, List<int> b, int maxEdits) {
  if ((a.length - b.length).abs() > maxEdits) {
    return false;
  }
  List<int> previous = List<int>.generate(b.length + 1, (int j) => j);
  for (int i = 1; i <= a.length; i++) {
    final List<int> current = [i];
    for (int j = 1; j <= b.length; j++) {
      final int substitution = previous[j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1);
      final int gap = min(previous[j], current[j - 1]) + 1;
      current.add(min(substitution, gap));
    }
    if (current.reduce(min) > maxEdits) {
      return false; // Later rows never go below the minimum of this one.
    }
    previous = current;
  }
  return previous.last <= maxEdits;
}

/// Jaro-Winkler distance between [a] and [b], from 0 (equal) to 1 (nothing in
/// common). A shared prefix of up to four characters brings them closer.
double jaroWinklerDistance(List<int> a, List<int> b) {
  final int window = max(0, max(a.length, b.length) ~/ 2 - 1);
  final List<int> matchesA = [];
  final Set<int> matchedB = {};
  for (int i = 0; i < a.length; i++) {
    final int end = min(b.length, i + window + 1);
    for (int j = max(0, i - window); j < end; j++) {
      if (a[i] == b[j] && matchedB.add(j)) {
        matchesA.add(a[i]);
        break;
      }
    }
  }
  final int matches = matchesA.length;
  if (matches == 0) {
    return a.isEmpty && b.isEmpty ? 0 : 1;
  }

  final List<int> orderB = matchedB.toList()..sort();
  int outOfOrder = 0;
  for (int i = 0; i < matches; i++) {
    outOfOrder += matchesA[i] == b[orderB[i]] ? 0 : 1;
  }
  final double jaro =
      (matches / a.length +
          matches / b.length +
          (matches - outOfOrder / 2) / matches) /
      3;

  int prefix = 0;
  while (prefix < min(4, min(a.length, b.length)) && a[prefix] == b[prefix]) {
    prefix++;
  }
  return (1 - jaro) * (1 - 0.1 * prefix);
}

/// Cluster the points 0 to [count] - 1 with DBSCAN.
///
/// [isNeighbor] tells whether two points are within epsilon of each other, and
/// must hold for a point and itself. Noise is left out of the result.
List<List<int>> dbscan(
  int count,
  bool Function(int, int) isNeighbor,
  int minPoints,
) {
  List<int> neighborsOf(int point) => [
    for (int other = 0; other < count; other++)
      if (isNeighbor(point, other)) other,
  ];

  final List<List<int>> clusters = [];
  final Set<int> clustered = {};
  for (int point = 0; point < count; point++) {
    if (clustered.contains(point) || neighborsOf(point).length < minPoints) {
      continue;
    }
    clustered.add(point);
    final List<int> cluster = [point];
    // The cluster grows during the loop, and only core points extend it.
    for (int i = 0; i < cluster.length; i++) {
      final List<int> neighbors = neighborsOf(cluster[i]);
      if (neighbors.length >= minPoints) {
        cluster.addAll(neighbors.where(clustered.add));
      }
    }
    clusters.add(cluster);
  }
  return clusters;
}

/// Read the password of every login that has one from [plainTextVault].
List<String> _readPasswords(String plainTextVault) {
  final Map<String, dynamic> vault =
      jsonDecode(plainTextVault) as Map<String, dynamic>;
  final List<String> passwords = [];
  for (final dynamic entry in vault['items'] as List<dynamic>) {
    final Map<String, dynamic> item = entry as Map<String, dynamic>;
    final Map<String, dynamic>? login = item['login'] as Map<String, dynamic>?;
    final String password = login?['password'] as String? ?? '';
    if (password.isNotEmpty) {
      passwords.add(password);
    }
  }
  return passwords;
}

/// Find groups of similar, but not identical, [passwords].
///
/// Based on MDBSCAN as described in the RuleForge paper
/// (https://doi.org/10.1016/j.fsidi.2025.301865), with one difference. The paper
/// compares the Jaro-Winkler distance with the first point of the cluster. Here
/// it is part of the neighbor test, so that every password with a near twin is
/// reported.
List<List<String>> _findSimilar(List<String> passwords) {
  final List<List<int>> normalized = [
    for (final String password in passwords)
      password
          .toLowerCase()
          .split('')
          .map((String character) => _substitutions[character] ?? character)
          .join()
          .runes
          .toList(),
  ];
  final List<int> bits = normalized.map(characterBits).toList();
  bool isSimilar(int a, int b) {
    final int longest = max(normalized[a].length, normalized[b].length);
    final int maxEdits = (maxEditShare * longest).floor();
    return !mustExceedEdits(bits[a], bits[b], maxEdits) &&
        isWithinEdits(normalized[a], normalized[b], maxEdits) &&
        jaroWinklerDistance(normalized[a], normalized[b]) <=
            maxJaroWinklerDistance;
  }

  return [
    for (final List<int> cluster in dbscan(
      passwords.length,
      isSimilar,
      minClusterSize,
    ))
      [for (final int index in cluster) passwords[index]],
  ];
}

/// Report the login passwords in [plainTextVault] that are duplicates, similar
/// to each other, or weak, which means a zxcvbn score below [minScore].
///
/// The report shows the affected passwords in plaintext, each one once per
/// section, and nothing else that identifies a login. Each section starts with
/// the most urgent passwords.
String auditVault(String plainTextVault, {int minScore = defaultMinScore}) {
  final List<String> passwords = _readPasswords(plainTextVault);
  final Map<String, int> uses = {};
  for (final String password in passwords) {
    uses.update(password, (int count) => count + 1, ifAbsent: () => 1);
  }

  final Map<int, List<String>> duplicates = _largestFirst(
    uses.keys.where((String password) => uses[password]! > 1),
    (String password) => uses[password]!,
  );
  int duplicateCount = 0;
  int duplicateLogins = 0;
  duplicates.forEach((int logins, List<String> group) {
    duplicateCount += group.length;
    duplicateLogins += logins * group.length;
  });
  final List<List<String>> similar = _largestFirst(
    _findSimilar(uses.keys.toList()),
    (List<String> group) => group.length,
  ).values.expand((List<List<String>> groups) => groups).toList();
  final List<String> weak = findWeak(uses.keys, minScore);

  final StringBuffer report = StringBuffer()
    ..writeln(
      '🔍 Number of logins with a password: '
      '${_pluralize(passwords.length, 'login')}',
    )
    ..writeln()
    ..writeln(
      '🚨 Duplicate passwords: ${_pluralize(duplicateCount, 'password')}'
      '${duplicates.isEmpty ? '' : ', used by $duplicateLogins logins'}',
    )
    ..writeAll([
      for (final MapEntry<int, List<String>>(
            key: int logins,
            :List<String> value,
          )
          in duplicates.entries)
        'Used by $logins logins:\n${_lines(value)}',
    ], '\n')
    ..writeln()
    ..writeln(
      '🔔 Similar password groups: ${_pluralize(similar.length, 'group')}',
    )
    ..writeAll(similar.map(_lines), '\n')
    ..writeln()
    ..writeln(
      '💀 Weak passwords (zxcvbn score below $minScore): '
      '${_pluralize(weak.length, 'password')}',
    )
    ..write(_lines(weak));
  return report.toString();
}

/// Group [items] by their [sizeOf], from largest to smallest. Items of the same
/// size stay in their original order.
Map<int, List<T>> _largestFirst<T>(Iterable<T> items, int Function(T) sizeOf) {
  final Map<int, List<T>> groups = SplayTreeMap<int, List<T>>(
    (int a, int b) => b.compareTo(a),
  );
  for (final T item in items) {
    groups.putIfAbsent(sizeOf(item), () => []).add(item);
  }
  return groups;
}

/// [count] followed by [noun], which is made plural unless [count] is 1.
String _pluralize(int count, String noun) =>
    '$count $noun${count == 1 ? '' : 's'}';

/// The [passwords], each on its own line.
String _lines(List<String> passwords) =>
    passwords.map((String password) => '${_printable(password)}\n').join();

/// Escape control characters in [password], which could otherwise break the
/// report's lines or change the terminal. Everything else is left as it is.
String _printable(String password) => password.replaceAllMapped(
  RegExp(r'[\x00-\x1F\x7F-\x9F]'),
  (Match match) =>
      '\\x${match[0]!.codeUnitAt(0).toRadixString(16).padLeft(2, '0')}',
);
