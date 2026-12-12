import 'dart:math';
import 'dart:typed_data';

final class ShamirShare {
  final int x;
  final Uint8List y;
  const ShamirShare(this.x, this.y);
}

/// GF(256) Shamir's Secret Sharing & Proactive Secret Sharing (PSS) in Dart.
final class ShamirPss {
  static List<ShamirShare> split(Uint8List secret, int threshold, int totalShares, [Random? rng]) {
    if (secret.isEmpty || threshold < 1 || totalShares < threshold || totalShares > 255) {
      throw ArgumentError('Invalid Shamir parameters.');
    }
    final random = rng ?? Random.secure();
    final builders = List.generate(totalShares, (_) => BytesBuilder(copy: false));

    for (final byte in secret) {
      final coeffs = <int>[byte];
      for (var d = 1; d < threshold; d++) {
        coeffs.add(random.nextInt(256));
      }
      for (var x = 1; x <= totalShares; x++) {
        builders[x - 1].addByte(_evalPoly(coeffs, x));
      }
    }

    return List.generate(
      totalShares,
      (i) => ShamirShare(i + 1, builders[i].toBytes()),
    );
  }

  static Uint8List combine(List<ShamirShare> shares) {
    if (shares.isEmpty) throw ArgumentError('Shares cannot be empty.');
    final len = shares.first.y.length;
    final out = Uint8List(len);

    for (var byteIdx = 0; byteIdx < len; byteIdx++) {
      var acc = 0;
      for (var i = 0; i < shares.length; i++) {
        var lagrange = 1;
        for (var j = 0; j < shares.length; j++) {
          if (i == j) continue;
          final num = shares[j].x;
          final den = shares[j].x ^ shares[i].x;
          lagrange = _gfMul(lagrange, _gfMul(num, _gfInv(den)));
        }
        acc ^= _gfMul(shares[i].y[byteIdx], lagrange);
      }
      out[byteIdx] = acc;
    }

    return out;
  }

  static List<ShamirShare> refreshPss(List<ShamirShare> shares, int threshold, [Random? rng]) {
    final random = rng ?? Random.secure();
    final len = shares.first.y.length;
    final outBuilders = List.generate(shares.length, (_) => BytesBuilder(copy: false));

    for (var byteIdx = 0; byteIdx < len; byteIdx++) {
      final coeffs = <int>[0]; // f(0) = 0 preserves master secret
      for (var d = 1; d < threshold; d++) {
        coeffs.add(random.nextInt(256));
      }
      for (var idx = 0; idx < shares.length; idx++) {
        final delta = _evalPoly(coeffs, shares[idx].x);
        outBuilders[idx].addByte(shares[idx].y[byteIdx] ^ delta);
      }
    }

    return List.generate(
      shares.length,
      (i) => ShamirShare(shares[i].x, outBuilders[i].toBytes()),
    );
  }

  static int _evalPoly(List<int> coeffs, int x) {
    var y = 0;
    for (var i = coeffs.length - 1; i >= 0; i--) {
      y = _gfMul(y, x) ^ coeffs[i];
    }
    return y;
  }

  static int _gfMul(int a, int b) {
    var res = 0;
    var x = a & 0xFF;
    var y = b & 0xFF;
    for (var i = 0; i < 8; i++) {
      if ((y & 1) != 0) res ^= x;
      final hi = x & 0x80;
      x = (x << 1) & 0xFF;
      if (hi != 0) x ^= 0x1B;
      y >>= 1;
    }
    return res;
  }

  static int _gfInv(int a) {
    if (a == 0) throw ArgumentError('Division by zero in GF(256).');
    var res = 1;
    var base = a;
    var exp = 254;
    while (exp > 0) {
      if ((exp & 1) != 0) res = _gfMul(res, base);
      base = _gfMul(base, base);
      exp >>= 1;
    }
    return res;
  }
}
