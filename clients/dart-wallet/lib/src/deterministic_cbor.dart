import 'dart:convert';
import 'dart:typed_data';

/// Wrapper for CBOR major type 2 byte strings.
final class CborBytes {
  final Uint8List bytes;
  const CborBytes(this.bytes);
}

/// RFC 8949 Section 4.2 Deterministic CBOR encoder for Dart wallets.
final class DeterministicCbor {
  static Uint8List encode(Object? value) {
    final out = BytesBuilder(copy: false);
    _writeItem(out, value);
    return out.toBytes();
  }

  static void _writeItem(BytesBuilder out, Object? value) {
    if (value == null) {
      out.addByte(0xF6);
      return;
    }
    if (value is bool) {
      out.addByte(value ? 0xF5 : 0xF4);
      return;
    }
    if (value is int) {
      if (value >= 0) {
        _writeHead(out, 0, value);
      } else {
        _writeHead(out, 1, -1 - value);
      }
      return;
    }
    if (value is CborBytes) {
      _writeHead(out, 2, value.bytes.length);
      out.add(value.bytes);
      return;
    }
    if (value is Uint8List) {
      _writeHead(out, 2, value.length);
      out.add(value);
      return;
    }
    if (value is String) {
      final utf8Bytes = utf8.encode(value);
      _writeHead(out, 3, utf8Bytes.length);
      out.add(utf8Bytes);
      return;
    }
    if (value is List) {
      _writeHead(out, 4, value.length);
      for (final item in value) {
        _writeItem(out, item);
      }
      return;
    }
    if (value is Map) {
      final entries = <({Uint8List kBytes, Uint8List vBytes})>[];
      for (final entry in value.entries) {
        final kBytes = encode(entry.key);
        final vBytes = encode(entry.value);
        entries.add((kBytes: kBytes, vBytes: vBytes));
      }
      entries.sort((a, b) {
        final lenCmp = a.kBytes.length.compareTo(b.kBytes.length);
        if (lenCmp != 0) return lenCmp;
        for (var i = 0; i < a.kBytes.length; i++) {
          final c = a.kBytes[i].compareTo(b.kBytes[i]);
          if (c != 0) return c;
        }
        return 0;
      });
      _writeHead(out, 5, entries.length);
      for (final e in entries) {
        out.add(e.kBytes);
        out.add(e.vBytes);
      }
      return;
    }

    throw ArgumentError('Unsupported type for Deterministic CBOR: ${value.runtimeType}');
  }

  static void _writeHead(BytesBuilder out, int majorType, int arg) {
    final mt = majorType << 5;
    if (arg <= 23) {
      out.addByte(mt | arg);
    } else if (arg <= 0xFF) {
      out.addByte(mt | 24);
      out.addByte(arg);
    } else if (arg <= 0xFFFF) {
      out.addByte(mt | 25);
      final bd = ByteData(2)..setUint16(0, arg, Endian.big);
      out.add(bd.buffer.asUint8List());
    } else if (arg <= 0xFFFFFFFF) {
      out.addByte(mt | 26);
      final bd = ByteData(4)..setUint32(0, arg, Endian.big);
      out.add(bd.buffer.asUint8List());
    } else {
      out.addByte(mt | 27);
      final bd = ByteData(8)..setUint64(0, arg, Endian.big);
      out.add(bd.buffer.asUint8List());
    }
  }
}
