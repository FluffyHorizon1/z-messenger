// A file_picker 13 stand-in. FilePicker is final and FilePicker.platform is
// gone; tests install one of these on FilePickerPlatform.instance.
// PlatformFile is an abstract base with no `bytes` field: the bytes are
// what readAsBytes returns.

import 'dart:io';
import 'dart:typed_data';

import 'package:cross_file/cross_file.dart';
import 'package:file_picker/file_picker.dart';

final class BytesPlatformFile extends PlatformFile {
  BytesPlatformFile({
    required this.name,
    String? path,
    Uint8List? bytes,
  })  : uri = path != null
            ? Uri.file(path)
            : Uri.dataFromBytes(bytes ?? Uint8List(0)),
        _path = path,
        _bytes = bytes;

  @override
  final String name;

  @override
  final Uri uri;

  final String? _path;
  final Uint8List? _bytes;

  @override
  String? get path => _path;

  @override
  XFile get xFile {
    final path = _path;
    if (path != null) return XFile(path, name: name, bytes: _bytes);
    return XFile.fromData(_bytes ?? Uint8List(0), name: name);
  }

  @override
  int? lengthSync() => _bytes?.length;

  @override
  Future<int?> length() async {
    final known = _bytes?.length;
    if (known != null) return known;
    final path = _path;
    if (path == null) return null;
    try {
      return await File(path).length();
    } catch (_) {
      return null;
    }
  }

  @override
  Future<Uint8List> readAsBytes() async {
    final bytes = _bytes;
    if (bytes != null) return bytes;
    final path = _path;
    if (path == null) {
      throw FileSystemException('picked file has no bytes', name);
    }
    return File(path).readAsBytes();
  }

  @override
  Stream<Uint8List> readAsByteStream() async* {
    yield await readAsBytes();
  }
}

/// [choose] is the single-file pick. [save] is the save dialog; the default
/// throws, which is what a test that never saves wants if one is reached.
class DelegatingFilePicker extends FilePickerPlatform {
  Future<PlatformFile?> choose() async => null;

  Future<Uri?> save({
    required String? dialogTitle,
    required Uint8List bytes,
  }) async =>
      throw UnimplementedError('save');

  @override
  Future<void> clearTemporaryFiles() async {}

  @override
  Future<PlatformFile?> pickFile({
    String? dialogTitle,
    String? initialDirectory,
    FileType type = FileType.any,
    List<String>? allowedExtensions,
    Function(FilePickerStatus)? onFileLoading,
    int compressionQuality = 0,
    AndroidOptions androidOptions = const AndroidOptions(),
    DarwinOptions darwinOptions = const DarwinOptions(),
    WindowsOptions windowsOptions = const WindowsOptions(),
    LinuxOptions linuxOptions = const LinuxOptions(),
    WebOptions webOptions = const WebOptions(),
  }) {
    return choose();
  }

  @override
  Future<Uri?> saveFile({
    required String fileName,
    required Uint8List bytes,
    required String mimeType,
    String? dialogTitle,
    String? initialDirectory,
    List<String>? allowedExtensions,
    Function(FilePickerStatus)? onFileSaving,
    DarwinOptions darwinOptions = const DarwinOptions(),
    WindowsOptions windowsOptions = const WindowsOptions(),
    LinuxOptions linuxOptions = const LinuxOptions(),
    WebOptions webOptions = const WebOptions(),
  }) {
    return save(dialogTitle: dialogTitle, bytes: bytes);
  }
}

void installFilePicker(FilePickerPlatform picker) {
  FilePickerPlatform.instance = picker;
}
