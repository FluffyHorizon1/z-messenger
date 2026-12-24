# Third-party notices

Z's own terms are in [`LICENSE`](LICENSE). This file is the notice for code
that ships with Z and is under someone else's licence. The Windows build
copies this file, and the texts in [`LICENSES/`](LICENSES/), into the same
folder as `zapp.exe` and `libmpv-2.dll`.

## Windows: `libmpv-2.dll`

The Windows app plays voice messages with `libmpv-2.dll`, loaded at run time
from beside `zapp.exe`. `zapp.exe` does not have libmpv linked into it. A
person can replace `libmpv-2.dll` with another build that keeps the same
library interface.

The DLL is fetched at build time by `media_kit_libs_windows_audio` 1.0.9
(the version in `app/pubspec.lock`, archive sha256
`c2fd558cc87b9d89a801141fcdffe02e338a3b21a41a18fbd63d5b221a1b8e53`). That
package's Windows CMake file downloads one archive and checks its MD5:

- URL: `https://github.com/media-kit/libmpv-win32-audio-build/releases/download/2023-09-24/mpv-dev-x86_64-20230924-git-652a1dd.7z`
- file name: `mpv-dev-x86_64-20230924-git-652a1dd.7z`
- MD5 pinned by the package, and matched by a download of that URL on
  24 December 2026: `cd738e16e2a19626d7cfa48801524f8c`
- SHA-256 of that 7z: `583af5a291fc99ae2641794ede1955c368eb4c19dc05f4f0a9c7f9456edeb6a8`
- SHA-256 of `libmpv-2.dll` inside it (15,525,902 bytes): `0a5a0b476866c91a639a4e511e8153968f8fa23564461b0aa09acdba816164a4`

The release tag is `2023-09-24`. Its notes and the package changelog for
1.0.9 both point at mpv commit
[`652a1dd90711839acdccc08004056d25514ef2d8`](https://github.com/mpv-player/mpv/commit/652a1dd90711839acdccc08004056d25514ef2d8)
(24 September 2023). At that commit, mpv's `VERSION` file reads
`0.36.0-UNKNOWN`: a snapshot after 0.36.0, which is the release named in
`RELEASE_NOTES` in the same tree, and a different tree from the 0.36.0
tarball.

Release `v4.9.2`'s `z-windows-x64.zip` contains a `libmpv-2.dll` with that
same SHA-256. That zip has no libmpv, mpv, or FFmpeg licence, copyright
notice, or source offer. Flutter's `data/flutter_assets/NOTICES.Z` is the
only notice file in it. This repository's later Windows zips are what carry
the files below. `v4.9.2` itself is unchanged.

### What was read out of the DLL

The strings below are copied from that `libmpv-2.dll`. They are the build's
own record.

mpv's meson configuration, which includes `-Dgpl=false`:

```text
Configuration: -Dgpl=false -Db_lto=true -Db_ndebug=true -Dlibmpv=true -Dpdf-build=enabled -Dlua=disabled -Djavascript=enabled -Dlibarchive=enabled -Dlcms2=enabled -Dopenal=enabled -Dgl=disabled -Dspirv-cross=disabled -Dlibplacebo=disabled -Degl-angle=disabled -Dprefix=/__w/libmpv-win32-audio-build/libmpv-win32-audio-build/mpv-winbuild-cmake/build64/install/mingw -Dlibdir=/__w/libmpv-win32-audio-build/libmpv-win32-audio-build/mpv-winbuild-cmake/build64/install/mingw/lib -Dbuildtype=release -Ddefault_library=shared -Dprefer_static=True --cross-file=/__w/libmpv-win32-audio-build/libmpv-win32-audio-build/mpv-winbuild-cmake/build64/meson_cross.txt
```

mpv's `Copyright` file at commit `652a1dd` says mpv is GPL-2.0-or-later by
default, and LGPL-2.1-or-later when built with `-Dgpl=false`, and that a
library it is linked with can still set a different licence for the binary.
The same paragraph names FFmpeg built as GPL as the example.

FFmpeg's configuration string from the same DLL. The flags that decide the
licence are `--disable-gpl --disable-nonfree --enable-version3`. The version
string beside it is exactly `FFmpeg version n6.0`, with no git-distance
suffix. The libraries name their licence in the same binary:

- `libavcodec license: LGPL version 3 or later`
- `libavutil license: LGPL version 3 or later`
- `libavformat license: LGPL version 3 or later`
- `libavfilter license: LGPL version 3 or later`
- `libswresample license: LGPL version 3 or later`
- `libswscale license: LGPL version 3 or later`

```text
--cross-prefix=x86_64-w64-mingw32- --prefix=/__w/libmpv-win32-audio-build/libmpv-win32-audio-build/mpv-winbuild-cmake/build64/install/mingw --arch=x86_64 --target-os=mingw32 --target-exec=wine --pkg-config-flags=--static --enable-cross-compile --disable-gpl --disable-nonfree --enable-version3 --enable-static --disable-shared --disable-vulkan --disable-iconv --enable-stripping --disable-muxers --disable-decoders --disable-encoders --disable-demuxers --disable-parsers --disable-protocols --disable-filters --disable-doc --disable-postproc --disable-programs --disable-gray --disable-swscale-alpha --disable-bsfs --disable-amf --disable-cuda --disable-nvdec --disable-nvenc --disable-cuvid --disable-dxva2 --disable-libmfx --disable-d3d11va --disable-vaapi --disable-vdpau --disable-bzlib --disable-libmfx --disable-libuavs3d --disable-ffnvcodec --disable-linux-perf --disable-videotoolbox --disable-audiotoolbox --enable-small --enable-hwaccels --enable-optimizations --enable-runtime-cpudetect --enable-mbedtls --enable-libjxl --enable-avutil --enable-avcodec --enable-avfilter --enable-avformat --enable-avdevice --enable-swscale --enable-swresample --enable-decoder='aac*' --enable-decoder=ac3 --enable-decoder=alac --enable-decoder=als --enable-decoder=ape --enable-decoder='atrac*' --enable-decoder=eac3 --enable-decoder=flac --enable-decoder='gsm*' --enable-decoder='mp1*' --enable-decoder='mp2*' --enable-decoder='mp3*' --enable-decoder='mpc*' --enable-decoder=opus --enable-decoder='ra*' --enable-decoder=ralf --enable-decoder=shorten --enable-decoder=tak --enable-decoder=tta --enable-decoder=vorbis --enable-decoder=wavpack --enable-decoder='wma*' --enable-decoder='pcm*' --enable-decoder='dsd*' --enable-decoder=dca --enable-decoder=mjpeg --enable-decoder=ljpeg --enable-decoder=jpegls --enable-decoder=jpeg2000 --enable-decoder=png --enable-decoder=gif --enable-decoder=bmp --enable-decoder=tiff --enable-decoder=webp --enable-decoder=jpegls --enable-demuxer=aac --enable-demuxer=ac3 --enable-demuxer=aiff --enable-demuxer=ape --enable-demuxer=asf --enable-demuxer=au --enable-demuxer=avi --enable-demuxer=flac --enable-demuxer=flv --enable-demuxer=matroska --enable-demuxer=mov --enable-demuxer=m4v --enable-demuxer=mp3 --enable-demuxer='mpc*' --enable-demuxer=ogg --enable-demuxer='pcm*' --enable-demuxer=rm --enable-demuxer=shorten --enable-demuxer=tak --enable-demuxer=tta --enable-demuxer=wav --enable-demuxer=wv --enable-demuxer=xwma --enable-demuxer=dsf --enable-demuxer=dts --enable-demuxer=truehd --enable-demuxer=dts --enable-demuxer=dtshd --enable-parser='aac*' --enable-parser=ac3 --enable-parser=cook --enable-parser=flac --enable-parser=gsm --enable-parser=mpegaudio --enable-parser=tak --enable-parser=vorbis --enable-parser=dca --enable-filter=overlay --enable-filter=equalizer --enable-protocol=async --enable-protocol=cache --enable-protocol=crypto --enable-protocol=data --enable-protocol=ffrtmphttp --enable-protocol=file --enable-protocol=ftp --enable-protocol=hls --enable-protocol=http --enable-protocol=httpproxy --enable-protocol=https --enable-protocol=pipe --enable-protocol=rtmp --enable-protocol=rtmps --enable-protocol=rtmpt --enable-protocol=rtmpts --enable-protocol=rtp --enable-protocol=subfile --enable-protocol=tcp --enable-protocol=tls --enable-protocol=srt --enable-network --extra-libs=-lstdc++
```

`--enable-version3` together with `--disable-gpl` is why those lines say
LGPL version 3 or later. The FFmpeg code in this DLL is under LGPL-3.0-or-later.
mpv in the same DLL was configured with `-Dgpl=false`, so mpv's own grant is
LGPL-2.1-or-later, which is what lets that code sit in an LGPL-3.0 binary.
Both texts are in `LICENSES/` for that reason. LGPL-2.1 section 3 refers to
the ordinary GNU General Public License, version 2, so `GPL-2.0.txt` is
included. The LGPL-3.0 text incorporates the terms of GPL-3.0, so
`GPL-3.0.txt` is included.

The DLL does not embed a separate FFmpeg commit. The version string is the
whole of the identification. Tag `n6.0` on `FFmpeg/FFmpeg` points at commit
[`ea3d24bbe3c58b171e55fe2151fc7ffaca3ab3d2`](https://github.com/FFmpeg/FFmpeg/commit/ea3d24bbe3c58b171e55fe2151fc7ffaca3ab3d2).
That is the tag whose name matches the string. It is not a hash read out of
the DLL.

`packages/ffmpeg.cmake` in
[media-kit/libmpv-win32-audio-build](https://github.com/media-kit/libmpv-win32-audio-build)
at `f5a6f879c9b8bef6a73e52c8c0f35e51636c96e5` (24 September 2023, the same
morning the DLL was packed) contains `--enable-gpl --enable-version3
--enable-nonfree`. The same file in
[media-kit/libmpv-win32-audio-cmake](https://github.com/media-kit/libmpv-win32-audio-cmake)
at `d0f5cf37c72a71ececdadddaa22706c416c149f8` (23 September 2023) contains
those flags too. The DLL's string contains `--disable-gpl --disable-nonfree
--enable-version3`. This notice follows the DLL. The patch that produces the
audio-only flags was not recovered as its own file. The package comment
credits Mitchel Stewart for the minimal audio builds; that credit is not a
flag list.

Other components show up in the same binary, by configure flag or by a
source path or copyright string: mbedtls and libjxl (both named in the
configure string), libass, lcms2, zimg, libunibreak, mingw-w64 winpthreads,
zlib 1.2.13 (inflate/deflate copyright strings), and libjpeg-turbo. Their
licence texts are not copied here. The source offer covers the whole DLL,
including them.

### Source offer

For three years after you received a Windows build of Z that includes this
`libmpv-2.dll`, you can ask for the complete corresponding source of that
DLL on a medium customarily used for software interchange, for a charge no
more than the cost of sending it. That source is mpv at the commit above,
the FFmpeg source that produced version string `n6.0` with the configure
string above, and the other libraries linked into the DLL.

Ask with a GitHub issue on
<https://github.com/FluffyHorizon1/z-messenger/issues> titled
`libmpv source request`, naming the Z release or the SHA-256 of the
`libmpv-2.dll` you have.

The same source is already public, which is the practical way to get it:

- the DLL archive, URL above
- mpv: <https://github.com/mpv-player/mpv/tree/652a1dd90711839acdccc08004056d25514ef2d8>
- FFmpeg tag `n6.0`: <https://github.com/FFmpeg/FFmpeg/tree/n6.0>
- the build that published the archive:
  <https://github.com/media-kit/libmpv-win32-audio-build/releases/tag/2023-09-24>

If `media_kit_libs_windows_audio` is bumped, read the new DLL before
reusing this section. `tool/check_windows_notices.py` only checks that
these words are still here. It does not open the DLL.

### Where the licence files came from

`www.gnu.org` did not answer from the machine that fetched these (TLS
failed). The files are the verbatim texts those upstream trees distribute.
Nothing in them was rewritten.

| File | Taken from | SHA-256 |
|---|---|---|
| `LICENSES/LGPL-2.1.txt` | mpv `LICENSE.LGPL` at `652a1dd90711839acdccc08004056d25514ef2d8` | `dc626520dcd53a22f727af3ee42c770e56c97a64fe3adb063799d8ab032fe551` |
| `LICENSES/GPL-2.0.txt` | mpv `LICENSE.GPL` at that commit. Byte-identical to FFmpeg tag `n6.0` `COPYING.GPLv2` | `8177f97513213526df2cf6184d8ff986c675afb514d4e68a404010521b880643` |
| `LICENSES/LGPL-3.0.txt` | FFmpeg tag `n6.0` `COPYING.LGPLv3` | `da7eabb7bafdf7d3ae5e9f223aa5bdc1eece45ac569dc21b3b037520b4464768` |
| `LICENSES/GPL-3.0.txt` | FFmpeg tag `n6.0` `COPYING.GPLv3` | `8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903` |

FFmpeg's `COPYING.LGPLv2.1` at tag `n6.0` is the same LGPL-2.1 text with a
different number of spaces in the Foundation's street address. The copy
here is mpv's, because that is the mpv commit in the DLL.

## The plugin that downloads the DLL

`media_kit_libs_windows_audio` 1.0.9 is MIT. Its Windows plugin builds
`media_kit_libs_windows_audio_plugin.dll`, which is the small plugin next
to `libmpv-2.dll`, and the plugin's CMake file is what downloads the DLL.
The text below is that package's `LICENSE`, unchanged.

```text
MIT License

Copyright (c) 2021 & onwards Hitesh Kumar Saini <saini123hitesh@gmail.com>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

`media_kit` 1.2.6 and `just_audio_media_kit` 2.1.0 come along with it. They
are Dart packages under their own pub.dev licences. They are not the DLL.

## Linux

### System libmpv

The Linux build does not ship libmpv. Playback uses the machine's
`libmpv.so.2` or `libmpv.so.1`, installed as `libmpv2` / `libmpv1`,
`mpv-libs`, or `mpv` depending on the distribution (see `docs/BUILD.md`).
That copy's licence and source come from the distribution. macOS and
Android play voice messages with their platform players and do not ship
this DLL.

### `dbus` (MPL-2.0)

`app/pubspec.lock` contains the Dart package `dbus` 0.7.15 (sha256
`a48d5da28e89bd02196e80d81ed8d7954923d00a0f4a68cc20b575038f023383`). Its
`LICENSE` is the Mozilla Public License, version 2.0. It is pulled in by
`file_picker_linux` 2.1.0 (`dbus: >=0.7.13 <0.9.0`) and
`flutter_local_notifications_linux` 9.0.0 (`dbus: >=0.7.8 <0.9.0`). Z does
not patch it. The corresponding source is the unmodified package:

<https://pub.dev/packages/dbus/versions/0.7.15>

This is a Dart library compiled with the app. It is not a separate native
binary, and the Windows zip does not carry a copy of the MPL text.
