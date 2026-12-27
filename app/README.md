# Z app

The Flutter client. Toolchain versions, platform builds, and the checks CI
runs are in [`docs/BUILD.md`](../docs/BUILD.md).

```bash
flutter pub get
flutter test
```

CI runs the app suite as `flutter test --concurrency=1`, because several
files start a relay and several clients.
