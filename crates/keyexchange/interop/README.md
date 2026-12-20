# Android Curve25519 JVM fixture

This fixture uses Android's `org.whispersystems:curve25519-java:0.5.0` directly,
so it runs without the Android Gradle plugin or SDK. Set `CURVE25519_JAR` to that
artifact, then from the desktop repository root:

```sh
mkdir -p /tmp/timelimit-curve25519-interop
javac -cp "$CURVE25519_JAR" -d /tmp/timelimit-curve25519-interop crates/keyexchange/interop/AndroidCurve25519Interop.java
java -cp "/tmp/timelimit-curve25519-interop:$CURVE25519_JAR" AndroidCurve25519Interop --verify crates/keyexchange/interop/fixture.properties
cargo test -p timelimit-keyexchange --offline
```

`--generate` prints a new randomized Android agreement keypair, Android
signature, and shared-secret fixture. The checked-in values are test keys only.
