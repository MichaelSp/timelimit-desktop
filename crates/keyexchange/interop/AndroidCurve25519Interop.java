import org.whispersystems.curve25519.Curve25519;
import org.whispersystems.curve25519.Curve25519KeyPair;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;

/** Standalone JVM fixture generator/checker; needs curve25519-java, not Android SDK. */
public final class AndroidCurve25519Interop {
  private static final String MESSAGE = "TimeLimit Android crypto interop v1";
  private static final byte[] RUST_PRIVATE = hex("f8ced42b07e7810a04cc854b03576df1e4c0feb16d685e0ac0425e1c3c5eb247");
  private static final byte[] RUST_PUBLIC = hex("0e5d55a14c8b3ee07b9b102563eadb3403197755e3029c8b378ed5eeac568e48");
  private static final byte[] RUST_SIGNATURE = hex("c7431fd778d8aec38eb485e709eae20d4f4067588f68f050ffd1af43faba6d493301072559db6bb384fa13a6187fb10beb2e9be0701eb98d82eea038a9545e0f");

  public static void main(String[] args) throws Exception {
    Curve25519 curve = Curve25519.getInstance(Curve25519.JAVA);
    if (args.length == 1 && args[0].equals("--generate")) {
      generate(curve);
    } else if (args.length == 2 && args[0].equals("--verify")) {
      verify(curve, Path.of(args[1]));
    } else {
      throw new IllegalArgumentException("usage: --generate | --verify fixture.properties");
    }
  }

  private static void generate(Curve25519 curve) {
    Curve25519KeyPair androidPair = curve.generateKeyPair();
    byte[] androidSignature = curve.calculateSignature(RUST_PRIVATE, MESSAGE.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    byte[] shared = curve.calculateAgreement(RUST_PUBLIC, androidPair.getPrivateKey());
    Map<String, byte[]> fields = new LinkedHashMap<>();
    fields.put("android_private", androidPair.getPrivateKey());
    fields.put("android_public", androidPair.getPublicKey());
    fields.put("android_signature", androidSignature);
    fields.put("shared_secret", shared);
    System.out.println("message=" + MESSAGE);
    System.out.println("rust_private=" + hex(RUST_PRIVATE));
    System.out.println("rust_public=" + hex(RUST_PUBLIC));
    System.out.println("rust_signature=" + hex(RUST_SIGNATURE));
    fields.forEach((key, value) -> System.out.println(key + "=" + hex(value)));
  }

  private static void verify(Curve25519 curve, Path fixture) throws IOException {
    Properties values = new Properties();
    try (var input = Files.newInputStream(fixture)) { values.load(input); }
    require(values.getProperty("message").equals(MESSAGE), "message");
    require(equal(read(values, "rust_private"), RUST_PRIVATE), "Rust private key");
    require(equal(read(values, "rust_public"), RUST_PUBLIC), "Rust public key");
    require(equal(read(values, "rust_signature"), RUST_SIGNATURE), "Rust signature");
    require(curve.verifySignature(RUST_PUBLIC, MESSAGE.getBytes(java.nio.charset.StandardCharsets.UTF_8), RUST_SIGNATURE), "Rust signature verification");
    require(curve.verifySignature(RUST_PUBLIC, MESSAGE.getBytes(java.nio.charset.StandardCharsets.UTF_8), read(values, "android_signature")), "Android signature self-check");
    require(equal(curve.calculateAgreement(RUST_PUBLIC, read(values, "android_private")), read(values, "shared_secret")), "Android agreement output");
    System.out.println("Android Curve25519 fixture verified");
  }

  private static byte[] read(Properties values, String key) {
    return hex(values.getProperty(key));
  }

  private static void require(boolean condition, String label) {
    if (!condition) throw new AssertionError(label);
  }

  private static boolean equal(byte[] left, byte[] right) {
    return java.security.MessageDigest.isEqual(left, right);
  }

  private static String hex(byte[] bytes) {
    return java.util.HexFormat.of().formatHex(bytes);
  }

  private static byte[] hex(String value) {
    return java.util.HexFormat.of().parseHex(value);
  }
}
