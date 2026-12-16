# Bouncy Castle uses reflection internally for provider registration and
# ASN.1 object construction; keep everything to avoid runtime
# ClassNotFoundException in release/minified builds.
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**
