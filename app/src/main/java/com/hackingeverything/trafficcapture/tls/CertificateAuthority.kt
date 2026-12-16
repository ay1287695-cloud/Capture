package com.hackingeverything.trafficcapture.tls

import android.content.Context
import android.security.KeyChain
import android.util.Log
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Security
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext

/**
 * Generates (once) a local root CA entirely on-device, and signs a fresh
 * leaf certificate for whatever hostname MitmTlsBridge needs to impersonate.
 *
 * This root CA's private key never leaves the device and this class never
 * makes a network call. The only way it becomes "trusted" by Android is if
 * YOU explicitly accept the system install prompt this class triggers via
 * KeyChain.createInstallIntent() — there is no way to make it trusted
 * silently from an ordinary (non-device-owner) app, by design of Android.
 *
 * KNOWN LIMITATION (stated, not hidden): if the target app ships its own
 * pinned certificate/public-key list (common in some anti-cheat-hardened
 * clients) instead of trusting the Android system CA store, installing
 * this root CA changes nothing for that app — MitmTlsBridge will see the
 * TLS handshake fail for that specific host and fall back to raw relay so
 * the game keeps working. Defeating pinning itself (e.g. via a Frida
 * script patching the app's own verification call) is a separate task
 * from this capture app.
 */
class CertificateAuthority(context: Context) {

    private val appContext = context.applicationContext
    private val caStoreFile = File(appContext.filesDir, "capture_root_ca.p12")
    private val storePassword = "capture-local".toCharArray() // file lives in app-private storage; see README

    private lateinit var caCert: X509Certificate
    private lateinit var caKey: PrivateKey

    private val leafContextCache = ConcurrentHashMap<String, SSLContext>()

    init {
        // insertProviderAt(..., 1), not addProvider(): Android ships its own
        // internal, deliberately-reduced "BC" provider for its system TLS
        // stack. Security.addProvider() is a no-op when a provider with the
        // same name is already registered (per its own Javadoc), so on a
        // real device it would silently keep using Android's limited
        // built-in copy instead of the full bcprov/bcpkix library this app
        // bundles — and some certificate-building calls below aren't
        // supported by that limited copy, which is the leading suspect for
        // a crash right at launch (this class is instantiated from
        // MainActivity.onCreate before anything else runs). insertProviderAt
        // at position 1 forcibly takes priority over Android's own "BC".
        Security.removeProvider("BC")
        Security.insertProviderAt(BouncyCastleProvider(), 1)
        loadOrCreateRootCa()
    }

    private fun loadOrCreateRootCa() {
        if (caStoreFile.exists()) {
            try {
                val ks = KeyStore.getInstance("PKCS12")
                FileInputStream(caStoreFile).use { ks.load(it, storePassword) }
                caCert = ks.getCertificate(ALIAS_CA) as X509Certificate
                caKey = ks.getKey(ALIAS_CA, storePassword) as PrivateKey
                return
            } catch (e: Exception) {
                Log.w(TAG, "Existing root CA file unreadable, regenerating: ${e.message}")
            }
        }
        generateRootCa()
    }

    private fun generateRootCa() {
        val keyPair = generateKeyPair()
        val subject = X500Name("CN=Game Traffic Capture Local CA, O=HackingEverything, OU=Generated on-device")
        val now = System.currentTimeMillis()
        val notBefore = Date(now - 24L * 60 * 60 * 1000)
        val notAfter = Date(now + 10L * 365 * 24 * 60 * 60 * 1000) // ~10 years
        val serial = BigInteger(64, java.security.SecureRandom())

        val builder = JcaX509v3CertificateBuilder(subject, serial, notBefore, notAfter, subject, keyPair.public)
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(0))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))

        val signer = JcaContentSignerBuilder("SHA256withRSA").build(keyPair.private)
        val holder = builder.build(signer)
        val cert = JcaX509CertificateConverter().setProvider("BC").getCertificate(holder)

        caCert = cert
        caKey = keyPair.private

        val ks = KeyStore.getInstance("PKCS12")
        ks.load(null, null)
        ks.setKeyEntry(ALIAS_CA, caKey, storePassword, arrayOf(caCert))
        FileOutputStream(caStoreFile).use { ks.store(it, storePassword) }
    }

    private fun generateKeyPair(): KeyPair {
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(2048)
        return generator.generateKeyPair()
    }

    /** DER bytes of the root CA certificate only (no private key) — safe to export/share for installation. */
    fun rootCaDer(): ByteArray = caCert.encoded

    /**
     * Builds the system "install certificate" prompt. The user must confirm
     * it manually; there is no silent path. Returns null if KeyChain
     * refuses to build the intent (should not normally happen).
     */
    fun buildInstallIntent(): android.content.Intent =
        KeyChain.createInstallIntent().apply {
            putExtra(KeyChain.EXTRA_CERTIFICATE, rootCaDer())
            putExtra(KeyChain.EXTRA_NAME, "Game Traffic Capture Local CA")
        }

    /**
     * Returns a server-side SSLContext presenting a leaf certificate for
     * [hostname], signed by our local root CA, generating and caching it on
     * first use. This is what the loopback SSLServerSocket in
     * MitmTlsBridge uses to terminate TLS "as" the real server.
     */
    fun sslContextFor(hostname: String): SSLContext {
        leafContextCache[hostname]?.let { return it }
        synchronized(this) {
            leafContextCache[hostname]?.let { return it }
            val context = buildLeafContext(hostname)
            leafContextCache[hostname] = context
            return context
        }
    }

    private fun buildLeafContext(hostname: String): SSLContext {
        val leafKeyPair = generateKeyPair()
        val subject = X500Name("CN=$hostname, O=HackingEverything Capture")
        // Extracted from the CA cert's own ASN.1 structure (not a string
        // round-trip through getSubjectX500Principal().getName()) so the
        // issuer name on every leaf exactly matches the CA's real subject
        // byte-for-byte, regardless of any RFC2253-escaping edge cases.
        val issuer = JcaX509CertificateHolder(caCert).subject
        val now = System.currentTimeMillis()
        val notBefore = Date(now - 24L * 60 * 60 * 1000)
        val notAfter = Date(now + 825L * 24 * 60 * 60 * 1000) // under the ~825-day CA/Browser Forum max
        val serial = BigInteger(64, java.security.SecureRandom())

        val builder = JcaX509v3CertificateBuilder(issuer, serial, notBefore, notAfter, subject, leafKeyPair.public)
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature or KeyUsage.keyEncipherment))
        builder.addExtension(
            Extension.subjectAlternativeName, false,
            GeneralNames(GeneralName(GeneralName.dNSName, hostname))
        )

        val signer = JcaContentSignerBuilder("SHA256withRSA").build(caKey)
        val holder = builder.build(signer)
        val leafCert = JcaX509CertificateConverter().setProvider("BC").getCertificate(holder)

        val ks = KeyStore.getInstance("PKCS12")
        ks.load(null, null)
        ks.setKeyEntry(
            "leaf", leafKeyPair.private, CHAIN_PASSWORD,
            arrayOf<X509Certificate>(leafCert, caCert)
        )

        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, CHAIN_PASSWORD)

        val context = SSLContext.getInstance("TLS")
        context.init(kmf.keyManagers, null, null)
        return context
    }

    companion object {
        private const val TAG = "CertificateAuthority"
        private const val ALIAS_CA = "capture-root-ca"
        private val CHAIN_PASSWORD = "leaf".toCharArray()
    }
}
