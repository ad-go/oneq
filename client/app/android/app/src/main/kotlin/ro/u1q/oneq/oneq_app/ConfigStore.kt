package ro.u1q.oneq.oneq_app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.SecureRandom
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The connection config (it includes the password) for starting at boot / always-on VPN, only when the user turned
 * that on. Encrypted with an AES-GCM key that lives in the Android Keystore and never leaves it.
 */
object ConfigStore {
    private const val ALIAS = "oneq-config"
    private const val FILE = "autostart.enc"

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return g.generateKey()
    }

    private fun wrap(plain: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        return c.iv + c.doFinal(plain)
    }

    private fun unwrap(b: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, b, 0, 12))
        return c.doFinal(b, 12, b.size - 12)
    }

    /**
     * Gives the Rust core the key it seals the node key file with: 32 random bytes, kept on disk wrapped by the
     * Keystore key. Call before the core touches the node key.
     */
    @Synchronized
    fun provideStorageKey(ctx: Context) {
        val f = File(ctx.filesDir, "storage.key.enc")
        val raw = try {
            if (f.exists()) unwrap(f.readBytes()) else null
        } catch (e: Exception) {
            null // the Keystore key is gone: what was sealed with it cannot be opened any more
        } ?: ByteArray(32).also { SecureRandom().nextBytes(it); f.writeBytes(wrap(it)) }
        NativeCore.setStorageKey(Base64.encodeToString(raw, Base64.NO_WRAP))
    }

    fun save(ctx: Context, json: String) {
        File(ctx.filesDir, FILE).writeBytes(wrap(json.toByteArray()))
    }

    fun load(ctx: Context): String? {
        val f = File(ctx.filesDir, FILE)
        if (!f.exists()) return null
        return try {
            val b = f.readBytes()
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, b, 0, 12))
            String(c.doFinal(b, 12, b.size - 12))
        } catch (e: Exception) {
            null // key lost (e.g. restored on another device): behave as if nothing was saved
        }
    }

    fun clear(ctx: Context) {
        File(ctx.filesDir, FILE).delete()
    }

    fun exists(ctx: Context) = File(ctx.filesDir, FILE).exists()
}
